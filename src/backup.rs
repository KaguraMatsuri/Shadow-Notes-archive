//! Single-writer, one-way encrypted replicas. Each destination advances only
//! after its blobs are present. A receipt records ownership before publication.
use crate::{
    crypto::{self, Key},
    store,
};
use anyhow::{Context, Result, ensure};
use reqwest::{
    Method, StatusCode, Url,
    blocking::{Body, Client, RequestBuilder, Response},
    header::{ETAG, IF_MATCH, IF_NONE_MATCH},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
    thread,
    time::Duration,
};
use tempfile::NamedTempFile;
use uuid::Uuid;
use zeroize::Zeroize;

const FOLDER: &str = "shadow-notes-v1";
const FOLDER_V2: &str = "shadow-notes-v2";
fn folder_name(v2: bool) -> &'static str {
    if v2 { FOLDER_V2 } else { FOLDER }
}
use crate::store::MAX_HEAD;

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebDav {
    pub url: String,
    pub username: String,
    pub password: String,
}
impl Drop for WebDav {
    fn drop(&mut self) {
        self.url.zeroize();
        self.username.zeroize();
        self.password.zeroize()
    }
}
impl WebDav {
    fn base(&self, v2: bool) -> Result<Url> {
        self.base_in(folder_name(v2))
    }
    fn base_in(&self, folder: &str) -> Result<Url> {
        let mut url = Url::parse(&self.url).context("invalid_target")?;
        ensure!(
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && !self.username.contains(':')
                && !self.username.is_empty()
                && !self.password.is_empty(),
            "invalid_target"
        );
        url.path_segments_mut()
            .ok()
            .context("invalid_target")?
            .pop_if_empty()
            .push(folder)
            .push("");
        Ok(url)
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Targets {
    pub folders: Vec<PathBuf>,
    pub webdav: Option<WebDav>,
}
impl Targets {
    pub(crate) fn validate(&mut self, dir: &Path) -> Result<()> {
        let mut seen = BTreeSet::new();
        for folder in &mut self.folders {
            let f = folder.canonicalize().context("invalid_target")?;
            ensure!(f.is_dir() && seen.insert(f.clone()), "invalid_target");
            *folder = f;
        }
        if let Some(w) = &self.webdav {
            w.base(false)?;
        }
        self.validate_layout(dir)
    }
    pub fn validate_layout(&self, dir: &Path) -> Result<()> {
        for folder in &self.folders {
            ensure!(
                !folder.starts_with(dir)
                    && !dir.starts_with(folder.join(FOLDER))
                    && !dir.starts_with(folder.join(FOLDER_V2)),
                "invalid_target"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub enum BackupState {
    Pending,
    Writing,
    Saved,
    Failed,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct BackupStatus {
    pub target: String,
    pub state: BackupState,
}
// Only this capability goes to a V3 backup worker. The random recovery
// secret, device handle, vault root and outer encryption key stay out of it.
#[derive(Clone, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub(crate) struct Privacy {
    folder: String,
    receipt: [u8; 32],
}
impl Privacy {
    pub fn new(recovery: &[u8; 32]) -> Self {
        Self {
            folder: store::digest(recovery),
            receipt: crypto::random(),
        }
    }
    pub fn folder(&self) -> Result<&str> {
        store::name(&self.folder, true)?;
        Ok(&self.folder)
    }
    pub fn validate_targets(&self, targets: &Targets, dir: &Path) -> Result<()> {
        let name = self.folder()?;
        for base in &targets.folders {
            ensure!(!dir.starts_with(base.join(name)), "invalid_target");
        }
        Ok(())
    }
}

pub(crate) struct Snapshot {
    pub local: PathBuf,
    pub privacy: Option<Privacy>,
    pub v2: bool,
    pub head: Vec<u8>,
    pub objects: BTreeSet<String>,
    pub id: Uuid,
    pub revision: u64,
}
#[derive(Clone, PartialEq, Eq)]
enum Destination {
    Folder(PathBuf),
    Remote(WebDav),
}
impl Destination {
    fn name(&self) -> String {
        match self {
            Self::Folder(path) => path.display().to_string(),
            Self::Remote(d) => d.url.clone(),
        }
    }
    fn connect(&self, v2: bool, folder: &str) -> Result<Source> {
        match self {
            Self::Folder(path) => {
                ensure!(
                    path.is_dir() && path.canonicalize()? == *path,
                    "invalid_target"
                );
                let dir = path.join(folder);
                store::private_directory(&dir)?;
                Ok(Source::Local(dir, v2))
            }
            Self::Remote(d) => {
                let source = Source::webdav(d, v2, folder)?;
                if let Source::Remote(dav) = &source {
                    let res = dav.request(Method::from_bytes(b"MKCOL")?, "")?.send()?;
                    ensure!(
                        res.status().is_success() || res.status() == StatusCode::METHOD_NOT_ALLOWED,
                        "invalid_target"
                    );
                }
                Ok(source)
            }
        }
    }
}
struct Shared {
    latest: Arc<Snapshot>,
    verify: bool,
    state: BackupState,
}
struct Worker {
    dest: Destination,
    shared: Arc<Mutex<Shared>>,
    signal: SyncSender<()>,
}
impl Worker {
    fn new(dir: PathBuf, dest: Destination, latest: Arc<Snapshot>, verify: bool) -> Self {
        let (signal, recv) = mpsc::sync_channel(1);
        let shared = Arc::new(Mutex::new(Shared {
            latest,
            verify,
            state: BackupState::Pending,
        }));
        let target = dest.clone();
        let state = shared.clone();
        thread::spawn(move || {
            let mut retry = None;
            loop {
                match retry {
                    Some(delay) => {
                        if let Err(RecvTimeoutError::Disconnected) = recv.recv_timeout(delay) {
                            return;
                        }
                    }
                    None => {
                        if recv.recv().is_err() {
                            return;
                        }
                    }
                }
                let (snapshot, verify) = {
                    let Ok(mut slot) = state.lock() else { return };
                    slot.state = BackupState::Writing;
                    (slot.latest.clone(), slot.verify)
                };
                let result = push(&dir, &target, &snapshot, verify);
                let Ok(mut slot) = state.lock() else { return };
                if !Arc::ptr_eq(&slot.latest, &snapshot) {
                    retry = None;
                    continue;
                }
                if result.is_ok() {
                    slot.verify = false;
                    slot.state = BackupState::Saved;
                    retry = None;
                } else {
                    slot.state = BackupState::Failed;
                    retry = Some(Duration::from_secs(30));
                }
            }
        });
        let _ = signal.try_send(());
        Self {
            dest,
            shared,
            signal,
        }
    }
    fn enqueue(&self, snapshot: Arc<Snapshot>, verify: bool) {
        if let Ok(mut slot) = self.shared.lock() {
            // A later autosave must not downgrade an unfinished manual check.
            slot.verify |= verify;
            slot.latest = snapshot;
            slot.state = BackupState::Pending;
            let _ = self.signal.try_send(());
        }
    }
}
#[derive(Default)]
pub(crate) struct Replicas(Mutex<BTreeMap<String, Worker>>);
impl Replicas {
    pub fn disconnect(&self) {
        // Dropping senders lets in-flight ciphertext transfers finish and
        // releases credentials before any further scheduled retries.
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
    // The encrypted head is also the durable work queue. On the next unlock
    // every configured destination is reconciled against its local receipt.
    pub fn update(&self, dir: &Path, targets: &Targets, snapshot: Snapshot, verify: bool) {
        let snapshot = Arc::new(snapshot);
        let mut workers = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut old = std::mem::take(&mut *workers);
        for dest in targets
            .folders
            .iter()
            .cloned()
            .map(Destination::Folder)
            .chain(targets.webdav.iter().cloned().map(Destination::Remote))
        {
            let name = dest.name();
            let worker =
                if let Some(worker) = old.remove(&name).filter(|worker| worker.dest == dest) {
                    worker.enqueue(snapshot.clone(), verify);
                    worker
                } else {
                    Worker::new(dir.to_owned(), dest, snapshot.clone(), verify)
                };
            workers.insert(name, worker);
        }
    }
    pub fn status(&self) -> Vec<BackupStatus> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(target, worker)| BackupStatus {
                target: target.clone(),
                state: worker
                    .shared
                    .lock()
                    .map(|s| s.state)
                    .unwrap_or(BackupState::Failed),
            })
            .collect()
    }
}

pub(crate) struct Dav {
    v2: bool,
    client: Client,
    base: Url,
    login: WebDav,
}
impl Dav {
    fn request(&self, method: Method, name: &str) -> Result<RequestBuilder> {
        Ok(self
            .client
            .request(method, self.base.join(name)?)
            .basic_auth(&self.login.username, Some(&self.login.password)))
    }
    fn get(&self, name: &str) -> Result<Response> {
        let result = self.request(Method::GET, name)?.send()?;
        ensure!(result.status() == StatusCode::OK, "storage_error");
        Ok(result)
    }
    fn matches(response: Response, size: u64, digest: &str) -> Result<bool> {
        use sha2::Digest;
        let mut hash = sha2::Sha256::default();
        let count = io::copy(&mut response.take(size.saturating_add(1)), &mut hash)?;
        Ok(count == size && hex::encode(hash.finalize()) == digest)
    }
    fn reconcile(&self, name: &str, path: &Path, digest: &str, owned: bool) -> Result<()> {
        let size = path.metadata()?.len();
        let response = self.request(Method::GET, name)?.send()?;
        match response.status() {
            StatusCode::NOT_FOUND => self.put_object(name, path, digest)?,
            StatusCode::OK => {
                let etag = response.headers().get(ETAG).cloned();
                if Self::matches(response, size, digest)? {
                    return Ok(());
                }
                // Only replace a previously owned, unchanged damaged object.
                ensure!(owned && store::file_digest(path)? == digest, "conflict");
                let etag = etag
                    .filter(|value| value.as_bytes().starts_with(b"\""))
                    .context("conflict")?;
                let result = self
                    .request(Method::PUT, name)?
                    .header(IF_MATCH, etag)
                    .body(Body::sized(store::open_regular(path)?, size))
                    .send()?;
                ensure!(result.status().is_success(), "conflict");
            }
            _ => anyhow::bail!("storage_error"),
        }
        ensure!(
            Self::matches(self.get(name)?, size, digest)?,
            "invalid_data"
        );
        Ok(())
    }
    fn put_object(&self, name: &str, path: &Path, digest: &str) -> Result<()> {
        let temp = format!(".{}.part", Uuid::new_v4());
        let result = (|| {
            let file = store::open_regular(path)?;
            let size = file.metadata()?.len();
            let response = self
                .request(Method::PUT, &temp)?
                .header(IF_NONE_MATCH, "*")
                .body(Body::sized(file, size))
                .send()?;
            ensure!(response.status().is_success(), "storage_error");
            // Verify storage, not just the server's acknowledgement of the PUT.
            ensure!(
                Self::matches(self.get(&temp)?, size, digest)?,
                "invalid_data"
            );
            let moved = self
                .request(Method::from_bytes(b"MOVE")?, &temp)?
                .header("Destination", self.base.join(name)?.as_str())
                .header("Overwrite", "F")
                .send()?;
            if moved.status() == StatusCode::PRECONDITION_FAILED {
                ensure!(Self::matches(self.get(name)?, size, digest)?, "conflict");
                let _ = self.request(Method::DELETE, &temp)?.send();
            } else {
                ensure!(moved.status().is_success(), "storage_error");
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = self.request(Method::DELETE, &temp)?.send();
        }
        result
    }
}
// Inspect only the selected directory and recognized children. A former
// backup and a moved primary may coexist.
pub fn local_candidates(folder: &Path) -> Result<Vec<PathBuf>> {
    ensure!(folder.symlink_metadata()?.is_dir(), "invalid_target");
    let mut paths = Vec::new();
    if folder.join(store::head(true)).try_exists()? || folder.join(store::HEAD).try_exists()? {
        paths.push(folder.to_owned());
    }
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let legacy = name == FOLDER;
        if (legacy
            || name == FOLDER_V2
            || (name.len() == 32 && name.bytes().all(|c| c.is_ascii_alphanumeric())))
            && entry.file_type()?.is_dir()
            && entry.path().join(store::head(!legacy)).try_exists()?
        {
            paths.push(entry.path());
        }
    }
    paths.sort();
    Ok(paths)
}

pub(crate) enum Source {
    Local(PathBuf, bool),
    Remote(Box<Dav>),
}
struct Current {
    head: Vec<u8>,
    etag: Option<String>,
}
impl Source {
    pub fn local(folder: &Path) -> Result<Self> {
        let mut candidates = local_candidates(folder)?;
        ensure!(candidates.len() <= 1, "invalid_target");
        let dir = candidates.pop().unwrap_or_else(|| folder.to_owned());
        ensure!(dir.symlink_metadata()?.is_dir(), "invalid_target");
        let v2 = dir.join(store::head(true)).try_exists()?;
        Ok(Self::Local(dir, v2))
    }
    pub fn local_bound(folder: &Path, recovery: &[u8; 32]) -> Result<Self> {
        let dir = folder.join(store::digest(recovery));
        if dir.try_exists()? {
            ensure!(dir.symlink_metadata()?.is_dir(), "invalid_target");
            return Ok(Self::Local(dir, true));
        }
        // Directly selected directories and pre-release V3 replicas used
        // the old layout. Never retry a damaged anonymous snapshot as legacy.
        if folder.join(store::head(true)).try_exists()? {
            ensure!(folder.symlink_metadata()?.is_dir(), "invalid_target");
            return Ok(Self::Local(folder.to_owned(), true));
        }
        Self::local(folder)
    }
    pub fn v2(&self) -> bool {
        match self {
            Self::Local(_, v2) => *v2,
            Self::Remote(dav) => dav.v2,
        }
    }
    pub fn remote(login: &WebDav) -> Result<Self> {
        Self::webdav(login, true, FOLDER_V2)
    }
    pub fn remote_bound(login: &WebDav, recovery: &[u8; 32]) -> Result<Self> {
        Self::webdav(login, true, &store::digest(recovery))
    }
    pub fn restore_bound_head(&mut self) -> Result<Vec<u8>> {
        ensure!(self.v2(), "invalid_data");
        if let Some(current) = self.current()? {
            return Ok(current.head);
        }
        // Only an explicit WebDAV 404 permits trying the pre-release location.
        let Self::Remote(dav) = self else {
            anyhow::bail!("not_found")
        };
        dav.base = dav.login.base(true)?;
        self.head()
    }
    pub fn restore_head(&mut self) -> Result<Vec<u8>> {
        if let Some(current) = self.current()? {
            return Ok(current.head);
        }
        // Only a missing modern pointer permits looking up a legacy snapshot.
        let Self::Remote(dav) = self else {
            anyhow::bail!("not_found")
        };
        dav.base = dav.login.base(false)?;
        dav.v2 = false;
        self.head()
    }
    fn webdav(login: &WebDav, v2: bool, folder: &str) -> Result<Self> {
        let base = login.base_in(folder)?;
        let client = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(300))
            .build()?;
        Ok(Self::Remote(Box::new(Dav {
            v2,
            client,
            base,
            login: login.clone(),
        })))
    }
    fn current(&self) -> Result<Option<Current>> {
        let mut head = Vec::new();
        let mut etag = None;
        match self {
            Self::Local(dir, _) => {
                let file = dir.join(store::head(self.v2()));
                if !file.try_exists()? {
                    return Ok(None);
                }
                head = store::read_head(file)?;
            }
            Self::Remote(dav) => {
                let response = dav.request(Method::GET, store::head(self.v2()))?.send()?;
                if response.status() == StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                ensure!(response.status() == StatusCode::OK, "storage_error");
                etag = response
                    .headers()
                    .get(ETAG)
                    .and_then(|v| v.to_str().ok())
                    .filter(|x| !x.starts_with("W/"))
                    .map(String::from);
                response.take(MAX_HEAD + 1).read_to_end(&mut head)?;
            }
        }
        ensure!(head.len() as u64 <= MAX_HEAD, "too_large");
        Ok(Some(Current { head, etag }))
    }
    pub fn head(&self) -> Result<Vec<u8>> {
        Ok(self.current()?.context("not_found")?.head)
    }
    pub fn restore_object(&self, dir: &Path, hash: &str) -> Result<bool> {
        let path = store::object_path(dir, hash, self.v2())?;
        let mut tmp = NamedTempFile::new_in(dir)?;
        match self {
            Self::Local(root, _) => {
                let source = store::object_path(root, hash, self.v2())?;
                if !source.try_exists()? {
                    return Ok(false);
                }
                io::copy(&mut store::open_regular(source)?, &mut tmp)?;
            }
            Self::Remote(dav) => {
                let mut response = dav
                    .request(Method::GET, &store::name(hash, self.v2())?)?
                    .send()?;
                if response.status() == StatusCode::NOT_FOUND {
                    return Ok(false);
                }
                ensure!(response.status() == StatusCode::OK, "storage_error");
                io::copy(&mut response, &mut tmp)?;
            }
        }
        tmp.as_file().sync_all()?;
        ensure!(store::file_digest(tmp.path())? == hash, "invalid_data");
        tmp.persist(path)?;
        Ok(true)
    }
    fn commit(&self, prior: Option<&Current>, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Local(dir, _) => {
                ensure!(
                    self.current()?.as_ref().map(|v| &v.head) == prior.map(|v| &v.head),
                    "conflict"
                );
                store::atomic(&dir.join(store::head(self.v2())), bytes)?;
            }
            Self::Remote(dav) => {
                let mut req = dav.request(Method::PUT, store::head(self.v2()))?;
                req = match prior {
                    Some(old) => req.header(IF_MATCH, old.etag.as_deref().context("conflict")?),
                    None => req.header(IF_NONE_MATCH, "*"),
                };
                ensure!(
                    req.body(bytes.to_owned()).send()?.status().is_success(),
                    "conflict"
                );
            }
        }
        ensure!(self.head()? == bytes, "storage_error");
        Ok(())
    }
    fn remove(&self, hash: &str) -> Result<()> {
        let name = store::name(hash, self.v2())?;
        match self {
            Self::Local(dir, _) => {
                let path = dir.join(name);
                if path.try_exists()? {
                    ensure!(path.symlink_metadata()?.is_file(), "conflict");
                    fs::remove_file(path)?;
                }
            }
            Self::Remote(dav) => {
                let r = dav.request(Method::DELETE, &name)?.send()?;
                ensure!(
                    r.status().is_success() || r.status() == StatusCode::NOT_FOUND,
                    "storage_error"
                );
            }
        }
        Ok(())
    }
}
#[derive(Default, Serialize, Deserialize)]
struct Receipt {
    current: Option<String>,
    pending: Option<String>,
    owned: BTreeSet<String>,
    revision: u64,
}

fn push(dir: &Path, target: &Destination, s: &Snapshot, verify: bool) -> Result<()> {
    let folder = match &s.privacy {
        Some(private) => private.folder()?,
        None => folder_name(s.v2),
    };
    let owner = store::digest(format!("{}/{}", s.id, target.name()).as_bytes());
    let context = format!("shadow/3/receipt/{folder}/{owner}");
    let name = if s.privacy.is_some() {
        store::digest(context.as_bytes())
    } else {
        owner
    };
    let receipt = s.local.join(format!("{name}.ack"));
    let key = s.privacy.as_ref().map(|private| Key::new(private.receipt));
    let persist = |ack: &Receipt| -> Result<()> {
        let bytes = match &key {
            Some(k) => store::encode(k, &context, ack)?,
            None => serde_json::to_vec(ack)?,
        };
        store::atomic(&receipt, &bytes)
    };
    let lease = store::lease(receipt.with_extension("lease"))?;
    lease.try_lock().context("busy")?;
    let mut ack: Receipt = if receipt.try_exists()? {
        let data = store::read_bounded(&receipt, MAX_HEAD)?;
        match &key {
            Some(k) => store::decode(k, &context, &data)?,
            None => serde_json::from_slice(&data)?,
        }
    } else {
        Receipt::default()
    };
    ensure!(ack.revision <= s.revision, "conflict");
    if let Destination::Folder(base) = target {
        ensure!(!dir.starts_with(base.join(folder)), "invalid_target");
    }
    let dest = target.connect(s.v2, folder)?;
    let current = dest.current()?;
    let expected = store::digest(&s.head);
    let actual = current.as_ref().map(|p| store::digest(&p.head));
    ensure!(
        actual.is_none()
            || actual == ack.current
            || actual == ack.pending
            || actual.as_deref() == Some(&expected),
        "conflict"
    );
    // A V1 receipt names objects in a different directory. Without a V2 head
    // there is no evidence that any existing V2 object belongs to this writer.
    if s.v2 && actual.is_none() {
        ack.owned.clear();
    }
    if actual.is_some() && actual == ack.pending {
        ack.current = actual.clone();
    }
    for hash in &s.objects {
        let source = store::object_path(dir, hash, s.v2)?;
        let name = store::name(hash, s.v2)?;
        match &dest {
            Source::Local(root, _) => {
                let object = root.join(name);
                if object.try_exists()? {
                    ensure!(object.symlink_metadata()?.is_file(), "invalid_data");
                    if !verify
                        && ack.owned.contains(hash)
                        && object.metadata()?.len() == source.metadata()?.len()
                    {
                        continue;
                    }
                    if store::file_digest(&object)? == *hash {
                        continue;
                    }
                }
                let mut tmp = NamedTempFile::new_in(root)?;
                io::copy(&mut store::open_regular(&source)?, &mut tmp)?;
                tmp.flush()?;
                tmp.as_file().sync_all()?;
                ensure!(store::file_digest(tmp.path())? == *hash, "invalid_data");
                tmp.persist(object)?;
            }
            Source::Remote(dav) => {
                if verify {
                    dav.reconcile(&name, &source, hash, ack.owned.contains(hash))?;
                    continue;
                }
                if actual.is_some() && ack.owned.contains(hash) {
                    continue;
                }
                dav.put_object(&name, &source, hash)?;
            }
        }
    }
    // Crash between publishing the remote pointer and receiving its response:
    // the next unlock accepts either pointer, but never a foreign writer.
    ack.owned.extend(s.objects.iter().cloned());
    ack.pending = Some(expected.clone());
    persist(&ack)?;
    if actual.as_deref() != Some(&expected) {
        dest.commit(current.as_ref(), &s.head)?;
    }
    if verify {
        ensure!(dest.head()? == s.head, "conflict");
    }
    // A second writer may have advanced a previously matching replica while
    // objects were being checked. Recheck it before removing any stale object.
    if !verify
        && actual.as_deref() == Some(&expected)
        && ack.owned.difference(&s.objects).next().is_some()
    {
        ensure!(dest.head()? == s.head, "conflict");
    }
    for stale in ack.owned.difference(&s.objects) {
        dest.remove(stale)?;
    }
    ack.current = Some(expected);
    ack.revision = s.revision;
    ack.pending = None;
    ack.owned.clone_from(&s.objects);
    persist(&ack)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_receipts_are_bound_to_one_destination_and_checked_before_publish() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let a = tempfile::tempdir()?;
        let b = tempfile::tempdir()?;
        let first = Destination::Folder(a.path().canonicalize()?);
        let second = Destination::Folder(b.path().canonicalize()?);
        let recovery = crypto::new_key();
        let private = Privacy::new(&recovery);
        let folder = private.folder()?.to_owned();
        let hash = store::digest(b"sample");
        fs::write(dir.path().join(&hash), b"sample")?;
        let mut snapshot = Snapshot {
            local: dir.path().to_owned(),
            privacy: Some(private),
            v2: true,
            head: b"first".to_vec(),
            objects: BTreeSet::from([hash.clone()]),
            id: Uuid::new_v4(),
            revision: 1,
        };
        let receipts = || -> Result<Vec<PathBuf>> {
            let mut entries = vec![];
            for entry in fs::read_dir(dir.path())? {
                let path = entry?.path();
                if path.extension().is_some_and(|ext| ext == "ack") {
                    entries.push(path)
                }
            }
            Ok(entries)
        };
        push(dir.path(), &first, &snapshot, false)?;
        let paths = receipts()?;
        assert_eq!(paths.len(), 1);
        let path = &paths[0];
        let original = fs::read(path)?;
        assert!(serde_json::from_slice::<Receipt>(&original).is_err());
        assert!(!original.windows(hash.len()).any(|w| w == hash.as_bytes()));
        push(dir.path(), &second, &snapshot, false)?;
        let another = receipts()?.into_iter().find(|other| other != path).unwrap();
        let mut corrupt = original.clone();
        corrupt[0] ^= 1;
        snapshot.head = b"next".to_vec();
        snapshot.objects.clear();
        snapshot.revision += 1;
        let root = a.path().join(&folder);
        for data in [
            fs::read(another)?,
            corrupt,
            serde_json::to_vec(&Receipt::default())?,
        ] {
            fs::write(path, data)?;
            assert!(push(dir.path(), &first, &snapshot, false).is_err());
            assert_eq!(fs::read(root.join("current"))?, b"first");
            assert!(root.join(&hash).exists());
        }
        fs::write(path, original)?;
        push(dir.path(), &first, &snapshot, true)?;
        assert_eq!(fs::read(root.join("current"))?, b"next");
        assert!(!root.join(&hash).exists());
        assert!(b.path().join(&folder).join(hash).exists());
        assert_eq!(Source::local_bound(&root, &recovery)?.head()?, b"next");
        assert_eq!(Source::local_bound(a.path(), &recovery)?.head()?, b"next");
        assert!(
            Source::local_bound(a.path(), &crypto::new_key())?
                .restore_bound_head()
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn private_replica_never_uses_an_invalid_or_overlapping_directory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().canonicalize()?;
        let target = Targets {
            folders: vec![base.clone()],
            webdav: None,
        };
        let mut private = Privacy::new(&crypto::new_key());
        assert!(
            private
                .validate_targets(&target, &base.join(private.folder()?).join("nested"))
                .is_err()
        );
        private.folder = "../outside".into();
        assert!(private.folder().is_err());
        Ok(())
    }

    #[test]
    fn webdav_requires_https_and_an_unambiguous_base() {
        let mut config = WebDav {
            url: "https://cloud.example/path%20name/".into(),
            username: "user".into(),
            password: "fixture".into(),
        };
        assert_eq!(
            config.base(false).unwrap().as_str(),
            "https://cloud.example/path%20name/shadow-notes-v1/"
        );
        assert_eq!(
            config.base(true).unwrap().as_str(),
            "https://cloud.example/path%20name/shadow-notes-v2/"
        );
        let recovery = crypto::new_key();
        let private = Privacy::new(&recovery);
        let Source::Remote(dav) = Source::remote_bound(&config, &recovery).unwrap() else {
            unreachable!()
        };
        assert_eq!(dav.base, config.base_in(private.folder().unwrap()).unwrap());
        assert_eq!(
            dav.base.as_str(),
            format!(
                "https://cloud.example/path%20name/{}/",
                store::digest(&recovery[..])
            )
        );
        for url in [
            "http://cloud.example/path",
            "https://user:pass@cloud.example",
            "file:///folder",
            "https://cloud.example/?token=secret",
            "https://cloud.example/#fragment",
        ] {
            config.url = url.into();
            assert!(config.base(false).is_err());
        }
        config.url = "https://cloud.example/".into();
        config.username = "invalid:name".into();
        assert!(config.base(false).is_err());
    }

    #[test]
    fn replica_names_must_be_unique_and_outside_the_vault() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let dir = root.join("vault");
        let other = root.join("cloud");
        fs::create_dir(&dir).unwrap();
        fs::create_dir(&other).unwrap();
        let nested = dir.join("inside");
        fs::create_dir(&nested).unwrap();
        for folders in [
            vec![dir.clone()],
            vec![nested],
            vec![other.clone(), other.join(".")],
        ] {
            assert!(
                Targets {
                    folders,
                    webdav: None
                }
                .validate(&dir)
                .is_err()
            );
        }
    }
}
