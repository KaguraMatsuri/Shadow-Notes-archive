//! Single-writer, one-way encrypted replicas. Each destination advances only
//! after its blobs are present. A receipt records ownership before publication.
use crate::store;
use anyhow::{Context, Result, ensure};
use reqwest::{
    Method, StatusCode, Url,
    blocking::{Body, Client, RequestBuilder, Response},
    header::{ETAG, IF_MATCH, IF_NONE_MATCH},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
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
const MAX_HEAD: u64 = 128 * 1024 * 1024;

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebDav {
    pub url: String,
    pub username: String,
    pub password: String,
}
impl Drop for WebDav {
    fn drop(&mut self) {
        self.password.zeroize()
    }
}
impl WebDav {
    fn base(&self, v2: bool) -> Result<Url> {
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
            .push(folder_name(v2))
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
            ensure!(
                f.is_dir()
                    && !f.starts_with(dir)
                    && !dir.starts_with(f.join(FOLDER))
                    && !dir.starts_with(f.join(FOLDER_V2))
                    && seen.insert(f.clone()),
                "invalid_target"
            );
            *folder = f;
        }
        if let Some(w) = &self.webdav {
            w.base(false)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BackupState {
    Pending,
    Writing,
    Saved,
    Failed,
}
#[derive(Clone, Debug)]
pub struct BackupStatus {
    pub target: String,
    pub state: BackupState,
}
pub(crate) struct Snapshot {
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
    fn connect(&self, v2: bool) -> Result<Source> {
        match self {
            Self::Folder(path) => {
                ensure!(
                    path.is_dir() && path.canonicalize()? == *path,
                    "invalid_target"
                );
                let dir = path.join(folder_name(v2));
                store::private_directory(&dir)?;
                Ok(Source::Local(dir, v2))
            }
            Self::Remote(d) => {
                let source = Source::webdav(d, v2)?;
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
    state: BackupState,
}
struct Worker {
    dest: Destination,
    shared: Arc<Mutex<Shared>>,
    signal: SyncSender<()>,
}
impl Worker {
    fn new(dir: PathBuf, dest: Destination, latest: Arc<Snapshot>) -> Self {
        let (signal, recv) = mpsc::sync_channel(1);
        let shared = Arc::new(Mutex::new(Shared {
            latest,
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
                let snapshot = {
                    let Ok(mut slot) = state.lock() else { return };
                    slot.state = BackupState::Writing;
                    slot.latest.clone()
                };
                let result = push(&dir, &target, &snapshot);
                let Ok(mut slot) = state.lock() else { return };
                if !Arc::ptr_eq(&slot.latest, &snapshot) {
                    retry = None;
                    continue;
                }
                if result.is_ok() {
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
    fn enqueue(&self, snapshot: Arc<Snapshot>) {
        if let Ok(mut slot) = self.shared.lock() {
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
    pub fn update(&self, dir: &Path, targets: &Targets, snapshot: Snapshot) {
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
                    worker.enqueue(snapshot.clone());
                    worker
                } else {
                    Worker::new(dir.to_owned(), dest, snapshot.clone())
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
    fn put_object(&self, name: &str, path: &Path, digest: &str) -> Result<()> {
        let temp = format!(".{}.part", Uuid::new_v4());
        let result = (|| {
            let file = File::open(path)?;
            let size = file.metadata()?.len();
            let response = self
                .request(Method::PUT, &temp)?
                .header(IF_NONE_MATCH, "*")
                .body(Body::sized(file, size))
                .send()?;
            ensure!(response.status().is_success(), "storage_error");
            // Verify storage, not just the server's acknowledgement of the PUT.
            let mut check = self.get(&temp)?;
            let mut hash = sha2::Sha256::default();
            use sha2::Digest;
            io::copy(&mut (&mut check).take(size + 1), &mut hash)?;
            ensure!(hex::encode(hash.finalize()) == digest, "invalid_data");
            let moved = self
                .request(Method::from_bytes(b"MOVE")?, &temp)?
                .header("Destination", self.base.join(name)?.as_str())
                .header("Overwrite", "F")
                .send()?;
            if moved.status() == StatusCode::PRECONDITION_FAILED {
                let mut hash = sha2::Sha256::default();
                io::copy(&mut self.get(name)?.take(size + 1), &mut hash)?;
                ensure!(hex::encode(hash.finalize()) == digest, "conflict");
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
        let dir = if folder
            .join(FOLDER_V2)
            .join(store::head(true))
            .try_exists()?
        {
            folder.join(FOLDER_V2)
        } else if folder.join(FOLDER).is_dir() {
            folder.join(FOLDER)
        } else {
            folder.to_owned()
        };
        ensure!(dir.symlink_metadata()?.is_dir(), "invalid_target");
        let v2 = dir.join(store::head(true)).try_exists()?;
        Ok(Self::Local(dir, v2))
    }
    pub fn v2(&self) -> bool {
        match self {
            Self::Local(_, v2) => *v2,
            Self::Remote(dav) => dav.v2,
        }
    }
    pub fn remote(login: &WebDav) -> Result<Self> {
        Self::webdav(login, true)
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
    fn webdav(login: &WebDav, v2: bool) -> Result<Self> {
        let base = login.base(v2)?;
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
                ensure!(file.symlink_metadata()?.is_file(), "invalid_data");
                File::open(file)?
                    .take(MAX_HEAD + 1)
                    .read_to_end(&mut head)?;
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
                ensure!(source.symlink_metadata()?.is_file(), "invalid_data");
                io::copy(&mut File::open(source)?, &mut tmp)?;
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

fn push(dir: &Path, target: &Destination, s: &Snapshot) -> Result<()> {
    let receipt = dir.join(format!(
        "{}.ack",
        store::digest(format!("{}/{}", s.id, target.name()).as_bytes())
    ));
    let lease = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(receipt.with_extension("lease"))?;
    lease.try_lock().context("busy")?;
    let mut ack: Receipt = if receipt.try_exists()? {
        serde_json::from_slice(&fs::read(&receipt)?)?
    } else {
        Receipt::default()
    };
    ensure!(ack.revision <= s.revision, "conflict");
    let dest = target.connect(s.v2)?;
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
                    if ack.owned.contains(hash)
                        && object.metadata()?.len() == source.metadata()?.len()
                    {
                        continue;
                    }
                    if store::file_digest(&object)? == *hash {
                        continue;
                    }
                }
                let mut tmp = NamedTempFile::new_in(root)?;
                io::copy(&mut File::open(&source)?, &mut tmp)?;
                tmp.flush()?;
                tmp.as_file().sync_all()?;
                ensure!(store::file_digest(tmp.path())? == *hash, "invalid_data");
                tmp.persist(object)?;
            }
            Source::Remote(dav) => {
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
    store::atomic(&receipt, &serde_json::to_vec(&ack)?)?;
    if actual.as_deref() != Some(&expected) {
        dest.commit(current.as_ref(), &s.head)?;
    }
    for stale in ack.owned.difference(&s.objects) {
        dest.remove(stale)?;
    }
    ack.current = Some(expected);
    ack.revision = s.revision;
    ack.pending = None;
    ack.owned.clone_from(&s.objects);
    store::atomic(&receipt, &serde_json::to_vec(&ack)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
