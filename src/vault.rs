use crate::{
    auth,
    backup::{self, BackupStatus, Replicas, Targets, WebDav},
    crypto::{self, Envelope, Key, LockedKey, Master, Tier},
    import::Preview,
    store,
};
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::{self, File},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};
mod app_unlock;
mod bound;
mod checkpoint;
const LEGACY_FIXTURES: bool = cfg!(any(test, feature = "desktop-tests"));
fn check_new_password(value: &str) -> Result<()> {
    ensure!(
        LEGACY_FIXTURES || (6..=256).contains(&value.chars().count()),
        "invalid_password"
    );
    Ok(())
}
#[path = "codec/mod.rs"]
mod codec;
use auth::device;
use bound::Binding;
pub use bound::{CompatibilityWarning, RecoverySetup};
mod folders;
mod inline;
mod location;
mod memory;
mod migration;
mod rotation;
use memory::{SealedCache, SealedPause};
pub use rotation::Rotation;
mod system;
mod tags;
#[cfg(test)]
use crate::store::HEAD;
pub use codec::ExportedNote;
pub use inline::{Media, PasteAt, PasteFile, reference, references};
pub use migration::{MigrationPrompt, UpgradePassword};
pub use system::SystemItem;
pub use tags::{TagChange, TagInfo};

#[derive(Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NoteOrder {
    #[default]
    Modified,
    Created,
    Title,
}
#[derive(Default, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
pub struct Appearance {
    pub theme: u8,
    pub mono: bool,
    pub font_id: u64,
    pub weight: u8,
    pub paragraph_gap: u8,
    pub font_size: u8,
    pub line_height: u8,
    pub width: u8,
    pub sidebar: u16,
    pub list: u16,
}
#[derive(Default, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
pub struct ListPreferences {
    pub appearance: Appearance,
    pub order: NoteOrder,
    pub reverse: bool,
    pub hide_preview: bool,
    pub hide_date: bool,
    pub hide_tags: bool,
    pub hide_pinned: bool,
    pub archived: bool,
    pub trashed: bool,
}

#[derive(Default, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    pub id: String,
    pub title: String,
    pub tags: Vec<String>,
    #[serde(default)]
    pub read_only: bool,
    pub pinned: bool,
    pub archived: bool,
    pub trashed: bool,
    pub protected: bool,
    pub updated: i64,
    #[serde(skip)]
    pub created: i64,
    pub format: String,
    #[serde(skip)]
    pub preview: String,
}
#[derive(Default, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct Attachment {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub protected: bool,
}
#[derive(Default, Clone, Zeroize, serde::Serialize, serde::Deserialize)]
pub struct Note {
    #[cfg_attr(unix, serde(with = "crate::ipc::entry"))]
    pub entry: Entry,
    pub body: String,
    pub remarks: String,
    pub attachments: Vec<Attachment>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Part {
    // Original authenticated resource identity survives a copy. No file reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    info: Attachment,
    key: Envelope,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    object: String,
}
impl Part {
    fn owner<'a>(&'a self, note: &'a str) -> &'a str {
        self.origin.as_deref().unwrap_or(note)
    }
}
impl Drop for Part {
    fn drop(&mut self) {
        self.info.zeroize();
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Text {
    body: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    remarks: String,
    original: Option<String>,
    files: Vec<Part>,
}
impl Text {
    fn matches(&self, query: &str) -> bool {
        [&self.remarks, &self.body]
            .into_iter()
            .any(|text| Zeroizing::new(text.to_lowercase()).contains(query))
    }
}
impl Drop for Text {
    fn drop(&mut self) {
        self.body.zeroize();
        self.remarks.zeroize();
        self.original.zeroize();
    }
}
#[derive(Clone)]
struct Loaded {
    key: Arc<LockedKey>,
    text: Text,
}
impl Loaded {
    fn new(key: Key, text: Text) -> Self {
        Self {
            key: Arc::new(key.into()),
            text,
        }
    }
    fn note(&self, row: &Row) -> Note {
        Note {
            entry: Entry {
                created: row.created,
                ..row.entry.clone()
            },
            body: self.text.body.clone(),
            remarks: self.text.remarks.clone(),
            attachments: self.text.files.iter().map(|f| f.info.clone()).collect(),
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Row {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    opaque: bool,
    #[serde(default)]
    tag_ids: Vec<String>,
    entry: Entry,
    created: i64,
    key: Envelope,
    body: String,
    files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    index: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    snippet: String,
}
impl Drop for Row {
    fn drop(&mut self) {
        self.entry.zeroize();
        self.snippet.zeroize();
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Catalog {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    locks: BTreeMap<String, folders::FolderLock>,
    #[serde(default)]
    folders: BTreeMap<String, tags::Tag>,
    #[serde(default)]
    tags: BTreeMap<String, tags::Tag>,
    rows: BTreeMap<String, Row>,
}
impl Catalog {
    fn objects(&self) -> BTreeSet<String> {
        self.rows
            .values()
            .flat_map(|r| std::iter::once(&r.body).chain(r.files.iter()))
            .chain(self.locks.values().flat_map(|lock| lock.objects.iter()))
            .cloned()
            .collect()
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Header {
    version: u8,
    // Bound into the authenticated header so older clients cannot silently
    // discard the encrypted subtrees during a save.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    folder_locks: bool,
    id: Uuid,
    revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorization_epoch: Option<Uuid>,
    master: Master,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<Vec<u8>>,
}
impl Header {
    fn authorization_scope(&self) -> String {
        match self.authorization_epoch {
            Some(epoch) => format!("{}/{epoch}", self.id),
            None => self.id.to_string(),
        }
    }
}
#[cfg(target_os = "macos")]
impl Header {
    fn pin_account(&self) -> Result<String> {
        ensure!(self.version == 2, "unsupported");
        Ok(format!(
            "shadow/2/pin/{}/{}",
            self.id,
            store::digest(&serde_json::to_vec(&self.master)?)
        ))
    }
}
#[derive(Serialize, Deserialize)]
struct Head {
    // V3 only. The whole Head is protected by Binding::encode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    privacy: Option<backup::Privacy>,
    header: Header,
    index: String,
}

/// A confirmation applies only to the catalog revision and unlock session
/// it was prepared for. Keep approvals independent of the bounded note cache.
#[derive(Clone)]
pub struct TrashPlan {
    session: Arc<AtomicBool>,
    revision: u64,
    ids: BTreeSet<String>,
    pending: Vec<String>,
}

impl TrashPlan {
    pub fn count(&self) -> usize {
        self.ids.len()
    }

    pub fn next_locked(&self) -> Option<&str> {
        self.pending.last().map(String::as_str)
    }

    fn check(&self, room: &Room) -> Result<()> {
        ensure!(
            Arc::ptr_eq(&self.session, &room.cancelled) && room.header.revision == self.revision,
            "conflict"
        );
        Ok(())
    }
}

struct Room {
    binding: Option<Binding>,
    header: Header,
    root: LockedKey,
    catalog: Catalog,
    cache: HashMap<String, Loaded>,
    sealed: SealedCache,
    recent: std::collections::VecDeque<String>,
    media: Vec<std::sync::Weak<inline::MediaLease>>,
    cancelled: Arc<AtomicBool>,
    // A damaged device-only setting must not prevent unlocking readable notes.
    targets: Option<Targets>,
}
impl Drop for Room {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.revoke_media(None, None);
    }
}
impl Note {
    /// Match list_for_display without reloading unrelated rows and trees.
    pub fn display_entry(&self, show_preview: bool) -> Entry {
        let mut entry = self.entry.clone();
        entry.preview.zeroize();
        if show_preview {
            entry.preview = snippet_from(&self.body, &self.remarks, |id| {
                self.attachments
                    .iter()
                    .find(|f| f.id == id)
                    .map(|f| f.name.as_str())
            });
        }
        entry
    }
}
fn snippet(text: &Text) -> String {
    snippet_from(&text.body, &text.remarks, |id| {
        text.files
            .iter()
            .find(|p| p.info.id == id)
            .map(|f| f.info.name.as_str())
    })
}
fn snippet_from<'a>(
    body: &str,
    remarks: &str,
    file_name: impl Fn(&str) -> Option<&'a str>,
) -> String {
    let body = if remarks.trim().is_empty() {
        body
    } else {
        remarks
    };
    let mut display = Zeroizing::new(String::new());
    let mut start = 0;
    for (range, id) in references(body) {
        if range.start.saturating_sub(start) >= 480 {
            break;
        }
        if let Some(name) = file_name(id) {
            display.push_str(&body[start..range.start]);
            display.push_str(name);
            start = range.end;
            if display.len() >= 480 {
                break;
            }
        }
    }
    display.extend(body[start..].chars().take(120));
    display
        .chars()
        .take(120)
        .collect::<String>()
        .replace(['\r', '\n'], " ")
}
impl Room {
    fn v2(&self) -> bool {
        self.header.version >= 2
    }
    fn touch(&mut self, id: &str) {
        if self.v2() {
            self.recent.retain(|i| i != id);
            self.recent.push_back(id.to_owned());
        }
    }
    fn remember(&mut self, id: String, item: Loaded) {
        self.touch(&id);
        self.sealed.remove(&id);
        self.cache.insert(id, item);
        if !self.v2() {
            return;
        }
        // The open editor stays usable even for one oversize document.
        while self.recent.len() > 1
            && (self.recent.len() > 8
                || self
                    .cache
                    .values()
                    .map(|v| {
                        v.text.body.len()
                            + v.text.remarks.len()
                            + v.text.original.as_ref().map_or(0, String::len)
                            + v.text
                                .files
                                .iter()
                                .map(|f| f.info.name.len())
                                .sum::<usize>()
                    })
                    .sum::<usize>()
                    + self.sealed.bytes()
                    > 8 * store::CHUNK)
        {
            if let Some(old) = self.recent.pop_front() {
                self.cache.remove(&old);
                self.sealed.remove(&old);
            }
        }
    }

    fn bytes(&self, catalog: &Catalog, header: &Header) -> Result<Vec<u8>> {
        let context = serde_json::to_string(header)?;
        let mut disk;
        let stored = if catalog.locks.values().any(|lock| !lock.locked()) {
            disk = catalog.clone();
            disk.seal_except(None)?;
            &disk
        } else {
            catalog
        };
        stored.validate_locks()?;
        let index = STANDARD.encode(store::encode(&self.root, &context, stored)?);
        let head = Head {
            privacy: self.binding.as_ref().and_then(|b| b.privacy.clone()),
            header: header.clone(),
            index,
        };
        match &self.binding {
            Some(binding) => binding.encode(&head),
            None => Ok(serde_json::to_vec(&head)?),
        }
    }
    fn decrypt(bytes: &[u8], secret: Unlock<'_>) -> Result<Self> {
        ensure!(LEGACY_FIXTURES, "legacy_vault");
        let head: Head = serde_json::from_slice(bytes).context("invalid_data")?;
        ensure!(
            matches!(head.header.version, 1 | 2) && head.privacy.is_none(),
            "unsupported"
        );
        Self::from_head(head, secret, None)
    }
    fn from_head(head: Head, secret: Unlock<'_>, binding: Option<Binding>) -> Result<Self> {
        let root = match secret {
            Unlock::Bound(..) => anyhow::bail!("invalid_data"),
            Unlock::Password(p) => head.header.master.unlock(&head.header.id.to_string(), p)?,
            Unlock::Session(k) => k,
            Unlock::Recovery(key) => {
                let wrapped = head.header.recovery.as_ref().context("invalid_password")?;
                crypto::unkeyed_bytes(&crypto::open(
                    key,
                    &format!("shadow/2/recovery/{}", head.header.id),
                    wrapped,
                )?)?
            }
        };
        let mut catalog: Catalog = store::decode(
            &root,
            &serde_json::to_string(&head.header)?,
            &STANDARD.decode(head.index)?,
        )?;
        catalog.index_tags()?;
        catalog.validate_folders()?;
        catalog.validate_locks()?;
        ensure!(
            head.header.folder_locks == !catalog.locks.is_empty()
                && (!head.header.folder_locks || head.header.version >= 2),
            "invalid_data"
        );
        for (id, row) in &catalog.rows {
            ensure!(
                (head.header.version >= 2) == row.index.is_some()
                    && row.opaque == binding.is_some()
                    && (row.index.is_none() || row.opaque || row.files.is_empty())
                    && (!row.entry.protected || row.snippet.is_empty()),
                "invalid_data"
            );
            ensure!(
                *id == row.entry.id && row.entry.protected == row.key.protected(),
                "invalid_data"
            );
        }
        for id in catalog.objects() {
            store::package_name(&id)?;
        }
        Ok(Self {
            binding,
            header: head.header,
            root: root.into(),
            catalog,
            cache: HashMap::new(),
            sealed: SealedCache::new(),
            recent: Default::default(),
            media: Vec::new(),
            cancelled: Default::default(),
            targets: Some(Targets::default()),
        })
    }
    fn load(&mut self, dir: &Path, id: &str, password: Option<&str>) -> Result<()> {
        if self.cache.contains_key(id) && password.is_none() {
            return Ok(());
        }
        let row = self.catalog.rows.get(id).context("not_found")?;
        let key = row.key.unlock(&self.root, &note_context(id), password)?;
        let text: Text = store::decode(&key, &body_context(id), &store::get(dir, &row.body)?)?;
        ensure!(
            text.files.iter().map(|p| &p.object).eq(row.files.iter()),
            "invalid_data"
        );
        self.cache.insert(id.to_string(), Loaded::new(key, text));
        Ok(())
    }
    fn preload(&mut self, dir: &Path) -> Result<()> {
        if self.v2() {
            return Ok(());
        }
        let ids: Vec<_> = self
            .catalog
            .rows
            .values()
            .filter(|r| !r.entry.protected)
            .map(|r| r.entry.id.clone())
            .collect();
        for id in ids {
            self.load(dir, &id, None)?
        }
        Ok(())
    }
    fn commit(&mut self, vault: &Vault, catalog: Catalog, master: Option<Master>) -> Result<()> {
        self.commit_staged(vault, catalog, master, Default::default())
    }
    fn commit_staged(
        &mut self,
        vault: &Vault,
        mut catalog: Catalog,
        master: Option<Master>,
        mut staged: codec::Unpublished,
    ) -> Result<()> {
        catalog.index_tags()?;
        let mut next = self.header.clone();
        next.folder_locks = !catalog.locks.is_empty();
        next.revision = next.revision.checked_add(1).context("invalid_data")?;
        if let Some(m) = master {
            next.master = m;
            next.authorization_epoch = Some(Uuid::new_v4());
        }
        let bytes = self.bytes(&catalog, &next)?;
        vault.location().check().context("storage_offline")?;
        let path = vault.storage_path().join(store::head(self.v2()));
        vault.location().publish_staged(
            &path,
            &bytes,
            self.binding.as_ref().map(|_| next.revision),
            &mut staged,
        )?;
        let old = std::mem::replace(&mut self.catalog, catalog);
        let rotated = self.header.authorization_epoch != next.authorization_epoch;
        self.header = next;
        if rotated {
            self.discard_closed();
        }
        vault.schedule(self, bytes, false);
        let retained = self.catalog.objects();
        // Old immutable objects are garbage only after the new head is durable.
        for hash in old.objects().difference(&retained) {
            if let Ok(file) = store::object_path(&vault.storage_path(), hash, self.v2()) {
                let _ = fs::remove_file(file);
            }
        }
        Ok(())
    }
    fn save_loaded(&mut self, vault: &Vault, row: Row, loaded: Loaded) -> Result<Note> {
        self.save_with(vault, row, loaded, vec![], None)
    }
    fn store_note(
        &self,
        vault: &Vault,
        row: &mut Row,
        loaded: &Loaded,
        inputs: Vec<codec::Input<'_>>,
    ) -> Result<codec::Unpublished> {
        if self.v2() {
            vault.location().check().context("storage_offline")?;
            encode_note(&vault.storage_path(), row, loaded, inputs)
        } else {
            row.files = loaded.text.files.iter().map(|p| p.object.clone()).collect();
            let data = store::encode(&loaded.key, &body_context(&row.entry.id), &loaded.text)?;
            row.body = store::put(&vault.storage_path(), &data)?;
            Ok(Default::default())
        }
    }
    fn save_with(
        &mut self,
        vault: &Vault,
        mut row: Row,
        loaded: Loaded,
        inputs: Vec<codec::Input<'_>>,
        transfer: Option<&store::AttachmentTransfer>,
    ) -> Result<Note> {
        row.entry.updated = Timestamp::now().as_second();
        row.entry.protected = row.key.protected();
        row.entry.preview.zeroize();
        let staged = self.store_note(vault, &mut row, &loaded, inputs)?;
        if let Some(task) = transfer {
            task.publish()?;
        }
        self.finish_save(vault, row, loaded, staged)
    }
    fn finish_save(
        &mut self,
        vault: &Vault,
        row: Row,
        loaded: Loaded,
        staged: codec::Unpublished,
    ) -> Result<Note> {
        let id = row.entry.id.clone();
        let note = loaded.note(&row);
        let mut catalog = self.catalog.clone();
        catalog.rows.insert(id.clone(), row);
        self.commit_staged(vault, catalog, None, staged)?;
        self.remember(id, loaded);
        Ok(note)
    }
}
fn encode_note(
    path: &Path,
    row: &mut Row,
    loaded: &Loaded,
    inputs: Vec<codec::Input<'_>>,
) -> Result<codec::Unpublished> {
    row.snippet.zeroize();
    if !row.entry.protected {
        row.snippet = snippet(&loaded.text);
    }
    codec::write(path, row, loaded, inputs)
}

// Everything a worker needs to encode immutable objects. Recheck the exact
// session, catalog and storage location before making them reachable.
struct AttachmentEdit {
    path: PathBuf,
    session: Arc<AtomicBool>,
    revision: u64,
    row: Row,
    loaded: Loaded,
}

impl Vault {
    pub fn preview_import(
        &self,
        path: &Path,
        password: &str,
        dir: Option<&Path>,
    ) -> Result<Preview> {
        crate::import::preview(path, password, dir)
    }

    fn attachment_edit(&self, id: &str) -> Result<AttachmentEdit> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let row = room.catalog.rows.get(id).context("not_found")?.clone();
        ensure!(!row.entry.read_only && !row.entry.trashed, "locked");
        self.location().check().context("storage_offline")?;
        Ok(AttachmentEdit {
            path: self.storage_path(),
            session: room.cancelled.clone(),
            revision: room.header.revision,
            row,
            loaded: copy_loaded(room, id)?,
        })
    }
    fn commit_attachment(
        &self,
        edit: AttachmentEdit,
        inputs: Vec<codec::Input<'_>>,
        transfer: &store::AttachmentTransfer,
    ) -> Result<Note> {
        let AttachmentEdit {
            path,
            session,
            revision,
            mut row,
            loaded,
        } = edit;
        ensure!(!session.load(Ordering::Acquire), "locked");
        row.entry.updated = Timestamp::now().as_second();
        row.entry.preview.zeroize();
        let original = row.body.clone();
        let staged = if row.index.is_some() {
            Some(encode_note(&path, &mut row, &loaded, inputs)?)
        } else {
            None
        };
        let mut guard = self.state()?;
        let room = guard.room()?;
        ensure!(
            Arc::ptr_eq(&room.cancelled, &session)
                && room.header.revision == revision
                && self.storage_path() == path
                && room
                    .catalog
                    .rows
                    .get(&row.entry.id)
                    .is_some_and(|r| r.body == original && !r.entry.read_only && !r.entry.trashed)
                && room.cache.contains_key(&row.entry.id),
            "conflict"
        );
        match staged {
            Some(staged) => {
                transfer.publish()?;
                room.finish_save(self, row, loaded, staged)
            }
            None => room.save_with(self, row, loaded, vec![], Some(transfer)),
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub enum NoteAction {
    Folder(Option<String>),
    Pin(bool),
    Archive(bool),
    Trash(bool),
    ReadOnly(bool),
    Tag(String, bool),
}
/// A proof of the original note password. It never enters the editor cache.
#[derive(Clone)]
pub struct CopyPermit {
    id: String,
    session: Arc<AtomicBool>,
    revision: u64,
    key: Arc<LockedKey>,
}
impl Vault {
    pub fn prepare_copy(&self, id: &str, password: &str) -> Result<CopyPermit> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let row = room.catalog.rows.get(id).context("not_found")?;
        let key = row
            .key
            .unlock(room.note_parent(row)?, &note_context(id), Some(password))?;
        Ok(CopyPermit {
            id: id.to_owned(),
            session: room.cancelled.clone(),
            revision: room.header.revision,
            key: Arc::new(key.into()),
        })
    }
    pub fn duplicate_note(&self, id: &str, password: &str, tier: Tier) -> Result<Note> {
        self.duplicate_with_permit(id, password, tier, None)
    }
    pub fn duplicate_with_permit(
        &self,
        id: &str,
        password: &str,
        tier: Tier,
        permit: Option<CopyPermit>,
    ) -> Result<Note> {
        ensure!(!password.is_empty(), "password_required");
        let mut guard = self.state()?;
        let room = guard.room()?;
        let source = room.catalog.rows.get(id).context("not_found")?;
        let old = match (permit, room.cache.get(id)) {
            (Some(permit), _) => {
                ensure!(
                    permit.id == id
                        && Arc::ptr_eq(&permit.session, &room.cancelled)
                        && permit.revision == room.header.revision,
                    "conflict"
                );
                permit.key
            }
            (_, Some(loaded)) => loaded.key.clone(),
            _ => Arc::new(
                source
                    .key
                    .unlock(room.note_parent(source)?, &note_context(id), None)?
                    .into(),
            ),
        };
        let reader = room
            .v2()
            .then(|| codec::Reader::open(&self.storage_path(), source, &old))
            .transpose()?;
        let mut text: Text = if let Some(input) = &reader {
            input.text(&old, &|| false)?
        } else {
            store::decode(
                &old,
                &body_context(id),
                &store::get(&self.storage_path(), &source.body)?,
            )?
        };
        let new_id = fresh_id();
        let key = crypto::new_key();
        let mut row = source.clone();
        row.entry.id = new_id.clone();
        row.key = Envelope::new(
            room.note_parent(source)?,
            &note_context(&new_id),
            Some(password),
            tier,
            &key,
        )?;
        row.entry.protected = true;
        row.entry.preview.zeroize();
        row.snippet.zeroize();
        row.created = Timestamp::now().as_second();
        row.entry.created = row.created;
        row.entry.updated = row.created;
        row.index = None;
        for part in &mut text.files {
            let owner = part.origin.get_or_insert_with(|| id.into());
            part.key = part
                .key
                .reparent(&old, &key, &file_context(owner, &part.info.id))?;
            if !room.v2() {
                ensure!(
                    store::file_digest(&store::path(&self.storage_path(), &part.object)?)?
                        == part.object,
                    "invalid_data"
                );
            }
        }
        let loaded = Loaded::new(key, text);
        let staged = if let Some(reader) = reader {
            self.location().check().context("storage_offline")?;
            codec::write_from(
                &self.storage_path(),
                &mut row,
                &loaded,
                vec![],
                Some(&reader),
            )?
        } else {
            room.store_note(self, &mut row, &loaded, vec![])?
        };
        let note = loaded.note(&row);
        let mut catalog = room.catalog.clone();
        catalog.rows.insert(new_id.clone(), row);
        room.commit_staged(self, catalog, None, staged)?;
        room.remember(new_id, loaded);
        Ok(note)
    }
    pub fn change_notes(&self, ids: &BTreeSet<String>, action: &NoteAction) -> Result<()> {
        ensure!(!ids.is_empty(), "not_found");
        let mut guard = self.state()?;
        let room = guard.room()?;
        if let NoteAction::Folder(folder) = action {
            room.catalog.parent_key(&room.root, folder.as_deref())?;
        }
        for id in ids {
            let row = room.catalog.rows.get(id).context("not_found")?;
            ensure!(
                !row.entry.protected || room.cache.contains_key(id),
                "locked"
            );
        }
        let mut next = room.catalog.clone();
        let mut staged = codec::Unpublished::default();
        for id in ids {
            let row = next.rows.get_mut(id).context("not_found")?;
            let e = &mut row.entry;
            match action {
                NoteAction::Folder(folder) => {
                    ensure!(
                        folder.as_ref().is_none_or(|f| next.folders.contains_key(f)),
                        "not_found"
                    );
                    e.folder_id.clone_from(folder);
                    continue;
                }
                NoteAction::Pin(value) => e.pinned = *value,
                NoteAction::Archive(value) => e.archived = *value,
                NoteAction::Trash(value) => e.trashed = *value,
                NoteAction::ReadOnly(value) => e.read_only = *value,
                NoteAction::Tag(tag, add) => {
                    ensure!(!tag.trim().is_empty(), "invalid_data");
                    if *add {
                        if !e.tags.contains(tag) {
                            e.tags.push(tag.clone());
                        }
                    } else {
                        e.tags.retain(|t| t != tag);
                    }
                }
            }
            if *e == room.catalog.rows[id].entry {
                continue;
            }
            e.updated = Timestamp::now().as_second();
            if room.v2() {
                let loaded;
                let current = if let Some(v) = room.cache.get(id) {
                    v
                } else {
                    let old = &room.catalog.rows[id];
                    let key = row
                        .key
                        .unlock(room.note_parent(old)?, &note_context(id), None)?;
                    let text = codec::Reader::open(&self.storage_path(), row, &key)?
                        .text(&key, &|| false)?;
                    loaded = Loaded::new(key, text);
                    &loaded
                };
                staged.append(room.store_note(self, row, current, vec![])?);
            }
        }
        if matches!(action, NoteAction::Folder(_)) && !next.locks.is_empty() {
            next.rebind(&room.catalog, &room.root)?;
        }
        room.commit_staged(self, next, None, staged)
    }
}

enum Unlock<'a> {
    Password(&'a str),
    Session(Key),
    Recovery(&'a Key),
    Bound(&'a str, &'a Key, &'a dyn device::Device),
}
#[derive(Default)]
enum State {
    #[default]
    Cold,
    AppLocked(Arc<app_unlock::Session>),
    Active(Box<Room>),
    Paused(Box<SealedPause>),
    Migrating(Box<migration::Migration>),
    Locked(Arc<auth::Ticket>),
}
impl State {
    fn room(&mut self) -> Result<&mut Room> {
        match self {
            State::Active(r) => Ok(r),
            _ => Err(anyhow!("locked")),
        }
    }
}

pub struct Vault {
    dir: PathBuf,
    #[cfg(unix)]
    _directory: File,
    location: Mutex<location::Location>,
    _lease: File,
    state: Mutex<State>,
    replicas: Replicas,
    reads: [Mutex<()>; 16],
}
fn note_context(id: &str) -> String {
    format!("shadow/1/note/{id}")
}
fn body_context(id: &str) -> String {
    format!("shadow/1/text/{id}")
}
fn file_context(id: &str, file: &str) -> String {
    format!("shadow/1/file/{id}/{file}")
}
fn fresh_id() -> String {
    Uuid::new_v4().to_string()
}

impl Vault {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        store::private_directory(path.as_ref())?;
        let dir = path.as_ref().canonicalize()?;
        // Match the physical directory lease used by relocated vaults. Keep
        // writer.lock too, so older clients using the local path still conflict.
        #[cfg(unix)]
        let directory = File::open(&dir)?;
        #[cfg(unix)]
        directory.try_lock().context("busy")?;
        let lease = store::lease(dir.join("writer.lock"))?;
        lease.try_lock().map_err(|_| anyhow!("busy"))?;
        Ok(Self {
            location: Mutex::new(location::Location::load(&dir)?),
            #[cfg(unix)]
            _directory: directory,
            dir,
            _lease: lease,
            state: Mutex::default(),
            replicas: Replicas::default(),
            reads: Default::default(),
        })
    }
    fn state(&self) -> Result<MutexGuard<'_, State>> {
        self.state.lock().map_err(|_| anyhow!("storage_error"))
    }
    pub fn exists(&self) -> bool {
        self.location().path.is_some()
            || [true, false]
                .iter()
                .any(|v2| self.dir.join(store::head(*v2)).try_exists().unwrap_or(true))
    }
    fn head_path(&self) -> Result<PathBuf> {
        self.location().check().context("storage_offline")?;
        let modern = self.storage_path().join(store::head(true));
        if modern.try_exists()? {
            Ok(modern)
        } else {
            Ok(self.storage_path().join(store::head(false)))
        }
    }
    pub fn create(&self, password: &str, tier: Tier) -> Result<()> {
        self.create_version(password, tier, 2)
    }
    fn create_version(&self, password: &str, tier: Tier, version: u8) -> Result<()> {
        self.initialize(password, tier, version, None, None)
    }
    pub fn create_with_recovery(&self, password: &str, tier: Tier) -> Result<Zeroizing<[u8; 32]>> {
        let recovery = crypto::new_key();
        self.initialize(password, tier, 2, Some(&recovery), None)?;
        Ok(recovery)
    }
    fn initialize(
        &self,
        password: &str,
        tier: Tier,
        version: u8,
        recovery: Option<&Key>,
        bound: Option<(Binding, &dyn device::Device)>,
    ) -> Result<()> {
        ensure!(bound.is_some() || LEGACY_FIXTURES, "legacy_vault");
        check_new_password(password)?;
        let mut guard = self.state()?;
        ensure!(!self.exists(), "already_exists");
        let id = Uuid::new_v4();
        let root = crypto::new_key();
        let master = Master::new(&id.to_string(), password, tier, &root)?;
        let binding = if let Some((binding, device)) = bound {
            binding.bind(&self.dir, device)?;
            Some(binding)
        } else {
            None
        };
        let mut room = Room {
            binding,
            header: Header {
                version,
                folder_locks: false,
                recovery: recovery
                    .map(|key| {
                        crypto::seal(key, &format!("shadow/2/recovery/{id}"), root.as_slice())
                    })
                    .transpose()?,
                id,
                revision: 0,
                authorization_epoch: None,
                master,
            },
            root: root.into(),
            catalog: Catalog::default(),
            cache: HashMap::new(),
            sealed: SealedCache::new(),
            recent: Default::default(),
            media: Vec::new(),
            cancelled: Default::default(),
            targets: Some(Targets::default()),
        };
        room.commit(self, Catalog::default(), None)?;
        *guard = State::Active(Box::new(room));
        Ok(())
    }
    // Device configuration never accompanies a vault into a backup.
    fn load_targets(&self, root: &Key) -> Option<Targets> {
        match fs::read(self.dir.join("destinations.snc")) {
            Ok(bytes) => store::decode(root, "shadow/1/destinations", &bytes)
                .ok()
                .or_else(|| {
                    // A crash after publishing the rotated head can leave the new
                    // settings staged. Only accept them under the active root.
                    let staged = self.dir.join("destinations.snc.next");
                    let bytes = fs::read(&staged).ok()?;
                    let targets = store::decode(root, "shadow/1/destinations", &bytes).ok()?;
                    let _ = fs::rename(staged, self.dir.join("destinations.snc"));
                    Some(targets)
                }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(Targets::default()),
            Err(_) => None,
        }
    }
    fn activate(&self, guard: &mut State, secret: Unlock<'_>, full: bool) -> Result<()> {
        ensure!(!matches!(guard, State::Paused(_)), "conflict");
        let bytes = store::read_head(self.head_path()?)?;
        let room = match secret {
            Unlock::Password(password) if !Binding::legacy(&self.dir, &bytes)? => {
                self.password_room(&bytes, password, &device::Silent, &device::System)?
            }
            _ => Room::decrypt(&bytes, secret)?,
        };
        self.activate_room(guard, room, bytes, full)
    }
    fn activate_room(
        &self,
        guard: &mut State,
        mut room: Room,
        bytes: Vec<u8>,
        full: bool,
    ) -> Result<()> {
        if room.binding.is_some() {
            let mut loc = self.location();
            loc.check_known_head(&bytes)?;
            loc.checkpoint
                .accept(checkpoint::Mark::new(&bytes, room.header.revision))?;
        }
        room.targets = self.load_targets(&room.root);
        if full {
            room.preload(&self.storage_path())?;
        }
        self.location().remember(&bytes);
        self.schedule(&room, bytes, false);
        *guard = State::Active(Box::new(room));
        Ok(())
    }
    pub fn unlock(&self, password: &str) -> Result<()> {
        let mut guard = self.state()?;
        self.activate(&mut guard, Unlock::Password(password), true)
    }
    pub fn unlock_with_recovery(&self, key: &[u8; 32]) -> Result<()> {
        let mut guard = self.state()?;
        self.activate(&mut guard, Unlock::Recovery(&Zeroizing::new(*key)), true)
    }
    pub fn issue_recovery_key(&self, password: &str) -> Result<Zeroizing<[u8; 32]>> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        ensure!(room.v2(), "unsupported");
        ensure!(room.binding.is_none(), "unsupported");
        ensure!(room.header.recovery.is_none(), "already_exists");
        let id = room.header.id;
        let root = room.header.master.unlock(&id.to_string(), password)?;
        let key = crypto::new_key();
        room.header.recovery = Some(crypto::seal(
            &key,
            &format!("shadow/2/recovery/{id}"),
            root.as_slice(),
        )?);
        if let Err(error) = room.commit(self, room.catalog.clone(), None) {
            room.header.recovery = None;
            return Err(error);
        }
        Ok(key)
    }
    #[cfg(target_os = "macos")]
    pub fn set_pin(&self, password: &str, pin: &str) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let account = room.header.pin_account()?;
        let root = room
            .header
            .master
            .unlock(&room.header.id.to_string(), password)?;
        auth::pin::enroll(&account, pin, room.header.master.stretch.tier, &root)
    }
    #[cfg(target_os = "macos")]
    pub fn unlock_pin(&self, pin: &str) -> Result<()> {
        let mut guard = self.state()?;
        ensure!(matches!(*guard, State::Cold), "conflict");
        let head: Head = serde_json::from_slice(&store::read_head(self.head_path()?)?)?;
        let key = auth::pin::release(&head.header.pin_account()?, pin)?;
        self.activate(&mut guard, Unlock::Session(key), true)
    }
    /// Revoke both active keys and any manual-lock system unlock ticket.
    /// A sealed offline draft already requires the application password.
    pub fn cold_lock(&self) -> Result<()> {
        let mut state = self.state()?;
        if !matches!(*state, State::Paused(_)) {
            *state = State::Cold;
        }
        self.replicas.disconnect();
        Ok(())
    }

    pub fn lock(&self) -> Result<()> {
        let mut guard = self.state()?;
        *guard = if guard.room()?.v2() {
            guard
                .room()?
                .sealed
                .app
                .take()
                .map_or(State::Cold, State::AppLocked)
        } else {
            State::Locked(Arc::new(auth::Ticket::new(&guard.room()?.root)?))
        };
        self.replicas.disconnect();
        Ok(())
    }
    pub fn quick_available(&self) -> bool {
        self.state().is_ok_and(|s| matches!(*s, State::Locked(_))) && auth::available()
    }
    pub fn quick_unlock(&self) -> Result<()> {
        let pending = match &*self.state()? {
            State::Locked(ticket) => Arc::downgrade(ticket),
            _ => return Err(anyhow!("locked")),
        };
        let key = auth::Ticket::release(&pending)?;
        let mut guard = self.state()?;
        ensure!(
            matches!(&*guard, State::Locked(ticket)
            if pending.ptr_eq(&Arc::downgrade(ticket))),
            "locked"
        );
        self.activate(&mut guard, Unlock::Session(key), false)
    }
    pub fn tier(&self) -> Result<Tier> {
        Ok(self.state()?.room()?.header.master.stretch.tier)
    }
    pub fn change_password(&self, old: &str, new: &str, tier: Tier) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        if room.binding.is_some() {
            drop(guard);
            return self.rotate(
                &Rotation::new(None, Some(old), Some(new), tier),
                None,
                |_| anyhow::bail!("password_required"),
            );
        }
        let id = room.header.id.to_string();
        let root = room.header.master.unlock(&id, old)?;
        ensure!(root == *room.root, "invalid_password");
        // Legacy recovery envelopes directly wrap the root.
        let master = Master::new(&id, new, tier, &root)?;
        self.commit_password(room, master, &device::System)
    }
    pub fn list_preferences(&self) -> ListPreferences {
        fs::read(self.dir.join("list-preferences"))
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default()
    }
    pub fn save_list_preferences(&self, preferences: &ListPreferences) -> Result<()> {
        store::atomic(
            &self.dir.join("list-preferences"),
            &serde_json::to_vec(preferences)?,
        )
    }
    pub fn list(&self) -> Result<Vec<Entry>> {
        self.search("")
    }
    pub fn search(&self, query: &str) -> Result<Vec<Entry>> {
        self.search_while(query, &|| false)
    }
    pub fn search_while(&self, query: &str, cancelled: &impl Fn() -> bool) -> Result<Vec<Entry>> {
        self.collect_entries(query, cancelled, true)
    }

    pub fn list_for_display(&self, show_preview: bool) -> Result<Vec<Entry>> {
        self.collect_entries("", &|| false, show_preview)
    }

    fn collect_entries(
        &self,
        query: &str,
        cancelled: &impl Fn() -> bool,
        show_preview: bool,
    ) -> Result<Vec<Entry>> {
        let mut results = Vec::new();
        self.scan(query, None, cancelled, |row, cached| {
            let mut entry = row.entry.clone();
            entry.created = row.created;
            if show_preview {
                entry.preview =
                    cached.map_or_else(|| row.snippet.clone(), |loaded| snippet(&loaded.text));
            } else {
                entry.preview.zeroize();
            }
            results.push(entry);
        })?;
        results.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then(b.updated.cmp(&a.updated))
                .then(a.id.cmp(&b.id))
        });
        Ok(results)
    }

    pub fn search_ids_while(
        &self,
        query: &str,
        scope: &HashSet<String>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<HashSet<String>> {
        let mut ids = HashSet::new();
        self.scan(query, Some(scope), cancelled, |row, _| {
            ids.insert(row.entry.id.clone());
        })?;
        Ok(ids)
    }

    fn scan(
        &self,
        query: &str,
        scope: Option<&HashSet<String>>,
        cancelled: &impl Fn() -> bool,
        mut found: impl FnMut(&Row, Option<&Loaded>),
    ) -> Result<()> {
        let query = Zeroizing::new(query.to_lowercase());
        let mut scan = Vec::new();
        let session = {
            let mut guard = self.state()?;
            let room = guard.room()?;
            for (id, row) in &room.catalog.rows {
                if scope.is_some_and(|ids| !ids.contains(id)) {
                    continue;
                }
                let cached = room.cache.get(id);
                let entry = &row.entry;
                if query.is_empty()
                    || Zeroizing::new(entry.title.to_lowercase()).contains(query.as_str())
                    || entry
                        .tags
                        .iter()
                        .any(|t| Zeroizing::new(t.to_lowercase()).contains(query.as_str()))
                    || cached.is_some_and(|v| v.text.matches(&query))
                {
                    found(row, cached);
                } else if cached.is_none() && room.v2() && !entry.protected {
                    scan.push(id.clone());
                }
            }
            room.cancelled.clone()
        };
        let stopped = || cancelled() || session.load(Ordering::Acquire);
        for id in scan {
            ensure!(!stopped(), "locked");
            let (row, key) = {
                let mut guard = self.state()?;
                let room = guard.room()?;
                let Some(row) = room.catalog.rows.get(&id) else {
                    continue;
                };
                if row.entry.protected || stopped() {
                    continue;
                }
                (
                    row.clone(),
                    row.key
                        .unlock(room.note_parent(row)?, &note_context(&id), None)?,
                )
            };
            // Search one body at a time without opening attachments or filling the editor cache.
            let body =
                codec::Reader::open(&self.storage_path(), &row, &key)?.text(&key, &stopped)?;
            if body.matches(&query) {
                found(&row, None);
            }
        }
        ensure!(!stopped(), "locked");
        Ok(())
    }
    pub fn read(&self, id: &str, password: Option<&str>) -> Result<Note> {
        self.read_while(id, password, &|| false)
    }
    pub fn read_while(
        &self,
        id: &str,
        password: Option<&str>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<Note> {
        // Readers of the same note share a single cache fill. Do not block other
        // notes or the lock transition on the disk read or password derivation.
        let slot = id.as_bytes().first().copied().unwrap_or(0) as usize % self.reads.len();
        let _gate = self.reads[slot]
            .lock()
            .map_err(|_| anyhow!("storage_error"))?;
        let (row, root, session) = {
            let mut guard = self.state()?;
            let room = guard.room()?;
            ensure!(!cancelled(), "locked");
            if !room.v2() {
                room.load(&self.storage_path(), id, password)?;
                return Ok(room.cache[id].note(&room.catalog.rows[id]));
            }
            if password.is_none() && !room.cache.contains_key(id) {
                room.restore_cached(id)?;
            }
            if password.is_none() && room.cache.contains_key(id) {
                room.touch(id);
                return Ok(room.cache[id].note(&room.catalog.rows[id]));
            }
            let row = room.catalog.rows.get(id).context("not_found")?;
            (
                row.clone(),
                room.note_parent(row)?.clone(),
                room.cancelled.clone(),
            )
        };
        let stopped = || cancelled() || session.load(Ordering::Acquire);
        let key = row.key.unlock(&root, &note_context(id), password)?;
        drop(root);
        ensure!(!stopped(), "locked");
        self.finish_read(id, row, key, &stopped)
    }
    fn finish_read(
        &self,
        id: &str,
        row: Row,
        key: Key,
        stopped: &impl Fn() -> bool,
    ) -> Result<Note> {
        let text = codec::Reader::open(&self.storage_path(), &row, &key)?.text(&key, stopped)?;
        let mut guard = self.state()?;
        let room = guard.room()?;
        ensure!(!stopped(), "locked");
        ensure!(
            room.catalog
                .rows
                .get(id)
                .is_some_and(|r| r.body == row.body),
            "conflict"
        );
        let loaded = Loaded::new(key, text);
        let note = loaded.note(&row);
        room.remember(id.to_owned(), loaded);
        Ok(note)
    }
    pub fn cached(&self, id: &str) -> bool {
        self.state()
            .is_ok_and(|mut s| s.room().is_ok_and(|room| room.cache.contains_key(id)))
    }
    /// Read exactly the requested byte range of a resource. Protected notes
    /// require an existing unlock, protected resources require their own factor.
    pub fn attachment_range(
        &self,
        id: &str,
        attachment: &str,
        password: Option<&str>,
        range: std::ops::Range<u64>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.range_while(id, attachment, password, range, &|| false)
    }

    #[cfg(feature = "desktop")]
    pub async fn attachment_range_async(
        self: &Arc<Self>,
        executor: &gpui_kit::BackgroundExecutor,
        id: &str,
        attachment: &str,
        password: Option<&str>,
        range: std::ops::Range<u64>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let vault = Arc::clone(self);
        let id = id.to_owned();
        let resource = attachment.to_owned();
        let password = password.map(|p| Zeroizing::new(p.to_owned()));
        let request = Arc::new(());
        let active = Arc::downgrade(&request);
        let result = executor
            .spawn(async move {
                vault.range_while(
                    &id,
                    &resource,
                    password.as_ref().map(|p| p.as_str()),
                    range,
                    &|| active.upgrade().is_none(),
                )
            })
            .await;
        drop(request);
        result
    }

    fn range_while(
        &self,
        id: &str,
        attachment: &str,
        password: Option<&str>,
        range: std::ops::Range<u64>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let (row, key, session) = {
            let mut guard = self.state()?;
            let room = guard.room()?;
            ensure!(room.v2(), "unsupported");
            let row = room.catalog.rows.get(id).context("not_found")?;
            let key = match room.cache.get(id) {
                Some(v) => v.key.clone(),
                None => Arc::new(
                    row.key
                        .unlock(room.note_parent(row)?, &note_context(id), None)?
                        .into(),
                ),
            };
            (row.clone(), key, room.cancelled.clone())
        };
        let stopped = || cancelled() || session.load(Ordering::Acquire);
        ensure!(!stopped(), "locked");
        let mut out = Zeroizing::new(Vec::new());
        let reader = codec::Reader::open(&self.storage_path(), &row, &key)?;
        reader.attachment(&key, attachment, password, Some(range), &mut *out, &stopped)?;
        let mut guard = self.state()?;
        ensure!(!stopped(), "locked");
        ensure!(
            guard
                .room()?
                .catalog
                .rows
                .get(id)
                .is_some_and(|r| r.body == row.body),
            "conflict"
        );
        Ok(out)
    }

    pub fn set_created(&self, id: &str, created: i64) -> Result<Note> {
        ensure!(Timestamp::from_second(created).is_ok(), "invalid_data");
        let mut guard = self.state()?;
        let room = guard.room()?;
        let mut row = room.catalog.rows.get(id).context("not_found")?.clone();
        ensure!(!row.entry.trashed && !row.entry.read_only, "locked");
        let loaded = room.cache.get(id).context("locked")?.clone();
        if row.created == created {
            return Ok(loaded.note(&row));
        }
        row.created = created;
        room.save_loaded(self, row, loaded)
    }
    pub fn save(&self, note: &Note) -> Result<Note> {
        self.save_while(note, &|| false)
    }
    pub fn save_editor(&self, note: &mut Note, cancelled: &impl Fn() -> bool) -> Result<()> {
        let saved = self.save_while(note, cancelled)?;
        note.zeroize();
        *note = saved;
        Ok(())
    }
    pub fn save_while(&self, note: &Note, cancelled: &impl Fn() -> bool) -> Result<Note> {
        let mut guard = self.state()?;
        // A delayed editor task cannot overwrite a newer synchronous flush.
        ensure!(!cancelled(), "conflict");
        let room = guard.room()?;
        let mut entry = note.entry.clone();
        if entry.id.is_empty() {
            ensure!(
                entry
                    .folder_id
                    .as_ref()
                    .is_none_or(|id| room.catalog.folders.contains_key(id)),
                "not_found"
            );
        }
        if entry.format.is_empty() {
            entry.format = "plain".into();
        }
        ensure!(
            matches!(entry.format.as_str(), "plain" | "markdown" | "checklist"),
            "unsupported"
        );
        let (row, loaded) = if entry.id.is_empty() {
            entry.id = fresh_id();
            let key = crypto::new_key();
            let envelope = Envelope::new(
                room.catalog
                    .parent_key(&room.root, entry.folder_id.as_deref())?,
                &note_context(&entry.id),
                None,
                Tier::default(),
                &key,
            )?;
            let row = Row {
                opaque: room.header.version == 3,
                tag_ids: vec![],
                entry,
                created: Timestamp::now().as_second(),
                key: envelope,
                body: String::new(),
                files: vec![],
                snippet: String::new(),
                index: None,
            };
            (
                row,
                Loaded {
                    key: Arc::new(key.into()),
                    text: Text {
                        body: note.body.clone(),
                        remarks: note.remarks.clone(),
                        original: None,
                        files: vec![],
                    },
                },
            )
        } else {
            let mut row = room
                .catalog
                .rows
                .get(&entry.id)
                .context("not_found")?
                .clone();
            let current = room.cache.get(&entry.id).context("locked")?;
            ensure!(
                entry.read_only == row.entry.read_only
                    && (!row.entry.read_only
                        || (note.body == current.text.body
                            && note.remarks == current.text.remarks
                            && entry.title == row.entry.title
                            && entry.format == row.entry.format)),
                "locked"
            );
            let text = Text {
                body: note.body.clone(),
                remarks: note.remarks.clone(),
                original: current.text.original.clone(),
                files: current.text.files.clone(),
            };
            entry.folder_id.clone_from(&row.entry.folder_id);
            row.entry = entry;
            (
                row,
                Loaded {
                    key: current.key.clone(),
                    text,
                },
            )
        };
        room.save_loaded(self, row, loaded)
    }
    pub fn prepare_empty_trash(&self) -> Result<TrashPlan> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let mut ids = BTreeSet::new();
        let mut pending = Vec::new();
        for (id, row) in &room.catalog.rows {
            if row.entry.trashed {
                ids.insert(id.clone());
                if row.key.protected() && !room.cache.contains_key(id) {
                    pending.push(id.clone());
                }
            }
        }
        Ok(TrashPlan {
            session: room.cancelled.clone(),
            revision: room.header.revision,
            ids,
            pending,
        })
    }

    pub fn unlock_trash_note(&self, plan: &mut TrashPlan, password: &str) -> Result<()> {
        let id = plan.next_locked().context("not_found")?;
        let (envelope, root) = {
            let mut guard = self.state()?;
            let room = guard.room()?;
            plan.check(room)?;
            let row = &room.catalog.rows[id];
            (row.key.clone(), room.note_parent(row)?.clone())
        };
        // Authenticate the note key outside the vault lock. The body and
        // attachment data stay encrypted and no plaintext enters the cache.
        envelope.unlock(&root, &note_context(id), Some(password))?;
        plan.check(self.state()?.room()?)?;
        plan.pending.pop();
        Ok(())
    }

    pub fn empty_trash(&self, plan: TrashPlan) -> Result<usize> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        plan.check(room)?;
        ensure!(plan.pending.is_empty(), "password_required");
        ensure!(
            room.catalog
                .rows
                .iter()
                .filter(|(_, r)| r.entry.trashed)
                .map(|(id, _)| id)
                .eq(plan.ids.iter()),
            "conflict"
        );
        if plan.ids.is_empty() {
            return Ok(0);
        }
        let mut catalog = room.catalog.clone();
        catalog.rows.retain(|id, _| !plan.ids.contains(id));
        room.commit(self, catalog, None)?;
        for id in &plan.ids {
            room.revoke_media(Some(id), None);
            room.sealed.remove(id);
        }
        room.cache
            .retain(|id, _| room.catalog.rows.contains_key(id));
        room.recent.retain(|id| room.catalog.rows.contains_key(id));
        Ok(plan.count())
    }

    pub fn purge(&self, id: &str) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let mut catalog = room.catalog.clone();
        let old = catalog.rows.remove(id).context("not_found")?;
        ensure!(old.entry.trashed && room.cache.contains_key(id), "locked");
        room.commit(self, catalog, None)?;
        room.revoke_media(Some(id), None);
        room.cache.remove(id);
        room.sealed.remove(id);
        room.recent.retain(|i| i != id);
        Ok(())
    }

    pub fn protect(
        &self,
        id: &str,
        attachment: Option<&str>,
        old: Option<&str>,
        new: Option<&str>,
        tier: Tier,
    ) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        if room.binding.is_some() {
            drop(guard);
            let item = attachment.map_or_else(
                || SystemItem::Note(id.into()),
                |a| SystemItem::Attachment(id.into(), a.into()),
            );
            return self.rotate(&Rotation::new(Some(item), old, new, tier), None, |_| {
                anyhow::bail!("password_required")
            });
        }
        let mut row = room.catalog.rows.get(id).context("not_found")?.clone();
        if let Some(file) = attachment {
            ensure!(!row.entry.read_only && !row.entry.trashed, "locked");
            let mut loaded = copy_loaded(room, id)?;
            let part = loaded
                .text
                .files
                .iter_mut()
                .find(|p| p.info.id == file)
                .context("not_found")?;
            let context = file_context(part.owner(id), file);
            let key = part.key.unlock(&loaded.key, &context, old)?;
            part.key = Envelope::new(&loaded.key, &context, new, tier, &key)?;
            part.info.protected = new.is_some();
            room.save_loaded(self, row, loaded)?;
            room.discard_closed();
        } else {
            // Even when the editor is open, changing protection requires the previous factor.
            let parent = room.note_parent(&row)?;
            let key = row.key.unlock(parent, &note_context(id), old)?;
            row.key = Envelope::new(parent, &note_context(id), new, tier, &key)?;
            row.entry.protected = new.is_some();
            if room.v2() {
                let loaded = if let Some(current) = room.cache.get(id) {
                    Loaded {
                        key: Arc::new(key.into()),
                        text: current.text.clone(),
                    }
                } else {
                    let text = codec::Reader::open(&self.storage_path(), &row, &key)?
                        .text(&key, &|| false)?;
                    Loaded::new(key, text)
                };
                room.save_loaded(self, row, loaded)?;
                room.discard_closed();
                return Ok(());
            }
            let mut catalog = room.catalog.clone();
            catalog.rows.insert(id.into(), row);
            room.commit(self, catalog, None)?;
        }
        Ok(())
    }
    pub fn add_attachment(
        &self,
        id: &str,
        path: &Path,
        password: Option<&str>,
        tier: Tier,
    ) -> Result<Attachment> {
        self.add_attachment_tracked(
            id,
            path,
            password,
            tier,
            &store::AttachmentTransfer::default(),
        )
    }
    pub fn add_attachment_tracked(
        &self,
        id: &str,
        path: &Path,
        password: Option<&str>,
        tier: Tier,
        transfer: &store::AttachmentTransfer,
    ) -> Result<Attachment> {
        let mut edit = self.attachment_edit(id)?;
        let file = File::open(path)?;
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "invalid_data");
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .context("invalid_data")?;
        let mut inputs = Vec::new();
        let part = make_part(
            edit.row.index.is_some().then_some(&mut inputs),
            &edit.path,
            id,
            &edit.loaded.key,
            NewFile {
                name,
                mime: None,
                input: transfer
                    .track(file, meta.len())
                    .in_session(edit.session.clone()),
                size: meta.len(),
                password,
                tier,
            },
        )?;
        let info = part.info.clone();
        edit.loaded.text.files.push(part);
        self.commit_attachment(edit, inputs, transfer)?;
        Ok(info)
    }
    pub fn export_attachment(
        &self,
        id: &str,
        attachment: &str,
        password: Option<&str>,
        dest: &Path,
    ) -> Result<()> {
        self.export_attachment_tracked(
            id,
            attachment,
            password,
            dest,
            &store::AttachmentTransfer::default(),
        )
    }
    pub fn export_attachment_tracked(
        &self,
        id: &str,
        attachment: &str,
        password: Option<&str>,
        dest: &Path,
        transfer: &store::AttachmentTransfer,
    ) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let loaded = room.cache.get(id).context("locked")?;
        let part = loaded
            .text
            .files
            .iter()
            .find(|p| p.info.id == attachment)
            .context("not_found")?;
        let parent = dest.parent().context("invalid_target")?.canonicalize()?;
        ensure!(
            !parent.starts_with(self.storage_path()) && !parent.starts_with(&self.dir),
            "invalid_target"
        );
        if room.v2() {
            drop(guard);
            let media = self.open_media(id, attachment, password)?;
            return self.export_media(media, dest, transfer);
        }
        let context = file_context(part.owner(id), attachment);
        let key = part.key.unlock(&loaded.key, &context, password)?;
        let source = store::path(&self.storage_path(), &part.object)?;
        ensure!(source.symlink_metadata()?.is_file(), "invalid_data");
        store::export_attachment(&source, dest, part.info.size, &key, &context, transfer)
    }
    pub fn remove_attachment(&self, id: &str, attachment: &str) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let row = room.catalog.rows.get(id).context("not_found")?;
        ensure!(!row.entry.read_only && !row.entry.trashed, "locked");
        let mut loaded = copy_loaded(room, id)?;
        let i = loaded
            .text
            .files
            .iter()
            .position(|p| p.info.id == attachment)
            .context("not_found")?;
        loaded.text.files.remove(i);
        inline::remove_references(&mut loaded.text.body, attachment);
        room.save_loaded(self, room.catalog.rows[id].clone(), loaded)?;
        room.revoke_media(Some(id), Some(attachment));
        Ok(())
    }
    pub fn import_notes(
        &self,
        preview: &Preview,
        protected_password: Option<&str>,
        tier: Tier,
    ) -> Result<usize> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        ensure!(!preview.notes.is_empty(), "invalid_data");
        if preview.notes.iter().any(|n| n.protected) {
            ensure!(
                protected_password.is_some_and(|p| !p.is_empty()),
                "password_required"
            );
        }
        let mut catalog = room.catalog.clone();
        let mut cache = HashMap::new();
        let mut staged = codec::Unpublished::default();
        let now = Timestamp::now().as_second();
        let date = |raw: Option<&str>| {
            raw.and_then(|v| v.parse::<Timestamp>().ok())
                // Preserve the preceding second for fractional pre-epoch imports.
                .map(|d| d.as_nanosecond().div_euclid(1_000_000_000) as i64)
                .unwrap_or(now)
        };
        for note in &preview.notes {
            let id = fresh_id();
            let key = crypto::new_key();
            let envelope = Envelope::new(
                &room.root,
                &note_context(&id),
                protected_password.filter(|_| note.protected),
                tier,
                &key,
            )?;
            let mut text = Text {
                body: note.body.clone(),
                remarks: String::new(),
                original: note.original.clone(),
                files: Vec::new(),
            };
            let mut inputs = Vec::new();
            for file in &note.attachments {
                let part = make_part(
                    room.v2().then_some(&mut inputs),
                    &self.storage_path(),
                    &id,
                    &key,
                    NewFile {
                        name: &file.name,
                        mime: Some(&file.mime),
                        input: file.bytes.as_slice(),
                        size: file.bytes.len() as u64,
                        password: None,
                        tier,
                    },
                )?;
                text.body = text.body.replace(
                    &format!("attachment:{}", file.id),
                    &format!("attachment:{}", part.info.id),
                );
                text.files.push(part);
            }

            let entry = Entry {
                folder_id: None,
                id: id.clone(),
                title: note.title.clone(),
                tags: note.tags.clone(),
                read_only: false,
                pinned: note.pinned,
                archived: note.archived,
                trashed: note.trashed,
                protected: note.protected,
                created: date(note.created_at.as_deref()),
                updated: date(note.updated_at.as_deref()),
                format: note.format.clone(),
                preview: String::new(),
            };
            let mut row = Row {
                opaque: room.header.version == 3,
                tag_ids: vec![],
                entry,
                created: date(note.created_at.as_deref()),
                key: envelope,
                body: String::new(),
                files: vec![],
                snippet: String::new(),
                index: None,
            };
            let loaded = Loaded::new(key, text);
            staged.append(room.store_note(self, &mut row, &loaded, inputs)?);
            catalog.rows.insert(id.clone(), row);
            if !room.v2() && !note.protected {
                cache.insert(id, loaded);
            }
        }
        // No imported item becomes visible until the entire batch can be published.
        room.commit_staged(self, catalog, None, staged)?;
        room.cache.extend(cache);
        Ok(preview.notes.len())
    }

    fn schedule(&self, room: &Room, head: Vec<u8>, verify: bool) {
        let Some(targets) = &room.targets else {
            self.replicas.disconnect();
            return;
        };
        if targets.folders.is_empty() && targets.webdav.is_none() {
            self.replicas.disconnect();
            return;
        }
        self.replicas.update(
            &self.storage_path(),
            targets,
            backup::Snapshot {
                local: self.dir.clone(),
                privacy: room.binding.as_ref().and_then(|b| b.privacy.clone()),
                v2: room.v2(),
                head,
                objects: room.catalog.objects(),
                id: room.header.id,
                revision: room.header.revision,
            },
            verify,
        );
    }
    pub fn targets(&self) -> Result<Targets> {
        self.state()?
            .room()?
            .targets
            .clone()
            .context("backup_failed")
    }
    pub fn set_targets(&self, mut targets: Targets) -> Result<()> {
        let mut guard = self.state()?;
        targets.validate(&self.dir)?;
        if self.storage_path() != self.dir {
            targets.validate(&self.storage_path())?;
        }
        let room = guard.room()?;
        if let Some(private) = room.binding.as_ref().and_then(|b| b.privacy.as_ref()) {
            private.validate_targets(&targets, &self.storage_path())?;
        }
        let head = self.active_head()?;
        let bytes = store::encode(&room.root, "shadow/1/destinations", &targets)?;
        store::atomic(&self.dir.join("destinations.snc"), &bytes)?;
        room.targets = Some(targets);
        self.schedule(room, head, false);
        Ok(())
    }
    pub fn backup_status(&self) -> Vec<BackupStatus> {
        self.replicas.status()
    }
    pub fn retry_backup(&self) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let targets = room.targets.as_ref().context("backup_failed")?;
        ensure!(
            !targets.folders.is_empty() || targets.webdav.is_some(),
            "backup_failed"
        );
        self.schedule(room, self.active_head()?, true);
        Ok(())
    }
    /// Restore into a fresh vault and report unavailable attachment objects.
    pub fn restore(&self, folder: &Path, password: &str) -> Result<usize> {
        self.restore_source(backup::Source::local(folder)?, Unlock::Password(password))
    }
    pub fn restore_webdav(&self, webdav: &WebDav, password: &str) -> Result<usize> {
        self.restore_source(backup::Source::remote(webdav)?, Unlock::Password(password))
    }
    pub fn restore_with_recovery(&self, folder: &Path, key: &[u8; 32]) -> Result<usize> {
        self.restore_source(
            backup::Source::local(folder)?,
            Unlock::Recovery(&Zeroizing::new(*key)),
        )
    }
    pub fn restore_webdav_with_recovery(&self, webdav: &WebDav, key: &[u8; 32]) -> Result<usize> {
        self.restore_source(
            backup::Source::remote(webdav)?,
            Unlock::Recovery(&Zeroizing::new(*key)),
        )
    }
    fn restore_source(&self, mut source: backup::Source, secret: Unlock<'_>) -> Result<usize> {
        let mut guard = self.state()?;
        ensure!(!self.exists(), "already_exists");
        ensure!(
            LEGACY_FIXTURES || matches!(secret, Unlock::Bound(..)),
            "legacy_vault"
        );
        let mut head = match secret {
            Unlock::Bound(..) => source.restore_bound_head()?,
            _ => source.restore_head()?,
        };
        let (mut room, device) = match secret {
            Unlock::Bound(password, recovery, device) => {
                let mut room = Binding::recover(&head, password, recovery)?;
                // Only the local restored copy of a pre-release V3 snapshot
                // needs the new backup capability. Keep source bytes intact.
                let binding = room.binding.as_mut().context("invalid_data")?;
                if binding.privacy.is_none() {
                    binding.privacy = Some(backup::Privacy::new(recovery));
                    head = room.bytes(&room.catalog, &room.header)?;
                }
                (room, Some(device))
            }
            _ => (Room::decrypt(&head, secret)?, None),
        };
        ensure!(room.v2() == source.v2(), "invalid_data");
        let staging = tempfile::tempdir_in(&self.dir)?;
        let mut missing = 0;
        for row in room.catalog.rows.values() {
            ensure!(
                source.restore_object(staging.path(), &row.body)?,
                "invalid_data"
            );
            for object in &row.files {
                if !source.restore_object(staging.path(), object)? {
                    ensure!(room.binding.is_none(), "invalid_data");
                    missing += 1;
                }
            }
        }
        for lock in room.catalog.locks.values() {
            for object in &lock.objects {
                ensure!(
                    source.restore_object(staging.path(), object)?,
                    "invalid_data"
                );
            }
        }
        if let (Some(binding), Some(device)) = (&room.binding, device) {
            binding.bind(staging.path(), device)?;
        }
        room.preload(staging.path())?;
        for entry in fs::read_dir(staging.path())? {
            let entry = entry?;
            fs::rename(entry.path(), self.dir.join(entry.file_name()))?;
        }
        self.location().publish(
            &self.dir.join(store::head(room.v2())),
            &head,
            room.binding.as_ref().map(|_| room.header.revision),
        )?;
        *guard = State::Active(Box::new(room));
        Ok(missing)
    }
}

fn copy_loaded(room: &Room, id: &str) -> Result<Loaded> {
    let current = room.cache.get(id).context("locked")?;
    Ok(Loaded {
        key: current.key.clone(),
        text: current.text.clone(),
    })
}
struct NewFile<'a, R: std::io::Read> {
    name: &'a str,
    mime: Option<&'a str>,
    input: R,
    size: u64,
    password: Option<&'a str>,
    tier: Tier,
}
fn make_part<'a, R: std::io::Read + 'a>(
    inputs: Option<&mut Vec<codec::Input<'a>>>,
    dir: &Path,
    id: &str,
    parent: &Key,
    mut file: NewFile<'_, R>,
) -> Result<Part> {
    let aid = fresh_id();
    let context = file_context(id, &aid);
    let key = crypto::new_key();
    let envelope = Envelope::new(parent, &context, file.password, file.tier, &key)?;
    let object = if let Some(inputs) = inputs {
        inputs.push(codec::Input {
            id: aid.clone(),
            mime: file
                .mime
                .filter(|m| m.contains('/') && *m != "application/octet-stream")
                .map(str::to_owned),
            key,
            reader: Box::new(file.input),
        });
        String::new()
    } else {
        store::write_attachment(dir, &mut file.input, file.size, &key, &context)?
    };
    Ok(Part {
        origin: None,
        info: Attachment {
            id: aid,
            name: file.name.into(),
            size: file.size,
            protected: file.password.is_some(),
        },
        key: envelope,
        object,
    })
}

impl Vault {
    /// Check ciphertext completeness without asking for every secondary password.
    pub fn verify(&self) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        for hash in room.catalog.objects() {
            ensure!(
                store::file_digest(&store::object_path(&self.storage_path(), &hash, room.v2())?)?
                    == hash,
                "invalid_data"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BackupState;
    use std::time::{Duration, Instant};
    use tempfile::tempdir;

    fn init(path: &Path) -> Vault {
        let vault = Vault::open(path).unwrap();
        vault
            .create_version("temporary test passphrase", Tier::Low, 1)
            .unwrap();
        vault
    }
    fn sample() -> Note {
        let mut n = Note::default();
        n.entry.title = "标题 — title".into();
        n.entry.tags = vec!["work/日本語".into()];
        n.entry.format = "markdown".into();
        n.body = "# nonpublic sample 🔒\n- [x] 한글".into();
        n
    }
    fn await_backups(v: &Vault, expected: &[BackupState]) {
        let start = Instant::now();
        loop {
            let status = v.backup_status();
            if status.iter().map(|s| s.state).eq(expected.iter().copied()) {
                return;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "{status:?}");
            std::thread::sleep(Duration::from_millis(12));
        }
    }
    #[test]
    fn deleting_folder_promotes_children_one_level_atomically() -> Result<()> {
        let dir = tempdir()?;
        let v = Vault::open(dir.path())?;
        v.create("fixture", Tier::Low)?;
        let create = |parent: Option<&String>, name: &str| -> Result<String> {
            v.change_folder(TagChange::Create {
                parent: parent.cloned(),
                name: name.into(),
            })?;
            Ok(v.folders()?
                .into_iter()
                .find(|f| f.name == name && f.parent.as_ref() == parent)
                .unwrap()
                .id)
        };
        let root = create(None, "A")?;
        let middle = create(Some(&root), "B")?;
        let child = create(Some(&middle), "C")?;
        let sibling = create(Some(&middle), "D")?;
        let grandchild = create(Some(&child), "E")?;
        let collision = create(Some(&root), "c")?;
        let direct = v.save(&Note::default())?.entry.id;
        let nested = v.save(&sample())?.entry.id;
        for (id, folder) in [(&direct, &middle), (&nested, &grandchild)] {
            v.change_notes(
                &BTreeSet::from([id.clone()]),
                &NoteAction::Folder(Some(folder.clone())),
            )?;
        }
        assert_eq!(
            v.change_folder(TagChange::Delete(middle.clone()))
                .unwrap_err()
                .to_string(),
            "already_exists"
        );
        assert_eq!(
            v.read(&direct, None)?.entry.folder_id.as_ref(),
            Some(&middle)
        );
        assert_eq!(v.folders()?.len(), 6);
        v.change_folder(TagChange::Delete(collision))?;
        v.change_folder(TagChange::Delete(middle))?;
        let backup = tempdir()?;
        v.set_targets(Targets {
            folders: vec![backup.path().into()],
            webdav: None,
        })?;
        await_backups(&v, &[BackupState::Saved]);
        let restored_dir = tempdir()?;
        let restored = Vault::open(restored_dir.path())?;
        restored.restore(backup.path(), "fixture")?;
        assert_eq!(
            restored
                .folders()?
                .iter()
                .find(|f| f.id == grandchild)
                .unwrap()
                .path,
            "A/C/E"
        );
        assert!(restored.read(&direct, None)?.entry.folder_id.is_none());
        assert_eq!(
            restored.read(&nested, None)?.entry.folder_id.as_ref(),
            Some(&grandchild)
        );
        v.lock()?;
        v.unlock("fixture")?;
        let tree = v.folders()?;
        assert_eq!(tree.len(), 4);
        for id in [&child, &sibling] {
            assert_eq!(
                tree.iter().find(|f| &f.id == id).unwrap().parent.as_ref(),
                Some(&root)
            );
        }
        assert_eq!(
            tree.iter().find(|f| f.id == grandchild).unwrap().path,
            "A/C/E"
        );
        assert!(v.read(&direct, None)?.entry.folder_id.is_none());
        assert_eq!(
            v.read(&nested, None)?.entry.folder_id.as_ref(),
            Some(&grandchild)
        );
        Ok(())
    }
    #[test]
    fn diary_survives_folder_changes_and_restore() -> Result<()> {
        let dir = tempdir()?;
        let backup = tempdir()?;
        let v = Vault::open(dir.path().join("notes"))?;
        v.create("fixture", Tier::Low)?;
        let mut n = sample();
        n.remarks = "coffee".into();
        let saved = v.save(&n)?;
        let id = saved.entry.id.clone();
        let ids = BTreeSet::from([id.clone()]);
        v.change_folder(TagChange::Create {
            parent: None,
            name: "year".into(),
        })?;
        let root = v.folders()?[0].id.clone();
        v.change_folder(TagChange::Create {
            parent: Some(root.clone()),
            name: "month".into(),
        })?;
        let child = v.folders()?[1].id.clone();
        assert!(
            v.change_folder(TagChange::Move {
                id: root.clone(),
                parent: Some(child.clone())
            })
            .is_err()
        );
        v.change_notes(&ids, &NoteAction::Folder(Some(child.clone())))?;
        v.change_folder(TagChange::Rename {
            id: root,
            name: "2024".into(),
        })?;
        assert_eq!(v.folders()?[1].path, "2024/month");
        let date = 1709208000;
        v.set_created(&id, date)?;
        v.save(&saved)?;
        v.lock()?;
        v.unlock("fixture")?;
        let cold = v.list()?;
        assert!(!v.cached(&id));
        assert_eq!(cold[0].preview, "coffee");
        assert_eq!(cold[0].folder_id.as_ref(), Some(&child));
        assert_eq!(cold[0].created, date);
        v.read(&id, None)?;
        v.protect(&id, None, None, Some("password"), Tier::Low)?;
        v.set_targets(Targets {
            folders: vec![backup.path().into()],
            webdav: None,
        })?;
        await_backups(&v, &[BackupState::Saved]);
        let restored = Vault::open(dir.path().join("restored"))?;
        restored.restore(backup.path(), "fixture")?;
        assert_eq!(restored.folders()?[1].path, "2024/month");
        let restored_root = restored.folders()?[0].id.clone();
        restored.change_folder(TagChange::Delete(restored_root))?;
        assert_eq!(restored.folders()?[0].path, "month");
        assert_eq!(restored.list()?[0].folder_id.as_ref(), Some(&child));
        assert!(restored.list()?[0].preview.is_empty());
        assert!(restored.set_created(&id, date + 60).is_err());
        let opened = restored.read(&id, Some("password"))?;
        assert_eq!(opened.entry.created, date);
        assert_eq!(opened.remarks, n.remarks);
        assert_eq!(opened.body, n.body);
        restored.change_folder(TagChange::Delete(child))?;
        assert!(restored.list()?[0].folder_id.is_none());
        assert_eq!(restored.read(&id, None)?.entry.tags, n.entry.tags);
        Ok(())
    }
    #[test]
    fn desktop_migration_separates_replicas_and_preserves_metadata() -> Result<()> {
        let tmp = tempdir()?;
        let cloud = tempdir()?;
        let path = tmp.path().join("vault");
        let v = init(&path);
        v.change_folder(TagChange::Create {
            parent: None,
            name: "Diary".into(),
        })?;
        let mut n = sample();
        n.entry.folder_id = Some(v.folders()?[0].id.clone());
        n.remarks = "remarks".into();
        let id = v.save(&n)?.entry.id;
        let before = v.set_created(&id, 1577836800)?;
        let targets = Targets {
            folders: vec![cloud.path().canonicalize()?],
            webdav: None,
        };
        v.set_targets(targets.clone())?;
        await_backups(&v, &[BackupState::Saved]);
        let old = cloud.path().join("shadow-notes-v1/current.snh");
        let header = fs::read(&old)?;
        let new_target = cloud.path().join("shadow-notes-v2");
        fs::create_dir(&new_target)?;
        let unrelated = new_target.join(&v.state()?.room()?.catalog.rows[&id].body);
        fs::write(&unrelated, b"unrelated")?;
        drop(v);
        let v = Vault::open(&path)?;
        assert!(v.unlock_desktop("temporary test passphrase")?.is_none());
        assert_eq!(v.targets()?.folders, targets.folders);
        assert!(v.targets()?.webdav == targets.webdav);
        assert!(!v.cached(&id));
        assert_eq!(v.list()?[0].preview, "remarks");
        assert!(v.read(&id, None)?.entry == before.entry);
        await_backups(&v, &[BackupState::Saved]);
        assert_eq!(fs::read(old)?, header);
        assert_eq!(fs::read(unrelated)?, b"unrelated");
        for folder in [
            cloud.path().join("shadow-notes-v1"),
            cloud.path().join("shadow-notes-v2"),
        ] {
            let restored = tempdir()?;
            let copy = Vault::open(restored.path())?;
            assert_eq!(copy.restore(&folder, "temporary test passphrase")?, 0);
            let loaded = copy.read(&id, None)?;
            assert!(loaded.entry == before.entry);
            assert_eq!(loaded.remarks, n.remarks);
            assert_eq!(loaded.body, n.body);
            assert_eq!(copy.folders()?[0].name, "Diary");
        }
        Ok(())
    }
    fn simulated_system_success(v: &Vault) -> Result<()> {
        // Exercise the exact AFU transition without presenting a biometric prompt.
        let mut guard = v.state()?;
        let State::Locked(ticket) = &*guard else {
            return Err(anyhow!("locked"));
        };
        let key = ticket.simulated_success()?;
        v.activate(&mut guard, Unlock::Session(key), false)
    }
    #[test]
    fn cold_start_manual_lock_and_on_demand_read() {
        let tmp = tempdir().unwrap();
        let v = init(tmp.path());
        assert!(Vault::open(tmp.path()).is_err());
        assert!(v.quick_unlock().is_err());
        let first = v.save(&sample()).unwrap();
        let id = &first.entry.id;
        assert_eq!(v.search("nonpublic").unwrap().len(), 1);
        assert_eq!(v.search("日本語").unwrap().len(), 1);
        for file in fs::read_dir(tmp.path()).unwrap() {
            let bytes = fs::read(file.unwrap().path()).unwrap();
            for needle in ["nonpublic", "标题", "temporary test passphrase", "日本語"] {
                assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_bytes()));
            }
        }
        v.lock().unwrap();
        assert!(v.list().is_err() && v.read(id, None).is_err() && v.save(&first).is_err());
        assert!(v.unlock("bad").is_err());
        simulated_system_success(&v).unwrap();
        assert_eq!(v.list().unwrap()[0].title, first.entry.title);
        assert!(v.list().unwrap()[0].preview.is_empty());
        assert!(v.search("nonpublic").unwrap().is_empty());
        assert_eq!(v.read(id, None).unwrap().body, first.body);
        assert_eq!(v.search("nonpublic").unwrap().len(), 1);
        v.lock().unwrap();
        drop(v);
        let v = Vault::open(tmp.path()).unwrap();
        assert!(!v.quick_available());
        assert!(v.quick_unlock().is_err());
        v.unlock("temporary test passphrase").unwrap();
        assert_eq!(v.search("nonpublic").unwrap().len(), 1);
        v.change_password("temporary test passphrase", "new password", Tier::Low)
            .unwrap();
        v.lock().unwrap();
        assert!(v.unlock("temporary test passphrase").is_err());
        v.unlock("new password").unwrap();
        assert_eq!(v.read(id, None).unwrap().body, first.body);
    }

    #[test]
    fn nested_passwords_incremental_restore_and_missing_attachment() {
        let tmp = tempdir().unwrap();
        let folder = tempdir().unwrap();
        let data = tmp.path().join("original.bin");
        let exported = tmp.path().join("export.bin");
        let bytes = vec![0xa5; store::CHUNK + 13];
        fs::write(&data, &bytes).unwrap();
        let v = init(&tmp.path().join("vault"));
        let mut n = v.save(&sample()).unwrap();
        let id = n.entry.id.clone();
        let a = v
            .add_attachment(&id, &data, Some("attachment password"), Tier::Low)
            .unwrap();
        v.protect(&id, None, None, Some("note password"), Tier::Low)
            .unwrap();
        v.set_targets(Targets {
            folders: vec![folder.path().into()],
            webdav: None,
        })
        .unwrap();
        await_backups(&v, &[BackupState::Saved]);
        let backup = folder.path().join("shadow-notes-v1");
        let before = v.state().unwrap().room().unwrap().catalog.rows[&id].clone();
        let blob = store::path(&backup, &before.files[0]).unwrap();
        let timestamp = blob.metadata().unwrap().modified().unwrap();
        n.body.push_str("\nupdated text");
        v.save(&n).unwrap();
        await_backups(&v, &[BackupState::Saved]);
        assert_eq!(timestamp, blob.metadata().unwrap().modified().unwrap());
        assert!(!store::path(&backup, &before.body).unwrap().exists());
        assert_eq!(fs::read_dir(&backup).unwrap().count(), 3);
        v.lock().unwrap();
        v.unlock("temporary test passphrase").unwrap();
        assert!(v.search("nonpublic").unwrap().is_empty());
        assert!(
            v.export_attachment(&id, &a.id, Some("attachment password"), &exported)
                .is_err()
        );
        assert!(v.read(&id, None).is_err());
        assert!(v.read(&id, Some("temporary test passphrase")).is_err());
        assert_eq!(v.read(&id, Some("note password")).unwrap().body, n.body);
        assert!(v.export_attachment(&id, &a.id, None, &exported).is_err());
        assert!(
            v.export_attachment(&id, &a.id, Some("bad"), &exported)
                .is_err()
        );
        assert!(!exported.exists());
        let v2 = Vault::open(tmp.path().join("restore")).unwrap();
        assert!(v2.restore(folder.path(), "bad").is_err());
        assert!(!v2.exists());
        v2.restore(folder.path(), "temporary test passphrase")
            .unwrap();
        assert!(v2.targets().unwrap().folders.is_empty());
        assert!(v2.read(&id, None).is_err());
        assert_eq!(v2.read(&id, Some("note password")).unwrap().body, n.body);
        v2.export_attachment(&id, &a.id, Some("attachment password"), &exported)
            .unwrap();
        assert_eq!(fs::read(&exported).unwrap(), bytes);
        assert!(
            v2.export_attachment(&id, &a.id, Some("attachment password"), &exported)
                .is_err()
        );
        v2.verify().unwrap();
        fs::remove_file(store::path(&v2.dir, &before.files[0]).unwrap()).unwrap();
        assert!(v2.verify().is_err());
        v2.lock().unwrap();
        simulated_system_success(&v2).unwrap();
        assert_eq!(v2.read(&id, Some("note password")).unwrap().body, n.body);
        v2.remove_attachment(&id, &a.id).unwrap();
        v2.verify().unwrap();
        fs::remove_file(blob).unwrap();
        let v3 = Vault::open(tmp.path().join("partial")).unwrap();
        assert_eq!(
            v3.restore(folder.path(), "temporary test passphrase")
                .unwrap(),
            1
        );
        assert_eq!(v3.read(&id, Some("note password")).unwrap().body, n.body);
        assert!(v3.verify().is_err());
        v3.lock().unwrap();
        assert!(
            v3.unlock_desktop("temporary test passphrase")
                .unwrap()
                .is_none()
        );
        assert_eq!(v3.read(&id, Some("note password")).unwrap().body, n.body);
        assert!(v3.dir.join(HEAD).exists());
        assert!(
            v3.restore(folder.path(), "temporary test passphrase")
                .is_err()
        );
    }

    #[test]
    fn cancelled_copy_does_not_evict_an_active_editor() -> Result<()> {
        let dir = tempdir()?;
        let v = Vault::open(dir.path())?;
        v.create("fixture", Tier::Low)?;
        let a = v.save(&sample())?.entry.id;
        let b = v
            .save(&Note {
                body: "x".repeat(9 * store::CHUNK),
                ..Note::default()
            })?
            .entry
            .id;
        v.protect(&b, None, None, Some("secret"), Tier::Low)?;
        v.lock()?;
        v.unlock("fixture")?;
        let mut draft = v.read(&a, None)?;
        let permit = v.prepare_copy(&b, "secret")?;
        assert!(v.cached(&a) && !v.cached(&b));
        draft.body.push_str("saved");
        v.save(&draft)?;
        assert!(
            v.duplicate_with_permit(&b, "copy", Tier::Low, Some(permit))
                .is_err()
        );
        v.lock()?;
        v.unlock("fixture")?;
        assert_eq!(v.read(&a, None)?.body, draft.body);
        Ok(())
    }
    #[test]
    fn manual_backup_repairs_same_length_damage_and_restores_current_only() -> Result<()> {
        let dir = tempdir()?;
        let folder = tempdir()?;
        let v = Vault::open(dir.path())?;
        v.create("fixture", Tier::Low)?;
        assert!(v.retry_backup().is_err());
        let note = v.save(&sample())?;
        v.set_targets(Targets {
            folders: vec![folder.path().to_owned()],
            webdav: None,
        })?;
        await_backups(&v, &[BackupState::Saved]);
        let object = v.state()?.room()?.catalog.objects().pop_first().unwrap();
        let replica = folder.path().join("shadow-notes-v2").join(&object);
        let original = fs::read(&replica)?;
        let mut corrupt = original.clone();
        corrupt[0] ^= 1;
        fs::write(&replica, &corrupt)?;
        v.retry_backup()?;
        await_backups(&v, &[BackupState::Saved]);
        assert_eq!(store::file_digest(&replica)?, object);
        assert!(v.relocate(&folder.path().join("shadow-notes-v2")).is_err());
        v.relocate(folder.path())?;
        v.save(&sample())?;
        let dst = tempdir()?;
        let r = Vault::open(dst.path())?;
        assert!(r.restore(folder.path(), "fixture").is_err());
        assert!(!r.exists());
        assert_eq!(r.restore(&v.storage_path(), "fixture")?, 0);
        assert_eq!(r.list()?.len(), 2);
        assert_eq!(r.read(&note.entry.id, None)?.body, note.body);
        r.verify()
    }
    #[test]
    fn failed_target_catches_up_and_foreign_data_is_untouched() {
        let tmp = tempdir().unwrap();
        let base = tmp.path();
        let good = base.join("a");
        let offline = base.join("b");
        fs::create_dir(&good).unwrap();
        fs::create_dir(&offline).unwrap();
        let v = init(&base.join("local"));
        v.set_targets(Targets {
            folders: vec![good.clone(), offline.clone()],
            webdav: None,
        })
        .unwrap();
        await_backups(&v, &[BackupState::Saved, BackupState::Saved]);
        let away = base.join("unmounted");
        fs::rename(&offline, &away).unwrap();
        let mut n = v.save(&sample()).unwrap();
        for revision in 1..=12 {
            n.body = revision.to_string();
            n = v.save(&n).unwrap();
        }
        await_backups(&v, &[BackupState::Saved, BackupState::Failed]);
        let expected = fs::read(v.dir.join(HEAD)).unwrap();
        assert_eq!(
            fs::read(good.join("shadow-notes-v1").join(HEAD)).unwrap(),
            expected
        );
        assert!(!offline.exists());
        drop(v);
        fs::rename(&away, &offline).unwrap();
        let v = Vault::open(base.join("local")).unwrap();
        v.unlock("temporary test passphrase").unwrap();
        await_backups(&v, &[BackupState::Saved, BackupState::Saved]);
        let remote = offline.join("shadow-notes-v1").join(HEAD);
        assert_eq!(fs::read(&remote).unwrap(), expected);
        fs::write(&remote, b"other writer").unwrap();
        n.entry.trashed = true;
        v.save(&n).unwrap();
        v.purge(&n.entry.id).unwrap();
        await_backups(&v, &[BackupState::Saved, BackupState::Failed]);
        assert_eq!(fs::read(remote).unwrap(), b"other writer");
        assert!(v.list().unwrap().is_empty());
    }
    #[test]
    fn invalid_device_settings_do_not_corrupt_notes_or_publish_to_unknown_destinations() {
        let tmp = tempdir().unwrap();
        let v = init(tmp.path());
        let note = v.save(&sample()).unwrap();
        v.lock().unwrap();
        let settings = tmp.path().join("destinations.snc");
        fs::write(&settings, b"damaged").unwrap();
        v.unlock("temporary test passphrase").unwrap();
        assert_eq!(v.read(&note.entry.id, None).unwrap().body, note.body);
        assert!(v.targets().is_err());
        assert!(v.retry_backup().is_err());
        assert!(v.backup_status().is_empty());
        assert_eq!(fs::read(&settings).unwrap(), b"damaged");
    }
    #[test]
    fn imported_content_roundtrips_and_corrupt_head_fails_closed() {
        let tmp = tempdir().unwrap();
        let src = tmp.path().join("export.txt");
        let id = fresh_id();
        let doc = serde_json::json!({"version":"004","items":[{
            "uuid":id,"content_type":"Note",
            "created_at":"1969-12-31T23:59:59.999Z",
            "updated_at":"2024-02-29T08:00:00+08:00",
            "content":{"title":"新笔记","text":"first import"}
        }]});
        fs::write(&src, doc.to_string()).unwrap();
        let orig = fs::read(&src).unwrap();
        let preview = crate::import::preview(&src, "", None).unwrap();
        let path = tmp.path().join("vault");
        let v = init(&path);
        assert_eq!(v.import_notes(&preview, None, Tier::Low).unwrap(), 1);
        v.lock().unwrap();
        v.unlock("temporary test passphrase").unwrap();
        let entry = v.list().unwrap().pop().unwrap();
        assert_eq!(entry.title, "新笔记");
        assert_eq!(entry.created, -1);
        assert_eq!(entry.updated, 1_709_164_800);
        assert_eq!(v.read(&entry.id, None).unwrap().body, "first import");
        assert_eq!(fs::read(src).unwrap(), orig);
        drop(v);
        let mut bytes = fs::read(path.join(HEAD)).unwrap();
        bytes.truncate(bytes.len() / 2);
        fs::write(path.join(HEAD), &bytes).unwrap();
        let broken = Vault::open(path).unwrap();
        assert!(broken.unlock("temporary test passphrase").is_err());
        assert!(broken.list().is_err());
        assert!(broken.create("new", Tier::Low).is_err());
    }
}
#[cfg(test)]
mod library_tests {
    use super::*;
    #[test]
    fn empty_trash_checks_every_factor_and_commits_once() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let vault = Vault::open(dir.path())?;
        vault.create("fixture", Tier::Low)?;
        let live = vault.save(&Note::default())?.entry.id;
        let a = vault.save(&Note::default())?.entry.id;
        let b = vault.save(&Note::default())?.entry.id;
        let plain = vault.save(&Note::default())?.entry.id;
        vault.protect(&a, None, None, Some("first password"), Tier::Low)?;
        vault.protect(&b, None, None, Some("second password"), Tier::Low)?;
        let ids = BTreeSet::from([a.clone(), b, plain]);
        vault.change_notes(&ids, &NoteAction::Trash(true))?;
        vault.lock()?;
        vault.unlock("fixture")?;
        let mut plan = vault.prepare_empty_trash()?;
        assert_eq!(plan.count(), 3);
        let password = |id: &str| {
            if id == a {
                "first password"
            } else {
                "second password"
            }
        };
        let first = password(plan.next_locked().unwrap());
        vault.unlock_trash_note(&mut plan, first)?;
        assert!(vault.empty_trash(plan.clone()).is_err());
        assert!(vault.unlock_trash_note(&mut plan, first).is_err());
        assert_eq!(vault.list()?.len(), 4);
        let second = password(plan.next_locked().unwrap());
        vault.unlock_trash_note(&mut plan, second)?;
        let stale = plan.clone();
        vault.change_notes(&BTreeSet::from([live.clone()]), &NoteAction::Trash(true))?;
        assert!(vault.empty_trash(stale).is_err());
        assert_eq!(vault.list()?.len(), 4);
        vault.change_notes(&BTreeSet::from([live.clone()]), &NoteAction::Trash(false))?;
        let mut plan = vault.prepare_empty_trash()?;
        while let Some(id) = plan.next_locked() {
            let pass = password(id);
            vault.unlock_trash_note(&mut plan, pass)?;
        }
        let before = plan.revision;
        assert_eq!(vault.empty_trash(plan)?, 3);
        let after = vault.prepare_empty_trash()?;
        assert_eq!(after.revision, before + 1);
        assert_eq!(after.count(), 0);
        vault.lock()?;
        vault.unlock("fixture")?;
        assert!(vault.empty_trash(after).is_err());
        assert_eq!(vault.list()?.len(), 1);
        assert_eq!(vault.list()?[0].id, live);
        Ok(())
    }

    #[test]
    fn actions_preflight_protection_and_survive_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        v.create("fixture", Tier::Low)?;
        let a = v.save(&Note::default())?.entry.id;
        let b = v.save(&Note::default())?.entry.id;
        v.protect(&b, None, None, Some("secret"), Tier::Low)?;
        let ids = BTreeSet::from([a.clone(), b.clone()]);
        v.lock()?;
        v.unlock("fixture")?;
        assert!(v.change_notes(&ids, &NoteAction::Archive(true)).is_err());
        assert!(v.list()?.iter().all(|e| !e.archived));
        v.read(&b, Some("secret"))?;
        for action in [
            NoteAction::Pin(true),
            NoteAction::Tag("test".into(), true),
            NoteAction::Archive(true),
            NoteAction::Trash(true),
            NoteAction::Trash(false),
            NoteAction::ReadOnly(true),
        ] {
            v.change_notes(&ids, &action)?;
        }
        v.save_list_preferences(&ListPreferences {
            order: NoteOrder::Created,
            hide_preview: true,
            ..Default::default()
        })?;
        drop(v);
        let v = Vault::open(dir.path())?;
        assert!(
            v.list_preferences().hide_preview && v.list_preferences().order == NoteOrder::Created
        );
        v.unlock("fixture")?;
        assert!(v.list()?.iter().all(|e| e.pinned
            && e.read_only
            && e.archived
            && !e.trashed
            && e.tags == ["test"]
            && e.created > 0));
        assert!(v.read(&b, None).is_err());
        let mut note = v.read(&a, None)?;
        note.body = "forbidden".into();
        assert!(v.save(&note).is_err());
        v.change_notes(&BTreeSet::from([a.clone()]), &NoteAction::ReadOnly(false))?;
        let mut note = v.read(&a, None)?;
        assert!(note.body.is_empty());
        note.body = "allowed".into();
        v.save(&note)?;
        v.verify()
    }
}
