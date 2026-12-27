use crate::{
    auth,
    backup::{self, BackupStatus, Replicas, Targets, WebDav},
    crypto::{self, Envelope, Key, Master, Tier},
    import::Preview,
    store::{self, HEAD},
};
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::{self, File},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};
use uuid::Uuid;
use zeroize::Zeroize;

#[derive(Default, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct Entry {
    pub id: String,
    pub title: String,
    pub tags: Vec<String>,
    pub pinned: bool,
    pub archived: bool,
    pub trashed: bool,
    pub protected: bool,
    pub updated: i64,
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
#[derive(Default, Clone, Zeroize)]
pub struct Note {
    pub entry: Entry,
    pub body: String,
    pub attachments: Vec<Attachment>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Part {
    info: Attachment,
    key: Envelope,
    object: String,
}
impl Drop for Part {
    fn drop(&mut self) {
        self.info.zeroize();
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Text {
    body: String,
    original: Option<String>,
    files: Vec<Part>,
}
impl Drop for Text {
    fn drop(&mut self) {
        self.body.zeroize();
        self.original.zeroize();
    }
}
struct Loaded {
    key: Key,
    text: Text,
}
impl Loaded {
    fn note(&self, row: &Row) -> Note {
        Note {
            entry: row.entry.clone(),
            body: self.text.body.clone(),
            attachments: self.text.files.iter().map(|f| f.info.clone()).collect(),
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Row {
    entry: Entry,
    created: i64,
    key: Envelope,
    body: String,
    files: Vec<String>,
}
impl Drop for Row {
    fn drop(&mut self) {
        self.entry.zeroize();
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Catalog {
    rows: BTreeMap<String, Row>,
}
impl Catalog {
    fn objects(&self) -> BTreeSet<String> {
        self.rows
            .values()
            .flat_map(|r| std::iter::once(&r.body).chain(r.files.iter()))
            .cloned()
            .collect()
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Header {
    version: u8,
    id: Uuid,
    revision: u64,
    master: Master,
}
#[derive(Serialize, Deserialize)]
struct Head {
    header: Header,
    index: String,
}

struct Room {
    header: Header,
    root: Key,
    catalog: Catalog,
    cache: HashMap<String, Loaded>,
    // A damaged device-only setting must not prevent unlocking readable notes.
    targets: Option<Targets>,
}
impl Room {
    fn bytes(&self, catalog: &Catalog, header: &Header) -> Result<Vec<u8>> {
        let context = serde_json::to_string(header)?;
        let index = STANDARD.encode(store::encode(&self.root, &context, catalog)?);
        Ok(serde_json::to_vec(&Head {
            header: header.clone(),
            index,
        })?)
    }
    fn decrypt(bytes: &[u8], secret: Unlock<'_>) -> Result<Self> {
        let head: Head = serde_json::from_slice(bytes).context("invalid_data")?;
        ensure!(head.header.version == 1, "unsupported");
        let root = match secret {
            Unlock::Password(p) => head.header.master.unlock(&head.header.id.to_string(), p)?,
            Unlock::Session(k) => k,
        };
        let catalog: Catalog = store::decode(
            &root,
            &serde_json::to_string(&head.header)?,
            &STANDARD.decode(head.index)?,
        )?;
        for (id, row) in &catalog.rows {
            ensure!(
                *id == row.entry.id && row.entry.protected == row.key.protected(),
                "invalid_data"
            );
        }
        for id in catalog.objects() {
            store::package_name(&id)?;
        }
        Ok(Self {
            header: head.header,
            root,
            catalog,
            cache: HashMap::new(),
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
        self.cache.insert(id.to_string(), Loaded { key, text });
        Ok(())
    }
    fn preload(&mut self, dir: &Path) -> Result<()> {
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
        let mut next = self.header.clone();
        next.revision = next.revision.checked_add(1).context("invalid_data")?;
        if let Some(m) = master {
            next.master = m;
        }
        let bytes = self.bytes(&catalog, &next)?;
        store::atomic(&vault.dir.join(HEAD), &bytes).context("save_failed")?;
        let old = std::mem::replace(&mut self.catalog, catalog);
        self.header = next;
        vault.schedule(self, bytes);
        let retained = self.catalog.objects();
        // Old immutable objects are garbage only after the new head is durable.
        for hash in old.objects().difference(&retained) {
            if let Ok(file) = store::path(&vault.dir, hash) {
                let _ = fs::remove_file(file);
            }
        }
        Ok(())
    }
    fn save_loaded(&mut self, vault: &Vault, mut row: Row, loaded: Loaded) -> Result<Note> {
        let id = row.entry.id.clone();
        row.entry.updated = chrono::Utc::now().timestamp();
        row.entry.protected = row.key.protected();
        row.entry.preview.clear();
        row.files = loaded.text.files.iter().map(|p| p.object.clone()).collect();
        let data = store::encode(&loaded.key, &body_context(&id), &loaded.text)?;
        row.body = store::put(&vault.dir, &data)?;
        let note = loaded.note(&row);
        let mut catalog = self.catalog.clone();
        catalog.rows.insert(id.clone(), row);
        self.commit(vault, catalog, None)?;
        self.cache.insert(id, loaded);
        Ok(note)
    }
}
enum Unlock<'a> {
    Password(&'a str),
    Session(Key),
}
#[derive(Default)]
enum State {
    #[default]
    Cold,
    Active(Box<Room>),
    Locked(auth::Ticket),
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
    _lease: File,
    state: Mutex<State>,
    replicas: Replicas,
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
        let lease = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("writer.lock"))?;
        lease.try_lock().map_err(|_| anyhow!("busy"))?;
        Ok(Self {
            dir,
            _lease: lease,
            state: Mutex::default(),
            replicas: Replicas::default(),
        })
    }
    fn state(&self) -> Result<MutexGuard<'_, State>> {
        self.state.lock().map_err(|_| anyhow!("storage_error"))
    }
    pub fn exists(&self) -> bool {
        self.dir.join(HEAD).try_exists().unwrap_or(true)
    }
    pub fn create(&self, password: &str, tier: Tier) -> Result<()> {
        let mut guard = self.state()?;
        ensure!(!self.exists(), "already_exists");
        let id = Uuid::new_v4();
        let root = crypto::new_key();
        let master = Master::new(&id.to_string(), password, tier, &root)?;
        let mut room = Room {
            header: Header {
                version: 1,
                id,
                revision: 0,
                master,
            },
            root,
            catalog: Catalog::default(),
            cache: HashMap::new(),
            targets: Some(Targets::default()),
        };
        room.commit(self, Catalog::default(), None)?;
        *guard = State::Active(Box::new(room));
        Ok(())
    }
    fn activate(&self, guard: &mut State, secret: Unlock<'_>, full: bool) -> Result<()> {
        let bytes = fs::read(self.dir.join(HEAD))?;
        let mut room = Room::decrypt(&bytes, secret)?;
        // Device configuration never accompanies a vault into a backup.
        let config = self.dir.join("destinations.snc");
        room.targets = match fs::read(config) {
            Ok(bytes) => store::decode(&room.root, "shadow/1/destinations", &bytes).ok(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(Targets::default()),
            Err(_) => None,
        };
        if full {
            room.preload(&self.dir)?;
        }
        self.schedule(&room, bytes);
        *guard = State::Active(Box::new(room));
        Ok(())
    }
    pub fn unlock(&self, password: &str) -> Result<()> {
        let mut guard = self.state()?;
        self.activate(&mut guard, Unlock::Password(password), true)
    }
    pub fn lock(&self) -> Result<()> {
        let mut guard = self.state()?;
        let ticket = auth::Ticket::new(&guard.room()?.root)?;
        *guard = State::Locked(ticket);
        self.replicas.disconnect();
        Ok(())
    }
    pub fn quick_available(&self) -> bool {
        self.state().is_ok_and(|s| matches!(*s, State::Locked(_))) && auth::available()
    }
    pub fn quick_unlock(&self) -> Result<()> {
        let mut guard = self.state()?;
        let State::Locked(ticket) = &*guard else {
            return Err(anyhow!("locked"));
        };
        let key = ticket.release()?;
        self.activate(&mut guard, Unlock::Session(key), false)
    }
    pub fn tier(&self) -> Result<Tier> {
        Ok(self.state()?.room()?.header.master.stretch.tier)
    }
    pub fn change_password(&self, old: &str, new: &str, tier: Tier) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let id = room.header.id.to_string();
        let root = room.header.master.unlock(&id, old)?;
        let master = Master::new(&id, new, tier, &root)?;
        room.commit(self, room.catalog.clone(), Some(master))
    }
    pub fn list(&self) -> Result<Vec<Entry>> {
        self.search("")
    }
    pub fn search(&self, query: &str) -> Result<Vec<Entry>> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let query = query.to_lowercase();
        let mut results = Vec::new();
        for (id, row) in &room.catalog.rows {
            let body = room
                .cache
                .get(id)
                .map(|item| item.text.body.as_str())
                .unwrap_or("");
            let mut entry = row.entry.clone();
            if !query.is_empty()
                && !entry.title.to_lowercase().contains(&query)
                && !entry.tags.iter().any(|t| t.to_lowercase().contains(&query))
                && !body.to_lowercase().contains(&query)
            {
                continue;
            }
            entry.preview = body
                .chars()
                .take(120)
                .collect::<String>()
                .replace(['\r', '\n'], " ");
            results.push(entry);
        }
        results.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then(b.updated.cmp(&a.updated))
                .then(a.id.cmp(&b.id))
        });
        Ok(results)
    }
    pub fn read(&self, id: &str, password: Option<&str>) -> Result<Note> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        room.load(&self.dir, id, password)?;
        Ok(room.cache[id].note(&room.catalog.rows[id]))
    }
    pub fn save(&self, note: &Note) -> Result<Note> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let mut entry = note.entry.clone();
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
                &room.root,
                &note_context(&entry.id),
                None,
                Tier::default(),
                &key,
            )?;
            let row = Row {
                entry,
                created: chrono::Utc::now().timestamp(),
                key: envelope,
                body: String::new(),
                files: vec![],
            };
            (
                row,
                Loaded {
                    key,
                    text: Text {
                        body: note.body.clone(),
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
            let mut text = current.text.clone();
            text.body.clone_from(&note.body);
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
    pub fn purge(&self, id: &str) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let mut catalog = room.catalog.clone();
        let old = catalog.rows.remove(id).context("not_found")?;
        ensure!(old.entry.trashed && room.cache.contains_key(id), "locked");
        room.commit(self, catalog, None)?;
        room.cache.remove(id);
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
        let mut row = room.catalog.rows.get(id).context("not_found")?.clone();
        if let Some(file) = attachment {
            let mut loaded = copy_loaded(room, id)?;
            let part = loaded
                .text
                .files
                .iter_mut()
                .find(|p| p.info.id == file)
                .context("not_found")?;
            let context = file_context(id, file);
            let key = part.key.unlock(&loaded.key, &context, old)?;
            part.key = Envelope::new(&loaded.key, &context, new, tier, &key)?;
            part.info.protected = new.is_some();
            room.save_loaded(self, row, loaded)?;
        } else {
            // Even when the editor is open, changing protection requires the previous factor.
            let key = row.key.unlock(&room.root, &note_context(id), old)?;
            row.key = Envelope::new(&room.root, &note_context(id), new, tier, &key)?;
            row.entry.protected = new.is_some();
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
        let mut guard = self.state()?;
        let room = guard.room()?;
        let mut loaded = copy_loaded(room, id)?;
        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "invalid_data");
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .context("invalid_data")?;
        let part = make_part(
            &self.dir,
            id,
            &loaded.key,
            NewFile {
                name,
                input: &mut file,
                size: meta.len(),
                password,
                tier,
            },
        )?;
        let info = part.info.clone();
        loaded.text.files.push(part);
        room.save_loaded(self, room.catalog.rows[id].clone(), loaded)?;
        Ok(info)
    }
    pub fn export_attachment(
        &self,
        id: &str,
        attachment: &str,
        password: Option<&str>,
        dest: &Path,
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
        let context = file_context(id, attachment);
        let key = part.key.unlock(&loaded.key, &context, password)?;
        let source = store::path(&self.dir, &part.object)?;
        ensure!(source.symlink_metadata()?.is_file(), "invalid_data");
        ensure!(
            !dest
                .parent()
                .context("invalid_target")?
                .canonicalize()?
                .starts_with(&self.dir),
            "invalid_target"
        );
        store::export_attachment(&source, dest, part.info.size, &key, &context)
    }
    pub fn remove_attachment(&self, id: &str, attachment: &str) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let mut loaded = copy_loaded(room, id)?;
        let i = loaded
            .text
            .files
            .iter()
            .position(|p| p.info.id == attachment)
            .context("not_found")?;
        loaded.text.files.remove(i);
        room.save_loaded(self, room.catalog.rows[id].clone(), loaded)?;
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
        let now = chrono::Utc::now().timestamp();
        let date = |raw: Option<&str>| {
            raw.and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
                .map(|d| d.timestamp())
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
                original: note.original.clone(),
                files: Vec::new(),
            };
            for file in &note.attachments {
                let part = make_part(
                    &self.dir,
                    &id,
                    &key,
                    NewFile {
                        name: &file.name,
                        input: &mut file.bytes.as_slice(),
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
            let body = store::put(&self.dir, &store::encode(&key, &body_context(&id), &text)?)?;
            let entry = Entry {
                id: id.clone(),
                title: note.title.clone(),
                tags: note.tags.clone(),
                pinned: note.pinned,
                archived: note.archived,
                trashed: note.trashed,
                protected: note.protected,
                updated: date(note.updated_at.as_deref()),
                format: note.format.clone(),
                preview: String::new(),
            };
            let files = text.files.iter().map(|p| p.object.clone()).collect();
            catalog.rows.insert(
                id.clone(),
                Row {
                    entry,
                    created: date(note.created_at.as_deref()),
                    key: envelope,
                    body,
                    files,
                },
            );
            if !note.protected {
                cache.insert(id, Loaded { key, text });
            }
        }
        // No imported item becomes visible until the entire batch can be published.
        room.commit(self, catalog, None)?;
        room.cache.extend(cache);
        Ok(preview.notes.len())
    }

    fn schedule(&self, room: &Room, head: Vec<u8>) {
        let Some(targets) = &room.targets else {
            self.replicas.disconnect();
            return;
        };
        if targets.folders.is_empty() && targets.webdav.is_none() {
            self.replicas.disconnect();
            return;
        }
        self.replicas.update(
            &self.dir,
            targets,
            backup::Snapshot {
                head,
                objects: room.catalog.objects(),
                id: room.header.id,
                revision: room.header.revision,
            },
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
        targets.validate(&self.dir)?;
        let mut guard = self.state()?;
        let room = guard.room()?;
        let bytes = store::encode(&room.root, "shadow/1/destinations", &targets)?;
        store::atomic(&self.dir.join("destinations.snc"), &bytes)?;
        room.targets = Some(targets);
        self.schedule(room, fs::read(self.dir.join(HEAD))?);
        Ok(())
    }
    pub fn backup_status(&self) -> Vec<BackupStatus> {
        self.replicas.status()
    }
    pub fn retry_backup(&self) -> Result<()> {
        let mut guard = self.state()?;
        ensure!(guard.room()?.targets.is_some(), "backup_failed");
        self.schedule(guard.room()?, fs::read(self.dir.join(HEAD))?);
        Ok(())
    }
    /// Restore into a fresh vault and report unavailable attachment objects.
    pub fn restore(&self, folder: &Path, password: &str) -> Result<usize> {
        self.restore_source(backup::Source::local(folder)?, password)
    }
    pub fn restore_webdav(&self, webdav: &WebDav, password: &str) -> Result<usize> {
        self.restore_source(backup::Source::remote(webdav)?, password)
    }
    fn restore_source(&self, source: backup::Source, password: &str) -> Result<usize> {
        let mut guard = self.state()?;
        ensure!(!self.exists(), "already_exists");
        let head = source.head()?;
        let mut room = Room::decrypt(&head, Unlock::Password(password))?;
        let staging = tempfile::tempdir_in(&self.dir)?;
        let mut missing = 0;
        for row in room.catalog.rows.values() {
            ensure!(
                source.restore_object(staging.path(), &row.body)?,
                "invalid_data"
            );
            for object in &row.files {
                if !source.restore_object(staging.path(), object)? {
                    missing += 1;
                }
            }
        }
        room.preload(staging.path())?;
        for entry in fs::read_dir(staging.path())? {
            let entry = entry?;
            fs::rename(entry.path(), self.dir.join(entry.file_name()))?;
        }
        store::atomic(&self.dir.join(HEAD), &head)?;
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
    input: &'a mut R,
    size: u64,
    password: Option<&'a str>,
    tier: Tier,
}
fn make_part<R: std::io::Read>(
    dir: &Path,
    id: &str,
    parent: &Key,
    file: NewFile<'_, R>,
) -> Result<Part> {
    let aid = fresh_id();
    let context = file_context(id, &aid);
    let key = crypto::new_key();
    let envelope = Envelope::new(parent, &context, file.password, file.tier, &key)?;
    let object = store::write_attachment(dir, file.input, file.size, &key, &context)?;
    Ok(Part {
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
                store::file_digest(&store::path(&self.dir, &hash)?)? == hash,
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
            .create("temporary test passphrase", Tier::Low)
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
        assert!(
            v3.restore(folder.path(), "temporary test passphrase")
                .is_err()
        );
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
        let doc = serde_json::json!({"version":"004","items":[{"uuid":id,"content_type":"Note","content":{"title":"新笔记","text":"first import"}}]});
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
