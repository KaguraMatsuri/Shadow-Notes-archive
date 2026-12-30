//! Session-only material. These encodings never enter a vault or a backup.
use super::*;
use serde::de::DeserializeOwned;

pub(super) struct SealedCache {
    pub(super) password_login: bool,
    pub(super) app: Option<Arc<app_unlock::Session>>,
    key: Option<LockedKey>,
    // Already authenticated hardware handle, never an unwrapped key.
    pub(super) device: Option<Vec<u8>>,
    entries: HashMap<String, Vec<u8>>,
}

impl SealedCache {
    pub(super) fn new() -> Self {
        let key = LockedKey::from(crypto::new_key());
        Self {
            key: key.wired().then_some(key),
            password_login: false,
            app: None,
            entries: HashMap::new(),
            device: None,
        }
    }
    pub(super) fn remove(&mut self, id: &str) {
        self.entries.remove(id);
    }
    pub(super) fn bytes(&self) -> usize {
        self.entries.values().map(Vec::len).sum()
    }
    pub(super) fn retain(&mut self, catalog: &Catalog) {
        self.entries
            .retain(|id, _| catalog.rows.get(id).is_some_and(|r| !r.entry.protected));
    }
    fn context(row: &Row) -> String {
        format!("shadow/memory/cache/{}/{}", row.entry.id, row.body)
    }
    fn park(&mut self, row: &Row, text: &Text) {
        // Encryption is optional only in the sense that we can discard the
        // entry entirely. Never retain a password-protected editor or its key.
        let Some(key) = &self.key else { return };
        if !row.entry.protected
            && text.body.len() <= 8 * store::CHUNK
            && let Ok(bytes) = store::encode(key, &Self::context(row), text)
            && bytes.len() + self.bytes() <= 8 * store::CHUNK
        {
            self.entries.insert(row.entry.id.clone(), bytes);
        }
    }
}

impl Room {
    pub(super) fn restore_cached(&mut self, id: &str) -> Result<()> {
        let Some(bytes) = self.sealed.entries.remove(id) else {
            return Ok(());
        };
        let row = self.catalog.rows.get(id).context("not_found")?;
        // The catalog or the package may have changed since the last view.
        if !row.entry.protected
            && let Some(key) = &self.sealed.key
            && let Ok(text) = store::decode(key, &SealedCache::context(row), &bytes)
        {
            let key = row
                .key
                .unlock(self.note_parent(row)?, &note_context(id), None)?;
            self.remember(id.to_owned(), Loaded::new(key, text));
        }
        Ok(())
    }
}

impl Vault {
    /// Keep full plaintext only for the editor the desktop actually displayed.
    /// Batch operations and legacy catalogs have separate cache requirements.
    pub fn retain_editor(&self, id: &str) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        if room.v2() {
            room.cache.retain(|key, _| key == id);
            room.recent
                .retain(|key| key == id || room.sealed.entries.contains_key(key));
        }
        Ok(())
    }

    /// Desktop transition after a successful flush. A new session token
    /// prevents an old asynchronous read from repopulating the editor.
    pub fn leave_editor(&self) -> Result<bool> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let closed = if room.catalog.locks.values().any(|lock| !lock.locked()) {
            let mut catalog = room.catalog.clone();
            let closed = catalog.seal_except(None)?;
            room.catalog = catalog;
            closed
        } else {
            false
        };
        room.discard_closed();
        if room.v2() {
            for (id, loaded) in room.cache.drain() {
                let row = &room.catalog.rows[&id];
                if room.root.wired() {
                    room.sealed.park(row, &loaded.text);
                }
            }
            room.recent
                .retain(|id| room.sealed.entries.contains_key(id));
        } else {
            // Legacy catalogs require their unprotected bodies for listing.
            room.cache
                .retain(|id, _| !room.catalog.rows[id].entry.protected);
        }
        Ok(closed)
    }
}

// Pausing is used when a draft could not be flushed (including offline
// storage). The head is already encrypted. Store no root or live editor here.
pub(super) struct SealedPause {
    head: Vec<u8>,
    device: Option<Vec<u8>>,
    folders: Vec<(String, Vec<u8>)>,
    draft: Option<(String, Vec<u8>, Vec<u8>)>,
}

#[derive(Serialize, Deserialize)]
struct Editor<T> {
    entry: Entry,
    text: Text,
    view: T,
}

impl SealedPause {
    fn new<T: Serialize>(room: &Room, draft: Option<(&Note, T)>) -> Result<Self> {
        let head = room.bytes(&room.catalog, &room.header)?;
        let device = if let Some(record) = &room.sealed.device {
            // Screen lock may already prevent new Secure Enclave operations.
            Some(record.clone())
        } else if let Some(binding) = &room.binding {
            let context = app_unlock::outer_id(&binding.id());
            let wrapped = device::wrap(&device::Silent, &context, &binding.key)?;
            ensure!(
                device::unwrap_key(&device::Silent, &context, &wrapped)? == *binding.key,
                "authentication_failed"
            );
            Some(wrapped)
        } else {
            None
        };
        let mut folders = Vec::new();
        let draft = if let Some((note, view)) = draft {
            let id = &note.entry.id;
            let row = room.catalog.rows.get(id).context("not_found")?;
            let loaded = room.cache.get(id).context("locked")?;
            for folder in room
                .catalog
                .ancestors(row.entry.folder_id.as_deref())?
                .into_iter()
                .rev()
            {
                if let Some(lock) = room.catalog.locks.get(&folder) {
                    let key = lock.key.as_ref().context("locked")?;
                    let bytes = crypto::seal(
                        &room.root,
                        &format!("shadow/memory/folder/{folder}"),
                        key.as_slice(),
                    )?;
                    folders.push((folder, bytes));
                }
            }
            let text = Text {
                body: note.body.clone(),
                remarks: note.remarks.clone(),
                original: loaded.text.original.clone(),
                files: loaded.text.files.clone(),
            };
            let mut editor = Editor {
                entry: note.entry.clone(),
                text,
                view,
            };
            let bytes = store::encode(&loaded.key, &format!("shadow/memory/draft/{id}"), &editor);
            editor.entry.zeroize();
            let wrapped = crypto::seal(
                &room.root,
                &format!("shadow/memory/key/{id}"),
                loaded.key.as_slice(),
            )?;
            Some((id.clone(), wrapped, bytes?))
        } else {
            None
        };
        Ok(Self {
            head,
            device,
            folders,
            draft,
        })
    }

    fn open(&self, password: &str, silent: &dyn device::Device) -> Result<Room> {
        let mut room = if let Some(handle) = &self.device {
            let id = store::digest(self.head.get(..bound::PREFIX).context("invalid_data")?);
            let key = device::unwrap_key(silent, &app_unlock::outer_id(&id), handle)?;
            let (head, binding) = Binding::decode_head(&self.head, key)?;
            Room::from_head(head, Unlock::Password(password), Some(binding))?
        } else {
            Room::decrypt(&self.head, Unlock::Password(password))?
        };
        room.sealed.device.clone_from(&self.device);
        for (id, wrapped) in &self.folders {
            let key = crypto::open(&room.root, &format!("shadow/memory/folder/{id}"), wrapped)?;
            room.catalog.expand(id, crypto::unkeyed_bytes(&key)?)?;
        }
        Ok(room)
    }
}

impl Vault {
    pub fn pause(&self) -> Result<()> {
        self.suspend::<()>(None)
    }
    pub fn pause_editor(&self, note: &Note, view: &impl Serialize) -> Result<()> {
        self.suspend(Some((note, view)))
    }
    fn suspend<T: Serialize>(&self, draft: Option<(&Note, T)>) -> Result<()> {
        let mut guard = self.state()?;
        let paused = SealedPause::new(guard.room()?, draft)?;
        *guard = State::Paused(Box::new(paused));
        self.replicas.disconnect();
        Ok(())
    }
    pub fn resume(&self, password: &str) -> Result<()> {
        self.unpause::<()>(password, false).map(|_| ())
    }
    pub fn resume_editor<T: DeserializeOwned>(&self, password: &str) -> Result<(Note, T)> {
        self.unpause(password, true)?.context("invalid_data")
    }
    fn unpause<T: DeserializeOwned>(
        &self,
        password: &str,
        editing: bool,
    ) -> Result<Option<(Note, T)>> {
        let mut guard = self.state()?;
        let State::Paused(paused) = &*guard else {
            anyhow::bail!("locked")
        };
        ensure!(paused.draft.is_some() == editing, "conflict");
        let mut room = paused.open(password, &device::Silent)?;
        if !room.v2() {
            room.preload(&self.storage_path())?;
        }
        room.targets = self.load_targets(&room.root);
        let result = if let Some((id, wrapped, bytes)) = &paused.draft {
            let key = crypto::unkeyed_bytes(&crypto::open(
                &room.root,
                &format!("shadow/memory/key/{id}"),
                wrapped,
            )?)?;
            let Editor {
                mut entry,
                text,
                view,
            }: Editor<T> = store::decode(&key, &format!("shadow/memory/draft/{id}"), bytes)?;
            let row = room.catalog.rows.get(id).context("invalid_data")?;
            ensure!(&entry.id == id, "invalid_data");
            entry.created = row.created;
            let loaded = Loaded::new(key, text);
            let mut note = loaded.note(row);
            note.entry.zeroize();
            note.entry = entry;
            room.remember(id.clone(), loaded);
            Some((note, view))
        } else {
            None
        };
        // Authentication, decoding and restoration must all succeed before
        // consuming the only copy of an unsaved draft.
        *guard = State::Active(Box::new(room));
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_keeps_only_the_selected_plaintext() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let vault = Vault::open(temp.path())?;
        vault.create("fixture", Tier::Low)?;
        let a = vault.save(&Note {
            body: "a".into(),
            ..Default::default()
        })?;
        let b = vault.save(&Note {
            body: "b".into(),
            ..Default::default()
        })?;
        vault.retain_editor(&b.entry.id)?;
        assert!(!vault.cached(&a.entry.id) && vault.cached(&b.entry.id));
        assert_eq!(vault.read(&a.entry.id, None)?.body, "a");
        vault.cold_lock()?;
        assert!(vault.retain_editor(&b.entry.id).is_err());
        Ok(())
    }

    #[test]
    fn only_unprotected_text_is_parked_and_a_bad_cache_is_disposable() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let vault = Vault::open(temp.path())?;
        vault.create("app password", Tier::Low)?;
        let note = vault.save(&Note {
            body: "distinct editor text".into(),
            ..Default::default()
        })?;
        let id = &note.entry.id;
        vault.leave_editor()?;
        {
            let mut guard = vault.state()?;
            let room = guard.room()?;
            assert!(room.cache.is_empty());
            if room.sealed.key.is_some() && room.root.wired() {
                let bytes = room.sealed.entries.get_mut(id).unwrap();
                assert!(
                    !bytes
                        .windows(note.body.len())
                        .any(|v| v == note.body.as_bytes())
                );
                bytes[0] ^= 1;
            }
        }
        assert_eq!(vault.read(id, None)?.body, note.body);
        vault.protect(id, None, None, Some("separate"), Tier::Low)?;
        vault.leave_editor()?;
        assert!(vault.state()?.room()?.sealed.entries.is_empty());
        assert!(!vault.cached(id));
        assert!(vault.read(id, None).is_err());
        assert!(vault.list()?[0].preview.is_empty());
        assert!(vault.search(&note.body)?.is_empty());
        assert_eq!(vault.read(id, Some("separate"))?.body, note.body);
        vault.state()?.room()?.sealed.key = None;
        vault.save(&Note::default())?;
        vault.leave_editor()?;
        assert!(vault.state()?.room()?.sealed.entries.is_empty());
        Ok(())
    }

    #[test]
    fn bound_pause_uses_verified_device_record_and_requires_password() -> Result<()> {
        use crate::vault::bound::tests::Fixture;
        let tmp = tempfile::tempdir()?;
        let v = Vault::open(tmp.path())?;
        let silent = Fixture(crypto::new_key());
        let presence = Fixture(crypto::new_key());
        let binding = Binding::new(&crypto::new_key())?;
        v.initialize("fixture", Tier::Low, 3, None, Some((binding, &presence)))?;
        let mut guard = v.state()?;
        let room = guard.room()?;
        let binding = room.binding.as_ref().unwrap();
        room.sealed.device = Some(device::wrap(
            &silent,
            &app_unlock::outer_id(&binding.id()),
            &binding.key,
        )?);
        let paused = SealedPause::new::<()>(room, None)?;
        assert!(paused.open("fixture", &presence).is_err());
        assert!(paused.open("wrong", &silent).is_err());
        let opened = paused.open("fixture", &silent)?;
        assert_eq!(room.header.id, opened.header.id);
        Ok(())
    }

    #[test]
    fn encrypted_pause_preserves_draft_across_failed_retries() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let v = Vault::open(temp.path())?;
        v.create("fixture", Tier::Low)?;
        v.change_folder(TagChange::Create {
            parent: None,
            name: "private".into(),
        })?;
        let folder = v.folders()?[0].id.clone();
        let mut note = Note::default();
        note.entry.folder_id = Some(folder.clone());
        note = v.save(&note)?;
        let id = note.entry.id.clone();
        v.protect(&id, None, None, Some("independent"), Tier::Low)?;
        v.protect_folder(&folder, None, Some("folder"), Tier::Low)?;
        v.unlock_folder(&folder, "folder")?;
        note = v.read(&id, Some("independent"))?;
        note.body = "unsaved confidential text".into();
        note.remarks = "changed".into();
        let session = v.state()?.room()?.cancelled.clone();
        v.pause_editor(&note, &true)?;
        assert!(session.load(Ordering::Acquire));
        assert!(v.list().is_err());
        assert!(v.resume_editor::<bool>("wrong").is_err());
        assert!(v.resume_editor::<usize>("fixture").is_err());
        assert!(v.resume("fixture").is_err());
        {
            let guard = v.state()?;
            let State::Paused(paused) = &*guard else {
                panic!()
            };
            let record = &paused.draft.as_ref().unwrap().2;
            assert!(
                !record
                    .windows(note.body.len())
                    .any(|w| w == note.body.as_bytes())
            );
        }
        let (draft, view) = v.resume_editor::<bool>("fixture")?;
        assert!(view);
        assert_eq!(draft.body, note.body);
        assert_eq!(draft.remarks, note.remarks);
        v.save(&draft)?;
        assert!(v.leave_editor()?);
        v.unlock_folder(&folder, "folder")?;
        assert!(v.read(&id, None).is_err());
        assert_eq!(v.read(&id, Some("independent"))?.body, note.body);
        Ok(())
    }

    #[test]
    fn scoped_search_skips_unavailable_rows_and_does_not_fill_editor_cache() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let v = Vault::open(temp.path())?;
        v.create("fixture", Tier::Low)?;
        let a = v.save(&Note {
            body: "scoped text".into(),
            ..Default::default()
        })?;
        let b = v.save(&Note::default())?;
        let hash = v.state()?.room()?.catalog.rows[&b.entry.id].body.clone();
        v.lock()?;
        v.unlock("fixture")?;
        fs::rename(temp.path().join(hash), temp.path().join("unavailable"))?;
        let scope = HashSet::from([a.entry.id.clone()]);
        assert_eq!(v.search_ids_while("SCOPED", &scope, &|| false)?, scope);
        assert!(v.search("scoped").is_err());
        assert!(!v.cached(&a.entry.id));
        Ok(())
    }
}
