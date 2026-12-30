//! Only the folder's name, envelope and opaque package hashes remain in the
//! parent catalog. Opening a folder expands its authenticated subtree in memory.
use super::*;
use tags::Tag;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct FolderLock {
    pub(super) envelope: Envelope,
    pub(super) contents: Vec<u8>,
    pub objects: BTreeSet<String>,
    #[serde(skip)]
    pub(super) key: Option<Arc<LockedKey>>,
}

#[derive(Default, Serialize, Deserialize)]
struct Contents {
    folders: BTreeMap<String, Tag>,
    rows: BTreeMap<String, Row>,
    locks: BTreeMap<String, FolderLock>,
}

pub(super) fn context(id: &str) -> String {
    format!("shadow/2/folder/{id}")
}

impl Catalog {
    pub(super) fn ancestors<'a>(&'a self, mut folder: Option<&'a str>) -> Result<Vec<String>> {
        let mut chain = Vec::new();
        while let Some(id) = folder {
            ensure!(chain.len() < self.folders.len(), "invalid_data");
            chain.push(id.to_owned());
            folder = self.folders.get(id).context("not_found")?.parent.as_deref();
        }
        Ok(chain)
    }

    pub(super) fn parent_key<'a>(&'a self, root: &'a Key, folder: Option<&str>) -> Result<&'a Key> {
        for id in self.ancestors(folder)? {
            if let Some(lock) = self.locks.get(&id) {
                return lock.key.as_ref().map(|key| &***key).context("locked");
            }
        }
        Ok(root)
    }

    pub(super) fn outer_key<'a>(&'a self, root: &'a Key, id: &str) -> Result<&'a Key> {
        self.parent_key(
            root,
            self.folders.get(id).context("not_found")?.parent.as_deref(),
        )
    }

    // Reparent only the outer layer. Independent note and child-folder
    // passwords remain intact, including when the child has never been opened.
    pub(super) fn rebind(&mut self, previous: &Self, root: &Key) -> Result<Vec<String>> {
        self.rebind_roots(previous, root, root)
    }

    pub(super) fn rebind_roots(
        &mut self,
        previous: &Self,
        old_root: &Key,
        root: &Key,
    ) -> Result<Vec<String>> {
        let mut changed = Vec::new();
        for id in self.rows.keys().cloned().collect::<Vec<_>>() {
            let Some(old) = previous.rows.get(&id) else {
                continue;
            };
            let row = &self.rows[&id];
            let from = previous.parent_key(old_root, old.entry.folder_id.as_deref())?;
            let to = self.parent_key(root, row.entry.folder_id.as_deref())?;
            if from != to {
                let envelope = row.key.reparent(from, to, &note_context(&id))?;
                self.rows.get_mut(&id).context("invalid_data")?.key = envelope;
            }
        }
        for id in self.locks.keys().cloned().collect::<Vec<_>>() {
            if previous.locks.contains_key(&id) {
                let from = previous.outer_key(old_root, &id)?;
                let to = self.outer_key(root, &id)?;
                if from != to {
                    let envelope = self.locks[&id].envelope.reparent(from, to, &context(&id))?;
                    self.locks.get_mut(&id).context("invalid_data")?.envelope = envelope;
                    changed.push(id);
                }
            }
        }
        Ok(changed)
    }

    // Operate on a private snapshot. Expanding it reveals nested locks, so
    // their new parent keys are always available before the child is copied.
    pub(super) fn copy_folders(
        &mut self,
        old_root: &Key,
        new_root: &Key,
        mut password: impl FnMut(&str) -> Result<Zeroizing<String>>,
    ) -> Result<Self> {
        let mut renewed = BTreeMap::<String, FolderLock>::new();
        while let Some(id) = self
            .locks
            .iter()
            .find(|(_, lock)| lock.locked())
            .map(|(id, _)| id.clone())
        {
            let paths = Self::paths(&self.folders)?;
            let secret = password(paths.get(&id).context("invalid_data")?)?;
            let ctx = context(&id);
            let lock = &self.locks[&id];
            let key = lock
                .envelope
                .unlock(self.outer_key(old_root, &id)?, &ctx, Some(&secret))?;
            let parent = self
                .ancestors(Some(&id))?
                .into_iter()
                .skip(1)
                .find_map(|ancestor| renewed.get(&ancestor)?.key.as_ref().map(|key| &***key))
                .unwrap_or(new_root);
            let next = crypto::new_key();
            let envelope = lock.envelope.renew(parent, &ctx, Some(&secret), &next)?;
            self.expand(&id, key)?;
            renewed.insert(
                id,
                FolderLock {
                    envelope,
                    key: Some(Arc::new(next.into())),
                    contents: vec![],
                    objects: BTreeSet::new(),
                },
            );
        }
        ensure!(renewed.len() == self.locks.len(), "invalid_data");
        Ok(Self {
            locks: renewed,
            folders: self.folders.clone(),
            tags: self.tags.clone(),
            rows: BTreeMap::new(),
        })
    }

    fn seal_folder(&mut self, id: &str) -> Result<()> {
        let mut contents = Contents::default();
        let mut children = BTreeSet::from([id.to_owned()]);
        let mut by_parent = HashMap::<&str, Vec<&str>>::new();
        for (child, tag) in &self.folders {
            if let Some(parent) = &tag.parent {
                by_parent.entry(parent).or_default().push(child);
            }
        }
        let mut todo = vec![id];
        while let Some(parent) = todo.pop() {
            for child in by_parent.remove(parent).unwrap_or_default() {
                ensure!(children.insert(child.to_owned()), "invalid_data");
                todo.push(child);
            }
        }
        for child in children.iter().filter(|child| child.as_str() != id) {
            contents.folders.insert(
                child.clone(),
                self.folders.remove(child).context("invalid_data")?,
            );
            if let Some(lock) = self.locks.remove(child) {
                ensure!(lock.key.is_none(), "invalid_data");
                contents.locks.insert(child.clone(), lock);
            }
        }
        let mut objects = BTreeSet::new();
        for (key, row) in self.rows.extract_if(.., |_, row| {
            row.entry
                .folder_id
                .as_ref()
                .is_some_and(|folder| children.contains(folder))
        }) {
            objects.extend(row.files.iter().cloned());
            objects.insert(row.body.clone());
            contents.rows.insert(key, row);
        }
        for lock in contents.locks.values() {
            objects.extend(lock.objects.iter().cloned());
        }
        let lock = self.locks.get_mut(id).context("invalid_data")?;
        let key = lock.key.take().context("locked")?;
        lock.contents = store::encode(&key, &context(id), &contents)?;
        lock.objects = objects;
        Ok(())
    }

    pub(super) fn seal_except(&mut self, target: Option<&str>) -> Result<bool> {
        let retain = self.ancestors(target)?;
        let mut close = Vec::new();
        for (id, lock) in &self.locks {
            if lock.key.is_some() && !retain.contains(id) {
                close.push((self.ancestors(Some(id))?.len(), id.clone()));
            }
        }
        close.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
        for (_, id) in &close {
            self.seal_folder(id)?;
        }
        Ok(!close.is_empty())
    }

    pub(super) fn validate_locks(&self) -> Result<()> {
        for (id, lock) in &self.locks {
            ensure!(
                self.folders.contains_key(id) && lock.envelope.protected(),
                "invalid_data"
            );
            if lock.key.is_none() {
                ensure!(lock.contents.len() >= 28, "invalid_data");
                ensure!(
                    !self.folders.values().any(|f| f.parent.as_ref() == Some(id)),
                    "invalid_data"
                );
                ensure!(
                    !self
                        .rows
                        .values()
                        .any(|row| row.entry.folder_id.as_ref() == Some(id)),
                    "invalid_data"
                );
            }
        }
        Ok(())
    }

    pub(super) fn expand(&mut self, id: &str, key: Key) -> Result<()> {
        let lock = self.locks.get_mut(id).context("not_found")?;
        if lock.key.is_some() {
            return Ok(());
        }
        let contents: Contents = store::decode(&key, &context(id), &lock.contents)?;
        let expected = std::mem::take(&mut lock.objects);
        lock.contents.clear();
        lock.key = Some(Arc::new(key.into()));
        let mut objects = BTreeSet::new();
        for (child, tag) in contents.folders {
            ensure!(self.folders.insert(child, tag).is_none(), "invalid_data");
        }
        for (child, lock) in contents.locks {
            objects.extend(lock.objects.iter().cloned());
            ensure!(self.locks.insert(child, lock).is_none(), "invalid_data");
        }
        let tags = Self::paths(&self.tags)?;
        for (note, mut row) in contents.rows {
            ensure!(
                row.entry.id == note
                    && row.index.is_some()
                    && (row.opaque || row.files.is_empty())
                    && row.entry.protected == row.key.protected(),
                "invalid_data"
            );
            objects.extend(row.files.iter().cloned());
            objects.insert(row.body.clone());
            row.entry.tags = row
                .tag_ids
                .iter()
                .filter_map(|id| tags.get(id).cloned())
                .collect();
            ensure!(self.rows.insert(note, row).is_none(), "invalid_data");
        }
        ensure!(objects == expected, "invalid_data");
        self.validate_folders()?;
        self.validate_locks()?;
        self.index_tags()?;
        Ok(())
    }
}

impl Room {
    pub(super) fn note_parent(&self, row: &Row) -> Result<&Key> {
        self.catalog
            .parent_key(&self.root, row.entry.folder_id.as_deref())
    }

    pub(super) fn discard_closed(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.revoke_media(None, None);
        self.cancelled = Default::default();
        self.cache
            .retain(|id, _| self.catalog.rows.contains_key(id));
        self.sealed.retain(&self.catalog);
        self.recent.retain(|id| self.catalog.rows.contains_key(id));
    }
}

impl Vault {
    pub fn unlock_folder(&self, id: &str, password: &str) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let lock = room.catalog.locks.get(id).context("not_found")?;
        let key = lock.envelope.unlock(
            room.catalog.outer_key(&room.root, id)?,
            &context(id),
            Some(password),
        )?;
        Self::expand_folder(room, id, key)
    }

    pub(super) fn expand_folder(room: &mut Room, id: &str, key: Key) -> Result<()> {
        let mut catalog = room.catalog.clone();
        catalog.expand(id, key)?;
        let closed = catalog.seal_except(Some(id))?;
        room.catalog = catalog;
        if closed {
            room.discard_closed();
        }
        Ok(())
    }

    fn touch_record(&self, room: &Room, id: &str) -> Result<(PathBuf, String)> {
        self.touch_record_in(room, &room.catalog, id)
    }
    pub(super) fn touch_record_in(
        &self,
        room: &Room,
        catalog: &Catalog,
        id: &str,
    ) -> Result<(PathBuf, String)> {
        let lock = catalog.locks.get(id).context("not_found")?;
        let digest = store::digest(&serde_json::to_vec(&lock.envelope)?);
        let name = format!(
            "shadow/touch/1/{}/{id}/{digest}",
            room.header.authorization_scope()
        );
        Ok((self.dir.join(store::digest(name.as_bytes())), name))
    }

    pub fn folder_touch_enabled(&self, id: &str) -> bool {
        self.state()
            .and_then(|mut guard| self.touch_record(guard.room()?, id))
            .is_ok_and(|(p, _)| p.symlink_metadata().is_ok_and(|m| m.is_file()))
    }

    #[cfg(target_os = "macos")]
    pub fn set_folder_touch(&self, id: &str, password: &str, enabled: bool) -> Result<()> {
        self.configure_touch(id, password, enabled, device::protect_folder)
    }

    #[cfg(any(target_os = "macos", test))]
    fn configure_touch(
        &self,
        id: &str,
        password: &str,
        enabled: bool,
        protect: impl FnOnce(&Key) -> Result<Vec<u8>>,
    ) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        let (path, name) = self.touch_record(room, id)?;
        let outer = room.catalog.outer_key(&room.root, id)?;
        let key = room.catalog.locks[id]
            .envelope
            .unlock(outer, &context(id), Some(password))?;
        if enabled {
            store::atomic(&path, &crypto::seal(outer, &name, &protect(&key)?)?)?;
        } else {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub fn unlock_folder_touch(&self, id: &str) -> Result<()> {
        self.open_touch(id, device::release_folder)
    }

    #[cfg(any(target_os = "macos", test))]
    fn open_touch(&self, id: &str, release: impl FnOnce(&[u8]) -> Result<Key>) -> Result<()> {
        let (session, path, name, record, handle) = {
            let mut guard = self.state()?;
            let room = guard.room()?;
            let (path, name) = self.touch_record(room, id)?;
            let meta = path.symlink_metadata()?;
            ensure!(meta.is_file() && meta.len() <= 16384, "invalid_data");
            let record = fs::read(&path)?;
            let handle = crypto::open(room.catalog.outer_key(&room.root, id)?, &name, &record)?;
            (room.cancelled.clone(), path, name, record, handle)
        };
        // No vault lock held while macOS waits for the user's fingerprint.
        let key = release(&handle)?;
        let mut guard = self.state()?;
        let room = guard.room()?;
        ensure!(
            Arc::ptr_eq(&session, &room.cancelled)
                && self.touch_record(room, id)?.1 == name
                && fs::read(path)? == record,
            "conflict"
        );
        Self::expand_folder(room, id, key)
    }

    /// Keep only the passwords needed for the destination and its ancestors.
    pub fn leave_folders(&self, target: Option<&str>) -> Result<bool> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        if !room.catalog.locks.values().any(|lock| lock.key.is_some()) {
            return Ok(false);
        }
        let mut catalog = room.catalog.clone();
        if !catalog.seal_except(target)? {
            return Ok(false);
        }
        room.catalog = catalog;
        room.discard_closed();
        Ok(true)
    }

    pub fn protect_folder(
        &self,
        id: &str,
        old: Option<&str>,
        new: Option<&str>,
        tier: Tier,
    ) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        ensure!(room.v2(), "unsupported");
        if room.binding.is_some() {
            drop(guard);
            return self.rotate(
                &Rotation::new(Some(SystemItem::Folder(id.into())), old, new, tier),
                None,
                |_| anyhow::bail!("password_required"),
            );
        }
        let mut catalog = room.catalog.clone();
        let parent = catalog.outer_key(&room.root, id)?.clone();
        if let Some(lock) = catalog.locks.get(id) {
            let key = lock.envelope.unlock(&parent, &context(id), old)?;
            catalog.expand(id, key)?;
        } else {
            ensure!(old.is_none() && new.is_some(), "invalid_data");
        }
        // A previously closed branch must be opened before its parent key can
        // change. Stage the expanded catalog, then publish only the sealed copy.
        let previous = catalog.clone();
        if let Some(password) = new {
            let key = crypto::new_key();
            let envelope = Envelope::new(&parent, &context(id), Some(password), tier, &key)?;
            catalog.locks.insert(
                id.to_owned(),
                FolderLock {
                    envelope,
                    key: Some(Arc::new(key.into())),
                    contents: vec![],
                    objects: BTreeSet::new(),
                },
            );
        } else {
            catalog.locks.remove(id);
        }
        let mut changed = catalog.rebind(&previous, &room.root)?;
        if previous.locks.contains_key(id) {
            changed.push(id.to_owned());
        }
        let obsolete = changed
            .into_iter()
            .map(|id| self.touch_record_in(room, &previous, &id))
            .collect::<Result<Vec<_>>>()?;
        let parent_id = catalog.folders[id].parent.clone();
        catalog.seal_except(parent_id.as_deref())?;
        room.commit(self, catalog, None)?;
        for (path, _) in obsolete {
            let _ = fs::remove_file(path);
        }
        room.discard_closed();
        Ok(())
    }
}

impl FolderLock {
    pub(super) fn locked(&self) -> bool {
        self.key.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn folder(v: &Vault, name: &str, parent: Option<&str>) -> Result<String> {
        v.change_folder(TagChange::Create {
            name: name.into(),
            parent: parent.map(str::to_owned),
        })?;
        Ok(v.folders()?
            .into_iter()
            .find(|item| item.name == name)
            .unwrap()
            .id)
    }

    #[test]
    fn drag_folder_order_and_protection() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        v.create("master", Tier::Low)?;
        let a = folder(&v, "A", None)?;
        let b = folder(&v, "B", None)?;
        let c = folder(&v, "C", None)?;
        v.protect_folder(&b, None, Some("private"), Tier::Low)?;
        v.place_folder(&b, None, Some((&a, false)))?;
        assert!(v.place_folder(&a, Some(b.clone()), None).is_err());
        assert!(v.place_folder(&b, Some(c.clone()), None).is_err());
        v.unlock_folder(&b, "private")?;
        v.place_folder(&a, Some(b.clone()), None)?;
        assert!(v.place_folder(&b, Some(a.clone()), None).is_err());
        v.lock()?;
        v.unlock("master")?;
        v.unlock_folder(&b, "private")?;
        let nodes = v.folders()?;
        assert_eq!(nodes[0].id, b);
        assert_eq!(nodes[1].parent.as_ref(), Some(&b));
        v.place_folder(&a, None, Some((&c, true)))?;
        assert_eq!(v.folders()?[2].id, a);
        Ok(())
    }
    #[test]
    fn changing_app_password_revokes_nested_touch_record() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        v.create("master", Tier::Low)?;
        let outer = folder(&v, "private", None)?;
        let inner = folder(&v, "nested", Some(&outer))?;
        v.protect_folder(&inner, None, Some("inside"), Tier::Low)?;
        v.protect_folder(&outer, None, Some("outside"), Tier::Low)?;
        v.unlock_folder(&outer, "outside")?;
        let device = crypto::new_key();
        v.configure_touch(&inner, "inside", true, |key| {
            crypto::seal(&device, "fixture", key.as_slice())
        })?;
        assert!(v.folder_touch_enabled(&inner));
        v.leave_folders(None)?;
        v.change_password("master", "another", Tier::Low)?;
        v.lock()?;
        v.unlock("another")?;
        v.unlock_folder(&outer, "outside")?;
        assert!(!v.folder_touch_enabled(&inner));
        assert!(
            v.open_touch(&inner, |_| panic!("revoked authorization prompted"))
                .is_err()
        );
        v.unlock_folder(&inner, "inside")?;
        Ok(())
    }

    #[test]
    fn touch_requires_password_and_live_session() -> Result<()> {
        let local = tempfile::tempdir()?;
        let v = Vault::open(local.path())?;
        v.create("session", Tier::Low)?;
        let id = folder(&v, "protected", None)?;
        v.protect_folder(&id, None, Some("private"), Tier::Low)?;
        let hardware = crypto::new_key();
        let protect = |key: &Key| crypto::seal(&hardware, "fixture", key.as_slice());
        let release =
            |data: &[u8]| crypto::unkeyed_bytes(&crypto::open(&hardware, "fixture", data)?);
        assert!(v.configure_touch(&id, "wrong", true, protect).is_err());
        assert!(!v.folder_touch_enabled(&id));
        v.configure_touch(&id, "private", true, protect)?;
        assert!(v.folder_touch_enabled(&id));
        assert!(v.open_touch(&id, |_| Err(anyhow!("cancelled"))).is_err());
        assert!(v.state()?.room()?.catalog.locks[&id].locked());
        assert!(
            v.open_touch(&id, |data| {
                v.lock()?;
                v.unlock("session")?;
                release(data)
            })
            .is_err()
        );
        assert!(v.state()?.room()?.catalog.locks[&id].locked());
        v.open_touch(&id, release)?;
        assert!(v.leave_folders(None)?);
        v.configure_touch(&id, "private", false, protect)?;
        assert!(!v.folder_touch_enabled(&id));
        v.configure_touch(&id, "private", true, protect)?;
        v.protect_folder(&id, Some("private"), Some("another"), Tier::Low)?;
        assert!(!v.folder_touch_enabled(&id));
        assert!(v.open_touch(&id, release).is_err());
        v.unlock_folder(&id, "another")
    }

    #[test]
    fn folder_lock_hides_metadata_and_revokes_open_media() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        v.create("session", Tier::Low)?;
        let root = folder(&v, "private", None)?;
        let child = folder(&v, "hidden child", Some(&root))?;
        let mut note = Note::default();
        note.entry.title = "hidden title".into();
        note.entry.folder_id = Some(child.clone());
        note.entry.tags = vec!["shared".into()];
        note.body = "a private body".into();
        let id = v.save(&note)?.entry.id;
        let data = dir.path().join("file.bin");
        fs::write(&data, b"file")?;
        let file = v.add_attachment(&id, &data, Some("file password"), Tier::Low)?;
        let media = v.open_media(&id, &file.id, Some("file password"))?;
        v.protect_folder(&root, None, Some("folder password"), Tier::Low)?;
        assert!(media.read(0..1).is_err());
        assert!(v.list()?.is_empty() && v.search("hidden").is_ok_and(|items| items.is_empty()));
        assert!(v.read(&id, None).is_err() && !v.cached(&id));
        assert!(
            v.attachment_range(&id, &file.id, Some("file password"), 0..1)
                .is_err()
        );
        assert!(
            v.change_notes(&BTreeSet::from([id.clone()]), &NoteAction::Folder(None))
                .is_err()
        );
        assert!(v.change_folder(TagChange::Delete(root.clone())).is_err());
        assert!(
            v.change_folder(TagChange::Move {
                id: root.clone(),
                parent: None
            })
            .is_err()
        );
        assert!(
            v.export_note(&id, None, "copy", Tier::Low, &dir.path().join("copy"))
                .is_err()
        );
        assert!(v.duplicate_note(&id, "copy", Tier::Low).is_err());
        assert!(
            v.change_folder(TagChange::Create {
                name: "bypass".into(),
                parent: Some(root.clone())
            })
            .is_err()
        );
        let head = fs::read(dir.path().join("current"))?;
        let disk = Room::decrypt(&head, Unlock::Password("session"))?;
        assert!(disk.catalog.rows.is_empty() && disk.catalog.folders.len() == 1);
        assert!(disk.catalog.locks[&root].key.is_none());
        let plain = Zeroizing::new(serde_json::to_string(&disk.catalog)?);
        assert!(
            !plain.contains("hidden title")
                && !plain.contains("hidden child")
                && !plain.contains(&id)
        );
        assert!(v.unlock_folder(&root, "session").is_err());
        v.unlock_folder(&root, "folder password")?;
        assert_eq!(v.read(&id, None)?.body, note.body);
        assert!(v.attachment_range(&id, &file.id, None, 0..4).is_err());
        assert_eq!(
            &*v.attachment_range(&id, &file.id, Some("file password"), 0..4)?,
            b"file"
        );
        let opened = v.open_media(&id, &file.id, Some("file password"))?;
        assert!(!v.leave_folders(Some(&child))?);
        assert!(v.leave_folders(None)?);
        assert!(opened.read(0..1).is_err() && v.list()?.is_empty());
        v.lock()?;
        v.unlock("session")?;
        assert!(v.list()?.is_empty());
        v.unlock_folder(&root, "folder password")?;
        assert_eq!(v.search("private body")?.len(), 1);
        v.change_notes(&BTreeSet::from([id.clone()]), &NoteAction::Trash(true))?;
        let plan = v.prepare_empty_trash()?;
        assert_eq!(plan.count(), 1);
        v.leave_folders(None)?;
        assert!(v.empty_trash(plan).is_err());
        assert_eq!(v.prepare_empty_trash()?.count(), 0);
        v.unlock_folder(&root, "folder password")?;
        assert!(v.read(&id, None)?.entry.trashed);
        Ok(())
    }

    #[test]
    fn nested_folder_passwords_and_moves_preserve_note_factors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        v.create("session", Tier::Low)?;
        let root = folder(&v, "parent", None)?;
        let child = folder(&v, "nested", Some(&root))?;
        let mut n = Note::default();
        n.entry.folder_id = Some(child.clone());
        n.body = "nested body".into();
        let id = v.save(&n)?.entry.id;
        v.protect(&id, None, None, Some("note"), Tier::Low)?;
        v.protect_folder(&child, None, Some("child"), Tier::Low)?;
        v.protect_folder(&root, None, Some("root"), Tier::Low)?;
        assert!(v.unlock_folder(&child, "child").is_err());
        v.unlock_folder(&root, "root")?;
        assert_eq!(v.folders()?.len(), 2);
        assert!(v.read(&id, Some("note")).is_err());
        v.unlock_folder(&child, "child")?;
        assert!(v.read(&id, Some("child")).is_err());
        assert_eq!(v.read(&id, Some("note"))?.body, n.body);
        let ids = BTreeSet::from([id.clone()]);
        v.change_notes(&ids, &NoteAction::Folder(None))?;
        v.leave_folders(None)?;
        v.lock()?;
        v.unlock("session")?;
        assert!(v.read(&id, None).is_err());
        assert_eq!(v.read(&id, Some("note"))?.body, n.body);
        assert!(
            v.change_notes(&ids, &NoteAction::Folder(Some(root.clone())))
                .is_err()
        );
        v.unlock_folder(&root, "root")?;
        v.change_notes(&ids, &NoteAction::Folder(Some(root.clone())))?;
        v.leave_folders(None)?;
        assert!(v.read(&id, Some("note")).is_err());
        assert!(
            v.protect_folder(&root, Some("wrong"), None, Tier::Low)
                .is_err()
        );
        v.protect_folder(&root, Some("root"), Some("new"), Tier::Low)?;
        assert!(v.unlock_folder(&root, "root").is_err());
        v.unlock_folder(&root, "new")?;
        v.unlock_folder(&child, "child")?;
        v.protect_folder(&root, Some("new"), None, Tier::Low)?;
        v.lock()?;
        v.unlock("session")?;
        assert_eq!(v.read(&id, Some("note"))?.body, n.body);
        v.unlock_folder(&child, "child")?;
        Ok(())
    }

    #[test]
    fn parent_rekey_invalidates_child_shortcut_and_allows_reenrollment() -> Result<()> {
        let local = tempfile::tempdir()?;
        let v = Vault::open(local.path())?;
        v.create("fixture", Tier::Low)?;
        let a = folder(&v, "parent", None)?;
        v.protect_folder(&a, None, Some("old"), Tier::Low)?;
        v.unlock_folder(&a, "old")?;
        let b = folder(&v, "child", Some(&a))?;
        v.protect_folder(&b, None, Some("child"), Tier::Low)?;
        let device = crypto::new_key();
        let protect = |k: &Key| crypto::seal(&device, "test", k.as_slice());
        v.configure_touch(&b, "child", true, protect)?;
        let path = v.touch_record(v.state()?.room()?, &b)?.0;
        assert!(path.is_file());
        v.leave_folders(None)?;
        v.protect_folder(&a, Some("old"), Some("new"), Tier::Low)?;
        assert!(!path.exists());
        v.unlock_folder(&a, "new")?;
        assert!(!v.folder_touch_enabled(&b));
        v.configure_touch(&b, "child", true, protect)?;
        v.open_touch(&b, |data| {
            crypto::unkeyed_bytes(&crypto::open(&device, "test", data)?)
        })
    }

    #[test]
    fn protected_parent_and_confirmed_trash_scope_survive_changes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        v.create("fixture", Tier::Low)?;
        let mut n = Note::default();
        n.entry.trashed = true;
        v.save(&n)?;
        let root = folder(&v, "A", None)?;
        v.protect_folder(&root, None, Some("secret"), Tier::Low)?;
        v.unlock_folder(&root, "secret")?;
        let child = folder(&v, "B", Some(&root))?;
        n.entry.folder_id = Some(child.clone());
        n.remarks = "Remark_Fixture".into();
        let id = v.save(&n)?.entry.id.clone();
        v.change_folder(TagChange::Delete(child))?;
        assert_eq!(v.read(&id, None)?.entry.folder_id.as_ref(), Some(&root));
        assert_eq!(v.search("remark_fixture")?.len(), 1);
        v.lock()?;
        v.unlock("fixture")?;
        assert!(v.read(&id, None).is_err());
        assert!(v.search("remark_fixture")?.is_empty());
        let plan = v.prepare_empty_trash()?;
        assert_eq!(plan.count(), 1);
        v.unlock_folder(&root, "secret")?;
        assert!(v.empty_trash(plan).is_err());
        assert_eq!(v.list()?.len(), 2);
        assert_eq!(v.search("remark_fixture")?.len(), 1);
        Ok(())
    }

    #[test]
    fn folder_backup_restores_opaque_packages_after_edit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let backup = tempfile::tempdir()?;
        let v = Vault::open(dir.path().join("source"))?;
        v.create("session", Tier::Low)?;
        let root = folder(&v, "archive", None)?;
        v.protect_folder(&root, None, Some("folder"), Tier::Low)?;
        v.unlock_folder(&root, "folder")?;
        let mut n = Note::default();
        n.entry.folder_id = Some(root.clone());
        n.body = "saved after unlocking".into();
        let id = v.save(&n)?.entry.id;
        v.set_targets(Targets {
            folders: vec![backup.path().into()],
            webdav: None,
        })?;
        let start = std::time::Instant::now();
        while !v
            .backup_status()
            .iter()
            .any(|s| s.state == crate::BackupState::Saved)
        {
            assert!(start.elapsed() < std::time::Duration::from_secs(8));
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let restored = Vault::open(dir.path().join("restored"))?;
        restored.restore(backup.path(), "session")?;
        assert!(restored.list()?.is_empty());
        restored.verify()?;
        restored.unlock_folder(&root, "folder")?;
        assert_eq!(restored.read(&id, None)?.body, n.body);
        Ok(())
    }
}
