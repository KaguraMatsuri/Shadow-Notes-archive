//! Per-item device authorizations stay in the local directory. Both the
//! live parent and the hardware-protected key are required.
use super::*;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub enum SystemItem {
    Folder(String),
    Note(String),
    Attachment(String, String),
}

struct Access<'a> {
    parent: &'a Key,
    envelope: &'a Envelope,
    context: String,
    name: String,
}

impl SystemItem {
    fn access<'a>(&self, room: &'a Room) -> Result<Access<'a>> {
        ensure!(room.v2(), "unsupported");
        let catalog = &room.catalog;
        let (parent, envelope, context, scope) = match self {
            Self::Folder(id) => {
                let lock = catalog.locks.get(id).context("not_found")?;
                (
                    catalog.outer_key(&room.root, id)?,
                    &lock.envelope,
                    folders::context(id),
                    format!("folder/{id}"),
                )
            }
            Self::Note(id) => {
                let row = catalog.rows.get(id).context("not_found")?;
                (
                    room.note_parent(row)?,
                    &row.key,
                    note_context(id),
                    format!("note/{id}"),
                )
            }
            Self::Attachment(id, file) => {
                let loaded = room.cache.get(id).context("locked")?;
                let part = loaded
                    .text
                    .files
                    .iter()
                    .find(|p| p.info.id == *file)
                    .context("not_found")?;
                (
                    &**loaded.key,
                    &part.key,
                    file_context(part.owner(id), file),
                    format!("file/{id}/{file}"),
                )
            }
        };
        ensure!(envelope.protected(), "invalid_target");
        let digest = store::digest(&serde_json::to_vec(envelope)?);
        let name = store::digest(
            format!(
                "shadow/system/1/{}/{scope}/{digest}",
                room.header.authorization_scope()
            )
            .as_bytes(),
        );
        Ok(Access {
            parent,
            envelope,
            context,
            name,
        })
    }
}

impl Vault {
    pub fn system_enabled(&self, item: &SystemItem) -> bool {
        self.state()
            .and_then(|mut state| Ok(item.access(state.room()?)?.name))
            .is_ok_and(|name| {
                self.dir
                    .join(name)
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_file())
            })
    }

    pub fn set_system_unlock(
        &self,
        item: &SystemItem,
        password: &str,
        enabled: bool,
    ) -> Result<()> {
        self.configure_system(item, password, enabled, &device::System)
    }

    fn configure_system(
        &self,
        item: &SystemItem,
        password: &str,
        enabled: bool,
        device: &dyn device::Device,
    ) -> Result<()> {
        let mut guard = self.state()?;
        let access = item.access(guard.room()?)?;
        let key = access
            .envelope
            .unlock(access.parent, &access.context, Some(password))?;
        let path = self.dir.join(&access.name);
        if !enabled {
            fs::remove_file(path)?;
            return Ok(());
        }
        let name = access.name;
        let session = guard.room()?.cancelled.clone();
        drop(guard);
        // Enrollment can use only the public key. Require a successful private
        // operation before publishing a grant, without holding the vault lock.
        let wrapped = device::wrap(device, &name, &key)?;
        drop(key);
        drop(device::unwrap_key(device, &name, &wrapped)?);
        let mut guard = self.state()?;
        let room = guard.room()?;
        ensure!(
            Arc::ptr_eq(&session, &room.cancelled) && !session.load(Ordering::Acquire),
            "conflict"
        );
        let access = item.access(room)?;
        ensure!(access.name == name, "conflict");
        store::atomic(&path, &crypto::seal(access.parent, &name, &wrapped)?)
    }

    // Authentication may outlive the window, the session or the original item.
    pub(super) fn with_system<T>(
        &self,
        item: &SystemItem,
        device: &dyn device::Device,
        use_key: impl FnOnce(&mut Room, Key) -> Result<T>,
    ) -> Result<T> {
        let (session, name, path, record, wrapped) = {
            let mut guard = self.state()?;
            let room = guard.room()?;
            let access = item.access(room)?;
            let path = self.dir.join(&access.name);
            let meta = path.symlink_metadata()?;
            ensure!(meta.is_file() && meta.len() <= 16384, "invalid_data");
            let record = store::read_bounded(&path, 16384)?;
            let wrapped = crypto::open(access.parent, &access.name, &record)?;
            (room.cancelled.clone(), access.name, path, record, wrapped)
        };
        let key = device::unwrap_key(device, &name, &wrapped).map_err(|e| {
            if e.to_string() == "system_cancelled" {
                e
            } else {
                anyhow!("system_failed")
            }
        })?;
        let mut guard = self.state()?;
        let room = guard.room()?;
        ensure!(
            Arc::ptr_eq(&session, &room.cancelled)
                && !session.load(Ordering::Acquire)
                && item.access(room)?.name == name
                && store::read_bounded(path, 16384)? == record,
            "conflict"
        );
        use_key(room, key)
    }

    pub fn unlock_folder_system(&self, id: &str) -> Result<()> {
        self.with_system(
            &SystemItem::Folder(id.into()),
            &device::System,
            |room, key| Self::expand_folder(room, id, key),
        )
    }

    pub fn read_system(&self, id: &str) -> Result<Note> {
        self.read_system_on(id, &device::System)
    }
    fn read_system_on(&self, id: &str, device: &dyn device::Device) -> Result<Note> {
        let (row, session, key) =
            self.with_system(&SystemItem::Note(id.into()), device, |room, key| {
                Ok((room.catalog.rows[id].clone(), room.cancelled.clone(), key))
            })?;
        self.finish_read(id, row, key, &|| session.load(Ordering::Acquire))
    }
}

#[cfg(test)]
mod tests {
    use super::super::bound::tests::Fixture;
    use super::*;
    struct Relock<'a>(&'a Vault, &'a Fixture);
    impl device::Device for Relock<'_> {
        fn security(&self) -> device::DeviceSecurity {
            self.1.security()
        }
        fn enroll(&self) -> Result<(Vec<u8>, Key)> {
            self.1.enroll()
        }
        fn open(&self, handle: &[u8]) -> Result<Key> {
            self.0.lock()?;
            self.0.unlock("master")?;
            self.1.open(handle)
        }
    }

    #[test]
    fn password_rotation_revokes_unopened_nested_items_and_permits_reenrollment() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let device = Fixture(crypto::new_key());
        let recovery = crypto::new_key();
        let v = Vault::open(tmp.path())?;
        v.initialize(
            "master",
            Tier::Low,
            3,
            None,
            Some((Binding::new(&recovery)?, &device)),
        )?;
        v.change_folder(TagChange::Create {
            name: "parent".into(),
            parent: None,
        })?;
        let parent = v.folders()?[0].id.clone();
        v.change_folder(TagChange::Create {
            name: "child".into(),
            parent: Some(parent.clone()),
        })?;
        let child = v
            .folders()?
            .into_iter()
            .find(|f| f.name == "child")
            .unwrap()
            .id;
        let mut n = Note::default();
        n.entry.folder_id = Some(child.clone());
        n.body = "sample".into();
        let id = v.save(&n)?.entry.id;
        let path = tmp.path().join("attachment");
        fs::write(&path, b"payload")?;
        let file = v.add_attachment(&id, &path, Some("secret"), Tier::Low)?;
        let ask = |request: UpgradePassword<'_>| {
            Ok(Zeroizing::new(
                match request {
                    UpgradePassword::Folder(name) if name.ends_with("child") => "inside",
                    UpgradePassword::Folder(_) => "outside",
                    UpgradePassword::Note(_) => "private",
                    UpgradePassword::Attachment { .. } => "secret",
                }
                .to_owned(),
            ))
        };
        for (item, password) in [
            (SystemItem::Note(id.clone()), "private"),
            (SystemItem::Folder(child.clone()), "inside"),
            (SystemItem::Folder(parent.clone()), "outside"),
        ] {
            v.rotate(
                &Rotation::new(Some(item), None, Some(password), Tier::Low),
                None,
                ask,
            )?;
        }
        let folder = SystemItem::Folder(child.clone());
        let note = SystemItem::Note(id.clone());
        let attachment = SystemItem::Attachment(id.clone(), file.id.clone());
        v.unlock_folder(&parent, "outside")?;
        v.configure_system(&folder, "inside", true, &device)?;
        v.unlock_folder(&child, "inside")?;
        v.configure_system(&note, "private", true, &device)?;
        v.read(&id, Some("private"))?;
        v.configure_system(&attachment, "secret", true, &device)?;
        assert!(
            [&folder, &note, &attachment]
                .into_iter()
                .all(|i| v.system_enabled(i))
        );
        v.leave_folders(None)?;
        assert!(v.change_password("wrong!", "changed", Tier::Low).is_err());
        v.unlock_folder(&parent, "outside")?;
        assert!(v.system_enabled(&folder));
        v.leave_folders(None)?;
        let edit = Rotation::new(None, Some("master"), Some("changed"), Tier::Low);
        let original = v.active_head()?;
        assert!(
            v.rotate(&edit, None, |_| anyhow::bail!("cancelled"))
                .is_err()
        );
        assert_eq!(v.active_head()?, original);
        v.rotate(&edit, None, ask)?;
        drop(v);
        let v = Vault::open(tmp.path())?;
        let head = fs::read(v.head_path()?)?;
        let room = v.password_room(&head, "changed", &device, &device)?;
        v.activate_room(&mut *v.state()?, room, head, true)?;
        v.unlock_folder(&parent, "outside")?;
        assert!(!v.system_enabled(&folder));
        assert!(v.with_system(&folder, &device, |_, _| Ok(())).is_err());
        v.unlock_folder(&child, "inside")?;
        assert!(!v.system_enabled(&note));
        assert!(v.read_system_on(&id, &device).is_err());
        v.configure_system(&note, "private", true, &device)?;
        assert_eq!(v.read_system_on(&id, &device)?.body, "sample");
        assert!(!v.system_enabled(&attachment));
        assert!(v.media_on(&id, &file.id, &device).is_err());
        v.configure_system(&attachment, "secret", true, &device)?;
        assert_eq!(
            v.media_on(&id, &file.id, &device)?.read(0..7)?.as_slice(),
            b"payload"
        );
        Ok(())
    }

    struct Cancel<'a>(&'a Fixture);
    impl device::Device for Cancel<'_> {
        fn security(&self) -> device::DeviceSecurity {
            self.0.security()
        }
        fn enroll(&self) -> Result<(Vec<u8>, Key)> {
            self.0.enroll()
        }
        fn open(&self, _: &[u8]) -> Result<Key> {
            anyhow::bail!("system_cancelled")
        }
    }

    #[test]
    fn enrollment_cannot_publish_after_relock() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        v.create("master", Tier::Low)?;
        let id = v.save(&Note::default())?.entry.id;
        v.protect(&id, None, None, Some("private"), Tier::Low)?;
        let note = SystemItem::Note(id);
        let device = Fixture(crypto::new_key());
        let cancelled = v.configure_system(&note, "private", true, &Cancel(&device));
        assert_eq!(cancelled.unwrap_err().to_string(), "system_cancelled");
        assert!(!v.system_enabled(&note));
        let result = v.configure_system(&note, "private", true, &Relock(&v, &device));
        assert_eq!(result.unwrap_err().to_string(), "conflict");
        assert!(!v.system_enabled(&note));
        Ok(())
    }

    #[test]
    fn system_items_require_live_session_and_parent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        v.create("master", Tier::Low)?;
        let device = Fixture(crypto::new_key());
        let id = v
            .save(&Note {
                body: "hello".into(),
                ..Default::default()
            })?
            .entry
            .id;
        let path = dir.path().join("fixture.txt");
        fs::write(&path, b"payload")?;
        let file = v.add_attachment(&id, &path, Some("secret"), Tier::Low)?;
        let attachment = SystemItem::Attachment(id.clone(), file.id.clone());
        v.protect(&id, None, None, Some("private"), Tier::Low)?;
        v.read(&id, Some("private"))?;
        let note = SystemItem::Note(id.clone());
        assert!(!v.system_enabled(&note));
        assert!(v.configure_system(&note, "wrong!", true, &device).is_err());
        v.configure_system(&note, "private", true, &device)?;
        v.configure_system(&attachment, "secret", true, &device)?;
        v.change_folder(TagChange::Create {
            name: "F".into(),
            parent: None,
        })?;
        let f = v.folders()?[0].id.clone();
        v.protect_folder(&f, None, Some("folder"), Tier::Low)?;
        let folder = SystemItem::Folder(f.clone());
        v.configure_system(&folder, "folder", true, &device)?;
        v.lock()?;
        assert!(v.read_system_on(&id, &device).is_err());
        v.unlock("master")?;
        assert!(v.read_system_on(&id, &Relock(&v, &device)).is_err());
        assert!(v.media_on(&id, &file.id, &device).is_err());
        v.with_system(&folder, &device, |room, key| {
            Vault::expand_folder(room, &f, key)
        })?;
        assert_eq!(v.read_system_on(&id, &device)?.body, "hello");
        let media = v.media_on(&id, &file.id, &device)?;
        assert_eq!(media.read(0..7)?.as_slice(), b"payload");
        let blocked = dir.path().join("export");
        assert!(
            v.export_open_media(media, &blocked, &Default::default())
                .is_err()
        );
        assert!(!blocked.exists());
        let outside = tempfile::tempdir()?;
        let dest = outside.path().join("export");
        v.export_open_media(
            v.media_on(&id, &file.id, &device)?,
            &dest,
            &Default::default(),
        )?;
        assert_eq!(fs::read(dest)?, b"payload");
        v.configure_system(&attachment, "secret", false, &device)?;
        assert!(!v.system_enabled(&attachment));
        v.protect(&id, None, Some("private"), Some("changed"), Tier::Low)?;
        assert!(!v.system_enabled(&note));
        Ok(())
    }
}
