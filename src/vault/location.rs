use super::*;

#[derive(Default)]
pub(super) struct Location {
    pub(super) path: Option<PathBuf>,
    lease: Option<File>,
    expected: Option<String>,
    pub(super) checkpoint: checkpoint::Checkpoint,
}

impl Location {
    pub(super) fn load(local: &Path) -> Result<Self> {
        let path = match fs::read(local.join("location")) {
            Ok(bytes) => {
                let path: PathBuf = serde_json::from_slice(&bytes)?;
                ensure!(
                    path.is_absolute() && !path.starts_with(local),
                    "invalid_target"
                );
                Some(path)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path,
            checkpoint: checkpoint::Checkpoint::new(local)?,
            ..Default::default()
        })
    }

    pub(super) fn check_known_head(&mut self, head: &[u8]) -> Result<()> {
        self.checkpoint.check(head)?;
        ensure!(
            self.expected
                .as_ref()
                .is_none_or(|last| *last == store::digest(head)),
            "conflict"
        );
        Ok(())
    }

    pub(super) fn remember(&mut self, head: &[u8]) {
        self.expected = Some(store::digest(head));
    }

    pub(super) fn publish(
        &mut self,
        path: &Path,
        bytes: &[u8],
        revision: Option<u64>,
    ) -> Result<()> {
        self.publish_staged(path, bytes, revision, &mut codec::Unpublished::default())
    }

    pub(super) fn publish_staged(
        &mut self,
        path: &Path,
        bytes: &[u8],
        revision: Option<u64>,
        staged: &mut codec::Unpublished,
    ) -> Result<()> {
        ensure!(bytes.len() as u64 <= store::MAX_HEAD, "too_large");
        let mark = revision.map(|r| checkpoint::Mark::new(bytes, r));
        store::atomic_checked(path, bytes, || {
            self.check().context("storage_offline")?;
            if let Some(expected) = &self.expected {
                ensure!(&store::file_digest(path)? == expected, "conflict");
            } else {
                ensure!(!path.try_exists()?, "conflict");
            }
            // From here on, a commit error may have happened after rename.
            // Retain the objects if the publication outcome is uncertain.
            if let Some(m) = &mark {
                self.checkpoint.prepare(m)?;
            }
            staged.keep();
            Ok(())
        })?;
        if let Some(m) = mark {
            self.checkpoint.finish(m);
        }
        self.remember(bytes);
        Ok(())
    }

    // Lock the directory itself so the lock survives atomic head replacement.
    pub(super) fn check(&mut self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        ensure!(
            path.canonicalize()? == *path && path.join("current").symlink_metadata()?.is_file(),
            "storage_offline"
        );
        let dir = File::open(path)?;
        #[cfg(unix)]
        if let Some(old) = &self.lease {
            use std::os::unix::fs::MetadataExt;
            if let Ok(a) = old.metadata() {
                let b = dir.metadata()?;
                if (a.dev(), a.ino()) == (b.dev(), b.ino()) {
                    return Ok(());
                }
            }
        }
        dir.try_lock().context("busy")?;
        // A different volume may now occupy the same mount point.
        if let Some(expected) = &self.expected {
            ensure!(
                &store::file_digest(&path.join("current"))? == expected,
                "storage_offline"
            );
        }
        self.lease = Some(dir);
        Ok(())
    }
}

impl Vault {
    // Only back up the exact head whose object set we have in memory.
    pub(super) fn active_head(&self) -> Result<Vec<u8>> {
        let path = self.head_path()?;
        let head = store::read_head(path)?;
        ensure!(
            self.location().expected.as_ref() == Some(&store::digest(&head)),
            "conflict"
        );
        Ok(head)
    }
    pub(super) fn location(&self) -> MutexGuard<'_, Location> {
        self.location.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn storage_path(&self) -> PathBuf {
        self.location()
            .path
            .clone()
            .unwrap_or_else(|| self.dir.clone())
    }

    pub fn relocate(&self, folder: &Path) -> Result<()> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        ensure!(room.v2(), "unsupported");
        let source = self.storage_path();
        let parent = folder.canonicalize()?;
        ensure!(
            parent.is_dir() && !parent.starts_with(&source) && !parent.starts_with(&self.dir),
            "invalid_target"
        );
        let head = self.active_head()?;
        if source != self.dir && source.parent() == Some(&parent) {
            return Ok(());
        }
        let objects = room.catalog.objects();
        let temp = tempfile::Builder::new()
            .prefix("")
            .rand_bytes(32)
            .tempdir_in(&parent)?;
        let path = temp.path().to_owned();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        }
        let mut targets = room.targets.clone().context("backup_failed")?;
        let count = targets.folders.len();
        targets.folders.retain(|p| p != &parent);
        targets.validate_layout(&path)?;
        if let Some(privacy) = room.binding.as_ref().and_then(|b| b.privacy.as_ref()) {
            privacy.validate_targets(&targets, &path)?;
        }
        for hash in &objects {
            let from = store::object_path(&source, hash, true)?;
            ensure!(from.symlink_metadata()?.is_file(), "invalid_data");
            let to = store::object_path(&path, hash, true)?;
            let mut file = File::create_new(&to)?;
            std::io::copy(&mut File::open(from)?, &mut file)?;
            file.sync_all()?;
            ensure!(store::file_digest(&to)? == *hash, "invalid_data");
        }
        let dest = path.join("current");
        store::atomic(&dest, &head)?;
        let copied = store::read_head(&dest)?;
        ensure!(
            copied == head && store::read_head(self.head_path()?)? == head,
            "conflict"
        );
        let verified = match &room.binding {
            Some(binding) => binding.verify_copy(&copied, &room.root)?,
            None => Room::decrypt(&copied, Unlock::Session(room.root.clone()))?,
        };
        ensure!(
            verified.header.id == room.header.id
                && verified.header.revision == room.header.revision
                && verified.catalog.objects() == objects,
            "conflict"
        );
        let mut next = Location {
            path: Some(path.clone()),
            checkpoint: checkpoint::Checkpoint::new(&self.dir)?,
            expected: Some(store::digest(&head)),
            lease: None,
        };
        if room.binding.is_some() {
            next.checkpoint
                .accept(checkpoint::Mark::new(&head, room.header.revision))?;
        }
        next.check()?;
        File::open(&path)?.sync_all()?;
        File::open(&parent)?.sync_all()?;
        let pointer = serde_json::to_vec(&path)?;
        let config = self.dir.join("destinations.snc");
        let previous = if count != targets.folders.len() {
            let previous = fs::read(&config)?;
            store::atomic(
                &config,
                &store::encode(&room.root, "shadow/1/destinations", &targets)?,
            )?;
            Some(previous)
        } else {
            None
        };
        if let Err(e) = store::atomic(&self.dir.join("location"), &pointer) {
            if let Some(bytes) = previous {
                store::atomic(&config, &bytes)?;
            }
            return Err(e);
        }
        let _ = temp.keep();
        let _old = std::mem::replace(&mut *self.location(), next);
        room.targets = Some(targets);
        room.discard_closed();
        self.replicas.disconnect();
        // Keep both copies if durability or either location is uncertain.
        let durable = File::open(&self.dir).and_then(|f| f.sync_all()).is_ok()
            && store::read_head(&dest).is_ok_and(|bytes| bytes == head)
            && store::read_head(source.join("current")).is_ok_and(|bytes| bytes == head);
        self.schedule(room, head, false);
        // After publication never roll back or recursively delete a user directory.
        ensure!(durable, "storage_error");
        fs::remove_file(source.join("current")).context("storage_error")?;
        let mut clean = true;
        for hash in objects {
            clean &= fs::remove_file(source.join(hash)).is_ok();
        }
        if source != self.dir {
            let _ = fs::remove_dir(source);
        }
        ensure!(clean, "storage_error");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relocate_locked_folder_and_reconnect() -> Result<()> {
        let base = tempfile::tempdir()?;
        let local = base.path().join("local");
        let cloud = tempfile::tempdir()?;
        let v = Vault::open(&local)?;
        v.create("session", Tier::Low)?;
        v.change_folder(TagChange::Create {
            name: "private".into(),
            parent: None,
        })?;
        let folder = v.folders()?[0].id.clone();
        let mut note = Note::default();
        note.entry.folder_id = Some(folder.clone());
        note.body = "test".into();
        let id = v.save(&note)?.entry.id;
        let file = base.path().join("file");
        fs::write(&file, b"content")?;
        let part = v.add_attachment(&id, &file, None, Tier::Low)?;
        v.protect_folder(&folder, None, Some("folder"), Tier::Low)?;
        v.relocate(cloud.path())?;
        let dir = v.storage_path();
        assert!(!local.join("current").exists() && dir.join("current").exists());
        assert!(fs::read_dir(&local)?.count() == 2);
        v.verify()?;
        drop(v);
        let away = cloud.path().join("away");
        fs::rename(&dir, &away)?;
        let v = Vault::open(&local)?;
        assert!(v.exists() && v.unlock("session").is_err() && !dir.exists());
        fs::rename(&away, &dir)?;
        v.unlock_desktop("session")?;
        fs::rename(&dir, &away)?;
        fs::create_dir(&dir)?;
        fs::write(dir.join("current"), b"unrelated")?;
        assert!(v.save(&Note::default()).is_err());
        assert_eq!(fs::read(dir.join("current"))?, b"unrelated");
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
        fs::remove_file(dir.join("current"))?;
        fs::remove_dir(&dir)?;
        fs::rename(&away, &dir)?;
        assert!(v.list()?.is_empty());
        v.unlock_folder(&folder, "folder")?;
        assert_eq!(v.read(&id, None)?.body, "test");
        assert_eq!(&*v.attachment_range(&id, &part.id, None, 0..7)?, b"content");
        v.save(&Note::default())?;
        v.verify()?;
        let other = tempfile::tempdir()?;
        v.relocate(other.path())?;
        assert!(!dir.exists());
        v.verify()
    }
    #[test]
    fn physical_directory_and_external_head_are_guarded() -> Result<()> {
        let local = tempfile::tempdir()?;
        let cloud = tempfile::tempdir()?;
        let backup = tempfile::tempdir()?;
        let v = Vault::open(local.path())?;
        v.create("fixture", Tier::Low)?;
        let old = fs::read(v.storage_path().join("current"))?;
        let note = v.save(&Note::default())?;
        v.relocate(cloud.path())?;
        assert!(Vault::open(v.storage_path()).is_err());
        let current = v.storage_path().join("current");
        let head = fs::read(&current)?;
        let config = Targets {
            folders: vec![backup.path().canonicalize()?],
            webdav: None,
        };
        v.set_targets(config.clone())?;
        store::atomic(&current, &old)?;
        assert!(v.save(&note).is_err());
        assert!(v.retry_backup().is_err());
        assert!(v.set_targets(Targets::default()).is_err());
        assert_eq!(v.targets()?.folders, config.folders);
        assert_eq!(fs::read(&current)?, old);
        store::atomic(&current, &head)?;
        v.save(&note)?;
        let offline = cloud.path().join("offline");
        fs::rename(v.storage_path(), &offline)?;
        assert!(v.relocate(cloud.path()).is_err());
        assert!(v.set_targets(Targets::default()).is_err());
        fs::rename(&offline, v.storage_path())?;
        drop(v);
        let v = Vault::open(local.path())?;
        v.unlock("fixture")?;
        assert_eq!(v.targets()?.folders, config.folders);
        assert!(Vault::open(v.storage_path()).is_err());
        Ok(())
    }
    #[test]
    fn relocate_rejects_corruption() -> Result<()> {
        let local = tempfile::tempdir()?;
        let cloud = tempfile::tempdir()?;
        let v = Vault::open(local.path())?;
        v.create("session", Tier::Low)?;
        v.save(&Note::default())?;
        let hash = v.state()?.room()?.catalog.objects().pop_first().unwrap();
        fs::write(local.path().join(hash), b"bad")?;
        assert!(v.relocate(cloud.path()).is_err());
        assert!(!local.path().join("location").exists() && local.path().join("current").exists());
        assert_eq!(fs::read_dir(cloud.path())?.count(), 0);
        Ok(())
    }
}
