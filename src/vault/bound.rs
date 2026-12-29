//! V3 has two independent gates. A device or the offline recovery secret
//! authenticates the outer envelope. The password is still required to
//! unwrap the vault root inside. A local binding is never backed up.
use super::*;
use auth::device::{self, Device, DeviceSecurity};

const RECOVERY: &str = "shadow/3/recovery";
const PREFIX: usize = 60;

pub(super) struct Binding {
    pub(super) privacy: Option<backup::Privacy>,
    key: Key,
    recovery: [u8; PREFIX],
}

impl Binding {
    // V1 and V2 used JSON, including backups with different whitespace or
    // field ordering. A real V3 prefix may also happen to begin with '{'.
    pub(super) fn legacy(dir: &Path, bytes: &[u8]) -> Result<bool> {
        if !bytes.trim_ascii_start().starts_with(b"{") {
            return Ok(false);
        }
        let prefix = bytes.get(..PREFIX).context("invalid_data")?;
        Ok(!dir.join(store::digest(prefix)).try_exists()?)
    }
    pub(super) fn new(recovery: &Key) -> Result<Self> {
        let privacy = Some(backup::Privacy::new(recovery));
        let key = crypto::new_key();
        let recovery = crypto::seal(recovery, RECOVERY, key.as_slice())?;
        Ok(Self {
            privacy,
            key,
            recovery: recovery.as_slice().try_into()?,
        })
    }
    fn id(&self) -> String {
        store::digest(&self.recovery)
    }
    pub(super) fn bind(&self, dir: &Path, device: &dyn Device) -> Result<()> {
        device::bind(dir, device, &self.id(), &self.key)
    }
    pub(super) fn encode(&self, head: &Head) -> Result<Vec<u8>> {
        let mut buf = self.recovery.to_vec();
        buf.extend(codec::padding::seal(
            &self.key,
            &format!("shadow/3/head/{}", self.id()),
            head,
            PREFIX as u64,
        )?);
        ensure!(buf.len() <= 128 * 1024 * 1024, "too_large");
        Ok(buf)
    }
    pub(super) fn verify_copy(&self, bytes: &[u8], root: &Key) -> Result<Room> {
        ensure!(bytes.starts_with(&self.recovery), "invalid_data");
        let head: Head = codec::padding::open(
            &self.key,
            &format!("shadow/3/head/{}", self.id()),
            &bytes[PREFIX..],
            PREFIX as u64,
        )?;
        Room::from_head(
            head,
            Unlock::Session(root.clone()),
            Some(Self {
                recovery: self.recovery,
                key: self.key.clone(),
                privacy: self.privacy.clone(),
            }),
        )
    }
    fn decode(bytes: &[u8], password: &str, key: Key) -> Result<Room> {
        let mut binding = Self {
            privacy: None,
            key,
            recovery: bytes.get(..PREFIX).context("invalid_data")?.try_into()?,
        };
        let mut head: Head = codec::padding::open(
            &binding.key,
            &format!("shadow/3/head/{}", binding.id()),
            &bytes[PREFIX..],
            PREFIX as u64,
        )?;
        ensure!(
            head.header.version == 3 && head.header.recovery.is_none(),
            "invalid_data"
        );
        if let Some(privacy) = head.privacy.take() {
            privacy.folder()?;
            binding.privacy = Some(privacy);
        }
        Room::from_head(head, Unlock::Password(password), Some(binding))
    }
    pub(super) fn unlock(
        dir: &Path,
        device: &dyn Device,
        bytes: &[u8],
        password: &str,
    ) -> Result<Room> {
        let id = store::digest(bytes.get(..PREFIX).context("invalid_data")?);
        let key = device::release(dir, device, &id)?;
        Self::decode(bytes, password, key)
    }
    pub(super) fn recover(bytes: &[u8], password: &str, recovery: &Key) -> Result<Room> {
        let wrapped = bytes.get(..PREFIX).context("invalid_data")?;
        let key = crypto::unkeyed_bytes(&crypto::open(recovery, RECOVERY, wrapped)?)?;
        Self::decode(bytes, password, key)
    }
}

impl Vault {
    /// Returns the independent recovery secret once. It must be kept offline.
    pub fn create_bound(&self, password: &str, tier: Tier) -> Result<Key> {
        self.create_on(&device::System, password, tier)
    }
    fn create_on(&self, device: &dyn Device, password: &str, tier: Tier) -> Result<Key> {
        let recovery = crypto::new_key();
        let binding = Binding::new(&recovery)?;
        self.initialize(password, tier, 3, None, Some((binding, device)))?;
        Ok(recovery)
    }
    pub fn restore_bound(
        &self,
        folder: &Path,
        password: &str,
        recovery: &[u8; 32],
    ) -> Result<usize> {
        self.restore_source(
            backup::Source::local_bound(folder, recovery)?,
            Unlock::Bound(password, &Zeroizing::new(*recovery), &device::System),
        )
    }
    pub fn restore_webdav_bound(
        &self,
        webdav: &WebDav,
        password: &str,
        recovery: &[u8; 32],
    ) -> Result<usize> {
        self.restore_source(
            backup::Source::remote_bound(webdav, recovery)?,
            Unlock::Bound(password, &Zeroizing::new(*recovery), &device::System),
        )
    }
}

/// Consent applies only to the local binding whose capability was observed.
/// Never stores a password, factor, or approval in a backup.
pub struct CompatibilityWarning {
    record: PathBuf,
    proof: String,
}
impl CompatibilityWarning {
    fn for_device(dir: &Path, id: &str, profile: DeviceSecurity) -> Result<Option<Self>> {
        let record = dir.join(store::digest(format!("shadow/3/consent/{id}").as_bytes()));
        let key = dir.join(id);
        let meta = key.symlink_metadata().context("authentication_failed")?;
        ensure!(
            meta.is_file() && meta.len() <= device::COMPAT_FILE,
            "invalid_data"
        );
        // A system upgrade cannot turn an existing P-256 binding into a
        // native ML-KEM key. Reconfirm if its hardware capability changes.
        if profile == DeviceSecurity::Unavailable
            || (profile == DeviceSecurity::Native && meta.len() != device::COMPAT_FILE)
        {
            match fs::remove_file(&record) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => anyhow::bail!("storage_error"),
            }
            ensure!(profile == DeviceSecurity::Native, "unsupported");
            return Ok(None);
        }
        let proof = store::digest(
            format!(
                "shadow/3/compatible/{profile:?}/{}",
                store::file_digest(&key)?
            )
            .as_bytes(),
        );
        let known = record
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.len() == 64)
            && fs::read(&record).is_ok_and(|s| s == proof.as_bytes());
        Ok((!known).then_some(Self { record, proof }))
    }

    pub fn acknowledge(self) -> Result<()> {
        store::atomic(&self.record, self.proof.as_bytes())
    }
}

impl Vault {
    pub fn compatibility_warning(&self) -> Result<Option<CompatibilityWarning>> {
        use std::io::Read;
        let mut prefix = [0; PREFIX];
        let mut file = File::open(self.head_path()?)?;
        file.read_exact(&mut prefix).context("invalid_data")?;
        if Binding::legacy(&self.dir, &prefix)? {
            return Ok(None);
        }
        CompatibilityWarning::for_device(
            &self.dir,
            &store::digest(&prefix),
            device::System.security(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use device::DeviceSecurity;
    use std::time::{Duration, Instant};

    // Test only: exercise the storage boundary without requesting OS consent
    // or persisting a device private key in the user's keychain.
    struct Fixture(Key);
    impl Device for Fixture {
        fn security(&self) -> DeviceSecurity {
            DeviceSecurity::Native
        }
        fn enroll(&self) -> Result<(Vec<u8>, Key)> {
            let key = crypto::new_key();
            Ok((crypto::seal(&self.0, "fixture", key.as_slice())?, key))
        }
        fn open(&self, handle: &[u8]) -> Result<Key> {
            crypto::unkeyed_bytes(&crypto::open(&self.0, "fixture", handle)?)
        }
    }

    #[test]
    fn relocate_keeps_device_record_local() -> Result<()> {
        let local = tempfile::tempdir()?;
        let cloud = tempfile::tempdir()?;
        let device = Fixture(crypto::new_key());
        let v = Vault::open(local.path())?;
        v.create_on(&device, "session", Tier::Low)?;
        v.save(&Note::default())?;
        v.relocate(cloud.path())?;
        v.verify()?;
        let bytes = fs::read(v.storage_path().join("current"))?;
        assert!(Binding::unlock(&v.storage_path(), &device, &bytes, "session").is_err());
        Binding::unlock(local.path(), &device, &bytes, "session")?;
        Ok(())
    }

    #[test]
    fn existing_json_vault_does_not_require_device_approval() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        v.create("fixture", Tier::Low)?;
        v.lock()?;
        let path = v.head_path()?;
        let mut bytes = b" \n".to_vec();
        bytes.extend(fs::read(&path)?);
        fs::write(path, bytes)?;
        assert!(v.compatibility_warning()?.is_none());
        assert!(v.unlock_desktop("fixture")?.is_none());
        Ok(())
    }

    #[test]
    fn failed_device_enrollment_never_publishes_a_password_only_vault() -> Result<()> {
        struct Unavailable;
        impl Device for Unavailable {
            fn security(&self) -> DeviceSecurity {
                DeviceSecurity::Unavailable
            }
            fn enroll(&self) -> Result<(Vec<u8>, Key)> {
                anyhow::bail!("authentication_failed")
            }
            fn open(&self, _: &[u8]) -> Result<Key> {
                unreachable!()
            }
        }
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        assert!(v.create_on(&Unavailable, "fixture", Tier::Low).is_err());
        assert!(!v.exists());
        assert!(v.list().is_err());
        assert!(v.unlock("fixture").is_err());
        Ok(())
    }

    #[test]
    fn consent_is_local_and_invalidated_on_capability_or_binding_change() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let id = store::digest(b"fixture");
        fs::write(dir.path().join(&id), b"local")?;
        let warn = |profile| CompatibilityWarning::for_device(dir.path(), &id, profile);
        use DeviceSecurity::*;
        assert!(warn(Native)?.is_none());
        drop(warn(Compatible)?.unwrap());
        warn(Compatible)?.unwrap().acknowledge()?;
        assert!(warn(Compatible)?.is_none());
        fs::write(dir.path().join(&id), b"another")?;
        warn(Compatible)?.unwrap().acknowledge()?;
        assert!(warn(Native)?.is_none());
        warn(Compatible)?.unwrap().acknowledge()?;
        assert!(warn(Unavailable).is_err());
        assert!(warn(Compatible)?.is_some());
        fs::write(dir.path().join(&id), vec![1; device::COMPAT_FILE as usize])?;
        warn(Compatible)?.unwrap().acknowledge()?;
        assert!(warn(Compatible)?.is_none());
        warn(Native)?.unwrap().acknowledge()?;
        assert!(warn(Native)?.is_none());
        assert!(warn(Compatible)?.is_some());
        Ok(())
    }

    #[test]
    fn both_factors_required_and_metadata_opaque() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let v = Vault::open(tmp.path())?;
        let device = Fixture(crypto::new_key());
        let recovery = v.create_on(&device, "pass one", Tier::Low)?;
        let mut n = Note::default();
        n.entry.title = "unpublished diary".into();
        n.body = "secret sample".into();
        let id = v.save(&n)?.entry.id;
        v.change_password("pass one", "pass two", Tier::Low)?;
        assert!(v.issue_recovery_key("pass two").is_err());
        v.lock()?;
        let mut data = fs::read(tmp.path().join("current"))?;
        assert_eq!(data.len() % 4096, 0);
        assert!(Room::decrypt(&data, Unlock::Password("pass two")).is_err());
        assert!(v.unlock_with_recovery(&recovery).is_err());
        assert!(
            Binding::unlock(tmp.path(), &Fixture(crypto::new_key()), &data, "pass two").is_err()
        );
        assert!(Binding::unlock(tmp.path(), &device, &data, "pass one").is_err());
        assert!(Binding::recover(&data, "pass one", &recovery).is_err());
        assert!(Binding::recover(&data, "pass two", &crypto::new_key()).is_err());
        let room = Binding::unlock(tmp.path(), &device, &data, "pass two")?;
        let row = &room.catalog.rows[&id];
        let file = tmp.path().join(&row.body);
        let mut body = fs::read(&file)?;
        assert_eq!(body.len() % 4096, 0);
        for needle in [
            "SHADOW02",
            "header",
            "revision",
            "wrapped",
            "master",
            "index",
            "folder_locks",
            &id,
            &n.entry.title,
            &n.body,
        ] {
            for bytes in [&body, &data] {
                assert!(!bytes.windows(needle.len()).any(|b| b == needle.as_bytes()));
            }
        }
        let key = row.key.unlock(&room.root, &note_context(&id), None)?;
        for i in [0, body.len() - 1, body.len() - 40] {
            body[i] ^= 1;
            fs::write(&file, &body)?;
            assert!(
                codec::Reader::open(tmp.path(), row, &key)
                    .and_then(|r| r.text(&key, &|| false))
                    .is_err()
            );
            body[i] ^= 1;
        }
        for i in [0, 59, 60, data.len() - 1] {
            data[i] ^= 1;
            assert!(Binding::recover(&data, "pass two", &recovery).is_err());
            data[i] ^= 1;
        }
        Ok(())
    }

    #[test]
    fn pre_release_v3_backup_restores_without_modifying_the_old_replica() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let original = Vault::open(tmp.path().join("src"))?;
        let device = Fixture(crypto::new_key());
        let recovery = original.create_on(&device, "fixture", Tier::Low)?;
        let old = tmp.path().join("old").join("shadow-notes-v2");
        fs::create_dir_all(&old)?;
        let old_head = {
            let mut state = original.state()?;
            let room = state.room()?;
            room.binding.as_mut().unwrap().privacy = None;
            room.bytes(&room.catalog, &room.header)?
        };
        fs::write(old.join("current"), &old_head)?;
        let restore = Vault::open(tmp.path().join("restored"))?;
        let source = || backup::Source::local_bound(old.parent().unwrap(), &recovery);
        let anonymous = old.parent().unwrap().join(store::digest(&recovery[..]));
        fs::create_dir(&anonymous)?;
        fs::write(anonymous.join("current"), b"damaged")?;
        assert!(
            restore
                .restore_source(source()?, Unlock::Bound("fixture", &recovery, &device))
                .is_err()
        );
        assert!(!restore.exists());
        fs::remove_file(anonymous.join("current"))?;
        fs::remove_dir(&anonymous)?;
        restore.restore_source(source()?, Unlock::Bound("fixture", &recovery, &device))?;
        let room = Binding::unlock(
            &restore.dir,
            &device,
            &fs::read(restore.dir.join("current"))?,
            "fixture",
        )?;
        assert_eq!(
            room.binding
                .as_ref()
                .unwrap()
                .privacy
                .as_ref()
                .unwrap()
                .folder()?,
            store::digest(&recovery[..])
        );
        assert_eq!(fs::read(old.join("current"))?, old_head);
        Ok(())
    }

    #[test]
    fn detached_media_survives_save_export_lock_backup_and_rebinding() -> Result<()> {
        use rand::{RngCore, SeedableRng};
        let tmp = tempfile::tempdir()?;
        let cloud = tempfile::tempdir()?;
        let v = Vault::open(tmp.path().join("source"))?;
        let first = Fixture(crypto::new_key());
        let recovery = v.create_on(&first, "pass", Tier::Low)?;
        v.change_folder(TagChange::Create {
            name: "private".into(),
            parent: None,
        })?;
        let folder = v.folders()?[0].id.clone();
        let mut n = Note::default();
        n.entry.folder_id = Some(folder.clone());
        let mut note = v.save(&n)?;
        let id = note.entry.id.clone();
        let len = 2 * store::CHUNK + 21;
        let mut data = vec![3; len];
        rand::rngs::StdRng::seed_from_u64(9).fill_bytes(&mut data[..store::CHUNK]);
        let movie = tmp.path().join("private.mp4");
        fs::write(&movie, &data)?;
        let att = v.add_attachment(&id, &movie, Some("attachment"), Tier::Low)?;
        let row = || -> Result<Row> { Ok(v.state()?.room()?.catalog.rows[&id].clone()) };
        let before = row()?;
        assert_eq!(before.files.len(), 1);
        let obj = v.dir.join(&before.files[0]);
        let meta = obj.metadata()?;
        assert_eq!(meta.len() % store::CHUNK as u64, 0);
        note.body = "only the text changed".into();
        v.save(&note)?;
        let after = row()?;
        assert_ne!(after.body, before.body);
        assert_eq!(after.files, before.files);
        assert_eq!(obj.metadata()?.modified()?, meta.modified()?);
        assert!(v.dir.join(&after.body).metadata()?.len() < store::CHUNK as u64);
        v.protect(&id, None, None, Some("note"), Tier::Low)?;
        let copy = tmp.path().join("portable");
        v.export_note(&id, Some("note"), "output", Tier::Low, &copy)?;
        let export = fs::read(&copy)?;
        assert_eq!(export.len() % store::CHUNK, 0);
        assert!(!export.windows(6).any(|b| b == b"SHADOW"));
        assert!(ExportedNote::open(&copy, "pass", Some("note")).is_err());
        let opened = ExportedNote::open(&copy, "output", Some("note"))?;
        assert_eq!(opened.note()?.body, note.body);
        let crossing = store::CHUNK - 3..store::CHUNK + 5;
        let range = crossing.start as u64..crossing.end as u64;
        assert_eq!(
            opened
                .attachment_range(&att.id, Some("attachment"), range.clone())?
                .as_slice(),
            &data[crossing.clone()]
        );
        let media = v.open_media(&id, &att.id, Some("attachment"))?;
        assert_eq!(media.read(0..len as u64)?.as_slice(), data);
        let mut ciphertext = fs::read(&obj)?;
        ciphertext[0] ^= 1;
        fs::write(&obj, &ciphertext)?;
        // A corrupt block must fail the full request without blocking the
        // worker, while an independently authenticated range remains usable.
        assert!(media.read(0..len as u64).is_err());
        assert_eq!(
            media.read((len - 21) as u64..len as u64)?.as_slice(),
            &data[len - 21..]
        );
        ciphertext[0] ^= 1;
        fs::write(&obj, &ciphertext)?;
        v.protect_folder(&folder, None, Some("folder"), Tier::Low)?;
        assert!(media.read(0..1).is_err());
        v.set_targets(Targets {
            folders: vec![cloud.path().to_owned()],
            webdav: None,
        })?;
        let wait_for_backup = || -> Result<()> {
            let until = Instant::now() + Duration::from_secs(15);
            loop {
                match v.backup_status()[0].state {
                    backup::BackupState::Saved => return Ok(()),
                    backup::BackupState::Failed => anyhow::bail!("backup_failed"),
                    _ => ensure!(Instant::now() < until, "backup_failed"),
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        wait_for_backup()?;
        let binding_id = v.state()?.room()?.binding.as_ref().unwrap().id();
        let backup = cloud.path().join(store::digest(&recovery[..]));
        assert!(!cloud.path().join("shadow-notes-v2").exists());
        assert!(!backup.join(binding_id).exists());
        let replica = backup.join(&before.files[0]);
        assert_eq!(fs::read(&replica)?, ciphertext);
        let mut damage = ciphertext.clone();
        damage[store::CHUNK] ^= 1;
        fs::write(&replica, &damage)?;
        v.retry_backup()?;
        wait_for_backup()?;
        assert_eq!(fs::read(&replica)?, ciphertext);
        v.lock()?;
        let other = Vault::open(tmp.path().join("recovered"))?;
        let second = Fixture(crypto::new_key());
        let restore = |pw| {
            other.restore_source(
                backup::Source::local_bound(cloud.path(), &recovery)?,
                Unlock::Bound(pw, &recovery, &second),
            )
        };
        assert!(restore("wrong").is_err());
        assert!(!other.exists());
        assert_eq!(restore("pass")?, 0);
        assert!(other.list()?.is_empty());
        other.unlock_folder(&folder, "folder")?;
        assert!(other.read(&id, None).is_err());
        assert_eq!(other.read(&id, Some("note"))?.body, note.body);
        assert!(
            other
                .attachment_range(&id, &att.id, None, range.clone())
                .is_err()
        );
        assert_eq!(
            other
                .attachment_range(&id, &att.id, Some("attachment"), range)?
                .as_slice(),
            &data[crossing]
        );
        other.verify()?;
        other.lock()?;
        let head = fs::read(other.dir.join("current"))?;
        assert!(Binding::unlock(&other.dir, &first, &head, "pass").is_err());
        Binding::unlock(&other.dir, &second, &head, "pass")?;
        Ok(())
    }
}
