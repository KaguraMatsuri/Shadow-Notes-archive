//! V3 has two independent gates. A device or the offline recovery secret
//! authenticates the outer envelope. The inner root requires the password
//! or an enrolled local system authorization. Neither device handle is backed up.
use super::*;
use auth::device::{self, Device, DeviceSecurity};

const RECOVERY: &str = "shadow/3/recovery";
pub(super) const PREFIX: usize = 60;

pub(super) struct Binding {
    pub(super) privacy: Option<backup::Privacy>,
    pub(super) key: LockedKey,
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
            key: key.into(),
            recovery: recovery.as_slice().try_into()?,
        })
    }
    pub(super) fn id(&self) -> String {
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
                key: self.key.clone().into(),
                privacy: self.privacy.clone(),
            }),
        )
    }
    pub(super) fn decode_head(bytes: &[u8], key: Key) -> Result<(Head, Self)> {
        let mut binding = Self {
            privacy: None,
            key: key.into(),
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
        Ok((head, binding))
    }
    fn decode(bytes: &[u8], password: &str, key: Key) -> Result<Room> {
        let (head, binding) = Self::decode_head(bytes, key)?;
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

/// The caller receives the recovery secret once. Only the authenticated
/// envelope, not the recovery secret itself, remains in this pending setup.
pub struct RecoverySetup(Option<Binding>);

impl RecoverySetup {
    pub fn generate() -> Result<(Self, Key)> {
        let secret = crypto::new_key();
        let binding = Binding::new(&secret)?;
        Ok((Self(Some(binding)), secret))
    }

    /// Check a transcription without consuming the pending enrollment.
    pub fn verify(&self, entered: &[u8; 32]) -> Result<()> {
        let pending = self.0.as_ref().context("conflict")?;
        // Exercise the same recovery envelope that will be needed on a new device.
        let opened = crypto::open(&Zeroizing::new(*entered), RECOVERY, &pending.recovery)
            .map_err(|_| anyhow!("password_mismatch"))?;
        ensure!(opened.as_slice() == pending.key.as_slice(), "invalid_data");
        Ok(())
    }

    pub(super) fn take_confirmed(&mut self, entered: &[u8; 32]) -> Result<Binding> {
        self.verify(entered)?;
        self.0.take().context("conflict")
    }

    pub fn create(
        &mut self,
        target: &Vault,
        password: &str,
        tier: Tier,
        entered: &[u8; 32],
    ) -> Result<()> {
        self.create_on(target, password, tier, entered, &device::System)
    }

    fn create_on(
        &mut self,
        target: &Vault,
        password: &str,
        tier: Tier,
        entered: &[u8; 32],
        device: &dyn Device,
    ) -> Result<()> {
        ensure!(device.security().supports_bound(), "unsupported");
        let binding = self.take_confirmed(entered)?;
        target.initialize(password, tier, 3, None, Some((binding, device)))
    }
}

impl Vault {
    pub fn generate_setup(&self) -> Result<(RecoverySetup, Key)> {
        RecoverySetup::generate()
    }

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
pub(super) mod tests {
    use super::*;
    use device::DeviceSecurity;
    use std::time::{Duration, Instant};

    // Test only: exercise the storage boundary without requesting OS consent
    // or persisting a device private key in the user's keychain.
    pub(in crate::vault) struct Fixture(pub(in crate::vault) Key);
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
    fn recovery_confirmation_precedes_device_enrollment_and_publication() -> Result<()> {
        let sandbox = tempfile::tempdir()?;
        let dir = sandbox.path().join("vault");
        let vault = Vault::open(dir.as_path())?;
        let device = Fixture(crypto::new_key());
        let (mut setup, recovery) = RecoverySetup::generate()?;
        assert!(DeviceSecurity::Native.supports_bound());
        assert!(DeviceSecurity::Compatible.supports_bound());
        assert!(!DeviceSecurity::Unavailable.supports_bound());
        let mut mismatch = recovery.clone();
        mismatch[31] ^= 1;
        assert!(
            setup
                .create_on(&vault, "master", Tier::Low, &mismatch, &device)
                .is_err()
        );
        assert!(!vault.exists());
        assert_eq!(fs::read_dir(dir.as_path())?.count(), 1);
        setup.create_on(&vault, "master", Tier::Low, &recovery, &device)?;
        assert!(setup.take_confirmed(&recovery).is_err());
        vault.lock()?;
        let head = fs::read(dir.as_path().join("current"))?;
        Binding::unlock(dir.as_path(), &device, &head, "master")?;
        Binding::recover(&head, "master", &recovery)?;
        assert!(Binding::recover(&head, "master", &mismatch).is_err());
        assert!(Binding::recover(&head, "other", &recovery).is_err());
        for item in fs::read_dir(dir.as_path())? {
            let bytes = fs::read(item?.path())?;
            assert!(!bytes.windows(32).any(|v| v == recovery.as_slice()));
        }
        Ok(())
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn native_creation_and_recovery_enroll_fresh_handles_without_unlock_ui() -> Result<()> {
        if DeviceSecurity::current() != DeviceSecurity::Native {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let backups = tempfile::tempdir()?;
        let source = Vault::open(dir.path().join("source"))?;
        let target = Vault::open(dir.path().join("target"))?;
        let (mut setup, recovery) = RecoverySetup::generate()?;
        setup.create(&source, "master", Tier::Low, &recovery)?;
        let note = source.save(&Note {
            body: "original  \n日记".into(),
            ..Default::default()
        })?;
        source.set_targets(Targets {
            folders: vec![backups.path().to_owned()],
            webdav: None,
        })?;
        wait_for_backup(&source)?;
        let id = source.state()?.room()?.binding.as_ref().unwrap().id();
        source.lock()?;
        let replica = backups.path().join(store::digest(recovery.as_slice()));
        assert!(!replica.join(&id).exists());
        let mut wrong = recovery.clone();
        wrong[0] ^= 1;
        assert!(target.restore_bound(&replica, "master", &wrong).is_err());
        assert!(
            target
                .restore_bound(backups.path(), "other", &recovery)
                .is_err()
        );
        assert!(!target.exists());
        assert_eq!(
            target.restore_bound(backups.path(), "master", &recovery)?,
            0
        );
        assert_ne!(
            fs::read(source.dir.join(&id))?,
            fs::read(target.dir.join(&id))?
        );
        assert_eq!(target.read(&note.entry.id, None)?.body, note.body);
        target.verify()?;
        Ok(())
    }

    fn wait_for_backup(v: &Vault) -> Result<()> {
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            match v.backup_status()[0].state {
                backup::BackupState::Saved => return Ok(()),
                backup::BackupState::Failed => anyhow::bail!("backup_failed"),
                _ => ensure!(Instant::now() < until, "backup_failed"),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn bound_copy_keeps_legacy_data_and_nested_factors() -> Result<()> {
        for version in [1, 2] {
            let dir = tempfile::tempdir()?;
            let source = Vault::open(dir.path().join("source"))?;
            let target = Vault::open(dir.path().join("new"))?;
            let device = Fixture(crypto::new_key());
            source.create_version("master", Tier::Low, version)?;
            let mut note = Note {
                body: "  春天\n".into(),
                remarks: "旅程".into(),
                ..Default::default()
            };
            note.entry.title = "日记".into();
            let mut folders = vec![];
            if version == 2 {
                for name in ["outer", "inner"] {
                    source.change_folder(TagChange::Create {
                        name: name.into(),
                        parent: folders.last().cloned(),
                    })?;
                    folders.push(
                        source
                            .folders()?
                            .into_iter()
                            .find(|f| f.name == name)
                            .unwrap()
                            .id
                            .clone(),
                    );
                }
                note.entry.folder_id = folders.last().cloned();
            }
            let saved = source.save(&note)?;
            let id = &saved.entry.id;
            let file = dir.path().join("media.mp4");
            let data = vec![0xa7; store::CHUNK + 33];
            fs::write(&file, &data)?;
            let attachment = source.add_attachment(id, &file, Some("video"), Tier::Low)?;
            source.protect(id, None, None, Some("note"), Tier::Low)?;
            if version == 2 {
                source.protect_folder(&folders[1], None, Some("child"), Tier::Low)?;
                source.protect_folder(&folders[0], None, Some("root"), Tier::Low)?;
            }
            let original = source.active_head()?;
            let (mut setup, recovery) = RecoverySetup::generate()?;
            let mut prompted_file = false;
            setup.upgrade_on((&source, &target), "master", &recovery, &device, |prompt| {
                let secret = match prompt {
                    UpgradePassword::Folder("outer") => "root",
                    UpgradePassword::Folder(path) => {
                        assert!(path.ends_with("inner"));
                        "child"
                    }
                    UpgradePassword::Note("日记") => "note",
                    UpgradePassword::Attachment {
                        note: "日记",
                        name: "media.mp4",
                    } => {
                        prompted_file = true;
                        "video"
                    }
                    _ => anyhow::bail!("invalid_data"),
                };
                Ok(Zeroizing::new(secret.to_string()))
            })?;
            assert_eq!(prompted_file, version == 1);
            assert_eq!(source.active_head()?, original);
            source.verify()?;
            target.verify()?;
            let head = target.active_head()?;
            Binding::unlock(&target.dir, &device, &head, "master")?;
            Binding::recover(&head, "master", &recovery)?;
            assert!(!target.dir.join("destinations.snc").exists());
            if version == 2 {
                assert!(target.list()?.is_empty());
                target.unlock_folder(&folders[0], "root")?;
                assert!(target.read(id, Some("note")).is_err());
                target.unlock_folder(&folders[1], "child")?;
            }
            assert!(target.read(id, None).is_err());
            let result = target.read(id, Some("note"))?;
            assert_eq!(result.body, note.body);
            assert_eq!(result.remarks, note.remarks);
            assert_eq!(result.entry.folder_id, note.entry.folder_id);
            assert_eq!(result.entry.created, saved.entry.created);
            let row = target.state()?.room()?.catalog.rows[id].clone();
            assert!(row.opaque && row.files.len() == 1);
            assert!(target.open_media(id, &attachment.id, None).is_err());
            let media = target.open_media(id, &attachment.id, Some("video"))?;
            assert_eq!(media.read(0..data.len() as u64)?.as_slice(), data);
            target.lock()?;
            assert!(media.read(0..1).is_err());
            source.lock()?;
            source.unlock("master")?;
            if version == 2 {
                source.unlock_folder(&folders[0], "root")?;
                source.unlock_folder(&folders[1], "child")?;
            }
            assert_eq!(source.read(id, Some("note"))?.body, note.body);
        }
        Ok(())
    }

    #[test]
    fn bound_copy_rejects_corrupt_media_and_existing_vault() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let source = Vault::open(tmp.path().join("source"))?;
        let target = Vault::open(tmp.path().join("target"))?;
        let device = Fixture(crypto::new_key());
        source.create("master", Tier::Low)?;
        let id = source.save(&Note::default())?.entry.id;
        let file = tmp.path().join("payload");
        fs::write(&file, vec![0xa5; store::CHUNK + 8])?;
        source.add_attachment(&id, &file, Some("file"), Tier::Low)?;
        let original = source.active_head()?;
        let row = source.state()?.room()?.catalog.rows[&id].clone();
        let path = source.storage_path().join(&row.body);
        let mut data = fs::read(&path)?;
        // The note is empty, so the first payload block belongs to the attachment.
        data[0] ^= 1;
        fs::write(&path, &data)?;
        let (mut setup, key) = RecoverySetup::generate()?;
        let failed = setup.upgrade_on(
            (&source, &target),
            "master",
            &key,
            &device,
            |_| unreachable!(),
        );
        assert!(failed.is_err());
        assert!(!target.exists());
        assert_eq!(fs::read_dir(&target.dir)?.count(), 1);
        assert_eq!(fs::read(&path)?, data);
        assert_eq!(source.active_head()?, original);
        data[0] ^= 1;
        fs::write(&path, data)?;
        source.verify()?;
        target.create("existing", Tier::Low)?;
        let current = target.active_head()?;
        let (mut setup, key) = RecoverySetup::generate()?;
        let failed = setup.upgrade_on(
            (&source, &target),
            "master",
            &key,
            &device,
            |_| unreachable!(),
        );
        assert_eq!(failed.unwrap_err().to_string(), "already_exists");
        assert_eq!(target.active_head()?, current);
        assert_eq!(source.active_head()?, original);
        Ok(())
    }

    #[test]
    fn bound_copy_cancels_without_publishing_or_losing_concurrent_edits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = Vault::open(dir.path().join("old"))?;
        let target = Vault::open(dir.path().join("target"))?;
        let device = Fixture(crypto::new_key());
        source.create("master", Tier::Low)?;
        let id = source.save(&Note::default())?.entry.id;
        source.protect(&id, None, None, Some("note"), Tier::Low)?;
        let before = source.active_head()?;
        for attempt in 0..4 {
            let (mut setup, recovery) = RecoverySetup::generate()?;
            let pw = if attempt == 0 { "incorrect" } else { "master" };
            let result =
                setup.upgrade_on(
                    (&source, &target),
                    pw,
                    &recovery,
                    &device,
                    |_| match attempt {
                        0 => panic!("unexpected password request"),
                        1 => anyhow::bail!("cancelled"),
                        2 => Ok(Zeroizing::new("wrong".into())),
                        _ => {
                            source.save(&Note {
                                body: "concurrent".into(),
                                ..Default::default()
                            })?;
                            Ok(Zeroizing::new("note".into()))
                        }
                    },
                );
            assert!(result.is_err());
            assert!(!target.exists());
            assert_eq!(fs::read_dir(&target.dir)?.count(), 1);
            if attempt < 3 {
                assert_eq!(source.active_head()?, before);
            }
        }
        assert_eq!(source.list()?.len(), 2);
        source.verify()?;
        Ok(())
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
        let (mut setup, key) = RecoverySetup::generate()?;
        assert!(
            setup
                .create_on(&v, "fixture", Tier::Low, &key, &Unavailable)
                .is_err()
        );
        let old = tempfile::tempdir()?;
        let source = Vault::open(old.path())?;
        source.create("fixture", Tier::Low)?;
        let before = source.active_head()?;
        let failed = setup.upgrade_on(
            (&source, &v),
            "fixture",
            &key,
            &Unavailable,
            |_| unreachable!(),
        );
        assert_eq!(failed.unwrap_err().to_string(), "unsupported");
        assert_eq!(source.active_head()?, before);
        assert_eq!(fs::read_dir(&v.dir)?.count(), 1);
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
    fn explicit_restore_resets_local_checkpoint_but_replay_is_rejected() -> Result<()> {
        let device = Fixture(crypto::new_key());
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("active");
        let backup = tmp.path().join("backup");
        let copies = backup.join("shadow-notes-v2");
        fs::create_dir_all(&copies)?;
        let recovery = crypto::new_key();
        let v = Vault::open(&dir)?;
        v.initialize(
            "before",
            Tier::Low,
            3,
            None,
            Some((Binding::new(&recovery)?, &device)),
        )?;
        let path = v.head_path()?;
        let old = fs::read(&path)?;
        fs::write(copies.join("current"), &old)?;
        v.change_password("before", "changed", Tier::Low)?;
        let current = fs::read(&path)?;
        assert_ne!(old, current);
        drop(v);

        store::atomic(&path, &old)?;
        let rolled = Vault::open(&dir)?;
        assert!(
            matches!(rolled.password_room(&old,"before",&device,&device),Err(e) if e.to_string()=="rollback_detected")
        );
        assert!(rolled.accept_history_on("wrong", &device, &device).is_err());
        assert!(rolled.list().is_err());
        rolled.accept_history_on("before", &device, &device)?;
        assert!(rolled.list()?.is_empty());
        drop(rolled);
        let accepted = Vault::open(&dir)?;
        accepted.password_room(&old, "before", &device, &device)?;
        drop(accepted);
        store::atomic(&path, &current)?;
        let reopened = Vault::open(&dir)?;
        assert!(
            reopened
                .password_room(&current, "changed", &device, &device)
                .is_err()
        );
        reopened.accept_history_on("changed", &device, &device)?;
        reopened.lock()?;
        reopened.password_room(&current, "changed", &device, &device)?;
        let restore = || backup::Source::local_bound(&backup, &recovery);
        assert!(
            reopened
                .restore_source(restore()?, Unlock::Bound("before", &recovery, &device))
                .is_err()
        );
        assert_eq!(fs::read(&path)?, current);
        drop(reopened);

        fs::remove_file(&path)?;
        let empty = Vault::open(&dir)?;
        empty.restore_source(restore()?, Unlock::Bound("before", &recovery, &device))?;
        assert_eq!(fs::read(&path)?, old);
        assert_eq!(fs::read(copies.join("current"))?, old);
        drop(empty);
        let restored = Vault::open(&dir)?;
        restored.password_room(&old, "before", &device, &device)?;
        assert!(
            restored
                .password_room(&old, "changed", &device, &device)
                .is_err()
        );
        let mut damaged = old;
        *damaged.last_mut().unwrap() ^= 1;
        assert!(
            restored
                .password_room(&damaged, "before", &device, &device)
                .is_err()
        );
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
        let ask = |req: UpgradePassword<'_>| {
            Ok(Zeroizing::new(
                match req {
                    UpgradePassword::Note(_) => "note",
                    _ => "attachment",
                }
                .to_owned(),
            ))
        };
        let edit = Rotation::new(
            Some(SystemItem::Note(id.clone())),
            None,
            Some("note"),
            Tier::Low,
        );
        assert!(
            v.rotate(&edit, None, |_| anyhow::bail!("cancelled"))
                .is_err()
        );
        assert_eq!(row()?.body, after.body);
        v.rotate(&edit, None, ask)?;
        let rotated = row()?;
        assert_ne!(rotated.files, after.files);
        let obj = v.dir.join(&rotated.files[0]);
        let copy = tmp.path().join("portable");
        v.export_note_with(&id, Some("note"), "output", Tier::Low, &copy, ask)?;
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
        v.rotate(
            &Rotation::new(
                Some(SystemItem::Folder(folder.clone())),
                None,
                Some("folder"),
                Tier::Low,
            ),
            None,
            ask,
        )?;
        let objects = v.state()?.room()?.catalog.objects();
        assert!(!objects.contains(&rotated.files[0]));
        let hash = objects
            .iter()
            .find(|name| v.dir.join(name).metadata().unwrap().len() > store::CHUNK as u64)
            .unwrap();
        let ciphertext = fs::read(v.dir.join(hash))?;
        assert!(media.read(0..1).is_err());
        v.set_targets(Targets {
            folders: vec![cloud.path().to_owned()],
            webdav: None,
        })?;
        wait_for_backup(&v)?;
        let binding_id = v.state()?.room()?.binding.as_ref().unwrap().id();
        let backup = cloud.path().join(store::digest(&recovery[..]));
        assert!(!cloud.path().join("shadow-notes-v2").exists());
        assert!(!backup.join(binding_id).exists());
        let replica = backup.join(hash);
        assert_eq!(fs::read(&replica)?, ciphertext);
        let mut damage = ciphertext.clone();
        damage[store::CHUNK] ^= 1;
        fs::write(&replica, &damage)?;
        v.retry_backup()?;
        wait_for_backup(&v)?;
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
        assert_eq!(other.active_head()?, fs::read(backup.join("current"))?);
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
