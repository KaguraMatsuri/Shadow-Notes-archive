//! Password-first V3 desktop sessions. Only an authenticated preference and
//! the outer device binding persist. Neither can release the catalog root.
use super::*;
use auth::device::Device;

pub(super) struct Session {
    key: LockedKey,
    wrapped: Vec<u8>,
    preference: Vec<u8>,
}

impl Session {
    fn new(
        room: &Room,
        master: &Master,
        preference: Vec<u8>,
        device: &dyn Device,
    ) -> Result<Arc<Self>> {
        let binding = room.binding.as_ref().context("unsupported")?;
        let context = Local::context(binding, master)?;
        let key = LockedKey::from(crypto::new_key());
        #[cfg(target_os = "macos")]
        ensure!(key.wired(), "authentication_failed");
        let ticket = Zeroizing::new(device::wrap(device, &context, &room.root)?);
        let wrapped = crypto::seal(&key, &context, &ticket)?;
        Ok(Arc::new(Self {
            key,
            wrapped,
            preference,
        }))
    }
}

pub(super) fn outer_id(id: &str) -> String {
    store::digest(format!("shadow/3/app/outer/{id}").as_bytes())
}

struct Local {
    outer: String,
    quick: PathBuf,
}

impl Local {
    fn new(dir: &Path, id: &str) -> Self {
        Self {
            outer: outer_id(id),
            quick: dir.join(store::digest(
                format!("shadow/3/app/presence/{id}").as_bytes(),
            )),
        }
    }
    fn context(binding: &Binding, master: &Master) -> Result<String> {
        Ok(format!(
            "shadow/3/app/root/{}/{}",
            binding.id(),
            store::digest(&serde_json::to_vec(master)?)
        ))
    }
    fn preference(&self, room: &Room) -> Result<Vec<u8>> {
        crypto::seal(
            &room.root,
            &format!("shadow/3/app/enabled/{}", self.outer),
            &[],
        )
    }

    fn enabled(&self, room: &Room, bytes: &[u8]) -> bool {
        crypto::open(
            &room.root,
            &format!("shadow/3/app/enabled/{}", self.outer),
            bytes,
        )
        .is_ok_and(|value| value.is_empty())
    }

    // Called only after full password authentication. Do not prompt for
    // presence or carry any old hardware ticket into the new session.
    fn migrate(&self, room: &Room) -> Result<()> {
        if !self.quick.try_exists()? {
            return Ok(());
        }
        let record = Zeroizing::new(self.read()?);
        if self.enabled(room, &record) {
            return Ok(());
        }
        let binding = room.binding.as_ref().context("unsupported")?;
        let context = Self::context(binding, &room.header.master)?;
        if crypto::open(&binding.key, &context, &record).is_ok() {
            store::atomic(&self.quick, &self.preference(room)?)?;
        } else {
            // A damaged record cannot confer opt-in.
            fs::remove_file(&self.quick)?;
        }
        Ok(())
    }

    fn read(&self) -> Result<Vec<u8>> {
        let meta = self.quick.symlink_metadata()?;
        ensure!(meta.is_file() && meta.len() <= 16384, "invalid_data");
        store::read_bounded(&self.quick, 16384)
    }
}

impl Vault {
    pub fn app_unlock_enabled(&self) -> bool {
        self.state().is_ok_and(|state| match &*state {
            State::Active(room) => room.sealed.app.is_some(),
            State::AppLocked(_) => true,
            _ => false,
        })
    }
    pub fn prepare_app_unlock(&self) -> Result<()> {
        self.configure_app(None, &device::Silent, &device::System)
    }
    pub fn set_app_unlock(&self, enabled: bool) -> Result<()> {
        self.configure_app(Some(enabled), &device::Silent, &device::System)
    }
    fn configure_app(
        &self,
        enabled: Option<bool>,
        silent: &dyn Device,
        presence: &dyn Device,
    ) -> Result<()> {
        let mut state = self.state()?;
        let room = state.room()?;
        let binding = room.binding.as_ref().context("unsupported")?;
        let local = Local::new(&self.dir, &binding.id());
        let initialized = self.dir.join(&local.outer).try_exists()?;
        if enabled.is_none() && room.sealed.app.is_some() {
            return Ok(());
        }
        if !initialized {
            room.sealed.device = Some(self.write_silent(&local, binding, silent)?);
        }
        if enabled == Some(false) {
            match fs::remove_file(&local.quick) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => room.sealed.app = None,
            }
            return Ok(());
        }
        let preference = if enabled.is_none() && (initialized || room.sealed.password_login) {
            let Ok(bytes) = local.read() else {
                return Ok(());
            };
            if !local.enabled(room, &bytes) {
                return Ok(());
            }
            bytes
        } else {
            local.preference(room)?
        };
        let session = Session::new(room, &room.header.master, preference, presence)?;
        if enabled.is_some() || !initialized {
            store::atomic(&local.quick, &session.preference)?;
        }
        room.sealed.app = Some(session);
        Ok(())
    }
    fn write_silent(
        &self,
        local: &Local,
        binding: &Binding,
        silent: &dyn Device,
    ) -> Result<Vec<u8>> {
        let record = device::wrap(silent, &local.outer, &binding.key)?;
        ensure!(
            device::unwrap_key(silent, &local.outer, &record)? == *binding.key,
            "authentication_failed"
        );
        store::atomic(&self.dir.join(&local.outer), &record)?;
        Ok(record)
    }
    pub(super) fn password_room(
        &self,
        bytes: &[u8],
        password: &str,
        silent: &dyn Device,
        presence: &dyn Device,
    ) -> Result<Room> {
        // Check before repairing or migrating device-local preferences.
        self.location().check_known_head(bytes)?;
        self.authenticate_device(bytes, password, silent, presence)
    }
    pub(super) fn authenticate_device(
        &self,
        bytes: &[u8],
        password: &str,
        silent: &dyn Device,
        presence: &dyn Device,
    ) -> Result<Room> {
        let id = store::digest(bytes.get(..bound::PREFIX).context("invalid_data")?);
        let local = Local::new(&self.dir, &id);
        let outer = self.dir.join(&local.outer);
        let exists = outer.try_exists()?;
        let record = if exists {
            match device::release_record(&self.dir, silent, &local.outer) {
                Ok(pair) => Some(pair),
                Err(err) if err.to_string() == "system_cancelled" => return Err(err),
                Err(_) => None,
            }
        } else {
            None
        };
        let mut room = if let Some((key, record)) = record {
            let (head, binding) = Binding::decode_head(bytes, key)?;
            let mut room = Room::from_head(head, Unlock::Password(password), Some(binding))?;
            room.sealed.device = Some(record);
            room
        } else {
            Binding::unlock(&self.dir, presence, bytes, password)?
        };
        if exists && room.sealed.device.is_none() && outer.symlink_metadata()?.is_file() {
            // Only repair after the session head and password have been verified.
            let binding = room.binding.as_ref().context("invalid_data")?;
            room.sealed.device = self.write_silent(&local, binding, silent).ok();
        }
        room.sealed.password_login = true;
        let _ = local.migrate(&room);
        Ok(room)
    }
    pub fn unlock_app_system(&self) -> Result<()> {
        ensure!(matches!(*self.state()?, State::AppLocked(_)), "locked");
        ensure!(
            self.compatibility_warning()?.is_none(),
            "authentication_failed"
        );
        self.unlock_app_on(&device::Silent, &device::System)
    }
    fn unlock_app_on(&self, silent: &dyn Device, presence: &dyn Device) -> Result<()> {
        let state = self.state()?;
        // Fail before opening files or requesting authentication in BFU.
        let State::AppLocked(session) = &*state else {
            anyhow::bail!("locked")
        };
        let bytes = store::read_head(self.head_path()?)?;
        let id = store::digest(bytes.get(..bound::PREFIX).context("invalid_data")?);
        let local = Local::new(&self.dir, &id);
        ensure!(local.read()? == session.preference, "conflict");
        let (key, outer) = device::release_record(&self.dir, silent, &local.outer)?;
        let (head, binding) = Binding::decode_head(&bytes, key)?;
        let context = Local::context(&binding, &head.header.master)?;
        let wrapped = crypto::open(&session.key, &context, &session.wrapped)?;
        // No strong session reference or vault mutex while the prompt is open.
        let pending = Arc::downgrade(session);
        drop(state);
        let root = device::unwrap_key(presence, &context, &wrapped)?;
        let mut state = self.state()?;
        let State::AppLocked(session) = &*state else {
            anyhow::bail!("locked")
        };
        ensure!(pending.ptr_eq(&Arc::downgrade(session)), "locked");
        ensure!(
            session.preference == local.read()? && bytes == store::read_head(self.head_path()?)?,
            "conflict"
        );
        let mut room = Room::from_head(head, Unlock::Session(root), Some(binding))?;
        room.sealed.device = Some(outer);
        room.sealed.app = Some(session.clone());
        self.activate_room(&mut state, room, bytes, true)
    }
    pub(super) fn publish_rotation(
        &self,
        room: &mut Room,
        master: Master,
        root: LockedKey,
        catalog: Catalog,
        objects: codec::Unpublished,
        device: &dyn Device,
    ) -> Result<()> {
        let binding = room.binding.as_ref().context("unsupported")?;
        let local = Local::new(&self.dir, &binding.id());
        let settings = self.dir.join("destinations.snc");
        let staged = self.dir.join("destinations.snc.next");
        let migrate = settings.try_exists()?;
        if migrate {
            let targets = room.targets.as_ref().context("invalid_data")?;
            store::atomic(
                &staged,
                &store::encode(&root, "shadow/1/destinations", targets)?,
            )?;
        }
        // Hold the state mutex across publication. No observer sees a new
        // root together with the previous catalog.
        let prior = std::mem::replace(&mut room.root, root);
        let commit = (|| -> Result<_> {
            let next = room
                .sealed
                .app
                .as_ref()
                .map(|_| Session::new(room, &master, local.preference(room)?, device))
                .transpose()?;
            room.commit_staged(self, catalog, Some(master), objects)?;
            Ok(next)
        })();
        let next = match commit {
            Err(error) => {
                room.root = prior;
                if migrate {
                    let _ = fs::remove_file(staged);
                }
                return Err(error);
            }
            Ok(next) => next,
        };
        if migrate {
            let _ = fs::rename(staged, settings);
        }
        // Never report a failed password change after the head is durable.
        // An unavailable optional preference leaves password-only access.
        room.sealed.app = next.filter(|s| store::atomic(&local.quick, &s.preference).is_ok());
        Ok(())
    }

    pub(super) fn commit_password(
        &self,
        room: &mut Room,
        master: Master,
        presence: &dyn Device,
    ) -> Result<()> {
        let next = room
            .sealed
            .app
            .as_ref()
            .map(|session| Session::new(room, &master, session.preference.clone(), presence))
            .transpose()?;
        room.commit(self, room.catalog.clone(), Some(master))?;
        room.sealed.app = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::bound::tests::Fixture;
    use super::*;
    struct Cancel;
    impl Device for Cancel {
        fn security(&self) -> device::DeviceSecurity {
            device::DeviceSecurity::Native
        }
        fn enroll(&self) -> Result<(Vec<u8>, Key)> {
            anyhow::bail!("system_cancelled")
        }
        fn open(&self, _: &[u8]) -> Result<Key> {
            anyhow::bail!("system_cancelled")
        }
    }

    #[test]
    fn cold_lock_during_prompt_destroys_ticket_and_rejects_late_success() -> Result<()> {
        struct Suspend<'a>(&'a Vault, &'a Fixture, std::sync::Weak<Session>);
        impl Device for Suspend<'_> {
            fn security(&self) -> device::DeviceSecurity {
                self.1.security()
            }
            fn enroll(&self) -> Result<(Vec<u8>, Key)> {
                self.1.enroll()
            }
            fn open(&self, handle: &[u8]) -> Result<Key> {
                assert!(self.0.state.try_lock().is_ok());
                self.0.cold_lock()?;
                assert!(self.2.upgrade().is_none());
                self.1.open(handle)
            }
        }
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        let silent = Fixture(crypto::new_key());
        let presence = Fixture(crypto::new_key());
        v.initialize(
            "fixture",
            Tier::Low,
            3,
            None,
            Some((Binding::new(&crypto::new_key())?, &presence)),
        )?;
        v.configure_app(Some(true), &silent, &presence)?;
        v.lock()?;
        let ticket = match &*v.state()? {
            State::AppLocked(session) => Arc::downgrade(session),
            _ => anyhow::bail!("locked"),
        };
        let suspend = Suspend(&v, &presence, ticket);
        assert_eq!(
            v.unlock_app_on(&silent, &suspend).unwrap_err().to_string(),
            "locked"
        );
        assert!(matches!(*v.state()?, State::Cold));
        Ok(())
    }

    #[test]
    fn app_unlock_new_process_starts_cold() -> Result<()> {
        const CHILD: &str = "SHADOW_TEST_COLD_START_DIR";
        // Use the same two synthetic hardware devices on both sides.
        let silent = Fixture(Zeroizing::new([17; 32]));
        let presence = Fixture(Zeroizing::new([29; 32]));
        if let Some(path) = std::env::var_os(CHILD) {
            let v = Vault::open(path)?;
            assert!(v.exists());
            assert!(matches!(*v.state()?, State::Cold));
            assert!(!v.app_unlock_enabled() && !v.quick_available());
            assert!(v.list().is_err());
            assert_eq!(
                v.unlock_app_on(&silent, &presence).unwrap_err().to_string(),
                "locked"
            );
            assert!(matches!(*v.state()?, State::Cold));
            return Ok(());
        }
        let tmp = tempfile::tempdir()?;
        let v = Vault::open(tmp.path())?;
        v.initialize(
            "fixture",
            Tier::Low,
            3,
            None,
            Some((Binding::new(&crypto::new_key())?, &presence)),
        )?;
        v.save(&Note {
            body: "private test note".into(),
            ..Default::default()
        })?;
        v.configure_app(Some(true), &silent, &presence)?;
        v.lock()?;
        v.unlock_app_on(&silent, &presence)?;
        v.lock()?;
        assert!(v.app_unlock_enabled());
        v.cold_lock()?;
        assert!(!v.app_unlock_enabled());
        assert!(v.unlock_app_on(&silent, &presence).is_err());
        assert!(matches!(*v.state()?, State::Cold));
        drop(v);
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "vault::app_unlock::tests::app_unlock_new_process_starts_cold",
                "--format",
                "pretty",
            ])
            .env(CHILD, tmp.path())
            .output()?;
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8(output.stdout)?.contains("1 passed"));
        Ok(())
    }

    #[test]
    fn app_unlock_lost_record_and_oversized_preference_stay_disabled() -> Result<()> {
        let d = tempfile::tempdir()?;
        let v = Vault::open(d.path())?;
        let silent = Fixture(crypto::new_key());
        let presence = Fixture(crypto::new_key());
        let binding = Binding::new(&crypto::new_key())?;
        let local = Local::new(d.path(), &binding.id());
        v.initialize("fixture", Tier::Low, 3, None, Some((binding, &presence)))?;
        v.configure_app(Some(false), &silent, &presence)?;
        v.lock()?;
        let bytes = fs::read(v.head_path()?)?;
        fs::remove_file(d.path().join(&local.outer))?;
        for n in [0, 16384, 16385] {
            if n > 0 {
                fs::write(&local.quick, vec![0; n])?;
            }
            let room = v.password_room(&bytes, "fixture", &silent, &presence)?;
            v.activate_room(&mut *v.state()?, room, bytes.clone(), true)?;
            v.configure_app(None, &silent, &presence)?;
            assert!(!v.app_unlock_enabled());
            v.lock()?;
            assert!(v.unlock_app_on(&silent, &presence).is_err());
        }
        Ok(())
    }

    #[test]
    fn app_unlock_rotation_preserves_nested_factors_and_rejects_stale_head() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        let silent = Fixture(crypto::new_key());
        let presence = Fixture(crypto::new_key());
        let recovery = crypto::new_key();
        let binding = Binding::new(&recovery)?;
        v.initialize("before", Tier::Low, 3, None, Some((binding, &presence)))?;
        v.configure_app(Some(true), &silent, &presence)?;
        v.change_folder(TagChange::Create {
            name: "folder".into(),
            parent: None,
        })?;
        let folder = v.folders()?[0].id.clone();
        let mut note = Note::default();
        note.entry.folder_id = Some(folder.clone());
        note.body = "fixture".into();
        let id = v.save(&note)?.entry.id;
        v.protect(&id, None, None, Some("private"), Tier::Low)?;
        v.rotate(
            &Rotation::new(
                Some(SystemItem::Folder(folder.clone())),
                None,
                Some("inside"),
                Tier::Low,
            ),
            None,
            |_| Ok(Zeroizing::new("private".into())),
        )?;
        let path = v.head_path()?;
        let old_head = fs::read(&path)?;
        let old = Binding::recover(&old_head, "before", &recovery)?;
        let settings = dir.path().join("destinations.snc");
        let original = store::encode(&old.root, "shadow/1/destinations", &Targets::default())?;
        store::atomic(&settings, &original)?;
        let edit = Rotation::new(None, Some("before"), Some("after!"), Tier::Low);
        let prompt = |req: UpgradePassword<'_>| {
            Ok(Zeroizing::new(
                match req {
                    UpgradePassword::Folder(_) => "inside",
                    _ => "private",
                }
                .to_owned(),
            ))
        };
        assert!(v.rotate_on(&edit, None, prompt, &Cancel).is_err());
        assert_eq!(fs::read(&path)?, old_head);
        assert!(*old.root == *v.state()?.room()?.root);
        v.rotate_on(&edit, None, prompt, &presence)?;
        {
            let mut state = v.state()?;
            let room = state.room()?;
            assert!(*old.root != *room.root);
            assert!(v.load_targets(&room.root).is_some());
            assert!(v.load_targets(&old.root).is_none());
        }
        let new_head = fs::read(&path)?;
        v.lock()?;
        v.unlock_app_on(&silent, &presence)?;
        v.unlock_folder(&folder, "inside")?;
        assert!(v.read(&id, None).is_err());
        assert_eq!(v.read(&id, Some("private"))?.body, "fixture");
        v.lock()?;
        store::atomic(&path, &old_head)?;
        assert!(
            v.password_room(&old_head, "before", &silent, &presence)
                .is_err()
        );
        assert!(
            v.activate_room(&mut *v.state()?, old, old_head, true)
                .is_err()
        );
        assert!(v.list().is_err());
        store::atomic(&path, &new_head)?;
        v.unlock_app_on(&silent, &presence)?;
        Ok(())
    }

    #[test]
    fn app_unlock_lifecycle() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let presence = Fixture(crypto::new_key());
        let silent = Fixture(crypto::new_key());
        let recovery = crypto::new_key();
        let binding = Binding::new(&recovery)?;
        let local = Local::new(dir.path(), &binding.id());
        let v = Vault::open(dir.path())?;
        v.initialize("master", Tier::Low, 3, None, Some((binding, &presence)))?;
        let id = v
            .save(&Note {
                body: "fixture".into(),
                ..Default::default()
            })?
            .entry
            .id;
        let head = fs::read(v.head_path()?)?;
        assert!(v.password_room(&head, "master", &silent, &Cancel).is_err());
        v.configure_app(None, &silent, &presence)?;
        assert!(v.app_unlock_enabled());
        assert_eq!(local.read()?.len(), 28);
        // Simulate a disk written by the earlier persistent-unlock version.
        let (legacy, first) = {
            let mut state = v.state()?;
            let room = state.room()?;
            let binding = room.binding.as_ref().unwrap();
            let context = Local::context(binding, &room.header.master)?;
            let ticket = device::wrap(&presence, &context, &room.root)?;
            let legacy = crypto::seal(&binding.key, &context, &ticket)?;
            (legacy, Arc::downgrade(room.sealed.app.as_ref().unwrap()))
        };
        assert_eq!(head, fs::read(v.head_path()?)?);
        v.lock()?;
        assert!(first.upgrade().is_some());
        drop(v);
        assert!(first.upgrade().is_none());
        store::atomic(&local.quick, &legacy)?;
        let v = Vault::open(dir.path())?;
        assert!(matches!(*v.state()?, State::Cold));
        assert!(!v.app_unlock_enabled());
        assert!(v.prepare_app_unlock().is_err());
        assert_eq!(v.unlock_app_system().unwrap_err().to_string(), "locked");
        assert_eq!(
            v.unlock_app_on(&silent, &presence).unwrap_err().to_string(),
            "locked"
        );
        assert!(v.read(&id, None).is_err());
        assert!(v.password_room(&head, "wrong!", &silent, &Cancel).is_err());
        assert_eq!(legacy, local.read()?);
        assert!(matches!(*v.state()?, State::Cold));
        let room = v.password_room(&head, "master", &silent, &Cancel)?;
        let pref = local.read()?;
        assert!(local.enabled(&room, &pref));
        assert_eq!(pref.len(), 28);
        assert_ne!(legacy, pref);
        v.activate_room(&mut *v.state()?, room, head.clone(), true)?;
        v.configure_app(None, &silent, &presence)?;
        v.lock()?;
        assert_eq!(
            v.unlock_app_on(&silent, &Cancel).unwrap_err().to_string(),
            "system_cancelled"
        );
        assert!(v.read(&id, None).is_err());
        v.unlock_app_on(&silent, &presence)?;
        assert_eq!(v.read(&id, None)?.body, "fixture");
        {
            let mut guard = v.state()?;
            let room = guard.room()?;
            let master = Master::new(
                &room.header.id.to_string(),
                "changed",
                Tier::Low,
                &room.root,
            )?;
            v.commit_password(room, master, &presence)?;
        }
        v.lock()?;
        let fresh = local.read()?;
        assert_eq!(fresh, pref);
        store::atomic(&local.quick, &legacy)?;
        assert!(v.unlock_app_on(&silent, &presence).is_err());
        store::atomic(&local.quick, &fresh)?;
        v.unlock_app_on(&silent, &presence)?;
        v.configure_app(Some(false), &silent, &presence)?;
        v.configure_app(None, &silent, &presence)?;
        assert!(!v.app_unlock_enabled());
        v.lock()?;
        assert!(v.unlock_app_on(&silent, &presence).is_err());
        let head = fs::read(v.head_path()?)?;
        assert!(v.password_room(&head, "master", &silent, &Cancel).is_err());
        v.password_room(&head, "changed", &silent, &Cancel)?;
        let outer = dir.path().join(&local.outer);
        fs::write(&outer, [])?;
        assert!(
            v.password_room(&head, "wrong!", &silent, &presence)
                .is_err()
        );
        assert!(fs::read(&outer)?.is_empty());
        assert!(v.password_room(&head, "changed", &silent, &Cancel).is_err());
        v.password_room(&head, "changed", &silent, &presence)?;
        assert!(!fs::read(&outer)?.is_empty());
        assert!(!v.app_unlock_enabled());
        v.password_room(&head, "changed", &silent, &Cancel)?;
        Binding::recover(&head, "changed", &recovery)?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn app_unlock_silent_hardware_roundtrip() -> Result<()> {
        if !device::Silent.security().supports_bound() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let v = Vault::open(dir.path())?;
        let _recovery = v.create_bound("master", Tier::Low)?;
        v.prepare_app_unlock()?;
        assert!(v.app_unlock_enabled());
        v.lock()?;
        v.unlock_desktop("master")?;
        v.set_app_unlock(false)?;
        v.lock()?;
        v.unlock_desktop("master")?;
        v.prepare_app_unlock()?;
        assert!(!v.app_unlock_enabled());
        v.set_app_unlock(true)?;
        assert!(v.app_unlock_enabled());
        Ok(())
    }
}
