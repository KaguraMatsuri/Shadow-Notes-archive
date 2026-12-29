//! Local-only V3 desktop access. Silent hardware can release the outer key,
//! never the catalog root. Only a user-presence key can replace the password.
use super::*;
use auth::device::Device;
use std::io::Read;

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
    fn enroll(
        &self,
        binding: &Binding,
        master: &Master,
        root: &Key,
        device: &dyn Device,
    ) -> Result<()> {
        let context = Self::context(binding, master)?;
        let wrapped = device::wrap(device, &context, root)?;
        store::atomic(
            &self.quick,
            &crypto::seal(&binding.key, &context, &wrapped)?,
        )
    }
    fn read(&self) -> Result<Vec<u8>> {
        let meta = self.quick.symlink_metadata()?;
        ensure!(meta.is_file() && meta.len() <= 16384, "invalid_data");
        Ok(fs::read(&self.quick)?)
    }
}

impl Vault {
    pub fn app_unlock_enabled(&self) -> bool {
        (|| -> Result<bool> {
            let mut prefix = [0; bound::PREFIX];
            File::open(self.head_path()?)?.read_exact(&mut prefix)?;
            let local = Local::new(&self.dir, &store::digest(&prefix));
            Ok(self.dir.join(local.outer).is_file() && local.quick.is_file())
        })()
        .unwrap_or(false)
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
        if initialized && enabled.is_none() {
            return Ok(());
        }
        if !initialized {
            room.sealed.device = Some(self.write_silent(&local, binding, silent)?);
        }
        if enabled == Some(false) {
            match fs::remove_file(&local.quick) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => return Ok(()),
            }
        }
        local.enroll(binding, &room.header.master, &room.root, presence)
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
        let id = store::digest(bytes.get(..bound::PREFIX).context("invalid_data")?);
        let local = Local::new(&self.dir, &id);
        if !self.dir.join(&local.outer).try_exists()? {
            return Binding::unlock(&self.dir, presence, bytes, password);
        }
        let (key, record) = match device::release_record(&self.dir, silent, &local.outer) {
            Ok(key) => key,
            Err(err) if err.to_string() == "system_cancelled" => return Err(err),
            Err(_) => {
                // Only an explicit password attempt may use the original device
                // binding. Never recreate the optional user-presence record.
                let mut room = Binding::unlock(&self.dir, presence, bytes, password)?;
                let binding = room.binding.as_ref().context("invalid_data")?;
                if self.dir.join(&local.outer).symlink_metadata()?.is_file() {
                    // A read-only device must still be able to open its notes.
                    room.sealed.device = self.write_silent(&local, binding, silent).ok();
                }
                return Ok(room);
            }
        };
        let (head, binding) = Binding::decode_head(bytes, key)?;
        let mut room = Room::from_head(head, Unlock::Password(password), Some(binding))?;
        room.sealed.device = Some(record);
        Ok(room)
    }
    pub fn unlock_app_system(&self) -> Result<()> {
        ensure!(
            self.compatibility_warning()?.is_none(),
            "authentication_failed"
        );
        self.unlock_app_on(&device::Silent, &device::System)
    }
    fn unlock_app_on(&self, silent: &dyn Device, presence: &dyn Device) -> Result<()> {
        let mut state = self.state()?;
        ensure!(matches!(*state, State::Cold), "conflict");
        let bytes = fs::read(self.head_path()?)?;
        let id = store::digest(bytes.get(..bound::PREFIX).context("invalid_data")?);
        let local = Local::new(&self.dir, &id);
        let record = local.read()?;
        let (key, outer) = device::release_record(&self.dir, silent, &local.outer)?;
        let (head, binding) = Binding::decode_head(&bytes, key)?;
        let context = Local::context(&binding, &head.header.master)?;
        let wrapped = crypto::open(&binding.key, &context, &record)?;
        let root = device::unwrap_key(presence, &context, &wrapped)?;
        ensure!(
            record == local.read()? && bytes == fs::read(self.head_path()?)?,
            "conflict"
        );
        let mut room = Room::from_head(head, Unlock::Session(root), Some(binding))?;
        room.sealed.device = Some(outer);
        self.activate_room(&mut state, room, bytes, true)
    }
    pub(super) fn commit_password(
        &self,
        room: &mut Room,
        master: Master,
        presence: &dyn Device,
    ) -> Result<()> {
        if let Some(binding) = &room.binding {
            let local = Local::new(&self.dir, &binding.id());
            if local.quick.try_exists()? {
                let old = local.read()?;
                local.enroll(binding, &master, &room.root, presence)?;
                if let Err(error) = room.commit(self, room.catalog.clone(), Some(master)) {
                    store::atomic(&local.quick, &old)?;
                    return Err(error);
                }
                return Ok(());
            }
        }
        room.commit(self, room.catalog.clone(), Some(master))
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
            unreachable!()
        }
        fn open(&self, _: &[u8]) -> Result<Key> {
            anyhow::bail!("system_cancelled")
        }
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
        let old = local.read()?;
        assert_eq!(head, fs::read(v.head_path()?)?);
        v.lock()?;
        drop(v);
        let v = Vault::open(dir.path())?;
        assert_eq!(
            v.unlock_app_on(&silent, &Cancel).unwrap_err().to_string(),
            "system_cancelled"
        );
        assert!(v.read(&id, None).is_err());
        assert!(v.password_room(&head, "wrong!", &silent, &Cancel).is_err());
        v.password_room(&head, "master", &silent, &Cancel)?;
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
        store::atomic(&local.quick, &old)?;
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
