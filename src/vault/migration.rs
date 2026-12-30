//! Desktop V1 upgrade and independent V3 copies. Staging stays private
//! until the new catalog and all of its objects have been checked.
use super::*;
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

#[derive(Clone, PartialEq, Eq, Zeroize, serde::Serialize, serde::Deserialize)]
#[zeroize(drop)]
pub struct MigrationPrompt {
    pub title: String,
    pub attachment: Option<String>,
}

/// A borrowed prompt for just the factor needed by the current conversion.
pub enum UpgradePassword<'a> {
    Folder(&'a str),
    Note(&'a str),
    Attachment { note: &'a str, name: &'a str },
}

impl RecoverySetup {
    /// Activate the independent copy only after validation, device enrollment
    /// and, if applicable, relocation to the user's selected storage parent.
    pub fn upgrade_active(
        &mut self,
        source: &Vault,
        password: &str,
        entered: &[u8; 32],
        ask: impl FnMut(UpgradePassword<'_>) -> Result<Zeroizing<String>>,
        verifying: impl FnOnce(),
    ) -> Result<Vault> {
        let parent = source.dir.parent().context("invalid_target")?;
        ensure!(source.dir == parent.join("vault"), "invalid_target");
        let marker = parent.join(ACTIVE);
        ensure!(!marker.try_exists()?, "conflict");
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let staged = builder.prefix("").rand_bytes(32).tempdir_in(parent)?;
        let target = Vault::open(staged.path())?;
        let revision = source.state()?.room()?.header.revision;
        let storage = source.storage_path();
        self.convert(
            (source, &target),
            password,
            entered,
            &device::System,
            ask,
            verifying,
        )?;
        target.save_list_preferences(&source.list_preferences())?;
        let mut pointer = tempfile::NamedTempFile::new_in(parent)?;
        pointer.write_all(
            staged
                .path()
                .file_name()
                .context("invalid_target")?
                .as_encoded_bytes(),
        )?;
        pointer.as_file().sync_all()?;
        if storage != source.dir {
            target.relocate(storage.parent().context("invalid_target")?)?;
        }
        // The old directory is untouched. A partial or competing upgrade
        // must never replace an existing selection.
        #[cfg(unix)]
        let directory = File::open(parent)?;
        #[cfg(unix)]
        directory.sync_all()?;
        let mut guard = source.state()?;
        ensure!(
            guard.room()?.header.revision == revision && source.storage_path() == storage,
            "conflict"
        );
        source.active_head()?;
        pointer.persist_noclobber(marker)?;
        let _ = staged.keep();
        // Publication is final. Do not discard the selected vault on a late sync error.
        #[cfg(unix)]
        let _ = directory.sync_all();
        Ok(target)
    }

    /// Copy into an independent, empty vault. The application chooses whether
    /// to switch to that vault after success. The source is never modified.
    pub fn upgrade(
        &mut self,
        source: &Vault,
        target: &Vault,
        password: &str,
        entered: &[u8; 32],
        ask: impl FnMut(UpgradePassword<'_>) -> Result<Zeroizing<String>>,
    ) -> Result<()> {
        self.upgrade_on((source, target), password, entered, &device::System, ask)
    }

    pub(super) fn upgrade_on(
        &mut self,
        vaults: (&Vault, &Vault),
        password: &str,
        entered: &[u8; 32],
        device: &dyn device::Device,
        ask: impl FnMut(UpgradePassword<'_>) -> Result<Zeroizing<String>>,
    ) -> Result<()> {
        self.convert(vaults, password, entered, device, ask, || {})
    }

    fn convert(
        &mut self,
        (source, target): (&Vault, &Vault),
        password: &str,
        entered: &[u8; 32],
        device: &dyn device::Device,
        mut ask: impl FnMut(UpgradePassword<'_>) -> Result<Zeroizing<String>>,
        verifying: impl FnOnce(),
    ) -> Result<()> {
        ensure!(device.security().supports_bound(), "unsupported");
        ensure!(!target.exists(), "already_exists");
        let (dir, original, cancelled) = {
            let mut state = source.state()?;
            let active = state.room()?;
            ensure!(active.binding.is_none(), "unsupported");
            (
                source.storage_path(),
                source.active_head()?,
                active.cancelled.clone(),
            )
        };
        for base in [&source.dir, &dir] {
            ensure!(
                !target.dir.starts_with(base) && !base.starts_with(&target.dir),
                "invalid_target"
            );
        }
        let mut room = Room::decrypt(&original, Unlock::Password(password))?;
        let binding = self.take_confirmed(entered)?;
        let stage = tempfile::tempdir_in(&target.dir)?;
        let stopped = || cancelled.load(Ordering::Acquire);
        let mut secret = |request: UpgradePassword<'_>| {
            ensure!(!stopped(), "locked");
            let value = ask(request)?;
            ensure!(!stopped(), "locked");
            Ok(value)
        };
        let new_root = crypto::new_key();
        let mut next = room.catalog.copy_folders(&room.root, &new_root, |path| {
            secret(UpgradePassword::Folder(path))
        })?;
        for (id, old) in &room.catalog.rows {
            ensure!(!stopped(), "locked");
            let parent = next.parent_key(&new_root, old.entry.folder_id.as_deref())?;
            let row = room.copy_bound_row(old, &dir, stage.path(), parent, &mut secret)?;
            next.rows.insert(id.clone(), row);
        }
        next.seal_except(None)?;
        next.validate_locks()?;
        let id = Uuid::new_v4();
        room.header = Header {
            version: 3,
            id,
            revision: 1,
            authorization_epoch: None,
            folder_locks: !next.locks.is_empty(),
            recovery: None,
            master: Master::new(
                &id.to_string(),
                password,
                room.header.master.stretch.tier,
                &new_root,
            )?,
        };
        room.catalog = next;
        room.root = new_root.into();
        room.binding = Some(binding);
        let bytes = room.bytes(&room.catalog, &room.header)?;
        verifying();
        let checked = Binding::recover(&bytes, password, &Zeroizing::new(*entered))?;
        ensure!(checked.bytes_match(&room)?, "invalid_data");
        let mut names = checked.catalog.objects();
        for hash in &names {
            ensure!(!stopped(), "locked");
            ensure!(
                store::file_digest(&stage.path().join(hash))? == *hash,
                "invalid_data"
            );
        }
        let binding = checked.binding.as_ref().context("invalid_data")?;
        ensure!(!stopped(), "locked");
        binding.bind(stage.path(), device)?;
        ensure!(names.insert(binding.id()), "invalid_data");
        // No UI callbacks or biometric operations under either session lock.
        let _source = source.state()?;
        ensure!(
            !stopped() && source.storage_path() == dir && source.active_head()? == original,
            "conflict"
        );
        let mut state = target.state()?;
        ensure!(
            !target.exists() && matches!(*state, State::Cold),
            "already_exists"
        );
        let mut installed = Vec::new();
        let publish = (|| {
            for name in names {
                let path = target.dir.join(&name);
                fs::hard_link(stage.path().join(&name), &path)?;
                installed.push(path);
            }
            #[cfg(unix)]
            File::open(&target.dir)?.sync_all()?;
            target.location().publish(
                &target.dir.join(store::head(true)),
                &bytes,
                Some(checked.header.revision),
            )
        })();
        if let Err(err) = publish {
            for path in installed {
                let _ = fs::remove_file(path);
            }
            return Err(err);
        }
        *state = State::Active(Box::new(checked));
        Ok(())
    }
}

const ACTIVE: &str = "vault-active";

impl Vault {
    /// Both desktop and CLI use this selector only for the application default.
    /// Missing, malformed or offline selected copies must never open as a new vault.
    pub fn open_active(parent: impl AsRef<Path>) -> Result<Self> {
        let parent = parent.as_ref();
        let path = parent.join(ACTIVE);
        match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let original = Self::open(parent.join("vault"))?;
                // Another process may have switched before we took the lease.
                ensure!(!path.try_exists()?, "conflict");
                return Ok(original);
            }
            Err(e) => return Err(e.into()),
            Ok(meta) => ensure!(meta.is_file() && meta.len() == 32, "invalid_data"),
        }
        let name = fs::read_to_string(path)?;
        ensure!(
            name.len() == 32 && name.bytes().all(|b| b.is_ascii_alphanumeric()),
            "invalid_data"
        );
        let selected = parent.join(name);
        ensure!(
            selected.symlink_metadata().is_ok_and(|m| m.is_dir())
                && ["current", "location"].iter().any(|name| selected
                    .join(name)
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_file())),
            "storage_offline"
        );
        let vault = Self::open(selected)?;
        ensure!(vault.exists(), "storage_offline");
        Ok(vault)
    }

    pub fn is_bound(&self) -> Result<bool> {
        Ok(self.state()?.room()?.binding.is_some())
    }
}

impl Room {
    fn copy_bound_row(
        &self,
        old: &Row,
        dir: &Path,
        stage: &Path,
        parent: &Key,
        ask: &mut impl FnMut(UpgradePassword<'_>) -> Result<Zeroizing<String>>,
    ) -> Result<Row> {
        let id = &old.entry.id;
        let password = old
            .key
            .protected()
            .then(|| ask(UpgradePassword::Note(&old.entry.title)))
            .transpose()?;
        let pw = password.as_ref().map(|p| p.as_str());
        let key = old
            .key
            .unlock(self.note_parent(old)?, &note_context(id), pw)?;
        let new_key = crypto::new_key();
        let mut row = old.clone();
        row.opaque = true;
        row.index = None;
        row.key = old.key.renew(parent, &note_context(id), pw, &new_key)?;
        drop(password);
        let reader = self
            .v2()
            .then(|| codec::Reader::open(dir, old, &key))
            .transpose()?;
        let mut text = if let Some(reader) = &reader {
            reader.text(&key, &|| false)?
        } else {
            let text: Text = store::decode(&key, &body_context(id), &store::get(dir, &old.body)?)?;
            ensure!(
                text.files.iter().map(|p| &p.object).eq(old.files.iter()),
                "invalid_data"
            );
            text
        };
        let mut keys = Vec::new();
        for part in &mut text.files {
            let context = file_context(part.owner(id), &part.info.id);
            if reader.is_none() {
                let secret = part
                    .key
                    .protected()
                    .then(|| {
                        ask(UpgradePassword::Attachment {
                            note: &old.entry.title,
                            name: &part.info.name,
                        })
                    })
                    .transpose()?;
                keys.push(
                    part.key
                        .unlock(&key, &context, secret.as_ref().map(|p| p.as_str()))?,
                );
            }
            // Keep the independent attachment factor and rewrap only its parent.
            part.key = part.key.reparent(&key, &new_key, &context)?;
        }
        let loaded = Loaded::new(new_key, text);
        if let Some(reader) = reader {
            codec::write_from(stage, &mut row, &loaded, vec![], Some(&reader))?.keep();
            verify_text(stage, &row, &loaded)?;
        } else {
            convert(dir, stage, &mut row, loaded, &keys)?;
        }
        Ok(row)
    }
}

pub(super) struct Migration {
    room: Room,
    original: Vec<u8>,
    objects: BTreeSet<String>,
    staging: tempfile::TempDir,
    todo: Vec<String>,
    keys: Vec<Key>,
}

impl Vault {
    #[cfg(feature = "desktop-tests")]
    #[doc(hidden)]
    pub fn create_legacy_fixture(&self, password: &str) -> Result<()> {
        self.create_version(password, Tier::Low, 1)
    }

    pub fn unlock_desktop(&self, password: &str) -> Result<Option<MigrationPrompt>> {
        let mut guard = self.state()?;
        ensure!(
            matches!(*guard, State::Cold | State::AppLocked(_) | State::Locked(_)),
            "conflict"
        );
        if self.head_path()? == self.storage_path().join(store::head(true)) {
            self.activate(&mut guard, Unlock::Password(password), true)?;
            return Ok(None);
        }
        let original = store::read_head(self.dir.join(store::HEAD))?;
        let mut room = Room::decrypt(&original, Unlock::Password(password))?;
        ensure!(!room.v2(), "invalid_data");
        // An incomplete V1 restore remains readable in its original format.
        // Never drop missing references or publish an incomplete upgrade.
        for row in room.catalog.rows.values() {
            for hash in &row.files {
                if !store::path(&self.dir, hash)?.try_exists()? {
                    room.preload(&self.dir)?;
                    room.targets = self.load_targets(&room.root);
                    self.location().remember(&original);
                    *guard = State::Active(Box::new(room));
                    return Ok(None);
                }
            }
        }
        let migration = Migration {
            objects: room.catalog.objects(),
            todo: room.catalog.rows.keys().rev().cloned().collect(),
            room,
            original,
            keys: vec![],
            staging: tempfile::tempdir_in(&self.dir)?,
        };
        *guard = State::Migrating(Box::new(migration));
        self.advance_upgrade(&mut guard, None)
    }

    pub fn continue_upgrade(&self, password: &str) -> Result<Option<MigrationPrompt>> {
        let mut guard = self.state()?;
        self.advance_upgrade(&mut guard, Some(password))
    }

    pub fn cancel_upgrade(&self) {
        if let Ok(mut guard) = self.state()
            && matches!(*guard, State::Migrating(_))
        {
            *guard = State::Cold;
        }
    }

    fn advance_upgrade(
        &self,
        state: &mut State,
        password: Option<&str>,
    ) -> Result<Option<MigrationPrompt>> {
        let State::Migrating(m) = state else {
            return Err(anyhow!("locked"));
        };
        let result = m.advance(self, password);
        match result {
            Ok(Some(prompt)) => Ok(Some(prompt)),
            Ok(None) => {
                let State::Migrating(m) = std::mem::take(state) else {
                    unreachable!()
                };
                *state = State::Active(Box::new(m.room));
                Ok(None)
            }
            Err(err) => {
                if !matches!(
                    err.to_string().as_str(),
                    "invalid_password" | "password_required"
                ) {
                    *state = State::Cold;
                }
                Err(err)
            }
        }
    }
}

impl Migration {
    fn advance(
        &mut self,
        vault: &Vault,
        mut password: Option<&str>,
    ) -> Result<Option<MigrationPrompt>> {
        while let Some(id) = self.todo.last() {
            let row = &self.room.catalog.rows[id];
            if !self.room.cache.contains_key(id) {
                if row.entry.protected && password.is_none() {
                    return Ok(Some(MigrationPrompt {
                        title: row.entry.title.clone(),
                        attachment: None,
                    }));
                }
                self.room.load(&vault.dir, id, password.take())?;
            }
            let row = &self.room.catalog.rows[id];
            let loaded = &self.room.cache[id];
            while let Some(part) = loaded.text.files.get(self.keys.len()) {
                let secret = if part.key.protected() {
                    if password.is_none() {
                        return Ok(Some(MigrationPrompt {
                            title: row.entry.title.clone(),
                            attachment: Some(part.info.name.clone()),
                        }));
                    }
                    password.take()
                } else {
                    None
                };
                self.keys.push(part.key.unlock(
                    &loaded.key,
                    &file_context(part.owner(id), &part.info.id),
                    secret,
                )?);
            }
            let loaded = self.room.cache.remove(id).context("invalid_data")?;
            let row = self.room.catalog.rows.get_mut(id).context("not_found")?;
            convert(&vault.dir, self.staging.path(), row, loaded, &self.keys)?;
            self.keys.clear();
            self.todo.pop();
        }
        self.publish(vault)?;
        Ok(None)
    }

    fn publish(&mut self, vault: &Vault) -> Result<()> {
        let dir = &vault.dir;
        let old_head = dir.join(store::HEAD);
        let current = dir.join(store::head(true));
        ensure!(
            store::read_head(&old_head)? == self.original && !current.try_exists()?,
            "conflict"
        );
        let room = &mut self.room;
        room.header.version = 2;
        room.header.revision = room
            .header
            .revision
            .checked_add(1)
            .context("invalid_data")?;
        room.targets = vault.load_targets(&room.root);
        let head = room.bytes(&room.catalog, &room.header)?;
        let checked = Room::decrypt(&head, Unlock::Session(room.root.clone()))?;
        ensure!(checked.bytes_match(room)?, "invalid_data");
        drop(checked);
        // Preserve the old encrypted files together. Removing the source files
        // happens only after publication, so a failed upgrade is retryable.
        let backup = tempfile::Builder::new()
            .prefix("vault-v1-backup-")
            .tempdir_in(dir)?;
        for hash in &self.objects {
            let name = store::package_name(hash)?;
            let src = dir.join(&name);
            ensure!(src.symlink_metadata()?.is_file(), "invalid_data");
            let copy = backup.path().join(name);
            fs::copy(src, &copy)?;
            File::open(&copy)?.sync_all()?;
            ensure!(store::file_digest(&copy)? == *hash, "invalid_data");
        }
        store::atomic(&backup.path().join(store::HEAD), &self.original)?;
        #[cfg(unix)]
        File::open(backup.path())?.sync_all()?;
        for hash in room.catalog.objects() {
            let src = store::object_path(self.staging.path(), &hash, true)?;
            let dst = store::object_path(dir, &hash, true)?;
            // A staged package can wait on disk while another note is unlocked.
            ensure!(store::file_digest(&src)? == hash, "invalid_data");
            fs::hard_link(src, dst)?;
        }
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        ensure!(
            store::read_head(&old_head)? == self.original && !current.try_exists()?,
            "conflict"
        );
        let _backup = backup.keep();
        store::atomic(&current, &head)?;
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        if fs::remove_file(old_head).is_ok() {
            for hash in &self.objects {
                if let Ok(path) = store::path(dir, hash) {
                    let _ = fs::remove_file(path);
                }
            }
        }
        vault.location().remember(&head);
        vault.schedule(room, head, false);
        Ok(())
    }
}

impl Room {
    fn bytes_match(&self, other: &Self) -> Result<bool> {
        Ok(Zeroizing::new(serde_json::to_vec(&self.catalog)?)
            == Zeroizing::new(serde_json::to_vec(&other.catalog)?))
    }
}

fn convert(
    dir: &Path,
    stage: &Path,
    row: &mut Row,
    mut loaded: Loaded,
    keys: &[Key],
) -> Result<()> {
    let id = &row.entry.id;
    let mut hashes: Vec<_> = keys.iter().map(|_| Sha256::new()).collect();
    let mut inputs = Vec::new();
    for ((part, key), hash) in loaded.text.files.iter_mut().zip(keys).zip(&mut hashes) {
        let context = file_context(part.owner(id), &part.info.id);
        let path = store::path(dir, &part.object)?;
        ensure!(path.symlink_metadata()?.is_file(), "invalid_data");
        let reader = LegacyReader {
            path,
            source: None,
            context,
            size: part.info.size,
            offset: 0,
            done: false,
            key,
            hash,
        };
        inputs.push(codec::Input {
            id: part.info.id.clone(),
            mime: None,
            key: key.clone(),
            reader: Box::new(reader),
        });
        part.object.clear();
    }
    row.files.clear();
    if !row.entry.protected {
        row.snippet = snippet(&loaded.text);
    }
    codec::write(stage, row, &loaded, inputs)?.keep();
    let reader = verify_text(stage, row, &loaded)?;
    for ((part, key), expected) in loaded.text.files.iter().zip(keys).zip(hashes) {
        let mut actual = Sha256::new();
        reader.verify_attachment(&row.entry.id, part, key, &mut actual)?;
        ensure!(actual.finalize() == expected.finalize(), "invalid_data");
    }
    Ok(())
}

fn verify_text(stage: &Path, row: &Row, loaded: &Loaded) -> Result<codec::Reader> {
    let reader = codec::Reader::open(stage, row, &loaded.key)?;
    let verified = reader.text(&loaded.key, &|| false)?;
    // Folder ownership lives in the encrypted catalog only. Check it in
    // the complete catalog round trip, separately from portable note data.
    let mut expected_entry = row.entry.clone();
    expected_entry.folder_id = None;
    ensure!(
        reader.entry() == &expected_entry
            && reader.created() == row.created
            && Zeroizing::new(serde_json::to_vec(&loaded.text)?)
                == Zeroizing::new(serde_json::to_vec(&verified)?),
        "invalid_data"
    );
    Ok(reader)
}

// The encoder reads exact blocks, then probes for EOF. Authenticate even
// zero-length V1 files, and never write a plaintext attachment to disk.
struct LegacyReader<'a> {
    path: PathBuf,
    source: Option<File>,
    context: String,
    size: u64,
    offset: u64,
    done: bool,
    key: &'a Key,
    hash: &'a mut Sha256,
}
impl Read for LegacyReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.source.is_none() {
            self.source = Some(File::open(&self.path)?);
        }
        let source = self.source.as_mut().unwrap();
        let block = store::legacy_block(source, self.size, self.offset, self.key, &self.context)
            .map_err(io::Error::other)?;
        let n = block.len();
        if buf.len() < n {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        buf[..n].copy_from_slice(&block);
        self.hash.update(&block);
        self.offset += n as u64;
        if self.offset == self.size {
            if source.read(&mut [0; 1])? != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.done = true;
            self.source = None;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn legacy(path: &Path) -> Result<Vault> {
        let v = Vault::open(path)?;
        v.create_version("master", Tier::Low, 1)?;
        Ok(v)
    }

    #[test]
    fn active_copy_reopens_at_selected_storage_and_keeps_original_intact() -> Result<()> {
        if device::DeviceSecurity::current() != device::DeviceSecurity::Native {
            return Ok(());
        }
        let base = tempdir()?;
        let external = tempdir()?;
        let source = Vault::open_active(base.path())?;
        source.create("fixture", Tier::Low)?;
        let saved = source.save(&Note {
            body: "content\n  ".into(),
            ..Default::default()
        })?;
        source.save_list_preferences(&ListPreferences {
            reverse: true,
            ..Default::default()
        })?;
        source.relocate(external.path())?;
        let old = source.storage_path();
        let original = source.active_head()?;
        let (mut setup, key) = RecoverySetup::generate()?;
        let mut checked = false;
        let copy = setup.upgrade_active(
            &source,
            "fixture",
            &key,
            |_| unreachable!(),
            || {
                assert!(!base.path().join(ACTIVE).exists());
                checked = true;
            },
        )?;
        assert!(checked && copy.is_bound()? && copy.list_preferences().reverse);
        let new = copy.storage_path();
        assert_ne!(new, old);
        assert_eq!(new.parent(), old.parent());
        assert_eq!(copy.read(&saved.entry.id, None)?.body, saved.body);
        assert_eq!(source.active_head()?, original);
        assert!(Vault::open_active(base.path()).is_err());
        let marker = fs::read(base.path().join(ACTIVE))?;
        assert_eq!(marker.len(), 32);
        let (mut again, another) = RecoverySetup::generate()?;
        assert!(
            again
                .upgrade_active(
                    &source,
                    "fixture",
                    &another,
                    |_| unreachable!(),
                    || unreachable!()
                )
                .is_err()
        );
        assert_eq!(fs::read(base.path().join(ACTIVE))?, marker);
        drop(copy);
        drop(source);
        let reopened = Vault::open_active(base.path())?;
        assert!(reopened.exists() && reopened.list_preferences().reverse);
        assert_eq!(reopened.storage_path(), new);
        let bytes = fs::read(reopened.head_path()?)?;
        let mut room = Binding::recover(&bytes, "fixture", &key)?;
        room.preload(&new)?;
        assert_eq!(room.catalog.rows.len(), 1);
        drop(reopened);
        let offline = external.path().join("unmounted");
        fs::rename(&new, &offline)?;
        let offline_vault = Vault::open_active(base.path())?;
        assert!(offline_vault.exists() && offline_vault.head_path().is_err());
        assert!(!new.exists());
        let retained = Vault::open(base.path().join("vault"))?;
        retained.unlock("fixture")?;
        assert!(!retained.is_bound()?);
        assert_eq!(retained.active_head()?, original);
        assert_eq!(retained.read(&saved.entry.id, None)?.body, saved.body);
        Ok(())
    }

    #[test]
    fn active_selector_rejects_malformed_missing_and_linked_directories() -> Result<()> {
        let base = tempdir()?;
        let source = Vault::open_active(base.path())?;
        source.create("fixture", Tier::Low)?;
        drop(source);
        let name = "a".repeat(32);
        for invalid in ["", "../vault", &".".repeat(32), &name] {
            fs::write(base.path().join(ACTIVE), invalid)?;
            assert!(Vault::open_active(base.path()).is_err());
        }
        assert!(!base.path().join(&name).exists());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.path().join("vault"), base.path().join(name))?;
            assert!(Vault::open_active(base.path()).is_err());
        }
        Ok(())
    }

    #[test]
    fn protected_migration_is_retryable_and_preserves_attachments() -> Result<()> {
        let tmp = tempdir()?;
        let path = tmp.path().join("vault");
        let v = legacy(&path)?;
        let n = Note {
            body: "text   \n标题".into(),
            remarks: "remarks".into(),
            ..Default::default()
        };
        let saved = v.save(&n)?;
        let id = &saved.entry.id;
        let f = tmp.path().join("photo.jpg");
        let payload = vec![0x51; store::CHUNK + 71];
        fs::write(&f, &payload)?;
        let photo = v.add_attachment(id, &f, Some("photo"), Tier::Low)?;
        let empty = tmp.path().join("empty");
        fs::write(&empty, [])?;
        let other = v.add_attachment(id, &empty, None, Tier::Low)?;
        let copy = v.duplicate_note(id, "note", Tier::Low)?;
        let duplicate = &copy.entry.id;
        v.protect(id, None, None, Some("note"), Tier::Low)?;
        drop(v);
        let original = fs::read(path.join(store::HEAD))?;
        let v = Vault::open(&path)?;
        assert!(v.unlock_desktop("wrong").is_err());
        assert!(v.unlock_desktop("master")?.unwrap().attachment.is_none());
        assert!(v.continue_upgrade("wrong").is_err());
        assert!(v.list().is_err());
        let prompt = v.continue_upgrade("note")?.unwrap();
        assert_eq!(prompt.attachment.as_deref(), Some("photo.jpg"));
        assert!(v.continue_upgrade("wrong").is_err());
        assert!(v.continue_upgrade("photo")?.is_some());
        v.cancel_upgrade();
        assert!(!path.join("current").exists());
        assert_eq!(fs::read(path.join(store::HEAD))?, original);
        let mut prompt = v.unlock_desktop("master")?;
        let mut prompts = 0;
        while let Some(p) = prompt {
            prompts += 1;
            prompt = v.continue_upgrade(if p.attachment.is_some() {
                "photo"
            } else {
                "note"
            })?;
        }
        assert_eq!(prompts, 4);
        v.verify()?;
        assert!(v.list()?.iter().all(|n| n.preview.is_empty()));
        assert!(path.join("current").is_file());
        assert!(!path.join(store::HEAD).exists());
        assert!(v.read(id, None).is_err());
        for note in [id, duplicate] {
            let loaded = v.read(note, Some("note"))?;
            assert_eq!(loaded.body, n.body);
            assert_eq!(loaded.remarks, n.remarks);
            assert!(v.attachment_range(note, &photo.id, None, 0..1).is_err());
            assert_eq!(
                *v.attachment_range(note, &photo.id, Some("photo"), 0..payload.len() as u64)?,
                payload
            );
            assert!(v.attachment_range(note, &other.id, None, 0..0)?.is_empty());
        }
        let head = fs::read(path.join("current"))?;
        drop(v);
        let v = Vault::open(&path)?;
        assert!(v.unlock_desktop("master")?.is_none());
        assert_eq!(fs::read(path.join("current"))?, head);
        assert!(!v.cached(id));
        let backup = fs::read_dir(&path)?
            .flatten()
            .find(|d| {
                d.file_name()
                    .to_string_lossy()
                    .starts_with("vault-v1-backup-")
            })
            .unwrap()
            .path();
        assert_eq!(fs::read(backup.join(store::HEAD))?, original);
        let old = Vault::open(backup)?;
        old.unlock("master")?;
        old.verify()?;
        assert_eq!(old.read(id, Some("note"))?.body, n.body);
        Ok(())
    }

    #[test]
    fn corrupt_object_never_publishes_new_head() -> Result<()> {
        let tmp = tempdir()?;
        let v = legacy(tmp.path())?;
        let id = v.save(&Note::default())?.entry.id;
        let row = v.state()?.room()?.catalog.rows[&id].clone();
        drop(v);
        let old = fs::read(tmp.path().join(store::HEAD))?;
        let path = store::path(tmp.path(), &row.body)?;
        let bytes = fs::read(&path)?;
        fs::write(&path, [0])?;
        let v = Vault::open(tmp.path())?;
        assert!(v.unlock_desktop("master").is_err());
        assert!(v.list().is_err());
        assert_eq!(fs::read(tmp.path().join(store::HEAD))?, old);
        assert!(!tmp.path().join("current").exists());
        fs::write(path, bytes)?;
        assert!(v.unlock_desktop("master")?.is_none());
        assert_eq!(v.list()?.len(), 1);
        Ok(())
    }
}
