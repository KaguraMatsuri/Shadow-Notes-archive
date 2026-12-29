//! Desktop V1 upgrade. Nothing in staging is visible to the library or backup
//! workers until all dependencies have been checked and the V2 head is durable.
use super::*;
use sha2::{Digest, Sha256};
use std::io::{self, Read};

#[derive(Clone, PartialEq, Eq, Zeroize)]
#[zeroize(drop)]
pub struct MigrationPrompt {
    pub title: String,
    pub attachment: Option<String>,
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
        ensure!(matches!(*guard, State::Cold | State::Locked(_)), "conflict");
        if self.head_path()? == self.storage_path().join(store::head(true)) {
            self.activate(&mut guard, Unlock::Password(password), true)?;
            return Ok(None);
        }
        let original = fs::read(self.dir.join(store::HEAD))?;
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
            fs::read(&old_head)? == self.original && !current.try_exists()?,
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
            fs::read(&old_head)? == self.original && !current.try_exists()?,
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
    codec::write(stage, row, &loaded, inputs)?;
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
    for ((part, key), expected) in verified.files.iter().zip(keys).zip(hashes) {
        let mut actual = Sha256::new();
        reader.verify_attachment(&row.entry.id, part, key, &mut actual)?;
        ensure!(actual.finalize() == expected.finalize(), "invalid_data");
    }
    Ok(())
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
