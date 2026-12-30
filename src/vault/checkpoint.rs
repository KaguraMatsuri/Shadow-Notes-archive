// Local continuity evidence, independent of the selected storage directory.
// This cannot detect simultaneous replacement of both the receipt and vault.
use super::*;
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Mark {
    revision: u64,
    digest: String,
}
impl Mark {
    pub fn new(bytes: &[u8], revision: u64) -> Self {
        Self {
            revision,
            digest: store::digest(bytes),
        }
    }
}
#[derive(Serialize, Deserialize)]
struct Receipt {
    current: Option<Mark>,
    pending: Option<Mark>,
}

#[derive(Default)]
pub(super) struct Checkpoint {
    path: PathBuf,
    current: Option<Mark>,
    pub rejected: Option<String>,
}
impl Checkpoint {
    pub fn new(local: &Path) -> Result<Self> {
        #[cfg(any(test, feature = "desktop-tests"))]
        let base = if local.parent() == Some(std::env::temp_dir().canonicalize()?.as_path()) {
            local
        } else {
            local.parent().context("invalid_target")?
        }
        .to_path_buf();
        #[cfg(not(any(test, feature = "desktop-tests")))]
        let base = crate::data_dir()?;
        Ok(Self {
            path: base
                .join("checkpoints")
                .join(store::digest(local.as_os_str().as_encoded_bytes())),
            ..Default::default()
        })
    }
    fn read(&self) -> Result<Option<Receipt>> {
        match self.path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
            Ok(_) => Ok(Some(
                serde_json::from_slice(&store::read_bounded(&self.path, 1024)?)
                    .context("invalid_data")?,
            )),
        }
    }
    fn write(&self, current: Option<Mark>, pending: Option<Mark>) -> Result<()> {
        let dir = self.path.parent().context("invalid_target")?;
        store::private_directory(dir)?;
        store::atomic(
            &self.path,
            &serde_json::to_vec(&Receipt { current, pending })?,
        )?;
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    }
    pub fn check(&mut self, bytes: &[u8]) -> Result<()> {
        let digest = store::digest(bytes);
        if let Some(r) = self.read()?
            && !r
                .current
                .iter()
                .chain(r.pending.iter())
                .any(|m| m.digest == digest)
        {
            self.rejected = Some(digest);
            anyhow::bail!("rollback_detected");
        }
        Ok(())
    }
    pub fn accept(&mut self, mark: Mark) -> Result<()> {
        if !self
            .read()?
            .is_some_and(|r| r.pending.is_none() && r.current.as_ref() == Some(&mark))
        {
            self.write(Some(mark.clone()), None)?;
        }
        self.current = Some(mark);
        self.rejected = None;
        Ok(())
    }
    pub fn prepare(&self, next: &Mark) -> Result<()> {
        if let Some(last) = &self.current {
            ensure!(next.revision > last.revision, "conflict");
        }
        self.write(self.current.clone(), Some(next.clone()))
    }
    pub fn finish(&mut self, next: Mark) {
        // Once the head is committed a failure must not turn success into
        // a retry. An interrupted two-phase write is reconciled on unlock.
        self.current = Some(next.clone());
        let _ = self.write(Some(next), None);
    }
}
impl Vault {
    pub fn accept_history(&self, password: &str) -> Result<()> {
        self.accept_history_on(password, &device::Silent, &device::System)
    }
    pub(super) fn accept_history_on(
        &self,
        password: &str,
        silent: &dyn device::Device,
        presence: &dyn device::Device,
    ) -> Result<()> {
        let mut state = self.state()?;
        ensure!(
            matches!(*state, State::Cold | State::AppLocked(_) | State::Locked(_)),
            "conflict"
        );
        let head = store::read_head(self.head_path()?)?;
        let digest = store::digest(&head);
        ensure!(
            self.location().checkpoint.rejected.as_ref() == Some(&digest),
            "conflict"
        );
        let room = self.authenticate_device(&head, password, silent, presence)?;
        let dir = self.storage_path();
        for name in room.catalog.objects() {
            ensure!(
                store::file_digest(&store::object_path(&dir, &name, true)?)? == name,
                "invalid_data"
            );
        }
        ensure!(store::read_head(self.head_path()?)? == head, "conflict");
        let mut room = room;
        room.targets = self.load_targets(&room.root);
        let mut loc = self.location();
        loc.checkpoint
            .accept(Mark::new(&head, room.header.revision))?;
        loc.remember(&head);
        *state = State::Active(Box::new(room));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interrupted_publication_resolves_to_exactly_one_head() -> Result<()> {
        for published in [false, true] {
            let tmp = tempfile::tempdir()?;
            let local = tmp.path().join("vault");
            let mut c = Checkpoint::new(&local)?;
            c.accept(Mark::new(b"first", 1))?;
            assert!(c.prepare(&Mark::new(b"fork", 1)).is_err());
            c.prepare(&Mark::new(b"second", 2))?;
            drop(c);
            let mut c = Checkpoint::new(&local)?;
            assert!(c.check(b"neither").is_err());
            let (selected, other, n) = if published {
                ("second", "first", 2)
            } else {
                ("first", "second", 1)
            };
            c.check(selected.as_bytes())?;
            c.accept(Mark::new(selected.as_bytes(), n))?;
            assert!(Checkpoint::new(&local)?.check(other.as_bytes()).is_err());
        }
        Ok(())
    }
}
