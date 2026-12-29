//! The device receipt belongs to the local vault, not its removable storage.
//! Never copy this record to a backup. Only authenticated V3 heads enter here.
use super::*;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Mark {
    revision: u64,
    digest: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Receipt {
    current: Option<Mark>,
    pending: Option<Mark>,
}

impl Mark {
    fn new(header: &Header, bytes: &[u8]) -> Self {
        Self {
            revision: header.revision,
            digest: store::digest(bytes),
        }
    }
}

#[cfg(all(not(test), target_os = "macos"))]
mod device_store {
    use super::*;
    use security_framework::os::macos::keychain::SecKeychain;
    const SERVICE: &str = "io.github.kaguramatsuri.shadownotes.checkpoint";
    const NOT_FOUND: i32 = -25300;
    pub(super) fn read(account: &str) -> Result<Option<Vec<u8>>> {
        let keychain = SecKeychain::default().context("storage_error")?;
        match keychain.find_generic_password(SERVICE, account) {
            Ok((bytes, _)) => Ok(Some(bytes.to_vec())),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err(e).context("storage_error"),
        }
    }
    pub(super) fn write(account: &str, bytes: &[u8]) -> Result<()> {
        SecKeychain::default()
            .context("storage_error")?
            .set_generic_password(SERVICE, account, bytes)
            .context("storage_error")
    }
}

#[cfg(all(not(test), not(target_os = "macos")))]
mod device_store {
    use super::*;
    pub(super) fn read(_: &str) -> Result<Option<Vec<u8>>> {
        anyhow::bail!("unsupported")
    }
    pub(super) fn write(_: &str, _: &[u8]) -> Result<()> {
        anyhow::bail!("unsupported")
    }
}

// Keep library tests off the user's keychain, including subprocess restarts.
#[cfg(test)]
mod device_store {
    use super::*;
    pub(super) fn read(account: &str) -> Result<Option<Vec<u8>>> {
        match fs::read(account) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    pub(super) fn write(account: &str, bytes: &[u8]) -> Result<()> {
        store::atomic(Path::new(account), bytes)
    }
}

fn account(vault: &Vault, header: &Header) -> String {
    let name = store::digest(
        format!(
            "shadow/3/checkpoint/{}/{}",
            store::digest(vault.dir.as_os_str().as_encoded_bytes()),
            header.id
        )
        .as_bytes(),
    );
    #[cfg(test)]
    return vault.dir.join(name).to_str().unwrap().to_owned();
    #[cfg(not(test))]
    name
}

impl Receipt {
    fn read(key: &str) -> Result<Self> {
        let Some(bytes) = device_store::read(key)? else {
            return Ok(Self::default());
        };
        let value: Self = serde_json::from_slice(&bytes).context("invalid_data")?;
        ensure!(
            (value.current.is_some() || value.pending.is_some())
                && value
                    .current
                    .iter()
                    .chain(&value.pending)
                    .all(|m| m.revision > 0
                        && m.digest.len() == 64
                        && m.digest.bytes().all(|b| b.is_ascii_hexdigit()))
                && value
                    .current
                    .as_ref()
                    .zip(value.pending.as_ref())
                    .is_none_or(|(old, new)| old.revision < new.revision),
            "invalid_data"
        );
        Ok(value)
    }
    fn write(&self, key: &str) -> Result<()> {
        device_store::write(key, &serde_json::to_vec(self)?)
    }
    fn highest(&self) -> u64 {
        self.current
            .iter()
            .chain(&self.pending)
            .map(|m| m.revision)
            .max()
            .unwrap_or_default()
    }
}

pub(super) fn restored_revision(vault: &Vault, header: &Header) -> Result<Option<u64>> {
    let receipt = Receipt::read(&account(vault, header))?;
    // A first restore has no prior local lineage. Preserve the authenticated
    // head verbatim so the source's backup conflict checks still match it.
    if receipt.current.is_none() && receipt.pending.is_none() {
        return Ok(None);
    }
    let revision = receipt
        .highest()
        .max(header.revision)
        .checked_add(1)
        .context("invalid_data")?;
    Ok(Some(revision))
}

pub(super) fn verify(vault: &Vault, header: &Header, bytes: &[u8]) -> Result<()> {
    if header.version != 3 {
        return Ok(());
    }
    let key = account(vault, header);
    let receipt = Receipt::read(&key)?;
    let found = Mark::new(header, bytes);
    if receipt.current.as_ref() == Some(&found) && receipt.pending.is_none() {
        return Ok(());
    }
    // During interruption only the two exact sides of the publication are valid.
    ensure!(
        receipt.current.as_ref() == Some(&found)
            || receipt.pending.as_ref() == Some(&found)
            || found.revision > receipt.highest(),
        "conflict"
    );
    Receipt {
        current: Some(found),
        pending: None,
    }
    .write(&key)
}

pub(super) fn publish(
    vault: &Vault,
    header: &Header,
    bytes: &[u8],
    write: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if header.version != 3 {
        return write();
    }
    let key = account(vault, header);
    let mut receipt = Receipt::read(&key)?;
    let next = Mark::new(header, bytes);
    // A previous publish may have completed while its final keychain update failed.
    if let Some(pending) = receipt.pending.take()
        && vault
            .active_head()
            .is_ok_and(|head| store::digest(&head) == pending.digest)
    {
        receipt.current = Some(pending);
    }
    ensure!(next.revision > receipt.highest(), "conflict");
    receipt.pending = Some(next);
    receipt.write(&key)?;
    write()?;
    receipt.current = receipt.pending.take();
    // The new head is already durable. The prepared record permits recovery
    // if the keychain suddenly locks. Do not report a failed password change.
    let _ = receipt.write(&key);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::bound::tests::Fixture;
    #[test]
    fn checkpoint_restart_rejects_rollback_and_allows_explicit_restore() -> Result<()> {
        const CHILD: &str = "SHADOW_TEST_ROLLBACK_DIR";
        let device = Fixture(Zeroizing::new([39; 32]));
        if let Some(dir) = std::env::var_os(CHILD) {
            let vault = Vault::open(dir)?;
            let bytes = fs::read(vault.head_path()?)?;
            let result = vault.password_room(&bytes, "before", &device, &device);
            assert!(matches!(result, Err(e) if e.to_string()=="conflict"));
            assert!(vault.list().is_err());
            return Ok(());
        }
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
        let highest = v.state()?.room()?.header.revision;
        drop(v);
        fs::write(&path, &old)?;
        let child=std::process::Command::new(std::env::current_exe()?)
            .args(["--exact","vault::checkpoint::tests::checkpoint_restart_rejects_rollback_and_allows_explicit_restore","--format","pretty"])
            .env(CHILD,&dir).output()?;
        assert!(child.status.success(), "{child:?}");
        assert!(String::from_utf8(child.stdout)?.contains("1 passed"));
        let reopened = Vault::open(&dir)?;
        assert!(
            reopened
                .password_room(&old, "before", &device, &device)
                .is_err()
        );
        assert!(reopened.list().is_err());
        fs::write(&path, &current)?;
        reopened.password_room(&current, "changed", &device, &device)?;
        let restore = || backup::Source::local_bound(&backup, &recovery);
        assert!(
            reopened
                .restore_source(restore()?, Unlock::Bound("before", &recovery, &device))
                .is_err()
        );
        drop(reopened);
        fs::remove_file(&path)?;
        let empty = Vault::open(&dir)?;
        empty.restore_source(restore()?, Unlock::Bound("before", &recovery, &device))?;
        assert!(empty.state()?.room()?.header.revision > highest);
        assert_eq!(fs::read(copies.join("current"))?, old);
        drop(empty);
        let restored = Vault::open(&dir)?;
        restored.password_room(&fs::read(&path)?, "before", &device, &device)?;
        assert!(
            restored
                .password_room(&current, "changed", &device, &device)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn checkpoint_interruption_accepts_only_known_heads() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let v = Vault::open(tmp.path())?;
        let device = Fixture(crypto::new_key());
        v.initialize(
            "master",
            Tier::Low,
            3,
            None,
            Some((Binding::new(&crypto::new_key())?, &device)),
        )?;
        let mut header = v.state()?.room()?.header.clone();
        let old = v.active_head()?;
        let key = account(&v, &header);
        let mut next = header.clone();
        next.revision += 1;
        assert!(publish(&v, &next, b"new", || anyhow::bail!("storage_error")).is_err());
        assert!(verify(&v, &header, b"other").is_err());
        assert!(verify(&v, &next, b"other").is_err());
        verify(&v, &header, &old)?;
        assert!(publish(&v, &next, b"new", || anyhow::bail!("storage_error")).is_err());
        verify(&v, &next, b"new")?;
        assert!(verify(&v, &header, &old).is_err());
        header.revision += 1;
        assert!(verify(&v, &header, &old).is_err());
        device_store::write(&key, b"bad")?;
        assert!(verify(&v, &next, b"new").is_err());
        Ok(())
    }
}
