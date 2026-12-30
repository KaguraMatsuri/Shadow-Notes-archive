//! Immutable encrypted objects. Publishing the single authenticated head is the
//! commit point; no reader needs to observe a partially rewritten package.
use crate::crypto::{self, Key};
use anyhow::{Result, anyhow, ensure};
use atomic_write_file::AtomicWriteFile;
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU8, AtomicU64, Ordering},
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub(crate) const MAX_HEAD: u64 = 128 * 1024 * 1024;

pub(crate) const HEAD: &str = "current.snh";
pub(crate) fn head(v2: bool) -> &'static str {
    if v2 { "current" } else { HEAD }
}
pub(crate) const CHUNK: usize = 1024 * 1024;

/// Per-operation progress. A cancellation and the final publication race for
/// the same state so an accepted cancellation cannot later report success.
type ProgressHook = Box<dyn Fn((u64, u64), bool) -> bool + Send + Sync>;
#[derive(Default)]
pub struct AttachmentTransfer {
    hook: Option<ProgressHook>,
    state: AtomicU8,
    total: AtomicU64,
    completed: AtomicU64,
}

impl AttachmentTransfer {
    #[cfg(unix)]
    pub(crate) fn observed(hook: ProgressHook) -> Self {
        Self {
            hook: Some(hook),
            ..Self::default()
        }
    }
    #[cfg(unix)]
    pub(crate) fn report(&self, (done, total): (u64, u64), publish: bool) -> Result<()> {
        self.completed.store(done, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
        ensure!(self.cancellable(), "cancelled");
        if publish {
            self.publish()?;
        }
        Ok(())
    }
    fn poll(&self, publish: bool) -> bool {
        self.cancellable()
            && self
                .hook
                .as_ref()
                .is_none_or(|f| f(self.progress(), publish))
    }
    const RUNNING: u8 = 0;
    const CANCELLED: u8 = 1;
    const PUBLISHING: u8 = 2;

    pub fn progress(&self) -> (u64, u64) {
        (
            self.completed.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
        )
    }
    pub fn cancellable(&self) -> bool {
        self.state.load(Ordering::Acquire) == Self::RUNNING
    }
    pub fn cancelled(&self) -> bool {
        self.state.load(Ordering::Acquire) == Self::CANCELLED
    }
    pub fn cancel(&self) -> bool {
        self.state
            .compare_exchange(
                Self::RUNNING,
                Self::CANCELLED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
    pub(crate) fn publish(&self) -> Result<()> {
        ensure!(self.poll(true), "cancelled");
        ensure!(
            self.state
                .compare_exchange(
                    Self::RUNNING,
                    Self::PUBLISHING,
                    Ordering::AcqRel,
                    Ordering::Acquire
                )
                .is_ok(),
            "cancelled"
        );
        Ok(())
    }
    pub(crate) fn track<T>(&self, stream: T, size: u64) -> Tracked<'_, T> {
        self.total.fetch_add(size, Ordering::Relaxed);
        Tracked {
            stream,
            transfer: self,
            session: None,
        }
    }
}
pub(crate) struct Tracked<'a, T> {
    stream: T,
    transfer: &'a AttachmentTransfer,
    session: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}
impl<T> Tracked<'_, T> {
    pub(crate) fn in_session(
        mut self,
        session: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.session = Some(session);
        self
    }
}
impl<R: Read> Read for Tracked<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.transfer.poll(false) {
            return Err(io::Error::other("cancelled"));
        }
        if self
            .session
            .as_ref()
            .is_some_and(|s| s.load(Ordering::Acquire))
        {
            return Err(io::Error::other("locked"));
        }
        let n = self.stream.read(buf)?;
        self.transfer
            .completed
            .fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}
impl<W: Write> Write for Tracked<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.transfer.poll(false) {
            return Err(io::Error::other("cancelled"));
        }
        let n = self.stream.write(buf)?;
        self.transfer
            .completed
            .fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

pub(crate) fn private_directory(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    ensure!(path.symlink_metadata()?.is_dir(), "invalid_target");
    Ok(())
}

pub(crate) fn atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    atomic_checked(path, bytes, || Ok(()))
}

pub(crate) fn atomic_checked(
    path: &Path,
    bytes: &[u8],
    check: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut file = AtomicWriteFile::open(path)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    check()?;
    file.commit()?;
    Ok(())
}

pub(crate) fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
/// Open an existing object without following a substituted final component.
/// Validate the descriptor too, so a race cannot redirect I/O to a FIFO.
pub(crate) fn open_regular(path: impl AsRef<Path>) -> Result<File> {
    let path = path.as_ref();
    let before = path.symlink_metadata()?;
    ensure!(before.is_file(), "invalid_data");
    let file = regular_options().read(true).open(path)?;
    let after = file.metadata()?;
    ensure!(after.is_file(), "invalid_data");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            (before.dev(), before.ino()) == (after.dev(), after.ino()),
            "conflict"
        );
    }
    Ok(file)
}

pub(crate) fn lease(path: impl AsRef<Path>) -> Result<File> {
    let path = path.as_ref();
    if let Ok(meta) = path.symlink_metadata() {
        ensure!(meta.is_file(), "invalid_data");
    }
    let file = regular_options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    ensure!(file.metadata()?.is_file(), "invalid_data");
    Ok(file)
}

fn regular_options() -> fs::OpenOptions {
    #[allow(unused_mut)]
    let mut options = File::options();
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Darwin sys/fcntl.h: O_NOFOLLOW | O_NONBLOCK.
        options.custom_flags(0x100 | 0x4);
    }
    options
}

pub(crate) fn read_bounded(path: impl AsRef<Path>, limit: u64) -> Result<Vec<u8>> {
    let input = open_regular(path)?;
    let len = input.metadata()?.len();
    ensure!(len <= limit, "too_large");
    let mut bytes = Vec::with_capacity(usize::try_from(len)?);
    input
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "too_large");
    ensure!(bytes.len() as u64 == len, "conflict");
    Ok(bytes)
}

pub(crate) fn read_head(path: impl AsRef<Path>) -> Result<Vec<u8>> {
    read_bounded(path, MAX_HEAD)
}

pub(crate) fn file_digest(path: &Path) -> Result<String> {
    let mut input = open_regular(path)?;
    let mut hash = Sha256::new();
    std::io::copy(&mut input, &mut hash)?;
    Ok(hex::encode(hash.finalize()))
}
pub(crate) fn package_name(hash: &str) -> Result<String> {
    name(hash, false)
}
pub(crate) fn name(hash: &str, v2: bool) -> Result<String> {
    ensure!(
        hash.len() == 64
            && hash
                .bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f')),
        "invalid_data"
    );
    Ok(if v2 {
        hash.to_owned()
    } else {
        format!("{hash}.snp")
    })
}
pub(crate) fn object_path(root: &Path, hash: &str, v2: bool) -> Result<PathBuf> {
    Ok(root.join(name(hash, v2)?))
}
pub(crate) fn path(root: &Path, hash: &str) -> Result<PathBuf> {
    Ok(root.join(package_name(hash)?))
}
pub(crate) fn encode<T: Serialize>(key: &Key, context: &str, value: &T) -> Result<Vec<u8>> {
    let plain = Zeroizing::new(serde_json::to_vec(value)?);
    crypto::seal(key, context, &plain)
}
pub(crate) fn decode<T: DeserializeOwned>(key: &Key, context: &str, data: &[u8]) -> Result<T> {
    let plain = crypto::open(key, context, data)?;
    serde_json::from_slice(&plain).map_err(|_| anyhow!("invalid_data"))
}
pub(crate) fn put(root: &Path, bytes: &[u8]) -> Result<String> {
    let hash = digest(bytes);
    atomic(&path(root, &hash)?, bytes)?;
    Ok(hash)
}
pub(crate) fn get(root: &Path, hash: &str) -> Result<Vec<u8>> {
    let file = path(root, hash)?;
    let mut bytes = Vec::new();
    open_regular(file)?.read_to_end(&mut bytes)?;
    ensure!(digest(&bytes) == hash, "invalid_data");
    Ok(bytes)
}

// The authenticated size, identity and ordinal prevent swapping, truncating,
// or appending chunks. Only one chunk needs to be in plaintext at a time.
pub(crate) fn write_attachment(
    root: &Path,
    reader: &mut impl Read,
    size: u64,
    key: &Key,
    context: &str,
) -> Result<String> {
    let mut file = NamedTempFile::new_in(root)?;
    let mut hash = Sha256::new();
    let mut input = Zeroizing::new(vec![0; CHUNK]);
    let mut offset = 0;
    loop {
        let n = (size - offset).min(CHUNK as u64) as usize;
        reader.read_exact(&mut input[..n])?;
        let part = crypto::seal(key, &format!("{context}/{size}/{offset}"), &input[..n])?;
        file.write_all(&part)?;
        hash.update(&part);
        offset += n as u64;
        if offset == size {
            break;
        }
    }
    ensure!(reader.read(&mut input[..1])? == 0, "conflict");
    file.as_file().sync_all()?;
    let id = hex::encode(hash.finalize());
    file.persist(path(root, &id)?)?;
    Ok(id)
}
pub(crate) fn legacy_block(
    input: &mut File,
    size: u64,
    offset: u64,
    key: &Key,
    context: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let n = (size - offset).min(CHUNK as u64) as usize;
    let mut data = vec![0; n + 28];
    input.read_exact(&mut data)?;
    crypto::open(key, &format!("{context}/{size}/{offset}"), &data)
}
pub(crate) fn export_attachment(
    source: &Path,
    dest: &Path,
    size: u64,
    key: &Key,
    context: &str,
    transfer: &AttachmentTransfer,
) -> Result<()> {
    // Verify each authenticated chunk before exposing a user-selected export.
    let mut input = open_regular(source)?;
    ensure!(!dest.try_exists()?, "already_exists");
    let mut out = NamedTempFile::new_in(dest.parent().ok_or_else(|| anyhow!("invalid_target"))?)?;
    let mut writer = transfer.track(&mut out, size);
    let mut offset = 0;
    loop {
        let part = legacy_block(&mut input, size, offset, key, context)?;
        writer.write_all(&part)?;
        offset += part.len() as u64;
        if offset == size {
            break;
        }
    }
    ensure!(input.read(&mut [0; 1])? == 0, "invalid_data");
    out.as_file().sync_all()?;
    transfer.publish()?;
    out.persist_noclobber(dest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn bounded_reads_reject_links_directories_and_large_inputs() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("current");
        fs::write(&path, b"abcd")?;
        assert_eq!(read_bounded(&path, 4)?, b"abcd");
        assert!(read_bounded(&path, 3).is_err());
        let link = root.path().join("alias");
        std::os::unix::fs::symlink(&path, &link)?;
        assert!(lease(&link).is_err());
        assert!(read_head(link).is_err());
        assert!(open_regular(root.path()).is_err());
        Ok(())
    }

    #[test]
    fn cancel_stops_io_and_prevents_publication() -> Result<()> {
        let transfer = AttachmentTransfer::default();
        let mut reader = transfer.track(&b"1234"[..], 4);
        let mut writer = transfer.track(Vec::new(), 2);
        let mut buf = [0; 2];
        reader.read_exact(&mut buf)?;
        writer.write_all(&buf)?;
        assert_eq!(transfer.progress(), (4, 6));
        assert!(transfer.cancel());
        assert!(reader.read(&mut buf).is_err());
        assert!(writer.write_all(&buf).is_err());
        assert!(transfer.publish().is_err());
        assert_eq!(transfer.progress(), (4, 6));
        Ok(())
    }

    #[test]
    fn attachment_boundaries_and_failed_exports_are_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let key = crypto::new_key();
        let ctx = "shadow/1/file/note/file";
        let out = root.join("out");
        for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1] {
            let data = vec![0xca; size];
            let size = size as u64;
            let hash = write_attachment(root, &mut data.as_slice(), size, &key, ctx).unwrap();
            let file = path(root, &hash).unwrap();
            assert_eq!(file_digest(&file).unwrap(), hash);
            export_attachment(&file, &out, size, &key, ctx, &AttachmentTransfer::default())
                .unwrap();
            assert_eq!(fs::read(&out).unwrap(), data);
            fs::remove_file(&out).unwrap();
            assert!(
                export_attachment(
                    &file,
                    &out,
                    size,
                    &key,
                    "wrong-id",
                    &AttachmentTransfer::default()
                )
                .is_err()
            );
            assert!(!out.exists());
            let mut cipher = fs::read(&file).unwrap();
            cipher.pop();
            fs::write(&file, &cipher).unwrap();
            assert!(
                export_attachment(&file, &out, size, &key, ctx, &AttachmentTransfer::default())
                    .is_err()
            );
            assert!(!out.exists());
            assert_eq!(root.read_dir().unwrap().count(), 1);
            fs::remove_file(&file).unwrap();
        }
    }

    #[test]
    fn unexpected_object_names_never_form_paths() {
        for value in [
            "",
            "a.snp",
            "..",
            &"../".repeat(22),
            &"0".repeat(65),
            &"A".repeat(64),
        ] {
            assert!(package_name(value).is_err());
        }
    }
}
