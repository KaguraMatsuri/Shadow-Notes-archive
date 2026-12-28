use super::*;
use sha2::{Digest, Sha256};

fn read_at(file: &File, offset: u64, out: &mut [u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(out, offset)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut rest = out;
        let mut pos = offset;
        while !rest.is_empty() {
            let n = file.seek_read(rest, pos)?;
            ensure!(n != 0, "invalid_data");
            rest = &mut rest[n..];
            pos += n as u64;
        }
    }
    Ok(())
}

pub(in crate::vault) struct Reader {
    file: File,
    pub(super) main: Main,
}
impl Reader {
    pub(in crate::vault) fn open(dir: &Path, row: &Row, key: &Key) -> Result<Self> {
        let path = store::object_path(dir, &row.body, true)?;
        ensure!(path.symlink_metadata()?.is_file(), "invalid_data");
        let file = File::open(path)?;
        let end = file.metadata()?.len();
        Self::from_file(
            file,
            end,
            &row.entry.id,
            row.index.as_deref().context("invalid_data")?,
            key,
        )
    }
    pub(in crate::vault) fn from_file(
        file: File,
        end: u64,
        id: &str,
        digest: &str,
        key: &Key,
    ) -> Result<Self> {
        let mut footer = [0u8; 16];
        let limit = end.checked_sub(16).context("invalid_data")?;
        read_at(&file, limit, &mut footer)?;
        ensure!(&footer[8..] == MAGIC, "invalid_data");
        let size = u64::from_le_bytes(footer[..8].try_into()?);
        ensure!(
            (OVERHEAD as u64..=MAX_INDEX).contains(&size),
            "invalid_data"
        );
        let offset = limit.checked_sub(size).context("invalid_data")?;
        let mut buf = vec![0; size as usize];
        read_at(&file, offset, &mut buf)?;
        ensure!(store::digest(&buf) == digest, "invalid_data");
        let main: Main = store::decode(key, &index_context(id), &buf)?;
        main.validate(id, offset)?;
        Ok(Self { file, main })
    }

    pub(super) fn ciphertext(&self, block: &Block) -> Result<Vec<u8>> {
        let mut bytes = vec![0; block.stored as usize];
        read_at(&self.file, block.offset, &mut bytes)?;
        ensure!(
            <[u8; 32]>::from(Sha256::digest(&bytes)) == block.digest,
            "invalid_data"
        );
        Ok(bytes)
    }

    pub(in crate::vault) fn entry(&self) -> &Entry {
        &self.main.data.entry
    }
    pub(in crate::vault) fn remarks(&self) -> &str {
        &self.main.data.remarks
    }
}
