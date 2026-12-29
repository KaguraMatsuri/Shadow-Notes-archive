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
    directory: Option<std::path::PathBuf>,
    pub(super) main: Main,
}
impl Reader {
    pub(in crate::vault) fn open(dir: &Path, row: &Row, key: &Key) -> Result<Self> {
        let path = store::object_path(dir, &row.body, true)?;
        ensure!(path.symlink_metadata()?.is_file(), "invalid_data");
        let file = File::open(path)?;
        let end = file.metadata()?.len();
        if row.opaque {
            let mut reader = Self::opaque(
                file,
                end,
                &row.entry.id,
                row.index.as_deref().context("invalid_data")?,
                key,
            )?;
            ensure!(reader.main.objects()? == row.files, "invalid_data");
            reader.directory = Some(dir.to_owned());
            return Ok(reader);
        }
        Self::from_file(
            file,
            end,
            &row.entry.id,
            row.index.as_deref().context("invalid_data")?,
            key,
        )
    }
    pub(super) fn opaque(file: File, end: u64, id: &str, digest: &str, key: &Key) -> Result<Self> {
        let limit = end.checked_sub(LOCATOR).context("invalid_data")?;
        let mut locator = [0u8; LOCATOR as usize];
        read_at(&file, limit, &mut locator)?;
        let length = crypto::open(key, &format!("shadow/3/{id}/locator"), &locator)?;
        let size = u64::from_le_bytes(length.as_slice().try_into()?);
        ensure!(
            size <= MAX_INDEX + CHUNK as u64 + OVERHEAD as u64,
            "invalid_data"
        );
        let offset = limit.checked_sub(size).context("invalid_data")?;
        let mut buf = vec![0; size as usize];
        read_at(&file, offset, &mut buf)?;
        ensure!(store::digest(&buf) == digest, "invalid_data");
        let occupied = file
            .metadata()?
            .len()
            .checked_sub(size)
            .context("invalid_data")?;
        let main: Main = padding::open(key, &index_context(id), &buf, occupied)?;
        ensure!(main.data.version == 3, "invalid_data");
        main.validate(id, offset)?;
        Ok(Self {
            file,
            directory: None,
            main,
        })
    }

    pub(super) fn external(&self, stream: &Stream) -> Result<Option<File>> {
        let Some(hash) = stream.object.as_deref() else {
            return Ok(None);
        };
        let dir = self.directory.as_deref().context("invalid_data")?;
        let path = store::object_path(dir, hash, true)?;
        ensure!(path.symlink_metadata()?.is_file(), "invalid_data");
        let file = File::open(path)?;
        let last = stream.blocks.last().context("invalid_data")?;
        let len = last
            .offset
            .checked_add(last.stored as u64)
            .context("invalid_data")?;
        ensure!(
            padding::matches_size(len, file.metadata()?.len())?,
            "invalid_data"
        );
        Ok(Some(file))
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
        ensure!(main.data.version == 2, "invalid_data");
        Ok(Self {
            file,
            directory: None,
            main,
        })
    }

    pub(super) fn ciphertext(&self, block: &Block) -> Result<Vec<u8>> {
        self.block(None, block)
    }

    pub(super) fn block(&self, external: Option<&File>, block: &Block) -> Result<Vec<u8>> {
        let mut bytes = vec![0; block.stored as usize];
        read_at(external.unwrap_or(&self.file), block.offset, &mut bytes)?;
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
