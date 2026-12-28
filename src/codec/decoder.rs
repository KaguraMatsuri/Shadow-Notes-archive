use super::*;
use std::ops::Range;

impl Reader {
    fn decode(
        &self,
        identity: (&str, &str),
        stream: &Stream,
        key: &Key,
        range: Range<u64>,
        output: &mut impl Write,
        cancelled: &impl Fn() -> bool,
    ) -> Result<()> {
        let (owner, resource) = identity;
        ensure!(
            range.start <= range.end && range.end <= stream.size,
            "invalid_data"
        );
        if range.is_empty() {
            return Ok(());
        }
        let chunk = CHUNK as u64;
        for ordinal in (range.start / chunk) as usize..range.end.div_ceil(chunk) as usize {
            ensure!(!cancelled(), "locked");
            let block = &stream.blocks[ordinal];
            let bytes = self.ciphertext(block)?;
            let aad = context(owner, resource, stream.size, ordinal, block.lz4);
            let plain = compression::unpack(
                crypto::open(key, &aad, &bytes)?,
                block.lz4,
                stream.len_at(ordinal),
            )?;
            let base = ordinal as u64 * chunk;
            let start = range.start.saturating_sub(base) as usize;
            let end = (range.end - base).min(plain.len() as u64) as usize;
            ensure!(!cancelled(), "locked");
            output.write_all(&plain[start..end])?;
        }
        Ok(())
    }

    pub(in crate::vault) fn text(&self, key: &Key, cancelled: &impl Fn() -> bool) -> Result<Text> {
        let body_key =
            self.main
                .data
                .note_key
                .unlock(key, &body_context(&self.entry().id), None)?;
        let mut bytes = Zeroizing::new(Vec::new());
        let size = self.main.note.size;
        self.decode(
            (&self.entry().id, "note"),
            &self.main.note,
            &body_key,
            0..size,
            &mut *bytes,
            cancelled,
        )?;
        std::str::from_utf8(&bytes).context("invalid_data")?;
        Ok(Text {
            body: String::from_utf8(std::mem::take(&mut *bytes))?,
            remarks: self.remarks().to_owned(),
            original: self.main.data.original.clone(),
            files: self.main.data.files.clone(),
        })
    }

    pub(in crate::vault) fn created(&self) -> i64 {
        self.main.data.created
    }
    pub(in crate::vault) fn verify_attachment(
        &self,
        id: &str,
        part: &Part,
        key: &Key,
        out: &mut impl Write,
    ) -> Result<()> {
        let stream = self.main.stream(&part.info.id)?;
        self.decode(
            (part.owner(id), &part.info.id),
            stream,
            key,
            0..stream.size,
            out,
            &|| false,
        )
    }
    pub(in crate::vault) fn attachment(
        &self,
        parent: &Key,
        id: &str,
        password: Option<&str>,
        range: Option<Range<u64>>,
        output: &mut impl Write,
        cancelled: &impl Fn() -> bool,
    ) -> Result<()> {
        let stream = self.main.stream(id)?;
        let part = self
            .main
            .data
            .files
            .iter()
            .find(|p| p.info.id == id)
            .context("not_found")?;
        let owner = part.owner(&self.entry().id);
        let key = part
            .key
            .unlock(parent, &file_context(owner, id), password)?;
        self.decode(
            (owner, id),
            stream,
            &key,
            range.unwrap_or(0..stream.size),
            output,
            cancelled,
        )
    }
}

impl Reader {
    pub(in crate::vault) fn open_part(
        &self,
        parent: &Key,
        id: &str,
        password: Option<&str>,
    ) -> Result<(String, Key)> {
        let part = self
            .main
            .data
            .files
            .iter()
            .find(|p| p.info.id == id)
            .context("not_found")?;
        let owner = part.owner(&self.entry().id);
        let key = part
            .key
            .unlock(parent, &file_context(owner, id), password)?;
        Ok((owner.to_owned(), key))
    }

    pub(in crate::vault) fn read_part(
        &self,
        owner: &str,
        id: &str,
        key: &Key,
        range: Range<u64>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(Vec::new());
        self.decode(
            (owner, id),
            self.main.stream(id)?,
            key,
            range,
            &mut *bytes,
            cancelled,
        )?;
        Ok(bytes)
    }
}
