use super::*;
use std::ops::Range;

impl Reader {
    fn decode(
        &self,
        resource: &str,
        stream: &Stream,
        key: &Key,
        range: Range<u64>,
        output: &mut impl Write,
        cancelled: &impl Fn() -> bool,
    ) -> Result<()> {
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
            let aad = context(&self.entry().id, resource, stream.size, ordinal, block.lz4);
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
            "note",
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
        let key = part
            .key
            .unlock(parent, &file_context(&self.entry().id, id), password)?;
        self.decode(
            id,
            stream,
            &key,
            range.unwrap_or(0..stream.size),
            output,
            cancelled,
        )
    }
}
