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
        let file = self.external(stream)?;
        let chunk = CHUNK as u64;
        let ordinals = (range.start / chunk) as usize..range.end.div_ceil(chunk) as usize;
        let unpack = |ordinal: usize| -> Result<Zeroizing<Vec<u8>>> {
            let block = &stream.blocks[ordinal];
            let bytes = self.block(file.as_ref(), block)?;
            let aad = context(owner, resource, stream.size, ordinal, block.lz4);
            compression::unpack(
                crypto::open(key, &aad, &bytes)?,
                block.lz4,
                stream.len_at(ordinal),
            )
        };
        let mut emit = |ordinal: usize, plain: &[u8]| -> Result<()> {
            let base = ordinal as u64 * chunk;
            let start = range.start.saturating_sub(base) as usize;
            let end = (range.end - base).min(plain.len() as u64) as usize;
            ensure!(!cancelled(), "locked");
            output.write_all(&plain[start..end])?;
            Ok(())
        };
        if self.main.data.version != 3 || ordinals.len() == 1 {
            for ordinal in ordinals {
                ensure!(!cancelled(), "locked");
                emit(ordinal, &unpack(ordinal)?)?;
            }
            return Ok(());
        }
        // One worker handles alternating blocks. A rendezvous bounds the
        // number of in-flight buffers even when the sink is slow. The receiver
        // drops before joining on any error, including cancellation.
        ensure!(!cancelled(), "locked");
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::sync_channel(0);
            let others = ordinals.clone().skip(1).step_by(2);
            let read = &unpack;
            std::thread::Builder::new().spawn_scoped(scope, move || {
                for i in others {
                    if tx.send(read(i)).is_err() {
                        break;
                    }
                }
            })?;
            let end = ordinals.end;
            for i in ordinals.step_by(2) {
                ensure!(!cancelled(), "locked");
                emit(i, &unpack(i)?)?;
                if i + 1 < end {
                    emit(i + 1, &rx.recv().context("invalid_data")??)?;
                }
            }
            Ok(())
        })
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

    pub(in crate::vault) fn export_part(
        &self,
        owner: &str,
        id: &str,
        key: &Key,
        out: &mut tempfile::NamedTempFile,
        transfer: &crate::AttachmentTransfer,
        cancelled: &impl Fn() -> bool,
    ) -> Result<()> {
        let stream = self.main.stream(id)?;
        self.decode(
            (owner, id),
            stream,
            key,
            0..stream.size,
            &mut transfer.track(out, stream.size),
            cancelled,
        )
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
