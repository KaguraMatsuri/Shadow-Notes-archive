use super::*;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

pub(in crate::vault) struct Input<'a> {
    pub id: String,
    pub mime: Option<String>,
    pub key: Key,
    pub reader: Box<dyn Read + 'a>,
}

// Hash during write. Reusing a protected attachment requires neither its
// password nor any plaintext, and a corrupted block cannot be carried forward.
struct Encoder {
    out: NamedTempFile,
    hash: Sha256,
    offset: u64,
}
impl Encoder {
    fn emit(&mut self, bytes: &[u8]) -> Result<()> {
        self.out.write_all(bytes)?;
        self.hash.update(bytes);
        self.offset = self
            .offset
            .checked_add(bytes.len() as u64)
            .context("too_large")?;
        Ok(())
    }
    fn stream(
        &mut self,
        identity: (&str, &str),
        mime: String,
        size: u64,
        key: &Key,
        input: &mut dyn Read,
    ) -> Result<Stream> {
        let mut blocks = Vec::new();
        let mut buf = Zeroizing::new(vec![0; size.clamp(1, CHUNK as u64) as usize]);
        let mut remaining = size;
        while remaining != 0 {
            let n = remaining.min(CHUNK as u64) as usize;
            input.read_exact(&mut buf[..n])?;
            let packed = compression::pack(&buf[..n]);
            let lz4 = packed.is_some();
            let payload = packed.as_ref().map_or(&buf[..n], |v| v.as_slice());
            let aad = context(identity.0, identity.1, size, blocks.len(), lz4);
            let cipher = crypto::seal(key, &aad, payload)?;
            blocks.push(Block {
                offset: self.offset,
                stored: cipher.len().try_into()?,
                lz4,
                digest: Sha256::digest(&cipher).into(),
            });
            self.emit(&cipher)?;
            remaining -= n as u64;
        }
        ensure!(input.read(&mut buf[..1])? == 0, "conflict");
        Ok(Stream { size, mime, blocks })
    }
    fn retain(&mut self, prior: &Reader, id: &str) -> Result<Stream> {
        let old = prior.main.stream(id)?;
        let mut blocks = Vec::with_capacity(old.blocks.len());
        for block in &old.blocks {
            blocks.push(Block {
                offset: self.offset,
                ..*block
            });
            self.emit(&prior.ciphertext(block)?)?;
        }
        Ok(Stream {
            size: old.size,
            mime: old.mime.clone(),
            blocks,
        })
    }
}

pub(in crate::vault) fn write(
    dir: &Path,
    row: &mut Row,
    loaded: &Loaded,
    inputs: Vec<Input<'_>>,
) -> Result<()> {
    write_from(dir, row, loaded, inputs, None)
}
pub(in crate::vault) fn write_from(
    dir: &Path,
    row: &mut Row,
    loaded: &Loaded,
    inputs: Vec<Input<'_>>,
    source: Option<&Reader>,
) -> Result<()> {
    let id = &row.entry.id;
    let key = &loaded.key;
    let prior = row
        .index
        .as_ref()
        .map(|_| Reader::open(dir, row, key))
        .transpose()?;
    let revision = prior
        .as_ref()
        .map_or(0, |old| old.main.data.revision)
        .checked_add(1)
        .context("too_large")?;
    let mut encoder = Encoder {
        out: NamedTempFile::new_in(dir)?,
        hash: Sha256::new(),
        offset: 0,
    };
    let body = loaded.text.body.as_bytes();
    let content = crypto::new_key();
    let mut main = Main {
        data: Data {
            version: 2,
            revision,
            entry: Entry {
                folder_id: None,
                ..row.entry.clone()
            },
            created: row.created,
            remarks: loaded.text.remarks.clone(),
            original: loaded.text.original.clone(),
            files: loaded.text.files.clone(),
            note_key: Envelope::new(key, &body_context(id), None, Tier::default(), &content)?,
        },
        note: encoder.stream(
            (id, "note"),
            "text/plain; charset=utf-8".into(),
            body.len() as u64,
            &content,
            &mut &body[..],
        )?,
        pictures: BTreeMap::new(),
        video: BTreeMap::new(),
        other: BTreeMap::new(),
    };
    let mut inputs = inputs.into_iter().peekable();
    for part in &loaded.text.files {
        let info = &part.info;
        let stream = if let Some(mut source) = inputs.next_if(|source| source.id == info.id) {
            let mime = source.mime.unwrap_or_else(|| {
                mime_guess::from_path(&info.name)
                    .first_or_octet_stream()
                    .to_string()
            });
            encoder.stream(
                (part.owner(id), &info.id),
                mime,
                info.size,
                &source.key,
                &mut source.reader,
            )?
        } else {
            encoder.retain(source.or(prior.as_ref()).context("invalid_data")?, &info.id)?
        };
        main.insert(info.id.clone(), stream);
    }
    ensure!(inputs.next().is_none(), "invalid_data");
    main.validate(id, encoder.offset)?;
    let index = store::encode(key, &index_context(id), &main)?;
    ensure!(index.len() as u64 <= MAX_INDEX, "too_large");
    encoder.emit(&index)?;
    encoder.emit(&(index.len() as u64).to_le_bytes())?;
    encoder.emit(MAGIC)?;
    encoder.out.as_file().sync_all()?;
    let hash = hex::encode(encoder.hash.finalize());
    encoder
        .out
        .persist_noclobber(store::object_path(dir, &hash, true)?)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    row.index = Some(store::digest(&index));
    row.body = hash;
    Ok(())
}
