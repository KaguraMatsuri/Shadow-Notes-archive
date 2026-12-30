use super::*;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

pub(in crate::vault) struct Input<'a> {
    pub id: String,
    pub mime: Option<String>,
    pub key: Key,
    pub reader: Box<dyn Read + 'a>,
}

// An object is provisional until the final catalog checks succeed. Never
// remove a pre-existing file or a replacement at the same path.
#[derive(Default)]
pub(in crate::vault) struct Unpublished(Vec<(std::path::PathBuf, std::fs::Metadata)>);
impl Unpublished {
    pub(in crate::vault) fn append(&mut self, mut other: Self) {
        self.0.append(&mut other.0);
    }
    pub(in crate::vault) fn keep(&mut self) {
        self.0.clear();
    }
}
impl Drop for Unpublished {
    fn drop(&mut self) {
        #[cfg(unix)]
        for (path, original) in &self.0 {
            use std::os::unix::fs::MetadataExt;
            if path.symlink_metadata().is_ok_and(|now| {
                now.is_file() && (now.dev(), now.ino()) == (original.dev(), original.ino())
            }) {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

// Hash during write. Reusing a protected attachment requires neither its
// password nor any plaintext, and a corrupted block cannot be carried forward.
struct Encoder {
    out: NamedTempFile,
    hash: Sha256,
    offset: u64,
}
impl Encoder {
    fn new(dir: &Path) -> Result<Self> {
        Ok(Self {
            out: NamedTempFile::new_in(dir)?,
            hash: Sha256::new(),
            offset: 0,
        })
    }

    fn publish(self, dir: &Path, staged: &mut Unpublished) -> Result<String> {
        self.out.as_file().sync_all()?;
        let hash = hex::encode(self.hash.finalize());
        let path = store::object_path(dir, &hash, true)?;
        let metadata = self.out.as_file().metadata()?;
        self.out.persist_noclobber(&path)?;
        staged.0.push((path, metadata));
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(hash)
    }

    fn directory(&mut self, id: &str, key: &Key, main: &Main, trailer: u64) -> Result<String> {
        main.validate(id, self.offset)?;
        let index = if main.data.version == 3 {
            padding::seal(
                key,
                &index_context(id),
                main,
                self.offset
                    .checked_add(LOCATOR + trailer)
                    .context("too_large")?,
            )?
        } else {
            let v = store::encode(key, &index_context(id), main)?;
            ensure!(v.len() as u64 <= MAX_INDEX, "too_large");
            v
        };
        self.emit(&index)?;
        let len = (index.len() as u64).to_le_bytes();
        if main.data.version == 3 {
            self.emit(&crypto::seal(key, &format!("shadow/3/{id}/locator"), &len)?)?;
        } else {
            self.emit(&len)?;
            self.emit(MAGIC)?;
        }
        Ok(store::digest(&index))
    }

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
        Ok(Stream {
            size,
            mime,
            blocks,
            object: None,
        })
    }
    fn retain(&mut self, prior: &Reader, id: &str) -> Result<Stream> {
        let old = prior.main.stream(id)?;
        if old.object.is_some() {
            // The authenticated directory already binds the external ciphertext.
            // Keep the reference, never read the video on a text-only edit.
            prior.external(old)?.context("invalid_data")?;
            return Ok(old.clone());
        }
        let mut blocks = Vec::with_capacity(old.blocks.len());
        for block in &old.blocks {
            blocks.push(Block {
                offset: self.offset,
                ..*block
            });
            self.emit(&prior.ciphertext(block)?)?;
        }
        Ok(Stream {
            object: None,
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
) -> Result<Unpublished> {
    write_from(dir, row, loaded, inputs, None)
}
pub(in crate::vault) fn write_from(
    dir: &Path,
    row: &mut Row,
    loaded: &Loaded,
    inputs: Vec<Input<'_>>,
    source: Option<&Reader>,
) -> Result<Unpublished> {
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
    let mut encoder = Encoder::new(dir)?;
    let body = loaded.text.body.as_bytes();
    let content = crypto::new_key();
    let mut main = Main {
        data: Data {
            version: if row.opaque { 3 } else { 2 },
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
    let mut staged = Unpublished::default();
    let mut inputs = inputs.into_iter().peekable();
    for part in &loaded.text.files {
        let info = &part.info;
        let input = inputs.next_if(|source| source.id == info.id);
        let previous = source.or(prior.as_ref());
        // A V2 to V3 copy can move already authenticated blocks straight to
        // detached storage. Normal V3 saves keep existing detached objects.
        let detach = row.opaque
            && info.size >= CHUNK as u64
            && (input.is_some() || previous.is_some_and(|r| r.main.data.version == 2));
        let mut external = detach.then(|| Encoder::new(dir)).transpose()?;
        let out = external.as_mut().unwrap_or(&mut encoder);
        let mut stream = if let Some(mut source) = input {
            let mime = source.mime.unwrap_or_else(|| {
                mime_guess::from_path(&info.name)
                    .first_or_octet_stream()
                    .to_string()
            });
            out.stream(
                (part.owner(id), &info.id),
                mime,
                info.size,
                &source.key,
                &mut source.reader,
            )?
        } else {
            out.retain(previous.context("invalid_data")?, &info.id)?
        };
        if let Some(mut blob) = external {
            let pad = padding::padded(blob.offset)? - blob.offset;
            blob.emit(&padding::noise(pad as usize))?;
            let object = blob.publish(dir, &mut staged)?;
            stream.object = Some(object);
        }
        main.insert(info.id.clone(), stream);
    }
    ensure!(inputs.next().is_none(), "invalid_data");
    let index = encoder.directory(id, key, &main, 0)?;
    row.files = main.objects()?;
    row.body = encoder.publish(dir, &mut staged)?;
    row.index = Some(index);
    Ok(staged)
}

// Rotate the authenticated compressed payload directly. Only one bounded block
// is open at a time, including for external video streams.
fn reseal(
    reader: &Reader,
    stream: &mut Stream,
    identity: (&str, &str),
    old: &Key,
    new: &Key,
    output: &mut Encoder,
    stopped: &dyn Fn() -> bool,
) -> Result<()> {
    let external = reader.external(stream)?;
    for (i, block) in stream.blocks.iter_mut().enumerate() {
        ensure!(!stopped(), "locked");
        let aad = context(identity.0, identity.1, stream.size, i, block.lz4);
        let clear = crypto::open(old, &aad, &reader.block(external.as_ref(), block)?)?;
        let encrypted = crypto::seal(new, &aad, &clear)?;
        ensure!(encrypted.len() == block.stored as usize, "invalid_data");
        block.offset = output.offset;
        block.digest = Sha256::digest(&encrypted).into();
        output.emit(&encrypted)?;
    }
    stream.object = None;
    Ok(())
}

pub(in crate::vault) struct Rewrite<'a> {
    pub reader: &'a Reader,
    pub old: &'a Key,
    pub new: &'a Key,
    pub dir: &'a Path,
    pub stopped: &'a dyn Fn() -> bool,
}
pub(in crate::vault) struct Change<'a> {
    pub id: &'a str,
    pub old: Option<&'a str>,
    pub new: Option<&'a str>,
    pub tier: Tier,
}
impl Rewrite<'_> {
    fn streams(
        &self,
        row: &Row,
        change: Option<Change<'_>>,
        mut staged: Option<&mut Unpublished>,
        ask: &mut dyn FnMut(super::super::UpgradePassword<'_>) -> Result<Zeroizing<String>>,
    ) -> Result<(Encoder, Main)> {
        use super::super::UpgradePassword;
        let id = &row.entry.id;
        let reader = self.reader;
        let mut encoder = Encoder::new(self.dir)?;
        let mut main = Main {
            data: reader.main.data.clone(),
            note: reader.main.note.clone(),
            pictures: reader.main.pictures.clone(),
            video: reader.main.video.clone(),
            other: reader.main.other.clone(),
        };
        main.data.revision = main.data.revision.checked_add(1).context("too_large")?;
        main.data.entry.protected = row.entry.protected;
        if staged.is_none() {
            main.data.entry.tags = row.entry.tags.clone();
        }
        let ctx = body_context(id);
        let old = main.data.note_key.unlock(self.old, &ctx, None)?;
        let key = crypto::new_key();
        main.data.note_key = Envelope::new(self.new, &ctx, None, Tier::default(), &key)?;
        reseal(
            reader,
            &mut main.note,
            (id, "note"),
            &old,
            &key,
            &mut encoder,
            self.stopped,
        )?;
        let mut matched = false;
        for part in &mut main.data.files {
            ensure!(!(self.stopped)(), "locked");
            let name = &part.info.id;
            let owner = part.owner(id).to_owned();
            let ctx = file_context(&owner, name);
            let stream = main
                .pictures
                .get_mut(name)
                .or_else(|| main.video.get_mut(name))
                .or_else(|| main.other.get_mut(name))
                .context("invalid_data")?;
            let fresh = crypto::new_key();
            let prev = if let Some(edit) = &change {
                if name != edit.id {
                    *stream = encoder.retain(reader, name)?;
                    continue;
                }
                matched = true;
                let old = part.key.unlock(self.old, &ctx, edit.old)?;
                part.key = Envelope::new(self.new, &ctx, edit.new, edit.tier, &fresh)?;
                part.info.protected = edit.new.is_some();
                old
            } else {
                let secret = part
                    .key
                    .protected()
                    .then(|| {
                        ask(UpgradePassword::Attachment {
                            note: &row.entry.title,
                            name: &part.info.name,
                        })
                    })
                    .transpose()?;
                let pw = secret.as_ref().map(|s| s.as_str());
                let old = part.key.unlock(self.old, &ctx, pw)?;
                part.key = part.key.renew(self.new, &ctx, pw, &fresh)?;
                old
            };
            if let Some(objects) = staged
                .as_deref_mut()
                .filter(|_| stream.size >= CHUNK as u64)
            {
                let mut blob = Encoder::new(self.dir)?;
                reseal(
                    reader,
                    stream,
                    (&owner, name),
                    &prev,
                    &fresh,
                    &mut blob,
                    self.stopped,
                )?;
                let pad = padding::padded(blob.offset)? - blob.offset;
                blob.emit(&padding::noise(pad as usize))?;
                stream.object = Some(blob.publish(self.dir, objects)?);
            } else {
                reseal(
                    reader,
                    stream,
                    (&owner, name),
                    &prev,
                    &fresh,
                    &mut encoder,
                    self.stopped,
                )?;
            }
        }
        ensure!(change.is_none() || matched, "not_found");
        Ok((encoder, main))
    }
    pub(in crate::vault) fn store(
        &self,
        row: &mut Row,
        change: Option<Change<'_>>,
        staged: &mut Unpublished,
        ask: &mut dyn FnMut(super::super::UpgradePassword<'_>) -> Result<Zeroizing<String>>,
    ) -> Result<()> {
        let (mut encoder, main) = self.streams(row, change, Some(staged), ask)?;
        row.index = Some(encoder.directory(&row.entry.id, self.new, &main, 0)?);
        row.files = main.objects()?;
        row.body = encoder.publish(self.dir, staged)?;
        Reader::open(self.dir, row, self.new)?;
        Ok(())
    }
    pub(super) fn portable(
        &self,
        row: &Row,
        ask: &mut dyn FnMut(super::super::UpgradePassword<'_>) -> Result<Zeroizing<String>>,
    ) -> Result<(NamedTempFile, String)> {
        let (mut encoder, main) = self.streams(row, None, None, ask)?;
        let digest = encoder.directory(&row.entry.id, self.new, &main, PORTABLE_V3)?;
        Ok((encoder.out, digest))
    }
}
