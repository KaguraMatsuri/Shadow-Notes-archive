use super::{ImportedAttachment, consume, field, protocol, read_bounded};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use crypto_secretstream::{Header, Key, PullStream, Tag};
use serde_json::Value;
use std::{
    fs::{self, File},
    io::Read,
    path::Path,
};
use uuid::Uuid;
use zeroize::Zeroizing;

const INVALID: &str = "import_attachment_invalid";

pub(super) struct Attachments<'a> {
    directory: Option<&'a Path>,
    password: &'a str,
    root: Option<protocol::Secret>,
}

impl<'a> Attachments<'a> {
    pub(super) fn new(directory: Option<&'a Path>, password: &'a str) -> Self {
        Self {
            directory,
            password,
            root: None,
        }
    }

    pub(super) fn read(
        &mut self,
        uuid: &str,
        manifest: Option<&Value>,
        budget: &mut usize,
    ) -> Result<Option<ImportedAttachment>> {
        let Some(root) = self.directory else {
            return Ok(None);
        };
        // Always use the upstream UUID layout. Ignore archive filenames and mapping paths.
        ensure!(Uuid::try_parse(uuid).is_ok() && uuid.len() == 36, INVALID);
        let folder = root.join(uuid);
        if !folder.try_exists().context(INVALID)? {
            return Ok(None);
        }
        ensure!(
            fs::symlink_metadata(&folder).context(INVALID)?.is_dir(),
            INVALID
        );
        let binary = folder.join("file.encrypted");
        if !binary.try_exists().context(INVALID)? {
            return Ok(None);
        }
        ensure!(
            fs::symlink_metadata(&binary).context(INVALID)?.is_file(),
            INVALID
        );

        // A text backup's File record already carries the stream key and sizes.
        // Recover from a standalone metadata pair if only the reference survived.
        let mut decoded = Value::Null;
        let content = match manifest {
            Some(data) if data["key"].is_string() => data,
            _ => {
                let meta = folder.join("metadata.sn.json");
                if !meta.try_exists().context(INVALID)? {
                    return Ok(None);
                }
                ensure!(
                    fs::symlink_metadata(&meta).context(INVALID)?.is_file(),
                    INVALID
                );
                let data = read_bounded(File::open(meta).context(INVALID)?, 4 * 1024 * 1024)?;
                let metadata: Value = serde_json::from_slice(&data).context(INVALID)?;
                ensure!(metadata["file"]["uuid"] == uuid, INVALID);
                decoded = protocol::file_content(&metadata, self.password, &mut self.root)?;
                &decoded
            }
        };
        let result = restore(uuid, content, File::open(binary).context(INVALID)?, budget);
        if let Some(Value::String(key)) = decoded.get_mut("key") {
            use zeroize::Zeroize;
            key.zeroize();
        }
        result.map(Some)
    }
}

fn restore(
    id: &str,
    data: &Value,
    mut binary: File,
    budget: &mut usize,
) -> Result<ImportedAttachment> {
    let name = field(data, "name")?;
    ensure!(
        name != "." && name != ".." && !name.contains(['/', '\\', '\0']),
        INVALID
    );
    let mime = data["mimeType"]
        .as_str()
        .unwrap_or("application/octet-stream");
    let aad = field(data, "remoteIdentifier")?.as_bytes();
    let header = STANDARD
        .decode(field(data, "encryptionHeader")?)
        .context(INVALID)?;
    let header = Header::try_from(header.as_slice()).map_err(|_| anyhow::anyhow!(INVALID))?;
    let key = protocol::key(field(data, "key")?.as_bytes())?;
    let mut stream = PullStream::init(header, &Key::from(*key));
    let sizes = data["encryptedChunkSizes"]
        .as_array()
        .or_else(|| data["chunkSizes"].as_array())
        .context(INVALID)?;
    let expected = data["decryptedSize"]
        .as_u64()
        .or_else(|| data["size"].as_u64())
        .context(INVALID)?;
    ensure!(!sizes.is_empty(), INVALID);
    let mut remaining = binary.metadata().context(INVALID)?.len();
    ensure!(
        remaining
            == expected
                .checked_add(sizes.len() as u64 * 17)
                .context(INVALID)?,
        INVALID
    );
    consume(budget, usize::try_from(expected).context("import_limit")?)?;
    consume(budget, name.len() + mime.len())?;
    let mut bytes = Zeroizing::new(Vec::new());
    for (index, size) in sizes.iter().enumerate() {
        let len = size.as_u64().context(INVALID)?;
        ensure!((17..=remaining).contains(&len), INVALID);
        remaining -= len;
        let mut chunk = Zeroizing::new(vec![0; len as usize]);
        binary.read_exact(&mut chunk).context(INVALID)?;
        let tag = stream
            .pull(&mut *chunk, aad)
            .map_err(|_| anyhow::anyhow!(INVALID))?;
        ensure!((tag == Tag::Final) == (index + 1 == sizes.len()), INVALID);
        bytes.extend_from_slice(&chunk);
    }
    ensure!(remaining == 0 && bytes.len() as u64 == expected, INVALID);
    Ok(ImportedAttachment {
        id: id.to_owned(),
        name: name.to_owned(),
        mime: mime.to_owned(),
        bytes: std::mem::take(&mut *bytes),
    })
}
