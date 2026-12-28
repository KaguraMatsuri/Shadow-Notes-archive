use super::*;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub(super) const LOCATOR: u64 = 8 + OVERHEAD as u64;
pub(super) const MAGIC: &[u8; 8] = b"SHADOW02";
pub(super) const MAX_INDEX: u64 = 128 * 1024 * 1024;
pub(super) const OVERHEAD: usize = 28;

#[derive(Serialize, Deserialize)]
pub(super) struct Main {
    pub data: Data,
    pub note: Stream,
    pub pictures: BTreeMap<String, Stream>,
    pub video: BTreeMap<String, Stream>,
    pub other: BTreeMap<String, Stream>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Data {
    pub version: u8,
    pub revision: u64,
    pub entry: Entry,
    pub created: i64,
    pub remarks: String,
    pub original: Option<String>,
    pub files: Vec<Part>,
    pub note_key: Envelope,
}
impl Drop for Data {
    fn drop(&mut self) {
        self.entry.zeroize();
        self.remarks.zeroize();
        self.original.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Stream {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    pub size: u64,
    pub mime: String,
    pub blocks: Vec<Block>,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
pub(super) struct Block {
    pub offset: u64,
    pub stored: u32,
    pub lz4: bool,
    pub digest: [u8; 32],
}

pub(super) fn index_context(id: &str) -> String {
    format!("shadow/2/{id}/main/data")
}
pub(super) fn body_context(id: &str) -> String {
    format!("shadow/2/{id}/main/note")
}
pub(super) fn context(id: &str, resource: &str, size: u64, ordinal: usize, lz4: bool) -> String {
    format!("shadow/2/{id}/{resource}/{size}/{ordinal}/{lz4}")
}

impl Main {
    pub fn objects(&self) -> Result<Vec<String>> {
        let mut objects = Vec::new();
        for part in &self.data.files {
            if let Some(hash) = &self.stream(&part.info.id)?.object {
                objects.push(hash.clone());
            }
        }
        Ok(objects)
    }
    pub fn insert(&mut self, id: String, stream: Stream) {
        let group = match stream.mime.split_once('/').map(|v| v.0) {
            Some("image") => &mut self.pictures,
            Some("video") => &mut self.video,
            _ => &mut self.other,
        };
        group.insert(id, stream);
    }
    pub fn stream(&self, id: &str) -> Result<&Stream> {
        self.pictures
            .get(id)
            .or_else(|| self.video.get(id))
            .or_else(|| self.other.get(id))
            .context("not_found")
    }
}
