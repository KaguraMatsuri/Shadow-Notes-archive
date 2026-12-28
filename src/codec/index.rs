use super::*;
use std::collections::BTreeSet;

impl Stream {
    pub fn len_at(&self, n: usize) -> usize {
        (self.size - n as u64 * CHUNK as u64).min(CHUNK as u64) as usize
    }

    fn validate(&self, cursor: &mut u64) -> Result<()> {
        ensure!(
            self.size.div_ceil(CHUNK as u64) == self.blocks.len() as u64,
            "invalid_data"
        );
        for (n, block) in self.blocks.iter().enumerate() {
            let stored = block.stored as usize;
            let raw = self.len_at(n) + OVERHEAD;
            ensure!(
                block.offset == *cursor
                    && stored > OVERHEAD
                    && stored <= raw
                    && block.lz4 == (stored < raw),
                "invalid_data"
            );
            *cursor = cursor
                .checked_add(u64::from(block.stored))
                .context("invalid_data")?;
        }
        Ok(())
    }
}

impl Main {
    pub fn validate(&self, id: &str, end: u64) -> Result<()> {
        ensure!(
            matches!(self.data.version, 2 | 3)
                && self.note.object.is_none()
                && self.data.entry.id == id
                && self.data.revision != 0,
            "invalid_data"
        );
        ensure!(
            self.data.files.len() == self.pictures.len() + self.video.len() + self.other.len(),
            "invalid_data"
        );
        let mut seen = BTreeSet::new();
        let mut cursor = 0;
        self.note.validate(&mut cursor)?;
        for part in &self.data.files {
            let info = &part.info;
            ensure!(
                uuid::Uuid::parse_str(&info.id).is_ok()
                    && seen.insert(&info.id)
                    && part.key.protected() == info.protected
                    && part.object.is_empty(),
                "invalid_data"
            );
            let stream = self.stream(&info.id)?;
            ensure!(info.size == stream.size, "invalid_data");
            if let Some(hash) = &stream.object {
                ensure!(
                    self.data.version == 3 && stream.size >= CHUNK as u64,
                    "invalid_data"
                );
                store::package_name(hash)?;
                stream.validate(&mut 0)?;
            } else {
                stream.validate(&mut cursor)?;
            }
        }
        ensure!(cursor == end, "invalid_data");
        Ok(())
    }
}
