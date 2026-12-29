//! Inline references belong to a note. The encrypted body stores the order;
//! the existing resource index owns the files and their password envelopes.
use super::*;
use std::{io::Cursor, ops::Range};

const PREFIX: &str = "[[attachment:";

pub fn reference(id: &str) -> String {
    format!("{PREFIX}{id}]]")
}

/// Return only complete, canonical UUIDs. A caller must also resolve the ID
/// against the current note before displaying or reading any resource.
pub fn references(body: &str) -> impl Iterator<Item = (Range<usize>, &str)> {
    body.match_indices(PREFIX).filter_map(|(start, _)| {
        let offset = start + PREFIX.len();
        let id = body.get(offset..offset + 36)?;
        let end = offset + 36;
        if body.get(end..end + 2)? != "]]" || Uuid::parse_str(id).ok()?.to_string() != id {
            return None;
        }
        Some((start..end + 2, id))
    })
}

pub enum PasteFile {
    Path(PathBuf),
    Image {
        extension: &'static str,
        bytes: Zeroizing<Vec<u8>>,
    },
}

pub enum PasteAt {
    Selection(Range<usize>),
    Task(usize),
    End,
}

impl Vault {
    /// One publication for the text and all resources. The editor supplies
    /// a byte range in the last flushed body, never a path embedded in text.
    pub fn paste_files(&self, note: &Note, at: PasteAt, files: Vec<PasteFile>) -> Result<Note> {
        self.paste_files_tracked(note, at, files, &store::AttachmentTransfer::default())
    }
    pub fn paste_files_tracked(
        &self,
        note: &Note,
        at: PasteAt,
        files: Vec<PasteFile>,
        transfer: &store::AttachmentTransfer,
    ) -> Result<Note> {
        ensure!(!files.is_empty(), "invalid_data");
        let mut guard = self.state()?;
        let room = guard.room()?;
        let id = &note.entry.id;
        let row = room.catalog.rows.get(id).context("not_found")?.clone();
        ensure!(!row.entry.trashed && !row.entry.read_only, "locked");
        let mut loaded = copy_loaded(room, id)?;
        ensure!(
            loaded.text.body == note.body && row.entry.format == note.entry.format,
            "conflict"
        );
        let mut inserted = String::new();
        let range = match at {
            PasteAt::Selection(range) => range,
            PasteAt::Task(line) => {
                ensure!(row.entry.format == "checklist", "invalid_data");
                let text = note.body.split('\n').nth(line).context("invalid_data")?;
                let start = note
                    .body
                    .split('\n')
                    .take(line)
                    .map(|s| s.len() + 1)
                    .sum::<usize>();
                let end = start + text.trim_end_matches('\r').len();
                end..end
            }
            PasteAt::End => {
                let end = note.body.len();
                if end > 0 && !note.body.ends_with('\n') {
                    inserted.push('\n');
                }
                end..end
            }
        };
        ensure!(note.body.get(range.clone()).is_some(), "invalid_data");
        ensure!(
            references(&note.body).all(|(r, _)| {
                !(r.start < range.start && range.start < r.end
                    || r.start < range.end && range.end < r.end)
            }),
            "invalid_data"
        );
        let mut inputs = Vec::new();
        for file in files {
            let (name, size, input): (String, u64, Box<dyn std::io::Read>) = match file {
                PasteFile::Path(path) => {
                    ensure!(
                        path.is_absolute() && path.symlink_metadata()?.is_file(),
                        "invalid_data"
                    );
                    let file = File::open(&path)?;
                    let meta = file.metadata()?;
                    ensure!(meta.is_file(), "invalid_data");
                    let name = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .context("invalid_data")?;
                    (name.to_owned(), meta.len(), Box::new(file))
                }
                PasteFile::Image { extension, bytes } => {
                    ensure!(
                        !bytes.is_empty() && extension.bytes().all(|c| c.is_ascii_alphanumeric()),
                        "invalid_data"
                    );
                    let name = format!("{}.{}", fresh_id(), extension);
                    (name, bytes.len() as u64, Box::new(Cursor::new(bytes)))
                }
            };
            let part = make_part(
                room.v2().then_some(&mut inputs),
                &self.storage_path(),
                id,
                &loaded.key,
                NewFile {
                    name: &name,
                    mime: None,
                    input: transfer.track(input, size),
                    size,
                    password: None,
                    tier: Tier::Medium,
                },
            )?;
            inserted.push_str(&reference(&part.info.id));
            loaded.text.files.push(part);
        }
        loaded.text.body.replace_range(range, &inserted);
        room.save_with(self, row, loaded, inputs, Some(transfer))
    }
}

pub(super) fn remove_references(body: &mut String, id: &str) {
    let marker = reference(id);
    if body.contains(&marker) {
        let clean = body.replace(&marker, "");
        body.zeroize();
        *body = clean;
    }
}

/// An authenticated, read-only view of one resource. Playback unlocks once
/// and never retains a password or re-derives the key on every seek.
pub struct Media {
    reader: codec::Reader,
    id: String,
    owner: String,
    key: Key,
    cancelled: Arc<AtomicBool>,
}

impl Vault {
    pub fn open_media_system(&self, id: &str, file: &str) -> Result<Media> {
        self.media_on(id, file, &device::System)
    }
    pub(super) fn media_on(
        &self,
        id: &str,
        file: &str,
        device: &dyn device::Device,
    ) -> Result<Media> {
        let (row, parent, owner, key, cancelled) = self.with_system(
            &SystemItem::Attachment(id.into(), file.into()),
            device,
            |room, key| {
                let loaded = room.cache.get(id).context("locked")?;
                let part = loaded
                    .text
                    .files
                    .iter()
                    .find(|p| p.info.id == file)
                    .context("not_found")?;
                Ok((
                    room.catalog.rows[id].clone(),
                    loaded.key.clone(),
                    part.owner(id).to_owned(),
                    key,
                    room.cancelled.clone(),
                ))
            },
        )?;
        let reader = codec::Reader::open(&self.storage_path(), &row, &parent)?;
        ensure!(!cancelled.load(Ordering::Acquire), "locked");
        Ok(Media {
            reader,
            id: file.into(),
            owner,
            key,
            cancelled,
        })
    }
    pub fn open_media(&self, id: &str, file: &str, password: Option<&str>) -> Result<Media> {
        let (row, key, cancelled) = {
            let mut guard = self.state()?;
            let room = guard.room()?;
            ensure!(room.v2(), "unsupported");
            let row = room.catalog.rows.get(id).context("not_found")?.clone();
            let key = room.cache.get(id).context("locked")?.key.clone();
            (row, key, room.cancelled.clone())
        };
        let reader = codec::Reader::open(&self.storage_path(), &row, &key)?;
        let (owner, key) = reader.open_part(&key, file, password)?;
        ensure!(!cancelled.load(Ordering::Acquire), "locked");
        Ok(Media {
            reader,
            id: file.to_owned(),
            owner,
            key,
            cancelled,
        })
    }
}

impl Vault {
    fn check_export_parent(&self, dest: &Path) -> Result<()> {
        let parent = dest.parent().context("invalid_target")?.canonicalize()?;
        ensure!(
            !parent.starts_with(self.storage_path()) && !parent.starts_with(&self.dir),
            "invalid_target"
        );
        Ok(())
    }
    pub fn export_open_media(
        &self,
        media: Media,
        dest: &Path,
        transfer: &store::AttachmentTransfer,
    ) -> Result<()> {
        self.check_export_parent(dest)?;
        self.export_media(media, dest, transfer)
    }
    pub fn export_attachment_system(
        &self,
        id: &str,
        file: &str,
        dest: &Path,
        transfer: &store::AttachmentTransfer,
    ) -> Result<()> {
        self.check_export_parent(dest)?;
        let media = self.open_media_system(id, file)?;
        self.export_media(media, dest, transfer)
    }
    pub(super) fn export_media(
        &self,
        media: Media,
        dest: &Path,
        transfer: &store::AttachmentTransfer,
    ) -> Result<()> {
        ensure!(!dest.try_exists()?, "already_exists");
        let mut out = tempfile::NamedTempFile::new_in(dest.parent().context("invalid_target")?)?;
        let stopped = || media.cancelled.load(Ordering::Acquire) || transfer.cancelled();
        media.reader.export_part(
            &media.owner,
            &media.id,
            &media.key,
            &mut out,
            transfer,
            &stopped,
        )?;
        out.as_file().sync_all()?;
        let _guard = self.state()?;
        ensure!(!stopped(), "locked");
        transfer.publish()?;
        out.persist_noclobber(dest)?;
        Ok(())
    }
}
impl Media {
    pub fn read(&self, range: Range<u64>) -> Result<Zeroizing<Vec<u8>>> {
        let stopped = || self.cancelled.load(Ordering::Acquire);
        ensure!(!stopped(), "locked");
        let bytes = self
            .reader
            .read_part(&self.owner, &self.id, &self.key, range, &stopped)?;
        ensure!(!stopped(), "locked");
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tracked_attachments_publish_only_on_completion() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let vault = Vault::open(tmp.path().join("vault"))?;
        vault.create("fixture", Tier::Low)?;
        let note = vault.save(&Note::default())?;
        let id = &note.entry.id;
        let data = vec![63; store::CHUNK + 7];
        let src = tmp.path().join("source");
        let dest = tmp.path().join("export");
        fs::write(&src, &data)?;
        let files = || vec![PasteFile::Path(src.clone()), PasteFile::Path(src.clone())];
        let aborted = store::AttachmentTransfer::default();
        assert!(aborted.cancel());
        assert!(
            vault
                .paste_files_tracked(&note, PasteAt::End, files(), &aborted)
                .is_err()
        );
        assert!(vault.read(id, None)?.attachments.is_empty());
        let job = store::AttachmentTransfer::default();
        let saved = vault.paste_files_tracked(&note, PasteAt::End, files(), &job)?;
        let len = data.len() as u64;
        assert_eq!(job.progress(), (2 * len, 2 * len));
        assert!(!job.cancel());
        let file = &saved.attachments[0].id;
        let aborted = store::AttachmentTransfer::default();
        assert!(aborted.cancel());
        assert!(
            vault
                .export_attachment_tracked(id, file, None, &dest, &aborted)
                .is_err()
        );
        assert!(!dest.exists());
        let job = store::AttachmentTransfer::default();
        vault.export_attachment_tracked(id, file, None, &dest, &job)?;
        assert_eq!(job.progress(), (len, len));
        assert!(!job.cancel());
        assert_eq!(fs::read(dest)?, data);
        Ok(())
    }

    #[test]
    fn inline_batch_is_atomic_and_media_is_session_bound() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let vault = Vault::open(dir.path())?;
        vault.create("fixture", Tier::Low)?;
        let note = vault.save(&Note {
            body: "中文 🌸".into(),
            ..Default::default()
        })?;
        let bytes = vec![42; 1024 * 1024 + 5];
        let source = dir.path().join("video.mp4");
        fs::write(&source, &bytes)?;
        let path = || PasteFile::Path(source.clone());
        let id = &note.entry.id;
        assert!(
            vault
                .paste_files(&note, PasteAt::Selection(1..1), vec![path()])
                .is_err()
        );
        assert!(
            vault
                .paste_files(
                    &note,
                    PasteAt::End,
                    vec![path(), PasteFile::Path(dir.path().join("missing"))]
                )
                .is_err()
        );
        assert!(vault.read(id, None)?.attachments.is_empty());
        let saved = vault.paste_files(
            &note,
            PasteAt::Selection(3..3),
            vec![
                path(),
                PasteFile::Image {
                    extension: "png",
                    bytes: Zeroizing::new(vec![1, 2, 3]),
                },
            ],
        )?;
        assert_eq!(references(&saved.body).count(), 2);
        assert!(
            vault
                .paste_files(&note, PasteAt::End, vec![path()])
                .is_err()
        );
        let file = &saved.attachments[0].id;
        let old = vault.open_media(id, file, None)?;
        let ids = [id.to_owned()].into();
        vault.change_notes(&ids, &NoteAction::ReadOnly(true))?;
        assert!(vault.remove_attachment(id, file).is_err());
        assert!(
            vault
                .protect(id, Some(file), None, Some("no"), Tier::Low)
                .is_err()
        );
        assert_eq!(vault.read(id, None)?.body, saved.body);
        vault.change_notes(&ids, &NoteAction::ReadOnly(false))?;
        vault.protect(id, Some(file), None, Some("private"), Tier::Low)?;
        assert!(old.read(0..1).is_err());
        assert!(vault.open_media(id, file, None).is_err());
        let media = vault.open_media(id, file, Some("private"))?;
        assert_eq!(&*media.read(1048574..1048578)?, &[42; 4]);
        vault.lock()?;
        assert!(media.read(0..1).is_err());
        vault.unlock("fixture")?;
        let mut saved = vault.read(id, None)?;
        saved.body.push_str(&reference(file));
        vault.save(&saved)?;
        vault.remove_attachment(id, file)?;
        let reopened = vault.read(id, None)?;
        assert_eq!(references(&reopened.body).count(), 1);
        assert!(!reopened.body.contains(file));
        assert_eq!(reopened.attachments.len(), 1);
        Ok(())
    }
}
