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

#[derive(serde::Serialize, serde::Deserialize)]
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
        let id = &note.entry.id;
        let mut edit = self.attachment_edit(id)?;
        let row = &edit.row;
        let loaded = &mut edit.loaded;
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
                row.index.is_some().then_some(&mut inputs),
                &edit.path,
                id,
                &loaded.key,
                NewFile {
                    name: &name,
                    mime: None,
                    input: transfer.track(input, size).in_session(edit.session.clone()),
                    size,
                    password: None,
                    tier: Tier::Medium,
                },
            )?;
            inserted.push_str(&reference(&part.info.id));
            loaded.text.files.push(part);
        }
        loaded.text.body.replace_range(range, &inserted);
        self.commit_attachment(edit, inputs, transfer)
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

/// Keep only the identity in a revoked handle. In-flight reads own their
/// material until the next cancellation point, including the final check.
struct Source {
    reader: codec::Reader,
    owner: String,
    key: LockedKey,
}
pub(super) struct MediaLease {
    note: String,
    file: String,
    session: Arc<AtomicBool>,
    revoked: AtomicBool,
    source: Mutex<Option<Arc<Source>>>,
}
pub struct Media(Arc<MediaLease>);
impl MediaLease {
    fn stopped(&self) -> bool {
        self.revoked.load(Ordering::Acquire) || self.session.load(Ordering::Acquire)
    }
    fn source(&self) -> Result<Arc<Source>> {
        ensure!(!self.stopped(), "locked");
        self.source
            .lock()
            .map_err(|_| anyhow!("locked"))?
            .clone()
            .context("locked")
    }
}
impl Room {
    pub(super) fn revoke_media(&mut self, note: Option<&str>, file: Option<&str>) {
        self.media.retain(|weak| {
            let Some(lease) = weak.upgrade() else {
                return false;
            };
            if note.is_some_and(|id| id != lease.note) || file.is_some_and(|id| id != lease.file) {
                return true;
            }
            lease.revoked.store(true, Ordering::Release);
            lease
                .source
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            false
        });
    }
}
impl Vault {
    fn register_media(
        &self,
        row: &Row,
        file: &str,
        session: Arc<AtomicBool>,
        source: Source,
    ) -> Result<Media> {
        let mut guard = self.state()?;
        let room = guard.room()?;
        ensure!(
            Arc::ptr_eq(&room.cancelled, &session)
                && room
                    .catalog
                    .rows
                    .get(&row.entry.id)
                    .is_some_and(|r| r.body == row.body),
            "locked"
        );
        let lease = Arc::new(MediaLease {
            note: row.entry.id.clone(),
            file: file.to_owned(),
            session,
            revoked: AtomicBool::new(false),
            source: Mutex::new(Some(Arc::new(source))),
        });
        room.media.retain(|w| w.strong_count() != 0);
        room.media.push(Arc::downgrade(&lease));
        Ok(Media(lease))
    }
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
        self.register_media(
            &row,
            file,
            cancelled,
            Source {
                reader,
                owner,
                key: key.into(),
            },
        )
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
        self.register_media(
            &row,
            file,
            cancelled,
            Source {
                reader,
                owner,
                key: key.into(),
            },
        )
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
        let lease = &media.0;
        ensure!(
            Arc::ptr_eq(&self.state()?.room()?.cancelled, &lease.session),
            "locked"
        );
        let stopped = || lease.stopped() || transfer.cancelled();
        let source = lease.source()?;
        source.reader.export_part(
            &source.owner,
            &lease.file,
            &source.key,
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
        let stopped = || self.0.stopped();
        let source = self.0.source()?;
        let bytes =
            source
                .reader
                .read_part(&source.owner, &self.0.file, &source.key, range, &stopped)?;
        ensure!(!stopped(), "locked");
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_change_revokes_open_media_only_after_commit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let vault = Vault::open(temp.path().join("vault"))?;
        vault.create("fixture", Tier::Low)?;
        let id = vault.save(&Note::default())?.entry.id;
        let input = temp.path().join("file");
        fs::write(&input, b"sample")?;
        let file = vault.add_attachment(&id, &input, None, Tier::Low)?.id;
        let media = vault.open_media(&id, &file, None)?;
        assert!(
            vault
                .change_password("incorrect", "changed", Tier::Low)
                .is_err()
        );
        assert_eq!(&*media.read(0..6)?, b"sample");
        vault.change_password("fixture", "changed", Tier::Low)?;
        assert!(media.read(0..1).is_err());
        assert_eq!(&*vault.open_media(&id, &file, None)?.read(0..6)?, b"sample");
        Ok(())
    }

    #[test]
    fn old_media_loses_access_to_removed_files_only() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let vault = Vault::open(temp.path().join("vault"))?;
        vault.create("fixture", Tier::Low)?;
        let id = vault.save(&Note::default())?.entry.id;
        let input = temp.path().join("file");
        fs::write(&input, [8; 4096])?;
        let first = vault.add_attachment(&id, &input, None, Tier::Low)?.id;
        let other = vault.add_attachment(&id, &input, None, Tier::Low)?.id;
        let stale = vault.open_media(&id, &first, None)?;
        let kept = vault.open_media(&id, &other, None)?;
        vault.remove_attachment(&id, &first)?;
        assert!(stale.read(0..1).is_err());
        let output = temp.path().join("output");
        assert!(
            vault
                .export_open_media(stale, &output, &Default::default())
                .is_err()
        );
        assert!(!output.exists());
        assert_eq!(&kept.read(0..1)?[..], &[8]);
        vault.change_notes(&BTreeSet::from([id.clone()]), &NoteAction::Trash(true))?;
        vault.purge(&id)?;
        assert!(kept.read(0..1).is_err());

        let id = vault.save(&Note::default())?.entry.id;
        let file = vault.add_attachment(&id, &input, None, Tier::Low)?.id;
        let live = vault.open_media(&id, &file, None)?;
        let foreign = Vault::open(temp.path().join("foreign"))?;
        foreign.create("different", Tier::Low)?;
        assert!(
            foreign
                .export_open_media(
                    vault.open_media(&id, &file, None)?,
                    &output,
                    &Default::default(),
                )
                .is_err()
        );
        assert!(!output.exists());
        assert_eq!(&live.read(0..1)?[..], &[8]);
        vault.change_notes(&BTreeSet::from([id]), &NoteAction::Trash(true))?;
        assert_eq!(vault.empty_trash(vault.prepare_empty_trash()?)?, 1);
        assert!(live.read(0..1).is_err());
        assert!(live.0.source.lock().unwrap().is_none());
        Ok(())
    }

    #[test]
    fn stale_encoding_and_head_conflict_do_not_publish_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let v = Vault::open(temp.path())?;
        v.create("fixture", Tier::Low)?;
        let head = temp.path().join("current");
        let prior = fs::read(&head)?;
        let mut note = v.save(&Note::default())?;
        let records = || {
            fs::read_dir(temp.path())
                .unwrap()
                .map(|x| x.unwrap().file_name())
                .collect::<BTreeSet<_>>()
        };
        let edit = v.attachment_edit(&note.entry.id)?;
        note.body = "retained".into();
        v.save(&note)?;
        let before = records();
        assert!(
            v.commit_attachment(edit, vec![], &Default::default())
                .is_err()
        );
        assert_eq!(before, records());
        let current = fs::read(&head)?;
        fs::write(&head, prior)?;
        assert!(v.save(&note).is_err());
        assert_eq!(before, records());
        fs::write(&head, current)?;
        v.lock()?;
        v.unlock("fixture")?;
        assert_eq!(v.read(&note.entry.id, None)?.body, "retained");
        Ok(())
    }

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
