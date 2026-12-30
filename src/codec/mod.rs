//! Immutable, independently authenticated blocks. V2 stores an inline directory
//! with a public locator. V3 encrypts the locator and detaches large media.
mod compression;
mod decoder;
mod encoder;
mod format;
mod index;
pub(super) mod padding;
mod reader;

use super::{Entry, Loaded, Part, Row, Text, file_context};
use crate::{
    crypto::{self, Envelope, Key, Tier},
    store::{self, CHUNK},
};
use anyhow::{Context, Result, ensure};
use format::*;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

pub(super) use encoder::{Change, Input, Rewrite, Unpublished, write, write_from};
pub(super) use reader::Reader;

// A portable copy has its own wrapping key. It must never carry the root of
// the source vault, even in wrapped form. Retain the independent note factor.
use super::{Note, Vault, note_context};
use crate::crypto::Master;
use serde::{Deserialize, Serialize};
use std::io::{Seek, SeekFrom};

const PORTABLE_V3: u64 = 4096;
const PORTABLE: &[u8; 8] = b"SHADOWEX";
const EXPORT_CONTEXT: &str = "shadow/2/export";
#[derive(Serialize, Deserialize)]
struct Access {
    id: String,
    index: String,
    key: Envelope,
}
#[derive(Serialize, Deserialize)]
struct Footer {
    master: Master,
    access: Vec<u8>,
}

pub struct ExportedNote {
    reader: Reader,
    key: Key,
}
impl ExportedNote {
    pub fn open(path: &Path, password: &str, note_password: Option<&str>) -> Result<Self> {
        let mut file = store::open_regular(path)?;
        let end = file.seek(SeekFrom::End(-16))?;
        let mut locator = [0; 16];
        file.read_exact(&mut locator)?;
        if &locator[8..] != PORTABLE {
            let end = file.seek(SeekFrom::End(-(PORTABLE_V3 as i64)))?;
            let mut params = [0; 17];
            file.read_exact(&mut params)?;
            let mut bytes = [0; PORTABLE_V3 as usize - 17];
            file.read_exact(&mut bytes)?;
            let parent = crypto::Stretch::portable(password, &params)?;
            let access: Access = padding::open(
                &parent,
                &format!("shadow/3/export/{}", hex::encode(params)),
                &bytes,
                17,
            )?;
            let key = access
                .key
                .unlock(&parent, &note_context(&access.id), note_password)?;
            let reader = Reader::opaque(file, end, &access.id, &access.index, &key)?;
            ensure!(
                reader.main.objects()?.is_empty()
                    && access.key.protected() == reader.entry().protected,
                "invalid_data"
            );
            return Ok(Self { reader, key });
        }
        ensure!(super::LEGACY_FIXTURES, "legacy_vault");
        let size = u64::from_le_bytes(locator[..8].try_into()?);
        ensure!(size <= 65536, "invalid_data");
        let end = end.checked_sub(size).context("invalid_data")?;
        file.seek(SeekFrom::Start(end))?;
        let mut data = vec![0; size as usize];
        file.read_exact(&mut data)?;
        let footer: Footer = serde_json::from_slice(&data)?;
        let parent = footer.master.unlock(EXPORT_CONTEXT, password)?;
        let access: Access = store::decode(&parent, EXPORT_CONTEXT, &footer.access)?;
        let key = access
            .key
            .unlock(&parent, &note_context(&access.id), note_password)?;
        let reader = Reader::from_file(file, end, &access.id, &access.index, &key)?;
        ensure!(
            access.key.protected() == reader.entry().protected,
            "invalid_data"
        );
        Ok(Self { reader, key })
    }
    pub fn note(&self) -> Result<Note> {
        let mut text = self.reader.text(&self.key, &|| false)?;
        Ok(Note {
            entry: Entry {
                created: self.reader.main.data.created,
                ..self.reader.entry().clone()
            },
            body: std::mem::take(&mut text.body),
            remarks: std::mem::take(&mut text.remarks),
            attachments: text.files.iter().map(|p| p.info.clone()).collect(),
        })
    }
    pub fn attachment_range(
        &self,
        attachment: &str,
        password: Option<&str>,
        range: std::ops::Range<u64>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(Vec::new());
        self.reader.attachment(
            &self.key,
            attachment,
            password,
            Some(range),
            &mut *bytes,
            &|| false,
        )?;
        Ok(bytes)
    }
}

impl Vault {
    pub fn export_note(
        &self,
        id: &str,
        note_password: Option<&str>,
        password: &str,
        tier: Tier,
        dest: &Path,
    ) -> Result<()> {
        self.export_note_with(id, note_password, password, tier, dest, |_| {
            anyhow::bail!("password_required")
        })
    }
    pub fn export_note_with(
        &self,
        id: &str,
        note_password: Option<&str>,
        password: &str,
        tier: Tier,
        dest: &Path,
        mut ask: impl FnMut(super::UpgradePassword<'_>) -> Result<Zeroizing<String>>,
    ) -> Result<()> {
        use sha2::{Digest, Sha256};
        use std::sync::atomic::Ordering;
        super::check_new_password(password)?;
        let directory = dest.parent().context("invalid_target")?.canonicalize()?;
        ensure!(
            !directory.starts_with(&self.dir)
                && !directory.starts_with(self.storage_path())
                && dest.extension().is_none(),
            "invalid_target"
        );
        ensure!(!dest.try_exists()?, "already_exists");
        let (row, root, session) = {
            let mut state = self.state()?;
            let room = state.room()?;
            ensure!(room.v2(), "unsupported");
            let row = room.catalog.rows.get(id).context("not_found")?;
            (
                row.clone(),
                room.note_parent(row)?.clone(),
                room.cancelled.clone(),
            )
        };
        ensure!(
            row.entry.protected == note_password.is_some(),
            "password_required"
        );
        let key = row.key.unlock(&root, &note_context(id), note_password)?;
        drop(root);
        if row.opaque {
            let stopped = || session.load(Ordering::Acquire);
            let reader = Reader::open(&self.storage_path(), &row, &key)?;
            let fresh = crypto::new_key();
            let (mut out, index) = Rewrite {
                reader: &reader,
                old: &key,
                new: &fresh,
                dir: &directory,
                stopped: &stopped,
            }
            .portable(&row, &mut ask)?;
            let mut params = crypto::random::<17>();
            params[16] = (params[16] & 0xfc)
                | match tier {
                    Tier::Low => 0,
                    Tier::Medium => 1,
                    Tier::High => 2,
                };
            let parent = crypto::Stretch::portable(password, &params)?;
            let access = Access {
                id: id.to_owned(),
                index,
                key: Envelope::new(&parent, &note_context(id), note_password, tier, &fresh)?,
            };
            let sealed = padding::seal_export_access(
                &parent,
                &format!("shadow/3/export/{}", hex::encode(params)),
                &access,
                17,
            )?;
            ensure!(sealed.len() + 17 == PORTABLE_V3 as usize, "too_large");
            out.write_all(&params)?;
            out.write_all(&sealed)?;
            return self.publish_export(out, dest, &row, &stopped);
        }
        let parent = crypto::new_key();
        // Catalog-only tag changes must also be reflected inside the note-key
        // protected manifest of a portable copy, never outside its protection.
        let mut main = Reader::open(&self.storage_path(), &row, &key)?.main;
        main.data.entry.tags.clone_from(&row.entry.tags);
        let index = store::encode(&key, &index_context(id), &main)?;
        ensure!(index.len() as u64 <= MAX_INDEX, "too_large");
        let access = Access {
            id: id.to_owned(),
            index: store::digest(&index),
            key: Envelope::new(&parent, &note_context(id), note_password, tier, &key)?,
        };
        let footer = serde_json::to_vec(&Footer {
            master: Master::new(EXPORT_CONTEXT, password, tier, &parent)?,
            access: store::encode(&parent, EXPORT_CONTEXT, &access)?,
        })?;
        let mut out = tempfile::NamedTempFile::new_in(directory)?;
        let path = store::object_path(&self.storage_path(), &row.body, true)?;
        let mut input = store::open_regular(path)?;
        let mut locator = [0; 16];
        let end = input.seek(SeekFrom::End(-16))?;
        input.read_exact(&mut locator)?;
        let mut remaining = end
            .checked_sub(u64::from_le_bytes(locator[..8].try_into()?))
            .context("invalid_data")?;
        input.rewind()?;
        let mut hash = Sha256::new();
        let mut buffer = vec![0; CHUNK];
        loop {
            ensure!(!session.load(Ordering::Acquire), "locked");
            let len = input.read(&mut buffer)?;
            if len == 0 {
                break;
            }
            hash.update(&buffer[..len]);
            let n = remaining.min(len as u64) as usize;
            out.write_all(&buffer[..n])?;
            remaining -= n as u64;
        }
        ensure!(hex::encode(hash.finalize()) == row.body, "invalid_data");
        ensure!(remaining == 0, "invalid_data");
        out.write_all(&index)?;
        out.write_all(&(index.len() as u64).to_le_bytes())?;
        out.write_all(MAGIC)?;
        out.write_all(&footer)?;
        out.write_all(&(footer.len() as u64).to_le_bytes())?;
        out.write_all(PORTABLE)?;
        self.publish_export(out, dest, &row, &|| session.load(Ordering::Acquire))
    }
    fn publish_export(
        &self,
        out: tempfile::NamedTempFile,
        dest: &Path,
        row: &Row,
        stopped: &impl Fn() -> bool,
    ) -> Result<()> {
        let id = &row.entry.id;
        out.as_file().sync_all()?;
        let mut guard = self.state()?;
        ensure!(!stopped(), "locked");
        ensure!(
            guard
                .room()?
                .catalog
                .rows
                .get(id)
                .is_some_and(|r| r.body == row.body && r.entry.tags == row.entry.tags),
            "conflict"
        );
        out.persist_noclobber(dest)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BackupState, Targets};
    use std::{fs, time::Instant};
    use tempfile::tempdir;

    const MASTER: &str = "strong test phrase generated only for the fixture";
    #[test]
    fn independent_v3_exports_keep_no_shared_note_or_attachment_key() -> Result<()> {
        use super::super::{Binding, bound::tests::Fixture};
        let tmp = tempdir()?;
        let device = Fixture(crypto::new_key());
        let v = Vault::open(tmp.path().join("vault"))?;
        v.initialize(
            MASTER,
            Tier::Low,
            3,
            None,
            Some((Binding::new(&crypto::new_key())?, &device)),
        )?;
        let id = v.save(&sample())?.entry.id;
        let file = tmp.path().join("image");
        fs::write(&file, b"example")?;
        let att = v.add_attachment(&id, &file, None, Tier::Low)?;
        let src = row(&v, &id);
        let source_key = v.state()?.room()?.cache[&id].key.clone();
        let (_, source_part) =
            Reader::open(&v.dir, &src, &source_key)?.open_part(&source_key, &att.id, None)?;
        let mut previous = None;
        for name in ["first", "second"] {
            let path = tmp.path().join(name);
            v.export_note(&id, None, "export", Tier::Low, &path)?;
            let export = ExportedNote::open(&path, "export", None)?;
            let (_, part) = export.reader.open_part(&export.key, &att.id, None)?;
            assert!(export.key != **source_key && part != source_part);
            if let Some((key, last)) = previous {
                assert!(export.key != key && part != last);
            }
            assert_eq!(export.note()?.body, sample().body);
            assert_eq!(
                export.attachment_range(&att.id, None, 0..7)?.as_slice(),
                b"example"
            );
            previous = Some((export.key, part));
        }
        assert_eq!(row(&v, &id).body, src.body);
        Ok(())
    }
    fn sample() -> Note {
        let mut n = Note::default();
        n.entry.title = "密文标题".into();
        n.body = "  日本語\t\r\n\r\n  \0 끝   \n".into();
        n.remarks = "隐私备注".into();
        n
    }
    fn row(v: &Vault, id: &str) -> Row {
        v.state().unwrap().room().unwrap().catalog.rows[id].clone()
    }
    fn reader(v: &Vault, id: &str) -> Reader {
        let mut state = v.state().unwrap();
        let room = state.room().unwrap();
        Reader::open(&v.dir, &room.catalog.rows[id], &room.cache[id].key).unwrap()
    }
    fn await_saved(v: &Vault) {
        let start = Instant::now();
        while !v
            .backup_status()
            .iter()
            .any(|status| status.state == BackupState::Saved)
        {
            assert!(start.elapsed().as_secs() < 10, "{:?}", v.backup_status());
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn main_layout_random_access_reuses_ciphertext_and_rejects_corruption() -> Result<()> {
        use rand::{RngCore, SeedableRng};
        let tmp = tempdir()?;
        let v = Vault::open(tmp.path().join("vault"))?;
        v.create(MASTER, Tier::Low)?;
        let mut note = v.save(&sample())?;
        let id = note.entry.id.clone();
        let mut movie = vec![0u8; CHUNK * 2 + 33];
        rand::rngs::StdRng::seed_from_u64(53).fill_bytes(&mut movie[..CHUNK]);
        movie[CHUNK..CHUNK * 2].fill(7);
        movie[CHUNK * 2..].fill(8);
        let add = |name: &str, bytes: &[u8]| -> Result<String> {
            let path = tmp.path().join(name);
            fs::write(&path, bytes)?;
            Ok(v.add_attachment(&id, &path, None, Tier::Low)?.id)
        };
        let picture = add("private.jpg", b"private picture")?;
        let video = add("private.mp4", &movie)?;
        let other = add("private.bin", &[])?;
        let before = reader(&v, &id);
        assert!(before.main.pictures.contains_key(&picture));
        assert!(before.main.other.contains_key(&other));
        let blocks = &before.main.video[&video].blocks;
        assert!(!blocks[0].lz4 && blocks[1].lz4);
        assert_eq!(blocks.len(), 3);
        assert!(v.attachment_range(&id, &other, None, 0..0)?.is_empty());
        assert!(v.attachment_range(&id, &other, None, 0..1).is_err());
        let old = row(&v, &id);
        note.body.push_str("new body");
        v.save(&note)?;
        let after = reader(&v, &id);
        assert_eq!(after.main.data.revision, before.main.data.revision + 1);
        for (n, old_block) in blocks.iter().enumerate() {
            assert_eq!(
                before.ciphertext(old_block)?,
                after.ciphertext(&after.main.video[&video].blocks[n])?
            );
        }
        let current = row(&v, &id);
        let path = v.dir.join(&current.body);
        assert!(path.extension().is_none() && !v.dir.join(&old.body).exists());
        assert!(current.files.is_empty());
        assert_eq!(fs::read_dir(&v.dir)?.count(), 3);
        let mut cipher = fs::read(&path)?;
        for needle in ["private", "密文标题", "隐私备注", "new body", MASTER] {
            assert!(!cipher.windows(needle.len()).any(|w| w == needle.as_bytes()));
        }
        assert!(!cipher.starts_with(b"PK"));
        v.lock()?;
        v.unlock(MASTER)?;
        assert!(!v.cached(&id));
        for (a, b) in [
            (0, 0),
            (0, 9),
            (CHUNK - 3, CHUNK + 2),
            (2 * CHUNK - 1, 2 * CHUNK + 33),
        ] {
            assert_eq!(
                v.attachment_range(&id, &video, None, a as u64..b as u64)?
                    .as_slice(),
                &movie[a..b]
            );
        }
        assert!(!v.cached(&id));
        let offset = after.main.video[&video].blocks[0].offset as usize;
        cipher[offset] ^= 1;
        fs::write(&path, &cipher)?;
        assert_eq!(
            v.attachment_range(&id, &video, None, CHUNK as u64..CHUNK as u64 + 1)?[0],
            7
        );
        assert!(v.attachment_range(&id, &video, None, 0..1).is_err());
        assert!(v.verify().is_err());
        let loaded = v.read(&id, None)?;
        assert_eq!(loaded.body, note.body);
        assert_eq!(loaded.remarks, note.remarks);
        let export = tmp.path().join("out");
        assert!(v.export_attachment(&id, &video, None, &export).is_err() && !export.exists());
        assert!(v.save(&loaded).is_err());
        assert_eq!(row(&v, &id).body, current.body);
        assert_eq!(fs::read_dir(&v.dir)?.count(), 3);
        cipher[offset] ^= 1;
        fs::write(&path, &cipher)?;
        v.verify()?;
        let len = cipher.len();
        cipher[len - 17] ^= 1;
        fs::write(&path, &cipher)?;
        assert!(v.attachment_range(&id, &video, None, 0..1).is_err());
        cipher[len - 16..len - 8].fill(255);
        fs::write(&path, &cipher)?;
        assert!(v.attachment_range(&id, &picture, None, 0..1).is_err());
        fs::write(&path, &cipher[..10])?;
        assert!(v.attachment_range(&id, &picture, None, 0..1).is_err());
        Ok(())
    }

    #[test]
    fn isolated_export_and_two_restore_paths_keep_both_nested_factors() -> Result<()> {
        let tmp = tempdir()?;
        let v = Vault::open(tmp.path().join("source"))?;
        let recovery = v.create_with_recovery(MASTER, Tier::Low)?;
        let note = v.save(&sample())?;
        let id = &note.entry.id;
        let path = tmp.path().join("secret.png");
        fs::write(&path, b"sensitive")?;
        let attachment = v.add_attachment(id, &path, Some("file pin"), Tier::Low)?.id;
        v.protect(id, None, None, Some("note pin"), Tier::Low)?;
        let file = tmp.path().join("export");
        assert!(
            v.export_note(id, None, "export password", Tier::Low, &file)
                .is_err()
        );
        v.export_note(id, Some("note pin"), "export password", Tier::Low, &file)?;
        assert!(
            !fs::read(&file)?
                .windows(id.len())
                .any(|w| w == id.as_bytes())
        );
        let folder = tempdir()?;
        v.set_targets(Targets {
            folders: vec![folder.path().to_owned()],
            webdav: None,
        })?;
        await_saved(&v);
        let backup = folder.path().join("shadow-notes-v2");
        assert_eq!(fs::read_dir(&backup)?.count(), 2);
        assert!(fs::read_dir(&backup)?.all(|e| e.unwrap().path().extension().is_none()));
        let head = fs::read(backup.join("current"))?;
        assert!(!head.windows(32).any(|w| w == recovery.as_slice()));
        assert!(
            serde_json::from_slice::<serde_json::Value>(&head)?["header"]
                .get("pin")
                .is_none()
        );
        v.lock()?;
        assert!(v.quick_unlock().is_err());
        assert!(v.unlock_with_recovery(&[1; 32]).is_err());
        v.unlock_with_recovery(&recovery)?;
        assert!(v.read(id, None).is_err());
        assert!(v.list()?[0].preview.is_empty());
        assert!(v.search("日本語")?.is_empty());
        v.lock()?;
        drop(v);
        assert!(ExportedNote::open(&file, MASTER, Some("note pin")).is_err());
        assert!(ExportedNote::open(&file, "export password", None).is_err());
        let opened = ExportedNote::open(&file, "export password", Some("note pin"))?;
        assert_eq!(opened.note()?.body, note.body);
        assert!(opened.attachment_range(&attachment, None, 0..1).is_err());
        assert_eq!(
            &*opened.attachment_range(&attachment, Some("file pin"), 0..9)?,
            b"sensitive"
        );
        let restored = Vault::open(tmp.path().join("recovered"))?;
        assert!(
            restored
                .restore_with_recovery(folder.path(), &[0; 32])
                .is_err()
        );
        assert!(!restored.exists());
        restored.restore_with_recovery(folder.path(), &recovery)?;
        assert!(restored.read(id, Some(MASTER)).is_err());
        assert_eq!(restored.read(id, Some("note pin"))?.body, note.body);
        assert!(
            restored
                .attachment_range(id, &attachment, None, 0..1)
                .is_err()
        );
        let out = tmp.path().join("out");
        restored.export_attachment(id, &attachment, Some("file pin"), &out)?;
        assert_eq!(fs::read(out)?, b"sensitive");
        let second = Vault::open(tmp.path().join("by-password"))?;
        second.restore(folder.path(), MASTER)?;
        second.verify()?;
        second.read(id, Some("note pin"))?;
        second.remove_attachment(id, &attachment)?;
        assert!(second.read(id, None)?.attachments.is_empty());
        Ok(())
    }

    #[test]
    fn bounded_cache_cancel_lock_and_lazy_full_text_search() -> Result<()> {
        let tmp = tempdir()?;
        let v = Vault::open(tmp.path())?;
        v.create(MASTER, Tier::Low)?;
        let recovery = v.issue_recovery_key(MASTER)?;
        assert!(v.issue_recovery_key(MASTER).is_err());
        let mut ids = Vec::new();
        for i in 0..12 {
            let mut n = sample();
            n.body = format!("{}target-{i:02}", " ".repeat(140));
            ids.push(v.save(&n)?.entry.id);
        }
        assert!(!v.cached(&ids[0]) && v.cached(&ids[11]));
        assert_eq!(v.search("target-00")?[0].id, ids[0]);
        assert!(!v.cached(&ids[0]));
        v.lock()?;
        v.unlock_with_recovery(&recovery)?;
        assert!(ids.iter().all(|id| !v.cached(id)));
        assert_eq!(v.list()?.len(), 12);
        assert!(v.search_while("target", &|| true).is_err());
        assert!(v.read_while(&ids[1], None, &|| true).is_err());
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| assert!(v.read(&ids[1], None).unwrap().body.ends_with("target-01")));
            }
        });
        assert_eq!(v.state()?.room()?.recent.len(), 1);
        let stop = std::cell::Cell::new(0);
        assert!(
            v.read_while(&ids[2], None, &|| {
                stop.set(stop.get() + 1);
                if stop.get() == 3 {
                    v.lock().unwrap();
                }
                false
            })
            .is_err()
        );
        assert!(!v.cached(&ids[1]) && v.list().is_err());
        v.unlock(MASTER)?;
        assert_eq!(v.search("target-00")?.len(), 1);
        Ok(())
    }
    #[test]
    fn import_preserves_media_and_interrupted_publication_keeps_the_old_head() -> Result<()> {
        use crate::import::{ImportedAttachment, ImportedNote, Preview};
        let tmp = tempdir()?;
        let vault = Vault::open(tmp.path())?;
        vault.create(MASTER, Tier::Low)?;
        let preview = Preview {
            warnings: vec![],
            notes: vec![ImportedNote {
                id: "legacy".into(),
                title: "海".into(),
                body: "  attachment:pic \r\n".into(),
                format: "markdown".into(),
                tags: vec!["media".into()],
                original: Some("untouched".into()),
                created_at: Some("2020-01-01T00:00:00Z".into()),
                updated_at: Some("2020-02-01T00:00:00Z".into()),
                archived: false,
                pinned: false,
                trashed: false,
                protected: false,
                attachments: vec![ImportedAttachment {
                    id: "pic".into(),
                    name: "untitled".into(),
                    mime: "image/png".into(),
                    bytes: vec![3, 4, 5],
                }],
            }],
        };
        assert_eq!(vault.import_notes(&preview, None, Tier::Low)?, 1);
        let id = vault.list()?[0].id.clone();
        let note = vault.read(&id, None)?;
        let attachment = &note.attachments[0].id;
        assert_eq!(note.body, format!("  attachment:{attachment} \r\n"));
        let decoded = reader(&vault, &id);
        assert!(decoded.main.pictures.contains_key(attachment));
        assert_eq!(decoded.main.data.original.as_deref(), Some("untouched"));
        assert_eq!(decoded.main.data.created, 1577836800);
        assert_eq!(decoded.main.data.entry.updated, 1580515200);
        let old = row(&vault, &id);
        {
            let mut state = vault.state()?;
            let room = state.room()?;
            let mut pending = old.clone();
            let mut loaded = crate::vault::copy_loaded(room, &id)?;
            loaded.text.body = "pending edit".into();
            // Interrupt between syncing the new immutable file and publishing its catalog.
            let _pending = room.store_note(&vault, &mut pending, &loaded, vec![])?;
            assert_ne!(pending.body, old.body);
            assert!(tmp.path().join(&pending.body).is_file());
        }
        drop(vault);
        let vault = Vault::open(tmp.path())?;
        vault.unlock(MASTER)?;
        assert_eq!(vault.read(&id, None)?.body, note.body);
        assert_eq!(
            vault
                .attachment_range(&id, attachment, None, 0..3)?
                .as_slice(),
            [3, 4, 5]
        );
        vault.verify()
    }

    #[test]
    fn compression_boundaries_and_normalization() -> Result<()> {
        for n in [0, 1, 5, 6, 7, 255, 256, 257, 4096] {
            let value = "🦀".repeat(n);
            assert_eq!(
                crypto::normalize_pin(&value).is_ok(),
                (6..=256).contains(&n)
            );
        }
        assert_eq!(crypto::normalize_pin(" AЖ中e\u{301} ")?.as_str(), " AЖ中é ");
        assert!(crypto::normalize_pin("1234e\u{301}").is_err());
        assert_ne!(
            crypto::normalize_pin("Abc123")?,
            crypto::normalize_pin("abc123")?
        );
        assert!(crypto::normalize_pin("123456").is_ok());
        for n in [0, 1, 8, 16, 32, 1000, CHUNK - 1, CHUNK] {
            let data = vec![42; n];
            let packed = compression::pack(&data);
            let compressed = packed.is_some();
            let bytes = packed.unwrap_or_else(|| Zeroizing::new(data.clone()));
            assert_eq!(*compression::unpack(bytes, compressed, n)?, data);
        }
        assert!(compression::unpack(Zeroizing::new(vec![0xff]), true, 12).is_err());
        assert!(compression::unpack(Zeroizing::new(vec![]), true, CHUNK + 1).is_err());
        Ok(())
    }
}
