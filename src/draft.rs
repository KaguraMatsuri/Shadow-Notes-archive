//! Volatile editor snapshots only. The vault codec never serializes these.
mod history;
use crate::{
    Note,
    crypto::{self, LockedKey},
};
use anyhow::{Result, anyhow, ensure};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadInPlace, Payload},
};
pub use history::BlockHistory;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use zeroize::Zeroizing;

struct Chunk {
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
    // Per-editor salted equality hint, never persisted or used for authentication.
    fingerprint: Zeroizing<[u8; 32]>,
}

struct Session {
    key: LockedKey,
    salt: LockedKey,
}

/// Immutable snapshots share unchanged chunks across consecutive edits.
/// Each editor starts with fresh keys, independent of vault credentials.
pub struct SealedDraft {
    session: Arc<Session>,
    fields: [Vec<Arc<Chunk>>; 3],
    manifest_nonce: [u8; 24],
    manifest_tag: chacha20poly1305::Tag,
}

impl SealedDraft {
    pub fn capture<'a>(
        previous: Option<&Self>,
        title: impl Iterator<Item = &'a str>,
        remarks: impl Iterator<Item = &'a str>,
        body: impl Iterator<Item = &'a str>,
    ) -> Result<Self> {
        Self::capture_inner(previous, title, remarks, body, None)
    }

    /// The caller must establish consecutive revisions and supply the single
    /// byte edit between them. All other cases use capture.
    pub fn capture_body_edit<'a>(
        &self,
        title: impl Iterator<Item = &'a str>,
        remarks: impl Iterator<Item = &'a str>,
        body: impl Iterator<Item = &'a str> + Clone,
        old: std::ops::Range<usize>,
        new_end: usize,
    ) -> Result<Self> {
        let old_len: usize = self.fields[2].iter().map(|c| c.ciphertext.len() - 16).sum();
        let new_len: usize = body.clone().map(str::len).sum();
        let change = (old.start <= old.end
            && old.start <= new_end
            && old.end <= old_len
            && new_end <= new_len
            && old_len - old.end == new_len - new_end)
            .then_some((old, new_end));
        Self::capture_inner(Some(self), title, remarks, body, change)
    }

    fn capture_inner<'a>(
        previous: Option<&Self>,
        title: impl Iterator<Item = &'a str>,
        remarks: impl Iterator<Item = &'a str>,
        body: impl Iterator<Item = &'a str>,
        change: Option<(std::ops::Range<usize>, usize)>,
    ) -> Result<Self> {
        let session = previous.map(|s| s.session.clone()).unwrap_or_else(|| {
            Arc::new(Session {
                key: crypto::new_key().into(),
                salt: crypto::new_key().into(),
            })
        });
        let cipher = XChaCha20Poly1305::new((&**session.key).into());
        let field = |slot: usize,
                     first: usize,
                     parts: &mut dyn Iterator<Item = &'a str>|
         -> Result<Vec<Arc<Chunk>>> {
            let mut digest = Sha256::new();
            digest.update(session.salt.as_slice());
            let mut old_offset = 0;
            let mut new_offset = 0;
            parts
                .enumerate()
                .map(|(index, part)| {
                    let index = first + index;
                    let prior = previous.and_then(|s| s.fields[slot].get(index));
                    if slot == 2
                        && let (Some((range, new_end)), Some(old)) = (&change, prior)
                    {
                        let old_start = old_offset;
                        let new_start = new_offset;
                        old_offset += old.ciphertext.len() - 16;
                        new_offset += part.len();
                        // Rope rebalancing can shift boundaries even outside
                        // the edit. Match both ends relative to the same edge.
                        let prefix = old_start == new_start && new_offset <= range.start;
                        let suffix = old_start >= range.end
                            && new_start >= *new_end
                            && old_start - range.end == new_start - *new_end;
                        if (prefix || suffix) && old.ciphertext.len() - 16 == part.len() {
                            return Ok(old.clone());
                        }
                    }
                    let fingerprint = Zeroizing::new(
                        digest
                            .clone()
                            .chain_update(part.as_bytes())
                            .finalize()
                            .into(),
                    );
                    if let Some(old) = prior
                        && old.fingerprint == fingerprint
                    {
                        return Ok(old.clone());
                    }
                    let nonce = crypto::random();
                    let ciphertext = cipher
                        .encrypt(
                            XNonce::from_slice(&nonce),
                            Payload {
                                msg: part.as_bytes(),
                                aad: &position(slot, index),
                            },
                        )
                        .map_err(|_| anyhow!("save_failed"))?;
                    Ok(Arc::new(Chunk {
                        nonce,
                        ciphertext,
                        fingerprint,
                    }))
                })
                .collect()
        };
        let title = field(0, 0, &mut { title })?;
        let remarks = field(1, 0, &mut { remarks })?;
        let body = if previous.is_none() {
            first_body(&body.collect::<Vec<_>>(), |offset, batch| {
                field(2, offset, &mut batch.iter().copied())
            })?
        } else {
            field(2, 0, &mut { body })?
        };
        let fields = [title, remarks, body];
        let manifest_nonce = crypto::random();
        let manifest_tag = cipher
            .encrypt_in_place_detached(
                XNonce::from_slice(&manifest_nonce),
                &manifest(&fields),
                &mut [],
            )
            .map_err(|_| anyhow!("save_failed"))?;
        Ok(Self {
            session,
            fields,
            manifest_nonce,
            manifest_tag,
        })
    }

    /// Decrypt at the consumer, never into a queued task or a UI event.
    pub fn restore(&self, note: &mut Note, cancelled: &impl Fn() -> bool) -> Result<()> {
        let cipher = XChaCha20Poly1305::new((&**self.session.key).into());
        ensure!(!cancelled(), "conflict");
        cipher
            .decrypt_in_place_detached(
                XNonce::from_slice(&self.manifest_nonce),
                &manifest(&self.fields),
                &mut [],
                &self.manifest_tag,
            )
            .map_err(|_| anyhow!("invalid_data"))?;
        let mut fields = [
            Zeroizing::new(String::new()),
            Zeroizing::new(String::new()),
            Zeroizing::new(String::new()),
        ];
        let mut buf = Zeroizing::new(Vec::new());
        for (slot, chunks) in self.fields.iter().enumerate() {
            fields[slot].reserve(
                chunks
                    .iter()
                    .map(|c| c.ciphertext.len().saturating_sub(16))
                    .sum(),
            );
            for (index, chunk) in chunks.iter().enumerate() {
                ensure!(!cancelled(), "conflict");
                buf.extend_from_slice(&chunk.ciphertext);
                cipher
                    .decrypt_in_place(
                        XNonce::from_slice(&chunk.nonce),
                        &position(slot, index),
                        &mut *buf,
                    )
                    .map_err(|_| anyhow!("invalid_data"))?;
                fields[slot].push_str(std::str::from_utf8(&buf)?);
                zeroize::Zeroize::zeroize(buf.as_mut_slice());
                buf.clear();
            }
        }
        ensure!(!cancelled(), "conflict");
        for (dest, mut src) in [&mut note.entry.title, &mut note.remarks, &mut note.body]
            .into_iter()
            .zip(fields)
        {
            std::mem::swap(dest, &mut *src);
        }
        Ok(())
    }
}

// The first edit without a snapshot has no ciphertext to reuse. Borrow the Rope
// slices until all workers join. Keep the original indices for authentication.
fn first_body<'a>(
    parts: &[&'a str],
    seal: impl Fn(usize, &[&'a str]) -> Result<Vec<Arc<Chunk>>> + Sync,
) -> Result<Vec<Arc<Chunk>>> {
    let bytes = parts.iter().map(|p| p.len()).sum::<usize>();
    if parts.len() < 4 || bytes < 128 * 1024 {
        return seal(0, parts);
    }
    let lanes = std::thread::available_parallelism()
        .map_or(4, usize::from)
        .min(bytes.div_ceil(64 * 1024))
        .min(8);
    let width = parts.len().div_ceil(lanes);
    std::thread::scope(|scope| {
        let mut jobs = Vec::new();
        for (i, batch) in parts.chunks(width).enumerate().skip(1) {
            let seal = &seal;
            let first = i * width;
            let job = std::thread::Builder::new().spawn_scoped(scope, move || seal(first, batch));
            jobs.push((first, batch, job));
        }
        let mut chunks = Vec::with_capacity(parts.len());
        chunks.extend(seal(0, &parts[..width])?);
        for (first, batch, job) in jobs {
            chunks.extend(match job {
                Ok(worker) => worker.join().map_err(|_| anyhow!("save_failed"))??,
                // Resource pressure must not cause a skipped batch.
                Err(_) => seal(first, batch)?,
            });
        }
        Ok(chunks)
    })
}

// Bind the ordered chunk identities and counts to this edit. Per-chunk
// authentication alone cannot detect removing a tail or restoring an old chunk.
fn manifest(fields: &[Vec<Arc<Chunk>>; 3]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"shadow/draft/v1");
    for field in fields {
        digest.update((field.len() as u64).to_le_bytes());
        for part in field {
            digest.update(part.nonce);
        }
    }
    digest.finalize().into()
}

fn position(slot: usize, index: usize) -> [u8; 9] {
    let mut aad = [0; 9];
    aad[0] = slot as u8;
    aad[1..].copy_from_slice(&(index as u64).to_le_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn draft_edits_and_authentication() -> Result<()> {
        let capture = |prev: Option<&SealedDraft>, tail: &'static str| {
            SealedDraft::capture(
                prev,
                ["标题"].into_iter(),
                ["备注"].into_iter(),
                ["秘密🔐", tail].into_iter(),
            )
        };
        let first = capture(None, "a")?;
        let mut next = capture(Some(&first), "b")?;
        assert!(Arc::ptr_eq(&first.fields[2][0], &next.fields[2][0]));
        assert_ne!(first.fields[2][1].nonce, next.fields[2][1].nonce);
        let mut n = Note::default();
        next.restore(&mut n, &|| false)?;
        assert_eq!(
            (&*n.entry.title, &*n.remarks, &*n.body),
            ("标题", "备注", "秘密🔐b")
        );
        assert!(first.restore(&mut n, &|| true).is_err());
        next.fields[2].swap(0, 1);
        assert!(next.restore(&mut n, &|| false).is_err());
        next.fields[2].swap(0, 1);
        let last = next.fields[2].pop().unwrap();
        assert!(next.restore(&mut n, &|| false).is_err());
        next.fields[2].push(first.fields[2][1].clone());
        assert!(next.restore(&mut n, &|| false).is_err());
        next.fields[2][1] = last;
        Arc::get_mut(&mut next.fields[2][1]).unwrap().ciphertext[0] ^= 1;
        assert!(next.restore(&mut n, &|| false).is_err());
        assert_eq!(n.body, "秘密🔐b");
        Ok(())
    }
    #[test]
    fn independent_edit_batches_release_their_keys() -> Result<()> {
        let fresh = || {
            SealedDraft::capture(
                None,
                std::iter::empty(),
                std::iter::empty(),
                ["example"].into_iter(),
            )
        };
        let a = fresh()?;
        let b = fresh()?;
        assert!(**a.session.key != **b.session.key);
        let weak = Arc::downgrade(&a.session);
        drop(a);
        assert!(weak.upgrade().is_none());
        Ok(())
    }
    #[test]
    fn draft_round_trips_across_chunk_boundaries() -> Result<()> {
        let s = "日記\n한글\0🔐e\u{301}  ".repeat(256);
        let mut prev = None;
        for size in [1, 2, 3, 7, 16, 127, 1024, 4096] {
            let chars: Vec<_> = s
                .char_indices()
                .map(|(offset, _)| offset)
                .step_by(size)
                .chain([s.len()])
                .collect();
            let next = SealedDraft::capture(
                prev.as_ref(),
                [""].into_iter(),
                std::iter::empty(),
                chars.windows(2).map(|pair| &s[pair[0]..pair[1]]),
            )?;
            let mut n = Note::default();
            next.restore(&mut n, &|| false)?;
            assert_eq!(n.body, s);
            prev = Some(next);
        }
        Ok(())
    }

    #[test]
    fn incremental_body_matches_full_text_across_rebalanced_chunks() -> Result<()> {
        fn parts(text: &str, width: usize) -> Vec<&str> {
            let mut cuts = text
                .char_indices()
                .step_by(width)
                .map(|(i, _)| i)
                .collect::<Vec<_>>();
            cuts.push(text.len());
            cuts.windows(2).map(|p| &text[p[0]..p[1]]).collect()
        }
        let original = "日記a🔐b
한글"
            .repeat(8);
        for width in [2, 7, 16] {
            let first = SealedDraft::capture(
                None,
                ["t"].into_iter(),
                ["r"].into_iter(),
                parts(&original, width).into_iter(),
            )?;
            let offsets: Vec<_> = original
                .char_indices()
                .map(|(i, _)| i)
                .chain([original.len()])
                .collect();
            for i in [0, 1, 7, 31, 62, 64] {
                for insert in [
                    "", "茶", "a🔐b
",
                ] {
                    let range = offsets[i]..offsets[(i + 3).min(64)];
                    let mut text = original.clone();
                    text.replace_range(range.clone(), insert);
                    for new_width in [width, width + 1] {
                        let next = first.capture_body_edit(
                            ["t"].into_iter(),
                            ["r"].into_iter(),
                            parts(&text, new_width).into_iter(),
                            range.clone(),
                            range.start + insert.len(),
                        )?;
                        let mut note = Note::default();
                        next.restore(&mut note, &|| false)?;
                        assert_eq!(note.body, text);
                        if i == 64 && new_width == width {
                            assert!(Arc::ptr_eq(&first.fields[2][0], &next.fields[2][0]));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn parallel_capture_authenticates_each_batch_in_document_order() -> Result<()> {
        let parts: Vec<_> = (0..257)
            .map(|i| format!("{i} {}", "数据".repeat(128)))
            .collect();
        let mut sealed = SealedDraft::capture(
            None,
            ["title"].into_iter(),
            ["remark"].into_iter(),
            parts.iter().map(String::as_str),
        )?;
        let mut note = Note::default();
        sealed.restore(&mut note, &|| false)?;
        assert_eq!(note.body, parts.concat());
        sealed.fields[2].swap(0, 256);
        assert!(sealed.restore(&mut note, &|| false).is_err());
        Ok(())
    }
}
