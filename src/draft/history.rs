//! In-memory block transactions. Never serialize editor history into a note.
use super::*;
use std::{collections::VecDeque, ops::Range};

// Match the transaction limit in gpui-base 1.1.0.
const LIMIT: usize = 1000;
type Block = Arc<SealedDraft>;

// The live document owns one side of a replacement. The stack owns only
// the displaced blocks. Undoing a splice produces its exact inverse.
struct Edit {
    range: Range<usize>,
    displaced: Vec<Block>,
}

/// One owner per open document. Only the caller's requested block is exposed.
pub struct BlockHistory {
    seed: SealedDraft,
    blocks: Vec<Block>,
    undo: VecDeque<Edit>,
    redo: Vec<Edit>,
}

impl BlockHistory {
    pub fn new<'a>(parts: impl IntoIterator<Item = &'a str>) -> Result<Self> {
        let seed = SealedDraft::capture(None, [].into_iter(), [].into_iter(), [].into_iter())?;
        let mut history = Self {
            seed,
            blocks: Vec::new(),
            undo: VecDeque::new(),
            redo: Vec::new(),
        };
        for text in parts {
            history.blocks.push(history.seal(text)?);
        }
        Ok(history)
    }

    /// GPUI owns the transaction order. Each entry owns ciphertext only.
    /// A retained widget cannot recover the text once this document closes.
    pub fn seal_edit(
        &self,
        old: &str,
        new: &str,
        tokens: &str,
    ) -> Result<impl Fn(&mut String, &mut String, &mut String) -> bool + use<>> {
        let SealedDraft {
            session,
            fields,
            manifest_nonce,
            manifest_tag,
        } = SealedDraft::capture(
            Some(&self.seed),
            std::iter::once(old).filter(|s| !s.is_empty()),
            std::iter::once(tokens).filter(|s| !s.is_empty()),
            std::iter::once(new).filter(|s| !s.is_empty()),
        )?;
        let key = Arc::downgrade(&session);
        Ok(
            move |old: &mut String, new: &mut String, tokens: &mut String| {
                let Some(session) = key.upgrade() else {
                    return false;
                };
                let snapshot = SealedDraft {
                    session,
                    fields: fields.clone(),
                    manifest_nonce,
                    manifest_tag,
                };
                let mut note = Zeroizing::new(Note::default());
                if snapshot.restore(&mut note, &|| false).is_err() {
                    return false;
                }
                std::mem::swap(old, &mut note.entry.title);
                std::mem::swap(new, &mut note.body);
                std::mem::swap(tokens, &mut note.remarks);
                true
            },
        )
    }

    fn seal(&self, text: &str) -> Result<Block> {
        SealedDraft::capture(
            Some(&self.seed),
            [].into_iter(),
            [].into_iter(),
            [text].into_iter(),
        )
        .map(Arc::new)
    }

    fn open(&self, block: &Block) -> Result<Zeroizing<String>> {
        ensure!(
            Arc::ptr_eq(&self.seed.session, &block.session),
            "invalid_data"
        );
        let mut note = Zeroizing::new(Note::default());
        block.restore(&mut note, &|| false)?;
        Ok(Zeroizing::new(std::mem::take(&mut note.body)))
    }

    pub fn block(&self, index: usize) -> Result<Zeroizing<String>> {
        self.open(
            self.blocks
                .get(index)
                .ok_or_else(|| anyhow!("invalid_data"))?,
        )
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// A commit is a single editor transaction, including splits and joins.
    /// Callers submit only the changed range, never the rest of the document.
    pub fn replace<'a>(
        &mut self,
        range: Range<usize>,
        parts: impl IntoIterator<Item = &'a str>,
    ) -> Result<()> {
        let old = self
            .blocks
            .get(range.clone())
            .ok_or_else(|| anyhow!("invalid_data"))?;
        let mut next = Vec::new();
        for (index, text) in parts.into_iter().enumerate() {
            if let Some(block) = old.get(index)
                && self.open(block)?.as_str() == text
            {
                next.push(block.clone());
            } else {
                next.push(self.seal(text)?);
            }
        }
        if next.len() == old.len() && next.iter().zip(old).all(|(a, b)| Arc::ptr_eq(a, b)) {
            return Ok(());
        }
        let reverse = self.splice(range, next);
        self.redo.clear();
        if self.undo.len() == LIMIT {
            self.undo.pop_front();
        }
        self.undo.push_back(reverse);
        Ok(())
    }

    fn splice(&mut self, range: Range<usize>, next: Vec<Block>) -> Edit {
        let inverse = range.start..range.start + next.len();
        let displaced = self.blocks.splice(range, next).collect();
        Edit {
            range: inverse,
            displaced,
        }
    }

    fn validate(&self, edit: &Edit) -> Result<()> {
        ensure!(
            self.blocks.get(edit.range.clone()).is_some(),
            "invalid_data"
        );
        // Authenticate before mutation. Drop each temporary before opening the next.
        for block in &edit.displaced {
            self.open(block)?;
        }
        Ok(())
    }

    pub fn undo(&mut self) -> Result<bool> {
        let Some(edit) = self.undo.back() else {
            return Ok(false);
        };
        self.validate(edit)?;
        let edit = self.undo.pop_back().expect("validated transaction");
        let inverse = self.splice(edit.range, edit.displaced);
        self.redo.push(inverse);
        Ok(true)
    }

    pub fn redo(&mut self) -> Result<bool> {
        let Some(edit) = self.redo.last() else {
            return Ok(false);
        };
        self.validate(edit)?;
        let edit = self.redo.pop().expect("validated transaction");
        let inverse = self.splice(edit.range, edit.displaced);
        self.undo.push_back(inverse);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editing_only_opens_target_and_releases_session() -> Result<()> {
        let mut doc = BlockHistory::new(["日记", "☕️", "📝"])?;
        let weak = Arc::downgrade(&doc.seed.session);
        let first = Arc::downgrade(&doc.blocks[0]);
        let last = Arc::downgrade(&doc.blocks[2]);
        doc.replace(1..2, ["咖啡", "牛奶"])?;
        assert!(Arc::ptr_eq(&first.upgrade().unwrap(), &doc.blocks[0]));
        assert!(Arc::ptr_eq(&last.upgrade().unwrap(), &doc.blocks[3]));
        assert!(doc.undo()?);
        assert_eq!(&*doc.block(1)?, "☕️");
        assert!(doc.redo()?);
        assert_eq!(&*doc.block(2)?, "牛奶");
        doc.replace(1..3, ["咖啡牛奶"])?;
        assert!(doc.undo()?);
        doc.replace(1..2, ["咖啡"])?;
        assert!(doc.redo()?);
        assert_eq!(&*doc.block(1)?, "咖啡牛奶");
        assert!(doc.undo()?);
        doc.replace(1..2, ["茶"])?;
        assert!(!doc.redo()?);
        assert!(doc.replace(4..5, ["x"]).is_err());
        drop(doc);
        assert!(weak.upgrade().is_none());
        Ok(())
    }

    #[test]
    fn failed_history_authentication_keeps_current_edit() -> Result<()> {
        let mut doc = BlockHistory::new(["a"])?;
        doc.replace(0..1, ["b"])?;
        let old = Arc::get_mut(&mut doc.undo.back_mut().unwrap().displaced[0]).unwrap();
        Arc::get_mut(&mut old.fields[2][0]).unwrap().ciphertext[0] ^= 1;
        assert!(doc.undo().is_err());
        assert!(doc.undo().is_err());
        assert!(!doc.redo()?);
        assert_eq!(&*doc.block(0)?, "b");
        Ok(())
    }

    #[test]
    fn retained_reader_loses_access_after_close() -> Result<()> {
        let history = BlockHistory::new([])?;
        let read = history.seal_edit("旧", "新", "附件")?;
        let (mut a, mut b, mut c) = (String::new(), String::new(), String::new());
        assert!(read(&mut a, &mut b, &mut c));
        assert_eq!((a.as_str(), b.as_str(), c.as_str()), ("旧", "新", "附件"));
        drop(history);
        a.clear();
        b.clear();
        c.clear();
        assert!(!read(&mut a, &mut b, &mut c));
        assert!(a.is_empty() && b.is_empty() && c.is_empty());
        Ok(())
    }

    #[test]
    fn foreign_editor_block_is_rejected() -> Result<()> {
        let mut doc = BlockHistory::new(["A"])?;
        let other = BlockHistory::new(["B"])?;
        doc.replace(0..1, ["C"])?;
        doc.undo.back_mut().unwrap().displaced[0] = other.blocks[0].clone();
        assert!(doc.undo().is_err());
        assert_eq!(doc.block(0)?.as_str(), "C");
        Ok(())
    }

    #[test]
    fn history_limit_and_branch_release_displaced_blocks() -> Result<()> {
        let mut doc = BlockHistory::new(["start"])?;
        let oldest = Arc::downgrade(&doc.blocks[0]);
        for i in 0..LIMIT {
            doc.replace(0..1, [if i % 2 == 0 { "A" } else { "B" }])?;
        }
        assert!(oldest.upgrade().is_some());
        doc.replace(0..1, ["last"])?;
        assert!(oldest.upgrade().is_none());
        assert_eq!(doc.undo.len(), LIMIT);
        let last = Arc::downgrade(&doc.blocks[0]);
        assert!(doc.undo()?);
        assert!(last.upgrade().is_some());
        doc.replace(0..1, ["fork"])?;
        assert!(last.upgrade().is_none());
        assert!(!doc.redo()?);
        Ok(())
    }

    #[test]
    fn block_splices_round_trip() -> Result<()> {
        for start in 0..=3 {
            for end in start..=3 {
                for n in 0..=3 {
                    let original = ["", "", ""];
                    let mut doc = BlockHistory::new(original)?;
                    let insert = ["한글", "𠮷", "e\u{301}"];
                    doc.replace(start..end, insert[..n].iter().copied())?;
                    let changed = start != end || n > 0;
                    assert_eq!(doc.len(), 3 - (end - start) + n);
                    assert_eq!(doc.undo()?, changed);
                    assert_eq!(doc.len(), 3);
                    for i in 0..3 {
                        assert!(doc.block(i)?.is_empty());
                    }
                    assert_eq!(doc.redo()?, changed);
                    for (i, text) in insert[..n].iter().enumerate() {
                        assert_eq!(doc.block(start + i)?.as_str(), *text);
                    }
                }
            }
        }
        Ok(())
    }
}
