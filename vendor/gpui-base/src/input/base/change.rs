// Shadow Notes modification: seal replacement text and inline metadata before
// pending IME edits or completed transactions enter GPUI's history.
use std::{fmt::Debug, rc::Rc};
use zeroize::{Zeroize, Zeroizing};

/// The reader fills old text, new text and serialized token changes after authentication.
pub type UndoReader = Rc<dyn Fn(&mut String, &mut String, &mut String) -> bool>;
pub type UndoEncoder = Rc<dyn Fn(&str, &str, &str) -> Option<UndoReader>>;

#[derive(Clone)]
pub(super) struct Protected(UndoReader);
impl Debug for Protected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[sealed]")
    }
}
impl PartialEq for Protected {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

use crate::input::Selection;

/// One text replacement, in the coordinates of the document as it stood
/// immediately before the replacement was applied.
#[derive(Debug, PartialEq, Clone)]
pub(super) struct Change {
    protected: Option<Protected>,
    pub(super) multiline: bool,
    pub(super) had_tokens: bool,
    pub(super) token_delta: Option<Box<super::inline_tokens::TokenDelta>>,
    pub(crate) old_range: Selection,
    pub(crate) old_text: String,
    pub(crate) new_range: Selection,
    pub(crate) new_text: String,
}

impl Change {
    pub(super) fn new(
        old_range: impl Into<Selection>,
        old_text: &str,
        new_range: impl Into<Selection>,
        new_text: &str,
    ) -> Self {
        Self {
            protected: None,
            multiline: new_text.contains(['\n', '\r']),
            had_tokens: false,
            token_delta: None,
            old_range: old_range.into(),
            old_text: old_text.to_string(),
            new_range: new_range.into(),
            new_text: new_text.to_string(),
        }
    }

    /// The same change as it would read after `delta` bytes were inserted
    /// (positive) or removed (negative) ahead of it.
    pub(super) fn shifted(&self, delta: isize) -> Self {
        let shift = |offset: usize| (offset as isize + delta).max(0) as usize;
        Self {
            protected: self.protected.clone(),
            multiline: self.multiline,
            had_tokens: self.had_tokens,
            token_delta: self.token_delta.clone(),
            old_range: (shift(self.old_range.start)..shift(self.old_range.end)).into(),
            old_text: self.old_text.clone(),
            new_range: (shift(self.new_range.start)..shift(self.new_range.end)).into(),
            new_text: self.new_text.clone(),
        }
    }
}

impl Drop for Change {
    fn drop(&mut self) {
        self.old_text.zeroize();
        self.new_text.zeroize();
    }
}

impl Change {
    #[cfg(feature = "test-support")]
    pub(super) fn sealed_only(&self) -> bool {
        self.protected.is_some()
            && self.token_delta.is_none()
            && self.old_text.capacity() == 0
            && self.new_text.capacity() == 0
    }

    pub(super) fn has_tokens(&self) -> bool {
        self.had_tokens || self.token_delta.is_some()
    }

    pub(super) fn protect(&mut self, encoder: &UndoEncoder) -> Option<()> {
        if self.protected.is_some() {
            return Some(());
        }
        let tokens = Zeroizing::new(match &self.token_delta {
            Some(delta) => serde_json::to_string(delta).ok()?,
            None => String::new(),
        });
        self.protected = Some(Protected(encoder(&self.old_text, &self.new_text, &tokens)?));
        self.had_tokens = self.token_delta.take().is_some();
        self.old_text.zeroize();
        self.new_text.zeroize();
        // Do not keep the capacity of a large pasted note in the stack.
        self.old_text = String::new();
        self.new_text = String::new();
        Some(())
    }

    pub(super) fn opened(&self) -> Option<Self> {
        let mut change = self.clone();
        if let Some(Protected(read)) = change.protected.take() {
            let mut tokens = Zeroizing::new(String::new());
            if !read(&mut change.old_text, &mut change.new_text, &mut tokens)
                || change.old_text.len() != change.old_range.len()
                || change.new_text.len() != change.new_range.len()
                || change.had_tokens == tokens.is_empty()
            {
                return None;
            }
            if change.had_tokens {
                change.token_delta = Some(serde_json::from_str(&tokens).ok()?);
            }
            change.had_tokens = false;
        }
        Some(change)
    }

    pub(super) fn merge(&mut self, next: &Self, encoder: Option<&UndoEncoder>) -> Option<()> {
        if encoder.is_none() {
            self.new_text
                .truncate(next.old_range.start - self.new_range.start);
            self.new_text.push_str(&next.new_text);
            self.new_range.end = next.new_range.end;
            return Some(());
        }
        let mut merged = self.opened()?;
        let opened;
        let incoming = if next.protected.is_some() {
            opened = next.opened()?;
            &opened
        } else {
            next
        };
        let keep = next.old_range.start.checked_sub(self.new_range.start)?;
        if !merged.new_text.is_char_boundary(keep) {
            return None;
        }
        merged.new_text.truncate(keep);
        merged.new_text.push_str(&incoming.new_text);
        merged.new_range.end = next.new_range.end;
        if let Some(encode) = encoder {
            merged.protect(encode)?;
        }
        *self = merged;
        Some(())
    }
}
