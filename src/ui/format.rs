use super::*;
use gpui_kit::base::input::{InputEditsEvent, Rope, RopeExt};
use markdown::mdast::Node;
use std::ops::Range;
use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap},
    rc::Rc,
};

#[derive(Action, Clone, Copy, Debug, PartialEq, Eq)]
#[action(namespace = shadow, no_json)]
pub(super) enum Format {
    Bold,
    Italic,
    Strike,
    Mark,
    Code,
    Link,
    Heading(u8),
    Quote,
    Bullet,
    Number,
    Task,
    Fence,
    Rule,
    Clear,
}
use Format::*;

pub(super) const FORMATS: &[Format] = &[
    Bold,
    Italic,
    Strike,
    Mark,
    Code,
    Link,
    Heading(0),
    Heading(1),
    Heading(2),
    Heading(3),
    Heading(4),
    Heading(5),
    Heading(6),
    Quote,
    Bullet,
    Number,
    Task,
    Fence,
    Rule,
    Clear,
];
pub(super) const KEYS: &[(Format, &str, &str)] = &[
    (Bold, "cmd-b", "⌘B"),
    (Italic, "cmd-i", "⌘I"),
    (Link, "cmd-k", "⌘K"),
    (Strike, "cmd-shift-x", "⇧⌘X"),
    (Heading(1), "cmd-alt-1", "⌥⌘1"),
    (Heading(2), "cmd-alt-2", "⌥⌘2"),
    (Heading(3), "cmd-alt-3", "⌥⌘3"),
    (Heading(4), "cmd-alt-4", "⌥⌘4"),
    (Heading(5), "cmd-alt-5", "⌥⌘5"),
    (Heading(6), "cmd-alt-6", "⌥⌘6"),
];

impl Format {
    pub fn label(self) -> String {
        tr(match self {
            Bold => "bold",
            Italic => "italic",
            Strike => "strike",
            Mark => "highlight",
            Code => "inline_code",
            Link => "link",
            Heading(0) => "body",
            Heading(n) => return format!("H{n}"),
            Quote => "quote",
            Bullet => "bullet_list",
            Number => "number_list",
            Task => "task_list",
            Fence => "code_block",
            Rule => "divider",
            Clear => "clear_format",
        })
    }
    fn pair(self) -> Option<(&'static str, &'static str)> {
        let mark = match self {
            Bold => "**",
            Italic => "*",
            Strike => "~~",
            Mark => "==",
            Code => "`",
            Link => return Some(("[", "]()")),
            _ => return None,
        };
        Some((mark, mark))
    }
    fn prefix(self, i: usize) -> String {
        match self {
            Heading(0) => String::new(),
            Heading(depth) => format!("{} ", "#".repeat(depth as usize)),
            Quote => "> ".into(),
            Bullet => "- ".into(),
            Number => format!("{}. ", i + 1),
            Task => "- [ ] ".into(),
            _ => String::new(),
        }
    }
}

fn heading(line: &str) -> usize {
    let n = line.bytes().take_while(|c| *c == b'#').count();
    if (1..=6).contains(&n) && line.as_bytes().get(n) == Some(&b' ') {
        n
    } else {
        0
    }
}

fn scale(line: &str) -> f32 {
    [1., 1.42, 1.34, 1.26, 1.18, 1.10, 1.04][heading(line)]
}

fn block_prefix(line: &str) -> usize {
    let depth = heading(line);
    if depth > 0 {
        return depth + 1;
    }
    for p in ["- [ ] ", "- [x] ", "- [X] ", "> ", "- ", "* ", "+ "] {
        if line.starts_with(p) {
            return p.len();
        }
    }
    let n = line.bytes().take_while(u8::is_ascii_digit).count();
    if n > 0 && line[n..].starts_with(". ") {
        n + 2
    } else {
        0
    }
}

#[derive(Debug)]
struct Edit {
    target: Range<usize>,
    value: String,
    selection: Range<usize>,
}

fn edit(line: &str, sel: Range<usize>, format: Format) -> Option<Edit> {
    let selected = line.get(sel.clone())?;
    let mut target = sel.clone();
    if let Some((left, right)) = format.pair() {
        if selected.contains('\n') {
            if format == Link {
                return None;
            }
            let remove = selected.lines().filter(|l| !l.trim().is_empty()).all(|l| {
                l.trim()
                    .strip_prefix(left)
                    .and_then(|s| s.strip_suffix(right))
                    .is_some()
            });
            let value = selected
                .split('\n')
                .map(|s| {
                    let content = s.trim();
                    if content.is_empty() {
                        return s.to_owned();
                    }
                    let marked = if remove {
                        content[left.len()..content.len() - right.len()].to_owned()
                    } else {
                        format!("{left}{content}{right}")
                    };
                    format!(
                        "{}{}{}",
                        &s[..s.len() - s.trim_start().len()],
                        marked,
                        &s[s.trim_end().len()..]
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            return Some(Edit {
                target,
                selection: sel.start..sel.start + value.len(),
                value,
            });
        }
        let before = &line[..sel.start];
        let after = &line[sel.end..];
        if format == Link && before.ends_with('[') && after.starts_with("](") {
            let end = sel.end + 2 + after[2..].find(')')?;
            return Some(Edit {
                target: sel.clone(),
                value: selected.into(),
                selection: sel.end + 2..end,
            });
        }
        let outside = before.ends_with(left)
            && after.starts_with(right)
            && !(format == Italic && before.ends_with("**") && !before.ends_with("***"));
        if outside && !sel.is_empty() {
            target = sel.start - left.len()..sel.end + right.len();
            let selection = target.start..target.start + selected.len();
            return Some(Edit {
                target,
                value: selected.into(),
                selection,
            });
        }
        if let Some(inner) = selected
            .strip_prefix(left)
            .and_then(|v| v.strip_suffix(right))
            && !(format == Italic && selected.starts_with("**") && !selected.starts_with("***"))
        {
            return Some(Edit {
                target,
                value: inner.into(),
                selection: sel.start..sel.start + inner.len(),
            });
        }
        let value = format!("{left}{selected}{right}");
        let pos = if format == Link && !selected.is_empty() {
            sel.end + 3
        } else {
            sel.start + left.len()
        };
        let end = if format == Link {
            pos
        } else {
            sel.end + left.len()
        };
        return Some(Edit {
            target,
            value,
            selection: pos..end,
        });
    }
    target = 0..line.len();
    let value = match format {
        Rule => {
            target = sel.end..sel.end;
            format!("{}---\n", if sel.end > 0 { "\n\n" } else { "" })
        }
        Fence => match line
            .strip_prefix("```\n")
            .and_then(|s| s.strip_suffix("\n```"))
        {
            Some(inner) => inner.to_string(),
            None => format!("```\n{line}\n```"),
        },
        Clear => {
            let mut markers = Vec::new();
            let mut offset = 0;
            for row in line.split('\n') {
                let n = block_prefix(row);
                if n > 0 && (sel.is_empty() || (sel.start <= offset && sel.end >= offset + n)) {
                    markers.push(offset..offset + n);
                }
                for span in syntax(row) {
                    let inner = offset + span.open.end..offset + span.close.start;
                    if sel.is_empty() || (sel.start <= inner.start && sel.end >= inner.end) {
                        for m in [span.open, span.close] {
                            if !m.is_empty() {
                                markers.push(offset + m.start..offset + m.end);
                            }
                        }
                    }
                }
                offset += row.len() + 1;
            }
            markers.sort_by_key(|m| m.start);
            let mut value = String::new();
            let mut at = 0;
            for r in markers {
                if at <= r.start && line.get(r.clone()).is_some() {
                    value.push_str(&line[at..r.start]);
                    at = r.end;
                }
            }
            value.push_str(&line[at..]);
            value
        }
        _ => {
            let remove = !matches!(format, Heading(_))
                && !(format == Bullet && line.contains("- ["))
                && line
                    .split('\n')
                    .enumerate()
                    .all(|(i, s)| s.starts_with(&format.prefix(i)));
            line.split('\n')
                .enumerate()
                .map(|(i, s)| {
                    let at = if matches!(format, Heading(_)) {
                        let n = heading(s);
                        if n == 0 { 0 } else { n + 1 }
                    } else {
                        block_prefix(s)
                    };
                    if remove {
                        s[at..].to_owned()
                    } else {
                        format!("{}{}", format.prefix(i), &s[at..])
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
    };
    let end = target.start + value.len();
    let selection = if format == Rule {
        end..end
    } else if sel.is_empty() && !matches!(format, Clear | Fence) {
        let cursor = sel
            .start
            .saturating_add(value.len())
            .saturating_sub(line.len())
            .min(value.len());
        cursor..cursor
    } else if sel.is_empty() {
        end..end
    } else {
        target.start..end
    };
    Some(Edit {
        target,
        value,
        selection,
    })
}

impl Desktop {
    pub(super) fn can_format(&self) -> bool {
        self.unlocked
            && !self.busy
            && !self.preview
            && self.page == Page::Library
            && self.draft.as_ref().is_some_and(|d| {
                let e = &d.note.entry;
                e.format == "markdown" && !e.trashed && !e.read_only
            })
    }
    pub(super) fn format_body(
        &mut self,
        format: Format,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.can_format() {
            return;
        }
        let body = self.draft.as_ref().unwrap().body.clone();
        body.update(cx, |state, cx| {
            if state.is_composing() || state.selections().len() != 1 {
                return;
            }
            let sel = state.selected_range();
            let text = state.text();
            let start = text.line_start_offset(text.offset_to_point(sel.start).row);
            let mut row = text.offset_to_point(sel.end).row;
            if !sel.is_empty() && text.line_start_offset(row) == sel.end {
                row = row.saturating_sub(1);
            }
            let end = text.line_end_offset(row);
            let line = Zeroizing::new(text.slice(start..end).to_string());
            let Some(mut change) = edit(&line, sel.start - start..sel.end.min(end) - start, format)
            else {
                return;
            };
            change.target.start += start;
            change.target.end += start;
            if state
                .tokens()
                .iter()
                .any(|t| t.range().start < change.target.end && t.range().end > change.target.start)
            {
                return;
            }
            if text.slice(change.target.clone()) != change.value.as_str() {
                state.set_selected_range(change.target, cx);
                state.replace(change.value, window, cx);
            }
            state.set_selected_range(
                start + change.selection.start..start + change.selection.end,
                cx,
            );
            state.focus(window, cx);
        });
        cx.notify();
    }
}

#[derive(Clone, Debug)]
struct Span {
    open: Range<usize>,
    close: Range<usize>,
    kind: Format,
}
fn syntax(text: &str) -> Vec<Span> {
    fn visit(node: &Node, spans: &mut Vec<Span>) {
        if let Some(pos) = node.position() {
            let start = pos.start.offset;
            let end = pos.end.offset;
            let kind = match node {
                Node::Strong(_) => Some(Bold),
                Node::Emphasis(_) => Some(Italic),
                Node::Delete(_) => Some(Strike),
                Node::Link(_) => Some(Link),
                Node::InlineCode(_) => Some(Code),
                _ => None,
            };
            if let Some(kind) = kind {
                let inner = node
                    .children()
                    .and_then(|kids| {
                        Some(
                            kids.first()?.position()?.start.offset
                                ..kids.last()?.position()?.end.offset,
                        )
                    })
                    .unwrap_or(start + 1..end.saturating_sub(1));
                if inner.start <= inner.end && inner.end <= end {
                    spans.push(Span {
                        open: start..inner.start,
                        close: inner.end..end,
                        kind,
                    });
                }
            }
        }
        if let Some(children) = node.children() {
            for child in children {
                visit(child, spans);
            }
        }
    }
    let mut spans = Vec::new();
    if text.contains(['*', '_', '~', '[', '`'])
        && let Ok(tree) = markdown::to_mdast(text, &markdown::ParseOptions::gfm())
    {
        visit(&tree, &mut spans);
    }
    let mut marks = text.match_indices("==").map(|(i, _)| i);
    while let (Some(a), Some(b)) = (marks.next(), marks.next()) {
        if b > a + 2
            && !spans
                .iter()
                .any(|s| s.kind == Code && s.open.start <= a && s.close.end >= b)
        {
            spans.push(Span {
                open: a..a + 2,
                close: b..b + 2,
                kind: Mark,
            });
        }
    }
    spans
}

fn present(
    line: &str,
    caret: Option<usize>,
    runs: &mut Vec<TextRun>,
    spans: &[Span],
) -> Vec<Range<usize>> {
    let mut hidden = Vec::new();
    let depth = heading(line);
    if depth > 0 {
        for run in runs.iter_mut() {
            run.font.weight = if depth <= 3 {
                FontWeight::BOLD
            } else {
                FontWeight::SEMIBOLD
            };
        }
        if caret.is_none() {
            hidden.push(0..depth + 1);
        }
    }
    for span in spans {
        if caret.is_none_or(|c| c < span.open.start || c > span.close.end) {
            hidden.extend([span.open.clone(), span.close.clone()]);
        }
        let start = span.open.end;
        let end = span.close.start;
        let mut offset = 0;
        let mut i = 0;
        while i < runs.len() && offset < end {
            let len = runs[i].len;
            let limit = offset + len;
            if limit <= start {
                offset = limit;
                i += 1;
                continue;
            }
            let split = if start > offset { start } else { end };
            if split < limit {
                let mut rest = runs[i].clone();
                rest.len = limit - split;
                runs[i].len = split - offset;
                runs.insert(i + 1, rest);
            }
            let run = &mut runs[i];
            if offset >= start {
                match span.kind {
                    Bold => run.font.weight = FontWeight::BOLD,
                    Italic => run.font.style = FontStyle::Italic,
                    Strike => {
                        run.strikethrough = Some(StrikethroughStyle {
                            thickness: px(1.),
                            color: None,
                        })
                    }
                    Mark => run.background_color = Some(rgb(0xffce40).opacity(0.42).into()),
                    Code => run.background_color = Some(run.color.opacity(0.12)),
                    Link => {
                        run.underline = Some(UnderlineStyle {
                            thickness: px(1.),
                            ..Default::default()
                        })
                    }
                    _ => {}
                }
            }
            offset += run.len;
            i += 1;
        }
    }
    hidden
}

// Cache offsets and style kinds only, never another copy of the note.
#[derive(Default)]
pub(super) struct Markdown {
    lines: HashMap<usize, (u64, Vec<Span>)>,
    fences: BTreeSet<usize>,
}
impl Markdown {
    fn scan(&mut self, text: &Rope, rows: std::ops::RangeInclusive<usize>) {
        for row in rows {
            let line = text.slice_line(row);
            if line.len() >= 3 && line.is_char_boundary(3) && line.slice(..3) == "```" {
                self.fences.insert(row);
            }
        }
    }
    pub(super) fn changed(&mut self, event: &InputEditsEvent) {
        for (edit, text) in event.edits() {
            let first = edit.start_position.row;
            let old = edit.old_end_position.row;
            let new = edit.new_end_position.row;
            self.lines
                .retain(|&row, _| row < first || (old == new && row > old));
            if old == new && first == new {
                self.fences.remove(&first);
            } else {
                let tail = self.fences.split_off(&first);
                self.fences.extend(
                    tail.into_iter()
                        .filter(|&row| row > old)
                        .map(|row| row - old + new),
                );
            }
            self.scan(text, first..=new);
        }
    }

    fn line(
        &mut self,
        row: usize,
        text: &str,
        caret: Option<usize>,
        runs: &mut Vec<TextRun>,
    ) -> (f32, Vec<Range<usize>>) {
        if self.fences.contains(&row) || self.fences.range(..row).count() % 2 != 0 {
            for run in runs {
                run.background_color = Some(run.color.opacity(0.12));
            }
            return (1., vec![]);
        }
        if self.lines.len() >= 512 && !self.lines.contains_key(&row) {
            self.lines.clear();
        }
        // A frame may be drawn before the edit event reaches the subscriber.
        use std::hash::BuildHasher;
        let stamp = self.lines.hasher().hash_one(text);
        let (previous, spans) = self
            .lines
            .entry(row)
            .or_insert_with(|| (stamp, syntax(text)));
        if *previous != stamp {
            *previous = stamp;
            *spans = syntax(text);
        }
        (scale(text), present(text, caret, runs, spans))
    }
}
pub(super) fn configure(
    body: &Entity<TextareaState>,
    markdown: bool,
    cx: &mut App,
) -> Option<Rc<RefCell<Markdown>>> {
    if !markdown {
        body.update(cx, |state, cx| state.set_line_presentation(None, cx));
        return None;
    }
    let mut md = Markdown::default();
    let text = body.read(cx).text();
    md.scan(text, 0..=text.lines_len().saturating_sub(1));
    let cache = Rc::new(RefCell::new(md));
    let renderer = cache.clone();
    body.update(cx, |state, cx| {
        state.set_line_presentation(
            Some((
                scale,
                Rc::new(move |row, line, caret, runs| {
                    renderer.borrow_mut().line(row, line, caret, runs)
                }),
            )),
            cx,
        )
    });
    Some(cache)
}

impl Desktop {
    pub(super) fn format_bar(&self, window: &Window, cx: &Context<Self>) -> Option<AnyElement> {
        if !self.can_format() || self.palette.is_some() {
            return None;
        }
        let draft = self.draft.as_ref()?;
        let state = draft.body.read(cx);
        let sel = state.selected_range();
        if sel.is_empty()
            || state.is_composing()
            || draft.title.focus_handle(cx).is_focused(window)
            || draft.remarks.focus_handle(cx).is_focused(window)
            || self.search.focus_handle(cx).is_focused(window)
            || self.tag_query.focus_handle(cx).is_focused(window)
            || state
                .tokens()
                .iter()
                .any(|t| t.range().start < sel.end && t.range().end > sel.start)
        {
            return None;
        }
        let area = state.text_bounds()?;
        let start = state.range_to_bounds(&(sel.start..sel.start))?;
        let end = state.range_to_bounds(&(sel.end..sel.end))?;
        if start.bottom() < area.top() || end.top() > area.bottom() {
            return None;
        }
        let width = px(238.);
        let left = ((start.left() + end.left()) * 0.5 - width * 0.5)
            .min(area.right() - width)
            .max(area.left());
        let top = if start.top() - px(42.) >= area.top() {
            start.top() - px(42.)
        } else {
            (end.bottom() + px(5.)).min(area.bottom() - px(36.))
        };
        let mut bar = h_flex()
            .id("format-bar")
            .test_support()
            .absolute()
            .occlude()
            .left(left)
            .top(top)
            .h(px(36.))
            .w(width)
            .px_1()
            .justify_between()
            .rounded_md()
            .shadow_md()
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().background)
            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                window.prevent_default();
                cx.stop_propagation();
            });
        let text = state.text();
        let row = text.offset_to_point(sel.start).row;
        let offset = text.line_start_offset(row);
        let line = Zeroizing::new(text.slice_line(row).to_string());
        let spans = syntax(&line);
        let mut current = Vec::new();
        for s in spans {
            if offset + s.open.start <= sel.start && offset + s.close.end >= sel.end {
                current.push(s.kind);
            }
        }
        let depth = heading(&line);
        let target = cx.weak_entity();
        for (id, op, icon) in [
            ("fmt-bold", Bold, Glyph::Bold),
            ("fmt-italic", Italic, Glyph::Italic),
            ("fmt-strike", Strike, Glyph::Strikethrough),
            ("fmt-highlight", Mark, Glyph::Highlighter),
            ("fmt-code", Code, Glyph::Code),
            ("fmt-link", Link, Glyph::Link),
        ] {
            let active = current.contains(&op);
            bar = bar.child(
                Button::new(id)
                    .small()
                    .ghost()
                    .icon(icon)
                    .tooltip(op.label())
                    .accessibility_label(op.label())
                    .aria_selected(active)
                    .when(active, |button| {
                        button.custom(
                            gpui_component::button::ButtonCustomVariant::new(cx)
                                .color(cx.theme().secondary),
                        )
                    })
                    .on_click(
                        cx.listener(move |this, _, window, cx| this.format_body(op, window, cx)),
                    ),
            );
        }
        for (id, label, ops) in [
            ("fmt-heading", "title", &FORMATS[6..13]),
            ("fmt-more", "more", &FORMATS[13..]),
        ] {
            let target = target.clone();
            let button = tool(
                label,
                if label == "title" {
                    Glyph::Heading
                } else {
                    Glyph::Ellipsis
                },
                cx,
            );
            let body = draft.body.downgrade();
            bar = bar.child(super::dropdown::dropdown(
                id,
                button,
                move |mut menu, _, cx| {
                    let focus = menu.focus_handle(cx);
                    let _ = body.update(cx, |s, cx| s.set_selection_focus(Some(focus), cx));
                    for &op in ops {
                        let weak = target.clone();
                        let source = body.clone();
                        menu = menu.item(
                            gpui_component::menu::PopupMenuItem::new(op.label())
                                .checked(op == Heading(depth as u8))
                                .on_click(move |_, window, cx| {
                                    let _ = weak.update(cx, |this, cx| {
                                        if this
                                            .draft
                                            .as_ref()
                                            .is_some_and(|d| d.body.downgrade() == source)
                                        {
                                            this.format_body(op, window, cx);
                                        }
                                    });
                                }),
                        );
                    }
                    menu
                },
            ));
        }
        Some(bar.into_any_element())
    }
}

#[cfg(test)]
mod tests {
    use super::{Format::*, edit, present, scale, syntax};
    #[test]
    fn markdown_fences_keep_code_literal() {
        let mut cache = super::Markdown::default();
        let doc = super::Rope::from("```rust\n# heading\n**test**\n```\n**test**");
        cache.scan(&doc, 0..=4);
        let mut runs = vec![];
        assert_eq!(cache.line(1, "# heading", None, &mut runs).0, 1.);
        assert!(cache.line(2, "**test**", None, &mut runs).1.is_empty());
        assert_eq!(cache.line(4, "**test**", None, &mut runs).1.len(), 2);
    }
    #[test]
    fn markdown_ranges_and_toggle() {
        let line = "前 **中文** 后";
        let mut runs = vec![];
        assert_eq!(edit("a\nb", 0..3, Bold).unwrap().value, "**a**\n**b**");
        assert_eq!(edit("**a**\n**b**", 0..11, Bold).unwrap().value, "a\nb");
        assert_eq!(
            present(line, None, &mut runs, &syntax(line)),
            vec![4..6, 12..14]
        );
        assert!(present(line, Some(8), &mut runs, &syntax(line)).is_empty());
        assert_eq!(edit(line, 6..12, Bold).unwrap().target, 4..14);
        assert_eq!(
            edit("## a\nb", 0..6, Heading(3)).unwrap().value,
            "### a\n### b"
        );
        assert_eq!(
            edit("one\ntwo", 0..7, Number).unwrap().value,
            "1. one\n2. two"
        );
        assert_eq!(edit("[abc](xyz)", 1..4, Link).unwrap().selection, 6..9);
        assert_eq!(edit("**abc**", 0..7, Clear).unwrap().value, "abc");
        assert_eq!(edit("hello", 0..5, Link).unwrap().selection, 8..8);
        assert_eq!(edit("**abc**", 2..5, Clear).unwrap().value, "abc");
        assert_eq!(edit("**a *b* c**", 0..11, Clear).unwrap().value, "a b c");
        assert_eq!(edit("abc", 0..3, Rule).unwrap().target, 3..3);
        assert!(scale("# A") > scale("## B") && scale("###### A") > 1.);
    }
}
