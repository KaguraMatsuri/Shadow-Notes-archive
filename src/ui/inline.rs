use super::*;
use gpui_component::{
    input::{InlineToken, InputContent},
    menu::{ContextMenuExt, PopupMenu, PopupMenuItem},
};
use shadow_notes::{PasteAt, PasteFile, references};
use std::ops::Range;
use zeroize::Zeroize;

pub(super) fn content(text: &str, files: &[Attachment]) -> InputContent {
    let mut content = InputContent::new(text.to_owned());
    for (range, id) in references(text) {
        if files.iter().any(|file| file.id == id) {
            let label = tr("open_attachment");
            let token =
                InlineToken::new(id.to_owned(), text[range.clone()].to_owned()).with_label(label);
            if let Ok(next) = content.clone().with_token(range, token) {
                content = next;
            }
        }
    }
    content
}

pub(super) fn files(item: &ClipboardItem) -> Vec<PasteFile> {
    let mut files = Vec::new();
    for entry in &item.entries {
        match entry {
            ClipboardEntry::ExternalPaths(paths) => {
                files.extend(paths.paths().iter().cloned().map(PasteFile::Path));
            }
            ClipboardEntry::Image(image) => files.push(PasteFile::Image {
                extension: image.format.extension(),
                bytes: Zeroizing::new(image.bytes.clone()),
            }),
            ClipboardEntry::String(_) => {}
        }
    }
    files
}

#[derive(Clone)]
pub(super) struct Drag {
    note: String,
    range: Range<usize>,
    label: String,
}

impl Render for Drag {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .bg(cx.theme().background)
            .rounded_md()
            .px_2()
            .py_1()
            .shadow_md()
            .child(self.label.clone())
    }
}

fn move_range(text: &str, range: Range<usize>, to: usize) -> Option<String> {
    if (range.start..=range.end).contains(&to) || !text.is_char_boundary(to) {
        return None;
    }
    let part = text.get(range.clone())?;
    let mut output = text.to_owned();
    output.replace_range(range.clone(), "");
    let destination = if to > range.end { to - range.len() } else { to };
    output.insert_str(destination, part);
    Some(output)
}

// Resolve the ID again when the menu action runs. A menu can outlive its note.
pub(super) fn attachment_menu(
    view: WeakEntity<Desktop>,
    note: String,
    id: String,
    editable: bool,
) -> impl Fn(PopupMenu, &mut Window, &mut Context<PopupMenu>) -> PopupMenu {
    move |menu, _, _| {
        let action = |remove: bool| {
            let weak = view.clone();
            let note = note.clone();
            let id = id.clone();
            PopupMenuItem::new(tr(if remove { "delete" } else { "properties" })).on_click(
                move |_, window, cx| {
                    let _ = weak.update(cx, |this, cx| {
                        if !this.unlocked
                            || this.busy
                            || !matches!(
                                this.page,
                                Page::Library | Page::Attachments | Page::Media(_)
                            )
                        {
                            return;
                        }
                        let Some(draft) = this.draft.as_ref().filter(|d| d.note.entry.id == note)
                        else {
                            return;
                        };
                        let Some(file) = draft.note.attachments.iter().find(|f| f.id == id) else {
                            return;
                        };
                        let file = AttachmentRef::from(file);
                        let page = if remove {
                            if draft.note.entry.read_only || draft.note.entry.trashed {
                                return;
                            }
                            if this.page != Page::Attachments {
                                Page::RemoveInline(file)
                            } else {
                                Page::RemoveAttachment(file)
                            }
                        } else {
                            let pixels = this
                                .media
                                .thumbnails
                                .get(&id)
                                .and_then(Option::as_ref)
                                .and_then(|p| p.original)
                                .or(match &this.media.current {
                                    Some(media::Preview::Image(pic)) => pic.original,
                                    _ => None,
                                });
                            Page::AttachmentProperties(file, pixels)
                        };
                        this.go(page, window, cx);
                    });
                },
            )
        };
        let menu = menu.item(action(false));
        if editable {
            menu.item(action(true).danger())
        } else {
            menu
        }
    }
}

impl Desktop {
    pub(super) fn body_input(&self, draft: &Draft, cx: &Context<Self>) -> Textarea {
        let weak = cx.weak_entity();
        let click = weak.clone();
        let note = draft.note.entry.id.clone();
        let editable = !self.busy && !draft.note.entry.trashed && !draft.note.entry.read_only;
        let thumbnails = self.media.thumbnails.clone();
        let menu = weak.clone();
        let protected = draft
            .note
            .attachments
            .iter()
            .filter(|f| f.protected)
            .map(|f| f.id.clone())
            .collect::<std::collections::HashSet<_>>();
        let checklist = draft.note.entry.format == "checklist";
        let body = draft.body.clone();
        Textarea::new(&draft.body)
            .when(self.can_format(), |input| {
                input.context_menu(move |menu, _, cx| {
                    let menu = input::default_context_menu(
                        menu,
                        body.read(cx).context_menu_capabilities(),
                    );
                    let mut formats = gpui_component::native_menu::NativeMenu::new();
                    for op in super::format::FORMATS {
                        formats = formats.menu(op.label(), Box::new(*op));
                    }
                    menu.separator().submenu(tr("format"), formats)
                })
            })
            .on_paste(move |item, window, cx| {
                let files = files(item);
                if files.is_empty() {
                    return false;
                }
                let _ = weak.update(cx, |this, cx| this.paste_files(files, None, window, cx));
                true
            })
            .token(move |token, _, cx| {
                let label = token.token().label().clone();
                let drag = Drag {
                    note: note.clone(),
                    range: token.range(),
                    label: label.to_string(),
                };
                let id = token.token().id().to_string();
                let locked = protected.contains(&id);
                let picture = thumbnails.get(&id).and_then(Option::as_ref);
                let row = h_flex()
                    .id(("inline", token.range().start))
                    .test_support()
                    .cursor_pointer()
                    .max_w(token.available_width());
                let row = if let Some(pic) = picture.filter(|_| !locked && !checklist) {
                    let display = pic.display_size(token.available_width());
                    row.w(display.width).h(display.height).child(
                        img(pic.image.clone())
                            .size_full()
                            .object_fit(ObjectFit::Contain),
                    )
                } else {
                    row.h(token.line_height())
                        .px_1()
                        .rounded_sm()
                        .bg(cx.theme().secondary)
                        .child(media::icon(locked, picture, token.line_height()))
                };
                row.when(editable, |row| {
                    row.on_drag(drag, |item, _, _, cx| cx.new(|_| item.clone()))
                })
                .context_menu(attachment_menu(
                    menu.clone(),
                    note.clone(),
                    id,
                    editable,
                ))
            })
            .on_token_click(move |event, window, cx| {
                let _ = click.update(cx, |this, cx| {
                    this.open_inline(event.token().id(), window, cx)
                });
            })
    }

    pub(super) fn paste_preview(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let Some(item) = cx.read_from_clipboard() else {
            return false;
        };
        let files = files(&item);
        if files.is_empty() {
            return false;
        }
        self.paste_files(files, self.task_target, window, cx);
        true
    }

    pub(super) fn paste_files(
        &mut self,
        files: Vec<PasteFile>,
        line: Option<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Library
            || self.busy
            || !self.unlocked
            || self.palette.is_some()
            || self
                .draft
                .as_ref()
                .is_none_or(|d| d.note.entry.read_only || d.note.entry.trashed)
            || !self.flush(cx)
        {
            return;
        }
        let Some(draft) = self.draft.as_ref() else {
            return;
        };
        let at = if self.preview && draft.note.entry.format == "checklist" {
            line.map_or(PasteAt::End, PasteAt::Task)
        } else {
            PasteAt::Selection(draft.body.read(cx).selected_range())
        };
        let old_len = draft.body.read(cx).text().len();
        let range = match &at {
            PasteAt::Selection(range) => range.clone(),
            _ => 0..old_len,
        };
        let note = draft.live_note(cx);
        self.loading = None;
        self.paste_focus = window.focused(cx);
        self.focus.focus(window, cx);
        self.attachment_work(
            window,
            cx,
            move |v, task| {
                v.paste_files_tracked(&note, at, files, task)
                    .map(Zeroizing::new)
            },
            move |this, mut saved, window, cx| {
                let Some(draft) = this.draft.as_mut() else {
                    return;
                };
                let new_len = saved.body.len() - (old_len - range.len());
                let inserted = saved.body[range.start..range.start + new_len].to_owned();
                draft.note.zeroize();
                draft.note = std::mem::take(&mut *saved);
                draft.minimize(this.preview);
                draft.body.update(cx, |body, cx| {
                    body.set_selected_range(range, cx);
                    body.replace(inserted, window, cx);
                    let _ = body.set_tokens(content(&draft.note.body, &draft.note.attachments), cx);
                });
                this.refresh(cx);
            },
        );
    }

    pub(super) fn drop_inline(
        &mut self,
        item: &Drag,
        line: Option<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(draft) = self.draft.as_ref() else {
            return;
        };
        if self.busy
            || draft.note.entry.read_only
            || draft.note.entry.trashed
            || item.note != draft.note.entry.id
        {
            return;
        }
        let text = draft.body.read(cx).value();
        let pos = if let Some(line) = line {
            let Some(row) = text.split('\n').nth(line) else {
                return;
            };
            text.split('\n')
                .take(line)
                .map(|s| s.len() + 1)
                .sum::<usize>()
                + row.trim_end_matches('\r').len()
        } else if self.preview {
            text.len()
        } else {
            draft
                .body
                .read(cx)
                .index_for_mouse_position(window.mouse_position())
                .0
        };
        self.move_inline(item, pos, window, cx);
    }

    fn move_inline(
        &mut self,
        item: &Drag,
        pos: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(draft) = &self.draft else {
            return;
        };
        let text = draft.body.read(cx).value();
        if self.busy
            || draft.note.entry.read_only
            || draft.note.entry.trashed
            || draft.note.entry.id != item.note
            || !references(&text)
                .any(|(r, id)| r == item.range && draft.note.attachments.iter().any(|f| f.id == id))
            || references(&text).any(|(r, _)| r.start < pos && pos < r.end)
        {
            return;
        }
        if let Some(body) = move_range(&text, item.range.clone(), pos) {
            self.change_tasks(body, window, cx);
        }
    }

    pub(super) fn reinsert(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(draft) = &self.draft else {
            return;
        };
        if self.busy
            || self.page != Page::Attachments
            || draft.note.entry.read_only
            || draft.note.entry.trashed
            || !draft.note.attachments.iter().any(|f| f.id == id)
        {
            return;
        }
        let marker = shadow_notes::reference(id);
        let body = draft.body.clone();
        let append = self.preview && draft.note.entry.format == "checklist";
        self.go(Page::Library, window, cx);
        if self.page != Page::Library {
            return;
        }
        body.update(cx, |state, cx| {
            if append {
                let text = state.value();
                let end = text.len();
                state.set_selected_range(end..end, cx);
                if end != 0 && !text.ends_with('\n') {
                    state.replace(format!("\n{marker}"), window, cx);
                    return;
                }
            }
            state.replace(marker, window, cx);
        });
        if self.flush(cx)
            && let Some(draft) = &self.draft
        {
            body.update(cx, |state, cx| {
                let _ = state.set_tokens(content(&draft.note.body, &draft.note.attachments), cx);
            });
        }
    }

    pub(super) fn open_inline(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(file) = self
            .draft
            .as_ref()
            .and_then(|d| d.note.attachments.iter().find(|f| f.id == id))
        else {
            return;
        };
        let file = AttachmentRef::from(file);
        if !media::can_preview(&file.name) {
            self.go(Page::Export(file), window, cx);
            return;
        }
        self.go(Page::Media(file.clone()), window, cx);
        if !file.protected && self.page == Page::Media(file.clone()) {
            self.preview_file(file, window, cx);
        }
    }
}

#[derive(Clone)]
pub(super) struct TaskDrag {
    pub note: String,
    pub index: usize,
    pub label: String,
}

impl Render for TaskDrag {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .bg(cx.theme().background)
            .rounded_md()
            .px_2()
            .py_1()
            .shadow_md()
            .child(self.label.clone())
    }
}

fn reorder(text: &str, from: usize, to: usize) -> Option<String> {
    let mut rows: Vec<_> = text.split('\n').collect();
    if from == to || from >= rows.len() || to >= rows.len() {
        return None;
    }
    let row = rows.remove(from);
    rows.insert(to, row);
    Some(rows.join("\n"))
}

impl Desktop {
    pub(super) fn drop_task(
        &mut self,
        item: &TaskDrag,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(draft) = self.draft.as_ref() else {
            return;
        };
        if self.busy
            || !self.preview
            || draft.note.entry.format != "checklist"
            || draft.note.entry.read_only
            || draft.note.entry.trashed
            || item.note != draft.note.entry.id
        {
            return;
        }
        if let Some(body) = reorder(&draft.note.body, item.index, index) {
            self.task_target = Some(index);
            self.change_tasks(body, window, cx);
        }
    }

    fn inline_file(
        &self,
        draft: &Draft,
        file: &Attachment,
        range: Range<usize>,
        cx: &Context<Self>,
    ) -> AnyElement {
        let id = file.id.clone();
        let drag = Drag {
            note: draft.note.entry.id.clone(),
            range: range.clone(),
            label: tr("open_attachment"),
        };
        let picture = self.media.thumbnails.get(&id).and_then(Option::as_ref);
        let menu = attachment_menu(
            cx.weak_entity(),
            draft.note.entry.id.clone(),
            id.clone(),
            !draft.note.entry.read_only && !draft.note.entry.trashed && !self.busy,
        );
        let row = h_flex()
            .id(("inline", range.start))
            .test_support()
            .cursor_pointer()
            .flex_shrink_0();
        let row = if let Some(pic) =
            picture.filter(|_| !file.protected && draft.note.entry.format != "checklist")
        {
            let (width, height) = pic.pixels();
            row.w(px(width as f32))
                .max_w(relative(1.))
                .aspect_ratio(width as f32 / height.max(1) as f32)
                .child(
                    img(pic.image.clone())
                        .size_full()
                        .object_fit(ObjectFit::Contain),
                )
        } else {
            row.px_2()
                .py_1()
                .rounded_md()
                .bg(cx.theme().secondary)
                .child(media::icon(file.protected, picture, px(48.)))
        };
        row.when(
            !draft.note.entry.read_only && !draft.note.entry.trashed && !self.busy,
            |row| {
                row.on_drag(drag, |item, _, _, cx| cx.new(|_| item.clone()))
                    .on_drop(cx.listener(move |this, item: &Drag, window, cx| {
                        let pos = if item.range.start < range.start {
                            range.end
                        } else {
                            range.start
                        };
                        this.move_inline(item, pos, window, cx);
                    }))
            },
        )
        .on_click(cx.listener(move |this, _, window, cx| {
            cx.stop_propagation();
            this.open_inline(&id, window, cx);
        }))
        .context_menu(menu)
        .into_any_element()
    }

    pub(super) fn inline_row(
        &self,
        draft: &Draft,
        text: &str,
        base: usize,
        cx: &Context<Self>,
    ) -> (String, Option<Div>) {
        let mut label = String::new();
        let mut files = h_flex().flex_wrap().gap_1();
        let mut start = 0;
        for (range, id) in references(text) {
            if let Some(file) = draft.note.attachments.iter().find(|file| file.id == id) {
                label.push_str(&text[start..range.start]);
                start = range.end;
                files = files.child(self.inline_file(
                    draft,
                    file,
                    base + range.start..base + range.end,
                    cx,
                ));
            }
        }
        label.push_str(&text[start..]);
        (label, (start > 0).then_some(files))
    }

    pub(super) fn markdown_preview(&self, draft: &Draft, cx: &Context<Self>) -> AnyElement {
        // A Markdown document cannot choose a local path or a network URL.
        let markdown = |start: usize, text: &str| {
            let a = self.list_options.appearance;
            TextView::markdown(("preview", start), text.to_owned())
                .style(
                    gpui_component::text::TextViewStyle::default().paragraph_gap(rems(
                        appearance::font_rem(a)
                            * appearance::leading(a)
                            * a.paragraph_gap.min(2) as f32,
                    )),
                )
                .selectable(true)
                .link(|_, _| None)
                .image_source(|_| ImageSource::from("icons/image.svg"))
        };
        let text = &draft.note.body;
        let mut start = 0;
        let mut view = v_flex()
            .id("markdown-preview")
            .size_full()
            .overflow_y_scroll();
        for (range, id) in references(text) {
            if let Some(file) = draft.note.attachments.iter().find(|file| file.id == id) {
                if range.start > start {
                    view = view.child(markdown(start, &text[start..range.start]));
                }
                start = range.end;
                view = view.child(self.inline_file(draft, file, range, cx));
            }
        }
        if start == 0 {
            return markdown(0, text).scrollable(true).into_any_element();
        }
        if start < text.len() {
            view = view.child(markdown(start, &text[start..]));
        }
        view.into_any_element()
    }
}
