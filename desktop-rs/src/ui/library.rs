use super::*;
use std::{
    collections::{BTreeSet, HashSet},
    ops::Range,
    sync::atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroize;

#[derive(Clone, PartialEq, Eq, Default)]
pub(super) enum Folder {
    #[default]
    All,
    Pinned,
    Archive,
    Trash,
    Untagged,
    Tag(String),
}

impl Folder {
    fn title(&self) -> String {
        tr(match self {
            Self::All => "all_notes",
            Self::Pinned => "pinned",
            Self::Archive => "archived",
            Self::Trash => "trash",
            Self::Untagged => "untagged",
            Self::Tag(tag) => return tag.clone(),
        })
    }

    fn accepts(&self, e: &Entry) -> bool {
        if e.trashed {
            return self == &Self::Trash;
        }
        if e.archived {
            return self == &Self::Archive;
        }
        match self {
            Self::All => true,
            Self::Pinned => e.pinned,
            Self::Untagged => e.tags.is_empty(),
            Self::Tag(tag) => e.tags.contains(tag),
            Self::Archive | Self::Trash => false,
        }
    }
}

pub(super) struct Pending {
    cancel: Arc<AtomicBool>,
    _task: Task<()>,
}
impl Drop for Pending {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

pub(super) struct Draft {
    pub(super) note: Note,
    pub(super) title: Entity<InputState>,
    pub(super) body: Entity<TextareaState>,
    dirty_since: Option<Instant>,
    pending: Option<Pending>,
    _events: [Subscription; 2],
}

impl Drop for Draft {
    fn drop(&mut self) {
        self.note.zeroize();
    }
}

fn debounce(elapsed: Duration) -> Duration {
    Duration::from_millis(700).min(Duration::from_secs(5).saturating_sub(elapsed))
}

impl Desktop {
    pub(super) fn refresh(&mut self, cx: &mut Context<Self>) {
        match self.vault.list() {
            Ok(entries) => {
                self.entries.zeroize();
                self.entries = entries;
                self.refresh_filter(cx);
            }
            Err(error) => self.fail(error, "error_open", cx),
        }
        cx.notify();
    }

    pub(super) fn refresh_filter(&mut self, cx: &mut Context<Self>) {
        self.filtering = None;
        let query = Zeroizing::new(self.search.read(cx).value().trim().to_string());
        if query.is_empty() {
            self.filter_ids(None);
            return;
        }
        self.visible.clear();
        let vault = self.vault.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let worker = cx.background_executor().spawn(async move {
            vault
                .search_while(&query, &|| stop.load(Ordering::Acquire))
                .map(|items| {
                    let mut items = Zeroizing::new(items);
                    items
                        .iter_mut()
                        .map(|item| std::mem::take(&mut item.id))
                        .collect::<HashSet<_>>()
                })
        });
        let task = cx.spawn(async move |weak, cx| {
            let result = worker.await;
            let _ = weak.update(cx, |this, cx| {
                if !this.unlocked {
                    return;
                }
                match result {
                    Ok(ids) => this.filter_ids(Some(&ids)),
                    Err(error) => this.fail(error, "error_open", cx),
                }
                cx.notify();
            });
        });
        self.filtering = Some(Pending {
            cancel,
            _task: task,
        });
    }
    fn filter_ids(&mut self, ids: Option<&HashSet<String>>) {
        self.visible = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                self.folder.accepts(e) && ids.as_ref().is_none_or(|ids| ids.contains(&e.id))
            })
            .map(|(index, _)| index)
            .collect();
    }

    fn change_folder(&mut self, folder: Folder, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || !self.flush(cx) {
            return;
        }
        self.loading = None;
        self.folder = folder;
        self.preview = false;
        self.search
            .update(cx, |input, cx| input.set_value("", window, cx));
        self.draft = None;
        self.failure = None;
        self.notice = None;
        self.refresh_filter(cx);
        cx.notify();
    }

    pub(super) fn focus_note(&mut self, note: Note, window: &mut Window, cx: &mut Context<Self>) {
        self.loading = None;
        // The checklist composer must not carry a pending task to another note.
        if !self.fields.name.read(cx).value().is_empty() {
            self.fields = Fields::new(window, cx);
        }
        // Each note owns a separate undo history. Dropping this draft also removes its subscriptions.
        let title = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(tr("title"))
                .default_value(note.entry.title.clone())
        });
        let body = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder(tr("body"))
                .soft_wrap(true)
                .default_value(note.body.clone())
        });
        let _events = [
            cx.subscribe_in(&title, window, |this, _, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.edited(cx);
                }
            }),
            cx.subscribe_in(&body, window, |this, _, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.edited(cx);
                }
            }),
        ];
        self.preview = note.entry.format == "checklist";
        self.draft = Some(Draft {
            note,
            title,
            body,
            dirty_since: None,
            pending: None,
            _events,
        });
        self.failure = None;
        self.notice = None;
        cx.notify();
    }

    fn edited(&mut self, cx: &mut Context<Self>) {
        self.loading = None;
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        let elapsed = draft.dirty_since.get_or_insert_with(Instant::now).elapsed();
        let timer = cx.background_executor().timer(debounce(elapsed));
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let executor = cx.background_executor().clone();
        let vault = self.vault.clone();
        let task = cx.spawn(async move |weak, cx| {
            timer.await;
            let Ok(Some(note)) = weak.update(cx, |this, cx| {
                let draft = this.draft.as_ref()?;
                let mut note = Zeroizing::new(draft.note.clone());
                note.entry.title = draft.title.read(cx).value().to_string();
                note.body = draft.body.read(cx).value().to_string();
                Some(note)
            }) else {
                return;
            };
            let result = executor
                .spawn(async move {
                    vault
                        .save_while(&note, &|| stop.load(Ordering::Acquire))
                        .map(Zeroizing::new)
                })
                .await;
            let _ = weak.update(cx, |this, cx| {
                let Some(draft) = this.draft.as_mut() else {
                    return;
                };
                match result {
                    Ok(mut note) if note.entry.id == draft.note.entry.id => {
                        draft.note.zeroize();
                        draft.note = std::mem::take(&mut *note);
                        draft.dirty_since = None;
                        this.failure = None;
                        this.refresh(cx);
                    }
                    Ok(_) => (),
                    Err(error) => this.fail(error, "save_failed", cx),
                }
            });
        });
        draft.pending = Some(Pending {
            cancel,
            _task: task,
        });
        cx.notify();
    }

    /// A failed save keeps the live editor and its undo stack. Navigation, locking and
    /// closing all go through this same guard, so no transition can discard a draft.
    pub(super) fn flush(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(draft) = self.draft.as_mut() else {
            return true;
        };
        if draft.dirty_since.is_none() {
            return true;
        }
        draft.pending = None;
        draft.note.entry.title = draft.title.read(cx).value().to_string();
        draft.note.body = draft.body.read(cx).value().to_string();
        match self.vault.save(&draft.note) {
            Ok(note) => {
                draft.note = note;
                draft.dirty_since = None;
                self.failure = None;
                self.refresh(cx);
                true
            }
            Err(error) => {
                self.fail(error, "save_failed", cx);
                false
            }
        }
    }

    pub(super) fn new_note(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || !self.flush(cx) {
            return;
        }
        let mut note = Note::default();
        if let Folder::Tag(tag) = &self.folder {
            note.entry.tags.push(tag.clone());
        }
        if self.folder == Folder::Pinned {
            note.entry.pinned = true;
        }
        note.entry.format = "plain".to_string();
        match self.vault.save(&note) {
            Ok(note) => {
                if matches!(self.folder, Folder::Archive | Folder::Trash) {
                    self.folder = Folder::All;
                }
                self.search
                    .update(cx, |state, cx| state.set_value("", window, cx));
                self.focus_note(note, window, cx);
                self.refresh(cx);
                if let Some(draft) = &self.draft {
                    draft.title.update(cx, |input, cx| input.focus(window, cx));
                }
            }
            Err(err) => self.fail(err, "save_failed", cx),
        }
    }

    pub(super) fn select_note(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || !self.flush(cx) {
            return;
        }
        self.loading = None;
        if self.draft.as_ref().is_some_and(|d| d.note.entry.id == id) {
            return;
        }
        if !self.vault.cached(id) && self.entries.iter().any(|e| e.id == id && e.protected) {
            self.go(Page::UnlockNote(id.to_owned()), window, cx);
            return;
        }
        let vault = self.vault.clone();
        let id = id.to_owned();
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let worker = cx.background_executor().spawn(async move {
            vault
                .read_while(&id, None, &|| stop.load(Ordering::Acquire))
                .map(Zeroizing::new)
        });
        let task = cx.spawn_in(window, async move |weak, cx| {
            let result = worker.await;
            let _ = weak.update_in(cx, |this, window, cx| {
                if !this.unlocked || this.page != Page::Library || this.busy {
                    return;
                }
                match result {
                    Ok(mut note) => {
                        this.focus_note(std::mem::take(&mut *note), window, cx);
                        this.refresh(cx);
                    }
                    Err(err) => this.fail(err, "error_open", cx),
                }
            });
        });
        self.loading = Some(Pending {
            cancel,
            _task: task,
        });
    }

    pub(super) fn update_entry(
        &mut self,
        change: impl FnOnce(&mut Entry),
        cx: &mut Context<Self>,
    ) -> bool {
        if self.busy || !self.flush(cx) {
            return false;
        }
        let Some(draft) = self.draft.as_mut() else {
            return false;
        };
        let mut changed = draft.note.clone();
        change(&mut changed.entry);
        match self.vault.save(&changed) {
            Ok(note) => {
                let moved = note.entry.archived != draft.note.entry.archived
                    || note.entry.trashed != draft.note.entry.trashed;
                draft.note = note;
                if moved {
                    self.draft = None;
                }
                self.refresh(cx);
                true
            }
            Err(err) => {
                self.fail(err, "save_failed", cx);
                false
            }
        }
    }

    pub(super) fn active_id(&self) -> Option<String> {
        self.draft.as_ref().map(|draft| draft.note.entry.id.clone())
    }

    pub(super) fn tags(&self) -> BTreeSet<String> {
        self.entries
            .iter()
            .filter(|note| !note.trashed)
            .flat_map(|entry| entry.tags.iter().cloned())
            .collect()
    }

    fn sidebar(&self, cx: &mut Context<Self>) -> AnyElement {
        let colors = cx.theme();
        let mut nav = v_flex()
            .w(px(200.))
            .min_w(px(160.))
            .h_full()
            .flex_shrink_0()
            .bg(colors.sidebar)
            .text_color(colors.sidebar_foreground)
            .border_r_1()
            .border_color(colors.sidebar_border)
            .child(
                h_flex()
                    .h(px(64.))
                    .px_4()
                    .gap_2()
                    .child(
                        Icon::new(Glyph::BookOpenText)
                            .size(px(22.))
                            .text_color(colors.primary),
                    )
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_base()
                            .child(NAME),
                    ),
            );
        for (index, (folder, icon)) in [
            (Folder::All, Glyph::Notebook),
            (Folder::Pinned, Glyph::Pin),
            (Folder::Archive, Glyph::Archive),
            (Folder::Trash, Glyph::Trash),
        ]
        .into_iter()
        .enumerate()
        {
            let count = self
                .entries
                .iter()
                .filter(|entry| folder.accepts(entry))
                .count();
            nav = nav.child(self.nav_link(index, folder, icon, Some(count), cx));
        }
        let mut tags = v_flex()
            .id("tags")
            .gap_1()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(self.nav_link(4, Folder::Untagged, Glyph::Tag, None, cx));
        for (index, tag) in self.tags().into_iter().enumerate() {
            tags = tags.child(self.nav_link(index + 5, Folder::Tag(tag), Glyph::Hash, None, cx));
        }
        nav.child(
            div()
                .px_5()
                .pt_6()
                .pb_2()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(colors.muted_foreground)
                .child(tr("tags")),
        )
        .child(tags)
        .child(
            h_flex()
                .border_t_1()
                .border_color(colors.sidebar_border)
                .p_2()
                .justify_between()
                .child(
                    self.goto("settings", Glyph::Settings, Page::Settings, cx)
                        .label(tr("settings")),
                )
                .child(
                    tool("lock", Glyph::Lock)
                        .on_click(cx.listener(|this, _, window, cx| this.lock(window, cx))),
                ),
        )
        .into_any_element()
    }

    fn nav_link(
        &self,
        index: usize,
        folder: Folder,
        glyph: Glyph,
        count: Option<usize>,
        cx: &Context<Self>,
    ) -> AnyElement {
        let active = self.folder == folder;
        let colors = cx.theme();
        let hover = colors.sidebar_accent;
        h_flex()
            .id(("folder", index))
            .mx_2()
            .h(px(34.))
            .px_3()
            .gap_2()
            .rounded_md()
            .cursor_pointer()
            .flex_shrink_0()
            .hover(move |row| row.bg(hover))
            .when(active, |row| {
                row.bg(hover)
                    .text_color(colors.sidebar_accent_foreground)
                    .font_weight(FontWeight::SEMIBOLD)
            })
            .child(Icon::new(glyph).size(px(16.)).text_color(if active {
                colors.primary
            } else {
                colors.muted_foreground
            }))
            .child(div().flex_1().truncate().child(folder.title()))
            .when_some(count, |row, count| {
                row.child(
                    div()
                        .text_xs()
                        .text_color(colors.muted_foreground)
                        .child(count.to_string()),
                )
            })
            .on_click(cx.listener(move |this, _, window, cx| {
                this.change_folder(folder.clone(), window, cx)
            }))
            .into_any_element()
    }

    fn note_list(&self, cx: &mut Context<Self>) -> AnyElement {
        let colors = cx.theme();
        let mut pane =
            v_flex()
                .w(px(288.))
                .h_full()
                .flex_shrink_0()
                .border_r_1()
                .border_color(colors.border)
                .child(
                    h_flex()
                        .h(px(64.))
                        .px_4()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_lg()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(self.folder.title()),
                        )
                        .child(tool("new_note", Glyph::SquarePen).primary().on_click(
                            cx.listener(|this, _, window, cx| this.new_note(window, cx)),
                        )),
                )
                .child(
                    div().px_3().pb_3().child(
                        Input::new(&self.search)
                            .aria_label(tr("search"))
                            .cleanable(true)
                            .prefix(Icon::new(Glyph::Search).small()),
                    ),
                );
        if self.visible.is_empty() {
            let empty = self.search.read(cx).value().is_empty();
            pane = pane.child(
                div()
                    .pt_6()
                    .flex_1()
                    .text_center()
                    .text_color(colors.muted_foreground)
                    .child(tr(if empty { "no_notes" } else { "no_results" })),
            );
        } else {
            pane = pane.child(
                uniform_list(
                    "notes",
                    self.visible.len(),
                    cx.processor(|this, range: Range<usize>, _, cx| {
                        range
                            .filter_map(|row| {
                                this.visible.get(row).and_then(|i| this.entries.get(*i))
                            })
                            .map(|entry| this.note_row(entry, cx))
                            .collect()
                    }),
                )
                .w_full()
                .flex_1()
                .min_h_0(),
            );
        }
        pane.child(
            div()
                .p_3()
                .border_t_1()
                .border_color(colors.border)
                .text_xs()
                .text_color(colors.muted_foreground)
                .child(tr_count("notes_count", self.visible.len())),
        )
        .into_any_element()
    }

    fn note_row(&self, note: &Entry, cx: &Context<Self>) -> AnyElement {
        let selected = self
            .draft
            .as_ref()
            .is_some_and(|d| d.note.entry.id == note.id);
        let id = note.id.clone();
        let colors = cx.theme();
        let hover = colors.list_hover;
        let title = if note.title.trim().is_empty() {
            tr("untitled")
        } else {
            note.title.clone()
        };
        let preview = if note.protected && note.preview.is_empty() {
            tr("note_locked")
        } else {
            note.preview.lines().next().unwrap_or_default().to_string()
        };
        v_flex()
            .id(SharedString::from(id.clone()))
            .w_full()
            .h(px(93.))
            .px_4()
            .py_3()
            .gap_1()
            .cursor_pointer()
            .border_b_1()
            .border_color(colors.border)
            .when(!selected, |row| row.hover(move |row| row.bg(hover)))
            .when(selected, |row| {
                row.bg(colors.list_active)
                    .border_l_2()
                    .border_color(colors.primary)
            })
            .child(
                h_flex()
                    .gap_1()
                    .child(
                        div()
                            .truncate()
                            .flex_1()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title),
                    )
                    .when(note.pinned, |row| {
                        row.child(Icon::new(Glyph::Pin).xsmall().text_color(colors.primary))
                    })
                    .when(note.protected, |row| {
                        row.child(Icon::new(Glyph::Lock).xsmall())
                    }),
            )
            .child(
                div()
                    .h(px(18.))
                    .truncate()
                    .text_color(colors.muted_foreground)
                    .child(preview),
            )
            .child(
                h_flex()
                    .gap_2()
                    .text_xs()
                    .text_color(colors.muted_foreground)
                    .child(format_date(note.updated))
                    .child(div().flex_1().truncate().child(note.tags.join("  "))),
            )
            .on_click(cx.listener(move |this, _, window, cx| this.select_note(&id, window, cx)))
            .into_any_element()
    }

    pub(super) fn library(&self, cx: &mut Context<Self>) -> AnyElement {
        let editor = match &self.draft {
            Some(draft) => self.editor(draft, cx),
            None => v_flex()
                .flex_1()
                .size_full()
                .items_center()
                .justify_center()
                .gap_4()
                .child(
                    Icon::new(Glyph::NotebookPen)
                        .size(px(44.))
                        .text_color(cx.theme().muted_foreground),
                )
                .child(
                    div()
                        .text_color(cx.theme().muted_foreground)
                        .child(tr("no_selection")),
                )
                .child(
                    Button::new("first-note")
                        .primary()
                        .label(tr("new_note"))
                        .icon(Glyph::Plus)
                        .on_click(cx.listener(|this, _, window, cx| this.new_note(window, cx))),
                )
                .into_any_element(),
        };
        v_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(self.sidebar(cx))
                    .child(self.note_list(cx))
                    .child(editor),
            )
            .when_some(self.failure.clone(), |view, message| {
                view.child(
                    h_flex()
                        .px_4()
                        .py_2()
                        .gap_3()
                        .text_color(cx.theme().danger)
                        .child(message)
                        .child(
                            Button::new("retry-save")
                                .small()
                                .label(tr("retry"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.flush(cx);
                                })),
                        ),
                )
            })
            .when_some(self.notice.clone(), |view, message| {
                view.child(div().px_4().py_2().child(message))
            })
            .into_any_element()
    }

    fn editor(&self, draft: &Draft, cx: &mut Context<Self>) -> AnyElement {
        let entry = &draft.note.entry;
        let colors = cx.theme();
        let mut toolbar = h_flex().w_full().h(px(52.)).px_4().gap_1();
        if entry.trashed {
            toolbar = toolbar
                .child(
                    Button::new("restore")
                        .icon(Glyph::Undo)
                        .label(tr("restore"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.update_entry(|e| e.trashed = false, cx);
                        })),
                )
                .child(
                    self.goto("delete_forever", Glyph::Trash, Page::Purge, cx)
                        .danger(),
                );
        } else {
            for (value, label, icon) in [
                ("plain", "plain_text", Glyph::Type),
                ("markdown", "markdown", Glyph::FileCode),
                ("checklist", "checklist", Glyph::ListChecks),
            ] {
                toolbar = toolbar.child(
                    tool(label, icon)
                        .when(entry.format == value, |b| b.secondary())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if this.update_entry(|e| e.format = value.to_owned(), cx) {
                                this.preview = value == "checklist";
                            }
                        })),
                );
            }
            if matches!(entry.format.as_str(), "markdown" | "checklist") {
                let (key, icon) = if self.preview {
                    ("edit", Glyph::Pencil)
                } else {
                    ("preview", Glyph::Eye)
                };
                toolbar = toolbar.child(tool(key, icon).on_click(cx.listener(|this, _, _, cx| {
                    if this.flush(cx) {
                        this.preview = !this.preview;
                        cx.notify();
                    }
                })));
            }
            toolbar = toolbar
                .child(div().flex_1())
                .child(self.goto("attachments", Glyph::Paperclip, Page::Attachments, cx))
                .child(self.goto("tags", Glyph::Tag, Page::Tags, cx))
                .child(self.goto(
                    "note_password",
                    if entry.protected {
                        Glyph::Lock
                    } else {
                        Glyph::LockOpen
                    },
                    Page::NotePassword,
                    cx,
                ))
                .child(
                    tool(
                        if entry.pinned { "unpin" } else { "pin" },
                        if entry.pinned {
                            Glyph::PinOff
                        } else {
                            Glyph::Pin
                        },
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.update_entry(|e| e.pinned = !e.pinned, cx);
                    })),
                )
                .child(
                    tool(
                        if entry.archived {
                            "unarchive"
                        } else {
                            "archive"
                        },
                        if entry.archived {
                            Glyph::ArchiveRestore
                        } else {
                            Glyph::Archive
                        },
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.update_entry(|e| e.archived = !e.archived, cx);
                    })),
                )
                .child(tool("move_to_trash", Glyph::Trash).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.update_entry(|e| e.trashed = true, cx);
                    },
                )));
        }

        let mut pane = v_flex().h_full().min_w_0().flex_1().child(toolbar).child(
            div().px_6().pt_1().pb_2().child(
                Input::new(&draft.title)
                    .appearance(false)
                    .bordered(false)
                    .focus_bordered(false)
                    .readonly(entry.trashed)
                    .text_2xl()
                    .line_height(relative(1.25))
                    .font_weight(FontWeight::SEMIBOLD)
                    .aria_label(tr("title")),
            ),
        );
        if !entry.tags.is_empty() {
            pane = pane.child(
                div()
                    .px_7()
                    .pb_3()
                    .text_sm()
                    .text_color(colors.primary)
                    .truncate()
                    .child(
                        entry
                            .tags
                            .iter()
                            .map(|tag| format!("#{tag}"))
                            .collect::<Vec<_>>()
                            .join("  "),
                    ),
            );
        }
        let body = match (self.preview, entry.format.as_str()) {
            (true, "markdown") => {
                // Treat imported documents as untrusted. Embedded images must not
                // silently reach the network or expose arbitrary local files.
                TextView::markdown("preview", draft.note.body.clone())
                    .selectable(true)
                    .scrollable(true)
                    .link(|_, _| None)
                    .image_source(|_| ImageSource::from("icons/image.svg"))
                    .into_any_element()
            }
            (true, "checklist") => self.checklist(draft, cx),
            _ => Textarea::new(&draft.body)
                .aria_label(tr("body"))
                .h(relative(1.))
                .appearance(false)
                .bordered(false)
                .readonly(entry.trashed)
                .text_base()
                .into_any_element(),
        };
        pane.child(div().flex_1().min_h_0().px_6().pb_3().child(body))
            .child(
                h_flex()
                    .border_t_1()
                    .border_color(colors.border)
                    .px_4()
                    .h(px(42.))
                    .gap_3()
                    .text_xs()
                    .text_color(colors.muted_foreground)
                    .child(format_date(entry.updated))
                    .when(!draft.note.attachments.is_empty(), |row| {
                        row.child(tr_count("attachments_count", draft.note.attachments.len()))
                    })
                    .child(div().flex_1())
                    .when(!entry.trashed, |row| {
                        row.child(tr(if draft.dirty_since.is_some() {
                            "saving"
                        } else {
                            "saved"
                        }))
                    }),
            )
            .into_any_element()
    }

    fn checklist(&self, draft: &Draft, cx: &Context<Self>) -> AnyElement {
        let mut list = v_flex()
            .id("checklist")
            .size_full()
            .overflow_y_scroll()
            .gap_2();
        for (index, line) in draft.note.body.lines().enumerate() {
            let (checked, text) = task_line(line);
            if text.trim().is_empty() {
                continue;
            }
            list = list.child(
                Checkbox::new(("task", index))
                    .checked(checked)
                    .label(text.to_owned())
                    .disabled(draft.note.entry.trashed)
                    .on_change(cx.listener(move |this, checked, window, cx| {
                        let Some(draft) = &this.draft else {
                            return;
                        };
                        let body = toggle(&draft.note.body, index, *checked);
                        this.change_tasks(body, window, cx);
                    })),
            );
        }
        if !draft.note.entry.trashed {
            list = list.child(
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .child(Input::new(&self.fields.name).aria_label(tr("add_task"))),
                    )
                    .child(
                        tool("add_task", Glyph::Plus)
                            .label(tr("add_task"))
                            .on_click(cx.listener(|this, _, window, cx| this.add_task(window, cx))),
                    ),
            );
        }
        list.into_any_element()
    }

    pub(super) fn add_task(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(draft) = &self.draft else {
            return;
        };
        let text = self.fields.name.read(cx).value();
        if !self.preview
            || draft.note.entry.format != "checklist"
            || text.trim().is_empty()
            || draft.note.entry.trashed
        {
            return;
        }
        let mut body = draft.note.body.clone();
        if !body.is_empty() && !body.ends_with('\n') {
            body.push('\n');
        }
        body.push_str("- [ ] ");
        body.push_str(text.trim());
        self.change_tasks(body, window, cx);
        self.fields
            .name
            .update(cx, |state, cx| state.set_value("", window, cx));
    }

    fn change_tasks(&mut self, body: String, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(draft) = &mut self.draft {
            draft.note.body = body.clone();
            draft
                .body
                .update(cx, |state, cx| state.set_value(body, window, cx));
            self.edited(cx);
        }
    }
}

fn task_line(line: &str) -> (bool, &str) {
    let normalized = line.trim_start().trim_start_matches("- ");
    for (marker, checked) in [("[ ] ", false), ("[x] ", true), ("[X] ", true)] {
        if let Some(text) = normalized.strip_prefix(marker) {
            return (checked, text);
        }
    }
    (false, line)
}

fn toggle(body: &str, index: usize, checked: bool) -> String {
    let mut lines: Vec<_> = body.split('\n').collect();
    let Some(line) = lines.get(index) else {
        return body.to_owned();
    };
    let (_, text) = task_line(line);
    let leading = &line[..line.len() - line.trim_start().len()];
    let replacement = format!(
        "{}- [{}] {}",
        leading,
        if checked { 'x' } else { ' ' },
        text.trim_start()
    );
    lines[index] = &replacement;
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::{Folder, debounce, toggle};
    use shadow_notes::Entry;
    use std::time::Duration;

    #[test]
    fn draft_timer_caps_continuous_typing() {
        assert_eq!(debounce(Duration::ZERO), Duration::from_millis(700));
        assert_eq!(
            debounce(Duration::from_millis(4880)),
            Duration::from_millis(120)
        );
        assert_eq!(debounce(Duration::from_secs(9)), Duration::ZERO);
    }

    #[test]
    fn checking_tasks_preserves_surrounding_content() {
        let input = "清单\r\n  - [ ] 한글\r\nТекст\n";
        let checked = toggle(input, 1, true);
        assert_eq!(checked, "清单\r\n  - [x] 한글\r\nТекст\n");
        assert_eq!(toggle(&checked, 1, false), input);
    }

    #[test]
    fn trash_precedes_archive_and_pin() {
        let e = Entry {
            trashed: true,
            pinned: true,
            archived: true,
            ..Default::default()
        };
        assert!(Folder::Trash.accepts(&e));
        assert!(!Folder::Archive.accepts(&e));
        assert!(!Folder::Pinned.accepts(&e));
    }
}
