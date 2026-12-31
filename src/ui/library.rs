use super::*;
use gpui_component::menu::PopupMenuItem;
use gpui_component::menu::{ContextMenuExt, PopupMenu};
use gpui_kit::base::input::InputEditsEvent;
use shadow_notes::{ListPreferences, NoteOrder};
use shadow_notes::{NoteAction, SealedDraft};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    ops::Range,
    sync::atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroize;
#[derive(Default)]
pub(super) enum Retry {
    #[default]
    Save,
    Read(String),
    Search,
}
impl Desktop {
    pub(super) fn batch(
        &mut self,
        ids: BTreeSet<String>,
        op: NoteAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy || !self.flush(cx) {
            return;
        }
        self.loading = None;
        let active = self.active_id().filter(|id| ids.contains(id));
        if active.is_some() {
            self.focus.focus(window, cx);
        }
        let duration = match op {
            NoteAction::Pin(_) => motion::REORDER,
            NoteAction::Trash(_) => motion::REVEAL,
            _ => Duration::ZERO,
        };
        let applied = op.clone();
        self.work(
            window,
            cx,
            "save_failed",
            move |vault| vault.change_notes(&ids, &op),
            move |this, _, window, cx| {
                this.selected.clear();
                if active.is_some()
                    && let Some(draft) = this.draft.as_mut()
                {
                    // Apply the committed move before flushing a queued IME
                    // change. Revoke access before starting the next search.
                    let entry = &mut draft.note.entry;
                    let moved = match applied {
                        NoteAction::Trash(value) => {
                            std::mem::replace(&mut entry.trashed, value) != value
                        }
                        NoteAction::Archive(value) => {
                            std::mem::replace(&mut entry.archived, value) != value
                        }
                        NoteAction::Folder(id) if entry.folder_id != id => {
                            entry.folder_id = id;
                            true
                        }
                        _ => false,
                    };
                    if moved && this.flush(cx) {
                        this.close_editor(window, cx);
                    }
                }
                this.refresh_moving(duration, cx);
                if let Some(id) = active
                    && let Some(draft) = this.draft.as_mut()
                    && let Some(entry) = this.entries.iter().find(|e| e.id == id)
                {
                    draft.note.entry.zeroize();
                    draft.note.entry = entry.clone();
                }
            },
        );
    }
    fn selection_menu(
        ids: BTreeSet<String>,
        entries: Vec<Entry>,
        available: BTreeSet<String>,
        mut menu: PopupMenu,
        window: &mut Window,
        cx: &mut Context<PopupMenu>,
        weak: WeakEntity<Self>,
    ) -> PopupMenu {
        if entries.is_empty() {
            return menu;
        }
        let action = |label: String, op: NoteAction| {
            let w = weak.clone();
            let targets = ids.clone();
            PopupMenuItem::new(label).on_click(move |_, window, cx| {
                let _ = w.update(cx, |v, cx| v.batch(targets.clone(), op.clone(), window, cx));
            })
        };
        let pinned = entries.iter().all(|e| e.pinned);
        let archived = entries.iter().all(|e| e.archived);
        let locked = entries.iter().all(|e| e.read_only);
        let trash = entries.iter().all(|e| e.trashed);
        let w = weak.clone();
        menu = menu
            .item(
                PopupMenuItem::new(tr("select_all")).on_click(move |_, _, cx| {
                    let _ = w.update(cx, |v, cx| {
                        v.selected = v.visible.iter().map(|i| v.entries[*i].id.clone()).collect();
                        cx.notify();
                    });
                }),
            )
            .separator();
        if !trash {
            if entries.len() == 1 {
                let id = entries[0].id.clone();
                let w = weak.clone();
                menu = menu.item(PopupMenuItem::new(tr("duplicate")).on_click(
                    move |_, window, cx| {
                        let _ = w.update(cx, |v, cx| {
                            v.start_copy(id.clone(), window, cx);
                        });
                    },
                ));
            }
            menu = menu
                .item(action(
                    tr(if pinned { "unpin" } else { "pin" }),
                    NoteAction::Pin(!pinned),
                ))
                .item(action(
                    tr(if archived { "unarchive" } else { "archive" }),
                    NoteAction::Archive(!archived),
                ))
                .item(action(tr("prevent_editing"), NoteAction::ReadOnly(!locked)).checked(locked));
            if entries.len() == 1
                && let Some(v) = weak.upgrade()
            {
                let choices = std::iter::once((None, tr("general")))
                    .chain(
                        v.read(cx)
                            .folders
                            .iter()
                            .filter(|f| !f.locked)
                            .map(|f| (Some(f.id.clone()), f.path.clone())),
                    )
                    .collect::<Vec<_>>();
                let current = entries[0].folder_id.clone();
                let w = weak.clone();
                let targets = ids.clone();
                menu = menu.submenu(tr("choose_folder"), window, cx, move |mut sub, _, _| {
                    sub = sub.scrollable(true);
                    for (dest, label) in &choices {
                        let w = w.clone();
                        let ids = targets.clone();
                        let op = NoteAction::Folder(dest.clone());
                        sub = sub.item(
                            PopupMenuItem::new(label.clone())
                                .checked(dest == &current)
                                .on_click(move |_, window, cx| {
                                    let _ = w.update(cx, |v, cx| {
                                        v.batch(ids.clone(), op.clone(), window, cx)
                                    });
                                }),
                        );
                    }
                    sub
                });
            }
            let tags: Vec<_> = available
                .into_iter()
                .map(|tag| {
                    let checked = entries.iter().all(|e| e.tags.contains(&tag));
                    (tag, checked)
                })
                .collect();
            if !tags.is_empty() {
                let w = weak.clone();
                let targets = ids.clone();
                menu = menu.submenu(tr("tags"), window, cx, move |mut sub, _, _| {
                    sub = sub.scrollable(true);
                    for (tag, checked) in &tags {
                        let op = NoteAction::Tag(tag.clone(), !*checked);
                        let w = w.clone();
                        let ids = targets.clone();
                        sub = sub.item(PopupMenuItem::new(tag.clone()).checked(*checked).on_click(
                            move |_, window, cx| {
                                let _ = w.update(cx, |v, cx| {
                                    v.batch(ids.clone(), op.clone(), window, cx)
                                });
                            },
                        ));
                    }
                    sub
                });
            }
        }
        if trash {
            menu.item(action(tr("restore"), NoteAction::Trash(false)))
        } else {
            menu.item(action(tr("move_to_trash"), NoteAction::Trash(true)).danger())
        }
    }
}

#[derive(Default)]
pub(super) struct Filters {
    titles: bool,
    archived: bool,
    trashed: bool,
    tags: BTreeSet<String>,
}
impl Filters {
    fn accepts(&self, e: &Entry, folder: &Folder, options: ListPreferences, query: bool) -> bool {
        if !self.tags.is_empty() && !e.tags.iter().any(|t| self.tags.contains(t)) {
            return false;
        }
        let searching = query || !self.tags.is_empty();
        let archived = if searching {
            self.archived
        } else {
            options.archived
        };
        let trashed = if searching {
            self.trashed
        } else {
            options.trashed
        };
        if matches!(folder, Folder::Archive | Folder::Trash) {
            return folder.accepts(e);
        }
        if e.trashed && !trashed
            || !e.trashed && e.archived && !archived
            || options.hide_pinned && e.pinned && *folder != Folder::Pinned
        {
            return false;
        }
        match folder {
            Folder::All => e.folder_id.is_none(),
            Folder::Directory(id) => e.folder_id.as_ref() == Some(id),
            Folder::Untagged => e.tags.is_empty(),
            Folder::Tag(t) => e.tags.contains(t),
            Folder::Pinned => e.pinned,
            _ => true,
        }
    }
}
fn sort_entries(entries: &mut [Entry], o: ListPreferences) {
    let mut titles = std::collections::HashMap::new();
    if o.order == NoteOrder::Title {
        for e in entries.iter() {
            titles.insert(e.id.clone(), e.title.to_lowercase());
        }
    }
    entries.sort_by(|a, b| compare_entries(a, b, o, || titles[&a.id].cmp(&titles[&b.id])));
}

fn compare_entries(
    a: &Entry,
    b: &Entry,
    o: ListPreferences,
    title: impl FnOnce() -> std::cmp::Ordering,
) -> std::cmp::Ordering {
    let cmp = match o.order {
        NoteOrder::Modified => b.updated.cmp(&a.updated),
        NoteOrder::Created => b.created.cmp(&a.created),
        NoteOrder::Title => title(),
    };
    b.pinned
        .cmp(&a.pinned)
        .then(if o.reverse { cmp.reverse() } else { cmp })
        .then(a.id.cmp(&b.id))
}

fn replace_entry(entries: &mut Vec<Entry>, entry: Entry, o: ListPreferences) -> bool {
    let Some(index) = entries.iter().position(|e| e.id == entry.id) else {
        return false;
    };
    entries.remove(index).zeroize();
    let title = (o.order == NoteOrder::Title).then(|| Zeroizing::new(entry.title.to_lowercase()));
    let dest = entries.partition_point(|other| {
        compare_entries(other, &entry, o, || {
            Zeroizing::new(other.title.to_lowercase())
                .as_str()
                .cmp(title.as_deref().unwrap().as_str())
        })
        .is_lt()
    });
    entries.insert(dest, entry);
    true
}
impl Desktop {
    fn display_button(&self, cx: &Context<Self>) -> AnyElement {
        let weak = cx.weak_entity();
        super::dropdown::dropdown(
            "display",
            tool("display", Glyph::SlidersHorizontal, cx),
            move |mut menu, _, cx| {
                let Ok(o) = weak.read_with(cx, |v, _| v.list_options) else {
                    return menu;
                };
                menu = menu.label(tr("sort_by"));
                for (key, order) in [
                    ("modified", NoteOrder::Modified),
                    ("created", NoteOrder::Created),
                    ("title", NoteOrder::Title),
                ] {
                    let w = weak.clone();
                    let mut label = tr(key);
                    if order == o.order {
                        label.push_str(if (order == NoteOrder::Title) ^ o.reverse {
                            " ↑"
                        } else {
                            " ↓"
                        });
                    }
                    menu = menu.item(
                        PopupMenuItem::new(label)
                            .checked(order == o.order)
                            .on_click(move |_, _, cx| {
                                let _ = w.update(cx, |v, cx| {
                                    let mut next = v.list_options;
                                    if next.order == order {
                                        next.reverse = !next.reverse;
                                    }
                                    next.order = order;
                                    v.apply_list(next, cx);
                                });
                            }),
                    );
                }
                menu = menu.separator().label(tr("view"));
                for (key, checked) in [
                    ("show_preview", !o.hide_preview),
                    ("show_date", !o.hide_date),
                    ("show_tags", !o.hide_tags),
                    ("show_pinned", !o.hide_pinned),
                    ("show_archived", o.archived),
                    ("show_trashed", o.trashed),
                ] {
                    let w = weak.clone();
                    menu = menu.item(PopupMenuItem::new(tr(key)).checked(checked).on_click(
                        move |_, _, cx| {
                            let _ = w.update(cx, |v, cx| {
                                let mut next = v.list_options;
                                match key {
                                    "show_preview" => next.hide_preview = checked,
                                    "show_date" => next.hide_date = checked,
                                    "show_tags" => next.hide_tags = checked,
                                    "show_pinned" => next.hide_pinned = checked,
                                    "show_archived" => next.archived = !checked,
                                    "show_trashed" => next.trashed = !checked,
                                    _ => return,
                                }
                                v.apply_list(next, cx);
                            });
                        },
                    ));
                }
                menu
            },
        )
        .into_any_element()
    }
    pub(super) fn apply_list(&mut self, next: ListPreferences, cx: &mut Context<Self>) {
        if let Err(err) = self.vault.save_list_preferences(&next) {
            self.fail(err, "save_failed", cx);
            return;
        }
        let preview_changed = self.list_options.hide_preview != next.hide_preview;
        self.list_options = next;
        if preview_changed {
            if next.hide_preview {
                for entry in &mut self.entries {
                    entry.preview.zeroize();
                }
            } else {
                self.refresh(cx);
                return;
            }
        }
        sort_entries(&mut self.entries, next);
        self.refresh_filter(cx);
        cx.notify();
    }
    fn filter_button(&self, cx: &Context<Self>) -> AnyElement {
        let weak = cx.weak_entity();
        super::dropdown::dropdown(
            "filters",
            tool("filters", Glyph::ListFilter, cx),
            move |mut menu, _, cx| {
                let Ok((titles, archived, trashed, tags)) = weak.read_with(cx, |v, _| {
                    let f = &v.filters;
                    (
                        f.titles,
                        f.archived,
                        f.trashed,
                        v.tags()
                            .union(&f.tags)
                            .map(|t| (t.clone(), f.tags.contains(t)))
                            .collect::<Vec<_>>(),
                    )
                }) else {
                    return menu;
                };
                menu = menu.scrollable(true);
                for (key, checked) in [
                    ("titles_only", titles),
                    ("archived", archived),
                    ("trashed", trashed),
                ] {
                    if key == "archived" {
                        menu = menu.label(tr("include"));
                    }
                    let w = weak.clone();
                    menu = menu.item(PopupMenuItem::new(tr(key)).checked(checked).on_click(
                        move |_, _, cx| {
                            let _ = w.update(cx, |v, cx| {
                                match key {
                                    "titles_only" => v.filters.titles = !checked,
                                    "archived" => v.filters.archived = !checked,
                                    _ => v.filters.trashed = !checked,
                                }
                                v.refresh_filter(cx);
                                cx.notify();
                            });
                        },
                    ));
                }
                let w = weak.clone();
                menu = menu.item(PopupMenuItem::new(tr("clear_filters")).on_click(
                    move |_, _, cx| {
                        let _ = w.update(cx, |v, cx| {
                            v.filters = Default::default();
                            v.refresh_filter(cx);
                            cx.notify();
                        });
                    },
                ));
                if !tags.is_empty() {
                    menu = menu.separator().label(tr("filter_tags"));
                }
                for (tag, checked) in tags {
                    let w = weak.clone();
                    menu = menu.item(PopupMenuItem::new(tag.clone()).checked(checked).on_click(
                        move |_, _, cx| {
                            let _ = w.update(cx, |v, cx| {
                                if checked {
                                    v.filters.tags.remove(&tag);
                                } else {
                                    v.filters.tags.insert(tag.clone());
                                }
                                v.refresh_filter(cx);
                                cx.notify();
                            });
                        },
                    ));
                }
                menu
            },
        )
        .into_any_element()
    }
}

#[derive(Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub(super) enum Folder {
    #[default]
    All,
    Pinned,
    Archive,
    Trash,
    Untagged,
    Directory(String),
    Tag(String),
}

// Carry identifiers only while the original folder contents are sealed.
pub(super) enum Destination {
    Select(String),
    Create,
    Copy(String),
    Directory(Option<String>),
}
pub(super) struct FolderRoute {
    directory: String,
    remaining: Vec<String>,
    destination: Destination,
}

impl Folder {
    fn title(&self, folders: &[shadow_notes::TagInfo]) -> String {
        tr(match self {
            Self::All => "general",
            Self::Directory(id) => {
                return folders
                    .iter()
                    .find(|f| &f.id == id)
                    .map(|f| f.name.clone())
                    .unwrap_or_default();
            }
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
            Self::All => e.folder_id.is_none(),
            Self::Directory(id) => e.folder_id.as_ref() == Some(id),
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

// Read the same state as the editor without retaining the editor or its text.
struct SaveStatus(WeakEntity<Desktop>);

impl Render for SaveStatus {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let key = self.0.upgrade().map(|desktop| {
            let desktop = desktop.read(cx);
            if desktop
                .draft
                .as_ref()
                .is_some_and(|d| d.dirty_since.is_some())
            {
                if desktop.failure.is_some() {
                    "save_error"
                } else {
                    "saving"
                }
            } else {
                "saved"
            }
        });
        div().id("save-status").children(key.map(tr))
    }
}

pub(super) struct Draft {
    status: Entity<SaveStatus>,
    pub(super) note: Note,
    pub(super) title: Entity<InputState>,
    pub(super) body: Entity<TextareaState>,
    pub(super) remarks: Entity<TextareaState>,
    pub(super) dirty_since: Option<Instant>,
    // Only the open draft keeps the history key alive, never an input widget.
    _history: std::rc::Rc<std::cell::OnceCell<Result<shadow_notes::BlockHistory>>>,
    pub(super) snapshot: Option<Arc<SealedDraft>>,
    sealed_revisions: (u64, u64),
    pending: Option<Pending>,
    markdown: Option<std::rc::Rc<std::cell::RefCell<super::format::Markdown>>>,
    _events: [Subscription; 3],
}

impl Draft {
    fn seal(&mut self, event: Option<&InputEditsEvent>, cx: &App) -> Result<Arc<SealedDraft>> {
        let body = self.body.read(cx);
        let revision = body.document_revision();
        let previous = self.sealed_revisions.0;
        self.sealed_revisions = self.revisions(cx);
        if let (Some(snapshot), Some(event)) = (&self.snapshot, event)
            && event.document_revision() == revision
            && previous.checked_add(1) == Some(revision)
            && let [(edit, _)] = event.edits()
        {
            return snapshot
                .capture_body_edit(
                    self.title.read(cx).text().chunks(),
                    self.remarks.read(cx).text().chunks(),
                    body.text().chunks(),
                    edit.start_byte..edit.old_end_byte,
                    edit.new_end_byte,
                )
                .map(Arc::new);
        }
        SealedDraft::capture(
            self.snapshot.as_deref(),
            self.title.read(cx).text().chunks(),
            self.remarks.read(cx).text().chunks(),
            body.text().chunks(),
        )
        .map(Arc::new)
    }

    pub(super) fn minimize(&mut self, preview: bool) {
        self.note.entry.preview.zeroize();
        self.note.remarks.zeroize();
        // Checklist/Markdown rendering and inline tokens consume the saved body.
        if !preview && self.note.attachments.is_empty() {
            self.note.body.zeroize();
        }
    }

    pub(super) fn mark_body_reloaded(&mut self, cx: &App) {
        self.snapshot = None;
        self.sealed_revisions.0 = self.body.read(cx).document_revision();
    }

    fn revisions(&self, cx: &App) -> (u64, u64) {
        (
            self.body.read(cx).document_revision(),
            self.remarks.read(cx).document_revision(),
        )
    }

    pub(super) fn live_note(&self, cx: &App) -> Zeroizing<Note> {
        let mut note = self.metadata();
        note.entry.title = self.title.read(cx).text().to_string();
        note.body = self.body.read(cx).text().to_string();
        note.remarks = self.remarks.read(cx).text().to_string();
        note
    }

    fn metadata(&self) -> Zeroizing<Note> {
        let mut entry = self.note.entry.clone();
        entry.title.zeroize();
        Zeroizing::new(Note {
            entry,
            attachments: self.note.attachments.clone(),
            ..Default::default()
        })
    }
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
        self.refresh_moving(Duration::ZERO, cx);
    }

    // Text edits cannot change the folder or tag trees. Reapply the
    // current search and filters after repositioning only the saved row.
    fn refresh_edited(&mut self, entry: Entry, cx: &mut Context<Self>) {
        if replace_entry(&mut self.entries, entry, self.list_options) {
            self.refresh_filter(cx);
            cx.notify();
        } else {
            self.refresh(cx);
        }
    }

    fn refresh_moving(&mut self, duration: Duration, cx: &mut Context<Self>) {
        match self
            .vault
            .list_for_display(!self.list_options.hide_preview)
            .and_then(|entries| Ok((entries, self.vault.tags()?, self.vault.folders()?)))
        {
            Ok((entries, tree, folders)) => {
                let before = motion::PreviousRows::capture(self, duration, cx);
                self.folders.zeroize();
                self.folders = folders;
                if let Folder::Directory(id) = &self.folder
                    && !self.folders.iter().any(|f| &f.id == id)
                {
                    self.folder = Folder::All;
                }
                self.entries.zeroize();
                self.entries = entries;
                self.tree.zeroize();
                self.tree = tree;
                sort_entries(&mut self.entries, self.list_options);
                self.filter_from(before, cx);
            }
            Err(error) => self.fail(error, "error_open", cx),
        }
        cx.notify();
    }

    pub(super) fn refresh_filter(&mut self, cx: &mut Context<Self>) {
        self.filter_from(None, cx);
    }

    fn filter_from(&mut self, before: Option<motion::PreviousRows>, cx: &mut Context<Self>) {
        self.list_motion = None;
        self.selected.clear();
        self.filtering = None;
        let query = Zeroizing::new(self.search.read(cx).value().trim().to_string());
        if query.is_empty() {
            self.filter_ids(None, before, cx);
            return;
        }
        if self.filters.titles {
            let q = Zeroizing::new(query.to_lowercase());
            let ids = self
                .entries
                .iter()
                .filter(|e| Zeroizing::new(e.title.to_lowercase()).contains(q.as_str()))
                .map(|e| e.id.clone())
                .collect();
            self.filter_ids(Some(&ids), before, cx);
            return;
        }
        self.visible.clear();
        let vault = self.vault.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let scope = self
            .entries
            .iter()
            .filter(|entry| {
                self.filters
                    .accepts(entry, &self.folder, self.list_options, true)
            })
            .map(|entry| entry.id.clone())
            .collect();
        let worker = cx.background_executor().spawn(async move {
            vault.search_ids_while(&query, &scope, &|| stop.load(Ordering::Acquire))
        });
        let task = cx.spawn(async move |weak, cx| {
            let result = worker.await;
            let _ = weak.update(cx, |this, cx| {
                if !this.unlocked {
                    return;
                }
                match result {
                    Ok(ids) => this.filter_ids(Some(&ids), before, cx),
                    Err(error) => {
                        this.fail(error, "error_open", cx);
                        this.retry = Retry::Search;
                    }
                }
                cx.notify();
            });
        });
        self.filtering = Some(Pending {
            cancel,
            _task: task,
        });
    }
    fn filter_ids(
        &mut self,
        ids: Option<&HashSet<String>>,
        before: Option<motion::PreviousRows>,
        cx: &Context<Self>,
    ) {
        self.visible = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                self.filters
                    .accepts(e, &self.folder, self.list_options, ids.is_some())
                    && ids.as_ref().is_none_or(|ids| ids.contains(&e.id))
            })
            .map(|(index, _)| index)
            .collect();
        self.list_motion = before.and_then(|old| motion::ListMotion::between(old, self, cx));
    }

    pub(super) fn reset_folder_scope(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.loading = None;
        self.filtering = None;
        self.selected.clear();
        self.filters = Default::default();
        self.collapsed.clear();
        self.list_motion = None;
        self.draft = None;
        self.media.clear(window);
        self.preview = false;
        self.task_target = None;
        self.failure = None;
        self.notice = None;
        (self.search, self._search_listener) = Self::make_search(window, cx);
        (self.tag_query, self._tag_listener) = Self::make_tag_query(window, cx);
        self.focus.focus(window, cx);
    }

    pub(super) fn close_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        self.loading = None;
        let closed = match self.vault.leave_editor() {
            Ok(closed) => closed,
            Err(err) => {
                self.fail(err, "lock_failed", cx);
                return false;
            }
        };
        let protected = self.draft.as_ref().is_some_and(|d| d.note.entry.protected);
        self.draft = None;
        self.media.clear(window);
        self.task_target = None;
        self.preview = false;
        self.fields = Fields::new(window, cx);
        self.focus.focus(window, cx);
        if closed {
            self.reset_folder_scope(window, cx);
            self.folder = Folder::All;
        }
        if closed || protected {
            self.refresh(cx);
        }
        cx.notify();
        true
    }

    // Returns true when the transition was handled (or failed). Flush before
    // revoking anything. Capture the ancestor chain before its rows disappear.
    fn switch_editor(
        &mut self,
        destination: Destination,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.draft.is_none() && self.loading.is_none() {
            return false;
        }
        let directory = match &destination {
            Destination::Select(id) | Destination::Copy(id) => self
                .entries
                .iter()
                .find(|e| &e.id == id)
                .and_then(|e| e.folder_id.clone()),
            Destination::Directory(id) => id.clone(),
            Destination::Create => match &self.folder {
                Folder::Directory(id) => Some(id.clone()),
                _ => None,
            },
        };
        let mut next = directory.as_deref();
        let mut remaining = Vec::new();
        while let Some(id) = next {
            let Some(folder) = self.folders.iter().find(|f| f.id == id) else {
                break;
            };
            if folder.protected {
                remaining.push(folder.id.clone());
            }
            next = folder.parent.as_deref();
        }
        if !self.close_editor(window, cx) {
            return true;
        }
        if self.filtering.is_some() {
            self.refresh_filter(cx);
        }
        if let (Some(directory), Some(id)) = (directory, remaining.pop()) {
            self.route = Some(FolderRoute {
                directory,
                remaining,
                destination,
            });
            self.go(Page::UnlockFolder(id), window, cx);
            return true;
        }
        false
    }

    pub(super) fn folder_opened(
        &mut self,
        id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.reset_folder_scope(window, cx);
        self.folder = Folder::Directory(id);
        self.refresh(cx);
        if let Some(next) = self.route.as_mut().and_then(|r| r.remaining.pop()) {
            self.go(Page::UnlockFolder(next), window, cx);
            return;
        }
        let route = self.route.take();
        self.go(Page::Library, window, cx);
        if let Some(route) = route {
            if !self
                .folders
                .iter()
                .any(|f| f.id == route.directory && !f.locked)
            {
                self.problem("conflict", cx);
                return;
            }
            self.folder = Folder::Directory(route.directory);
            self.refresh_filter(cx);
            match route.destination {
                Destination::Select(id) => self.select_note(&id, window, cx),
                Destination::Create => self.new_note(window, cx),
                Destination::Copy(id) => self.start_copy(id, window, cx),
                Destination::Directory(_) => (),
            }
        }
    }

    fn start_copy(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy
            || !self.flush(cx)
            || self.switch_editor(Destination::Copy(id.clone()), window, cx)
        {
            return;
        }
        if self.entries.iter().any(|e| e.id == id && e.protected) && !self.vault.cached(&id) {
            self.go(Page::UnlockCopy(id), window, cx);
        } else {
            self.go(Page::Duplicate(id), window, cx);
        }
    }

    fn change_folder(&mut self, folder: Folder, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || !self.flush(cx) {
            return;
        }
        if self.draft.is_some() || self.loading.is_some() {
            let id = if let Folder::Directory(id) = &folder {
                Some(id.clone())
            } else {
                None
            };
            if self.switch_editor(Destination::Directory(id), window, cx) {
                return;
            }
        }
        let target = if let Folder::Directory(id) = &folder {
            if self.folders.iter().any(|f| &f.id == id && f.locked) {
                self.go(Page::UnlockFolder(id.clone()), window, cx);
                return;
            }
            Some(id.as_str())
        } else {
            None
        };
        match self.vault.leave_folders(target) {
            Ok(true) => {
                self.reset_folder_scope(window, cx);
                self.folder = folder;
                self.refresh(cx);
                return;
            }
            Ok(false) => {}
            Err(error) => {
                self.fail(error, "lock_failed", cx);
                return;
            }
        }
        self.loading = None;
        self.media.clear(window);
        self.folder = folder;
        self.task_target = None;
        self.preview = false;
        self.search
            .update(cx, |input, cx| input.set_value("", window, cx));
        self.draft = None;
        self.failure = None;
        self.notice = None;
        self.refresh_filter(cx);
        cx.notify();
    }

    pub(super) fn set_preview(&mut self, preview: bool, cx: &App) {
        self.preview = preview;
        if let Some(draft) = &mut self.draft {
            if preview && draft.note.body.is_empty() {
                draft.note.body = draft.body.read(cx).text().to_string();
            }
            draft.minimize(preview);
        }
    }

    pub(super) fn focus_note(
        &mut self,
        mut note: Note,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.loading = None;
        if let Err(error) = self.vault.retain_editor(&note.entry.id) {
            note.zeroize();
            self.fail(error, "error_open", cx);
            return;
        }
        self.media.clear(window);
        self.task_target = None;
        if self
            .draft
            .as_ref()
            .is_none_or(|draft| draft.note.entry.id != note.entry.id)
        {
            self.note_entered = Some(cx.background_executor().now());
        }
        // The checklist composer must not carry a pending task to another note.
        if !self.fields.name.read(cx).value().is_empty() {
            self.fields = Fields::new(window, cx);
        }
        // Each note owns a separate undo history. Dropping this draft also removes its subscriptions.
        let history = std::rc::Rc::new(std::cell::OnceCell::new());
        let owner = std::rc::Rc::downgrade(&history);
        let encoder: gpui_kit::base::input::UndoEncoder =
            std::rc::Rc::new(move |old, new, tokens| {
                let owner = owner.upgrade()?;
                let history = owner
                    .get_or_init(|| shadow_notes::BlockHistory::new([]))
                    .as_ref()
                    .ok()?;
                Some(std::rc::Rc::new(history.seal_edit(old, new, tokens).ok()?))
            });
        #[cfg(target_os = "macos")]
        let writer: Option<fn(&str) -> bool> =
            Some(|text| recovery::clipboard::write(text).is_some());
        #[cfg(not(target_os = "macos"))]
        let writer = None;
        let title = cx.new(|cx| {
            InputState::new(window, cx)
                .protected_history(encoder.clone())
                .clipboard_writer(writer)
                .smooth_caret(motion::movement)
                .placeholder(tr("title"))
                .default_value(note.entry.title.clone())
        });
        let body = cx.new(|cx| {
            TextareaState::new(window, cx)
                .protected_history(encoder.clone())
                .clipboard_writer(writer)
                .smooth_caret(motion::movement)
                .instant_repeat_delete()
                .placeholder(tr("body"))
                .soft_wrap(true)
                .wrapping_indent(input::WrappingIndent::None)
                .default_value(
                    if note.attachments.is_empty() && note.entry.format != "checklist" {
                        std::mem::take(&mut note.body)
                    } else {
                        note.body.clone()
                    },
                )
        });
        if !note.attachments.is_empty() {
            body.update(cx, |state, cx| {
                let _ = state.set_tokens(inline::content(&note.body, &note.attachments), cx);
            });
        }
        let remarks = cx.new(|cx| {
            TextareaState::new(window, cx)
                .protected_history(encoder.clone())
                .clipboard_writer(writer)
                .smooth_caret(motion::movement)
                .soft_wrap(true)
                .auto_grow(1, 6)
                .placeholder(tr("remarks"))
                .default_value(std::mem::take(&mut note.remarks))
        });
        let _events = [
            cx.subscribe_in(&remarks, window, |this, _, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.edited(cx);
                }
            }),
            cx.subscribe_in(&title, window, |this, _, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.edited(cx);
                }
            }),
            cx.subscribe_in(
                &body,
                window,
                |this, body, event: &InputEditsEvent, _, cx| {
                    if let Some(cache) = this.draft.as_ref().and_then(|d| d.markdown.as_ref()) {
                        cache.borrow_mut().changed(event);
                    }
                    if let Some(draft) = this
                        .draft
                        .as_mut()
                        .filter(|draft| this.preview || !draft.note.attachments.is_empty())
                    {
                        let mut text = Zeroizing::new(body.read(cx).text().to_string());
                        if !draft.note.attachments.is_empty() {
                            let content = inline::content(&text, &draft.note.attachments);
                            body.update(cx, |state, cx| {
                                let _ = state.set_tokens(content, cx);
                            });
                        }
                        if this.preview {
                            draft.note.body.zeroize();
                            draft.note.body = std::mem::take(&mut *text);
                        }
                    }
                    this.edited_with_body_event(Some(event), cx);
                },
            ),
        ];
        let gap = self.list_options.appearance.paragraph_gap.min(2);
        if gap > 0 {
            body.update(cx, |s, cx| s.set_paragraph_gap(gap as usize, cx));
        }
        let markdown = if note.entry.format == "markdown" {
            super::format::configure(&body, true, cx)
        } else {
            None
        };
        self.preview = note.entry.format == "checklist";
        if self.preview {
            self.focus.focus(window, cx);
        }
        let desktop = cx.weak_entity();
        let mut draft = Draft {
            sealed_revisions: (
                body.read(cx).document_revision(),
                remarks.read(cx).document_revision(),
            ),
            status: cx.new(|_| SaveStatus(desktop)),
            remarks,
            note,
            title,
            body,
            dirty_since: None,
            _history: history,
            snapshot: None,
            pending: None,
            markdown,
            _events,
        };
        draft.minimize(self.preview);
        self.draft = Some(draft);
        self.failure = None;
        self.notice = None;
        cx.notify();
    }

    pub(super) fn edited(&mut self, cx: &mut Context<Self>) {
        self.edited_with_body_event(None, cx);
    }

    fn edited_with_body_event(&mut self, event: Option<&InputEditsEvent>, cx: &mut Context<Self>) {
        // The input invalidates itself. Only refresh the shell for changes
        // visible outside it. The status view can redraw independently.
        let mut refresh = self.preview || self.loading.is_some();
        self.loading = None;
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        refresh |= !draft.note.attachments.is_empty();
        let started = draft.dirty_since.is_none();
        let elapsed = draft.dirty_since.get_or_insert_with(Instant::now).elapsed();
        let snapshot = draft.seal(event, cx);
        // Cancel the previous writer even when sealing this edit fails.
        draft.pending = None;
        draft.snapshot = None;
        let snapshot = match snapshot {
            Ok(value) => value,
            Err(error) => {
                self.fail(error, "save_failed", cx);
                return;
            }
        };
        let timer = cx.background_executor().timer(debounce(elapsed));
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let executor = cx.background_executor().clone();
        let vault = self.vault.clone();
        let task = cx.spawn(async move |weak, cx| {
            timer.await;
            let Ok(Some((mut note, sealed))) = weak.update(cx, |this, _| {
                let draft = this.draft.as_ref()?;
                let pending = draft.pending.as_ref()?;
                if !Arc::ptr_eq(&pending.cancel, &stop) {
                    return None;
                }
                Some((draft.metadata(), Arc::downgrade(draft.snapshot.as_ref()?)))
            }) else {
                return;
            };
            let token = stop.clone();
            let result = executor
                .spawn(async move {
                    let cancelled = || stop.load(Ordering::Acquire);
                    sealed
                        .upgrade()
                        .ok_or_else(|| anyhow::anyhow!("conflict"))?
                        .restore(&mut note, &cancelled)?;
                    vault.save_editor(&mut note, &cancelled)?;
                    Ok(note)
                })
                .await;
            let _ = weak.update(cx, |this, cx| {
                let Some(draft) = this.draft.as_mut() else {
                    return;
                };
                if draft
                    .pending
                    .as_ref()
                    .is_none_or(|p| !Arc::ptr_eq(&p.cancel, &token))
                {
                    return;
                };
                // Retain only the current editor's sealed chunks for the next edit.
                draft.pending = None;
                match result {
                    Ok(mut note) if note.entry.id == draft.note.entry.id => {
                        let entry = note.display_entry(!this.list_options.hide_preview);
                        draft.note.zeroize();
                        draft.note = std::mem::take(&mut *note);
                        draft.minimize(this.preview);
                        draft.dirty_since = None;
                        this.failure = None;
                        this.refresh_edited(entry, cx);
                    }
                    Ok(_) => (),
                    Err(error) => this.fail(error, "save_failed", cx),
                }
            });
        });
        draft.snapshot = Some(snapshot);
        draft.pending = Some(Pending {
            cancel,
            _task: task,
        });
        if refresh {
            cx.notify();
        } else if started {
            draft.status.update(cx, |_, cx| cx.notify());
        }
    }

    /// A failed save keeps the live editor and its undo stack. Navigation, locking and
    /// closing all go through this same guard, so no transition can discard a draft.
    pub(super) fn flush(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(draft) = self.draft.as_mut() else {
            return true;
        };
        // A paste can follow an IME commit before the queued Change event.
        if draft.dirty_since.is_none()
            && draft.revisions(cx) == draft.sealed_revisions
            && draft.title.read(cx).text() == draft.note.entry.title.as_str()
        {
            return true;
        }
        // Synchronous flush has no waiting period. Read the live fields so
        // offline lock also preserves any IME commit not yet delivered.
        draft.pending = None;
        // A queued IME event or silent replacement may invalidate the snapshot.
        if draft.revisions(cx) != draft.sealed_revisions {
            draft.snapshot = None;
        }
        let mut live = draft.live_note(cx);
        match self.vault.save_editor(&mut live, &|| false) {
            Ok(()) => {
                let entry = live.display_entry(!self.list_options.hide_preview);
                draft.note.zeroize();
                draft.note = std::mem::take(&mut *live);
                draft.minimize(self.preview);
                draft.sealed_revisions = draft.revisions(cx);
                draft.dirty_since = None;
                self.failure = None;
                self.refresh_edited(entry, cx);
                true
            }
            Err(error) => {
                draft.dirty_since.get_or_insert_with(Instant::now);
                self.fail(error, "save_failed", cx);
                false
            }
        }
    }

    pub(super) fn new_note(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || !self.flush(cx) {
            return;
        }
        if self.switch_editor(Destination::Create, window, cx) {
            return;
        }
        let mut note = Note::default();
        if let Folder::Directory(id) = &self.folder {
            note.entry.folder_id = Some(id.clone());
        }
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
                self.refresh_moving(motion::REVEAL, cx);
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
        if self.draft.as_ref().is_some_and(|d| d.note.entry.id == id) {
            return;
        }
        if self.switch_editor(Destination::Select(id.to_owned()), window, cx) {
            return;
        }
        if !self.vault.cached(id) && self.entries.iter().any(|e| e.id == id && e.protected) {
            self.go(Page::UnlockNote(id.to_owned()), window, cx);
            return;
        }
        let vault = self.vault.clone();
        let id = id.to_owned();
        let retry_id = id.clone();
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
                    Err(err) => {
                        this.fail(err, "error_open", cx);
                        this.retry = Retry::Read(retry_id);
                    }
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
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.busy || !self.flush(cx) {
            return false;
        }
        let Some(draft) = self.draft.as_mut() else {
            return false;
        };
        let mut changed = draft.live_note(cx);
        change(&mut changed.entry);
        match self.vault.save(&changed) {
            Ok(note) => {
                let moved = note.entry.archived != draft.note.entry.archived
                    || note.entry.trashed != draft.note.entry.trashed;
                let duration = if note.entry.pinned != draft.note.entry.pinned {
                    motion::REORDER
                } else if note.entry.trashed != draft.note.entry.trashed {
                    motion::REVEAL
                } else {
                    Duration::ZERO
                };
                if draft.note.entry.format != note.entry.format {
                    draft.markdown =
                        super::format::configure(&draft.body, note.entry.format == "markdown", cx);
                }
                draft.note.zeroize();
                draft.note = note;
                draft.minimize(self.preview);
                if moved {
                    self.close_editor(window, cx);
                }
                self.refresh_moving(duration, cx);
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
        self.tree.iter().map(|t| t.path.clone()).collect()
    }

    pub(super) fn sidebar(&self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let query = self.tag_query.read(cx).value().trim().to_lowercase();
        let branches = self.tag_branches(window, cx);
        let gap = f32::from(window.rem_size()) * 0.25;
        let colors = cx.theme();
        let muted = colors.muted_foreground;
        let mut nav = v_flex()
            .w_full()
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
        let shortcut = |index, folder: Folder, icon, cx: &Context<Self>| {
            let count = self
                .entries
                .iter()
                .filter(|entry| folder.accepts(entry))
                .count();
            self.nav_link(index, folder, icon, Some(count), cx)
        };
        nav = nav
            .child(shortcut(0, Folder::All, Glyph::Notebook, cx))
            .child(shortcut(1, Folder::Pinned, Glyph::Pin, cx));
        nav = nav.child(
            h_flex()
                .px_3()
                .pt_4()
                .pb_2()
                .child(
                    div()
                        .flex_1()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(colors.muted_foreground)
                        .child(tr("folders")),
                )
                .child(self.goto("add_folder", Glyph::Plus, Page::CreateFolder(None), cx)),
        );
        if !self.folders.is_empty() {
            let mut list = v_flex()
                .id("folders")
                .on_drop(cx.listener(|this, drag: &FolderDrag, window, cx| {
                    this.drop_folder(&drag.0, None, None, window, cx);
                }))
                .flex_1()
                .min_h_0()
                .overflow_y_scroll();
            let mut counts = std::collections::HashMap::new();
            for entry in &self.entries {
                if !entry.trashed
                    && !entry.archived
                    && let Some(id) = &entry.folder_id
                {
                    *counts.entry(id).or_insert(0usize) += 1;
                }
            }
            for (index, node) in self.folders.iter().enumerate() {
                let folder = Folder::Directory(node.id.clone());
                let count =
                    (!node.locked).then(|| counts.get(&node.id).copied().unwrap_or_default());
                let locked = node.locked;
                let protected = node.protected;
                let icon = if locked {
                    Glyph::Lock
                } else if protected {
                    Glyph::LockOpen
                } else {
                    Glyph::Folder
                };
                let weak = cx.weak_entity();
                let id = node.id.clone();
                let source = node.id.clone();
                let target = node.id.clone();
                let hover = node.id.clone();
                let parent = node.parent.clone();
                let zone = self
                    .folder_hover
                    .as_ref()
                    .filter(|(id, _)| cx.has_active_drag() && *id == node.id)
                    .map(|(_, z)| *z);
                let indicator = gpui_kit::base::transition(
                    (format!("folder-insert:{}", node.id), "opacity"),
                    zone.unwrap_or_default() as f32,
                    motion::fade(matches!(zone, Some(-1 | 1)), 90, 130),
                    window,
                    cx,
                );
                let blue = rgb(0x1680ff);
                list = list.child(
                    div()
                        .id(("folder-node", index))
                        .test_support()
                        // Keep the hit area stable while the insertion line fades.
                        .relative()
                        .when(indicator != 0., |row| {
                            row.child(
                                div()
                                    .absolute()
                                    .left_0()
                                    .right_0()
                                    .h(px(2.))
                                    .when(indicator < 0., |line| line.top_0())
                                    .when(indicator > 0., |line| line.bottom_0())
                                    .bg(blue.opacity(indicator.abs())),
                            )
                        })
                        .when(zone == Some(0), |r| r.bg(blue.opacity(0.12)))
                        .on_drag(FolderDrag(source, node.name.clone()), |item, _, _, cx| {
                            cx.new(|_| item.clone())
                        })
                        .on_drag_move(cx.listener(
                            move |this, event: &DragMoveEvent<FolderDrag>, _, cx| {
                                let pos = event.event.position;
                                if event.bounds.contains(&pos) {
                                    let y =
                                        (pos.y - event.bounds.origin.y) / event.bounds.size.height;
                                    let zone = if y < 0.27 {
                                        -1
                                    } else if y > 0.73 {
                                        1
                                    } else {
                                        0
                                    };
                                    let next =
                                        (event.drag(cx).0 != hover).then(|| (hover.clone(), zone));
                                    if this.folder_hover != next {
                                        this.folder_hover = next;
                                        cx.notify();
                                    }
                                } else if this
                                    .folder_hover
                                    .as_ref()
                                    .is_some_and(|(id, _)| id == &hover)
                                {
                                    this.folder_hover = None;
                                    cx.notify();
                                }
                            },
                        ))
                        .on_drop(cx.listener(move |this, drag: &FolderDrag, window, cx| {
                            cx.stop_propagation();
                            let zone = this
                                .folder_hover
                                .take()
                                .filter(|(id, _)| id == &target)
                                .map_or(0, |(_, z)| z);
                            if target == drag.0 {
                                cx.notify();
                                return;
                            }
                            if zone == 0 {
                                this.drop_folder(&drag.0, Some(target.clone()), None, window, cx);
                            } else {
                                this.drop_folder(
                                    &drag.0,
                                    parent.clone(),
                                    Some((target.clone(), zone > 0)),
                                    window,
                                    cx,
                                );
                            }
                        }))
                        .flex_shrink_0()
                        .pl(px(14. * node.path.matches('/').count().min(6) as f32))
                        .child(self.nav_link(index + 5, folder, icon, count, cx))
                        .context_menu(move |mut menu, _, _| {
                            let mut actions = Vec::new();
                            if locked {
                                actions.push(("unlock", Page::UnlockFolder(id.clone())));
                            } else {
                                actions.push(("add_folder", Page::CreateFolder(Some(id.clone()))));
                                actions.push(("rename", Page::RenameFolder(id.clone())));
                                if !protected {
                                    actions.push(("delete", Page::DeleteFolder(id.clone())));
                                }
                            }
                            actions.push((
                                if protected {
                                    "change_password"
                                } else {
                                    "set_password"
                                },
                                Page::FolderPassword(id.clone()),
                            ));
                            for (key, page) in actions {
                                let w = weak.clone();
                                menu = menu.item(PopupMenuItem::new(tr(key)).on_click(
                                    move |_, window, cx| {
                                        let _ =
                                            w.update(cx, |v, cx| v.go(page.clone(), window, cx));
                                    },
                                ));
                            }
                            menu
                        }),
                );
            }
            nav = nav.child(list.child(div().h(px(26.)).flex_shrink_0()));
        }
        let mut tags = v_flex()
            .id("tags")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(self.nav_link(4, Folder::Untagged, Glyph::Tag, None, cx));
        // Paths are in preorder. Each branch clips one contiguous run, including
        // its spacing. The rows keep their full size, even for nested reversals.
        let mut ends = HashMap::new();
        let mut y = 0_f32;
        let stride = 34. + gap;
        for (index, tag) in self.tree.iter().enumerate() {
            if !query.is_empty() && !tag.path.to_lowercase().contains(&query) {
                continue;
            }
            let end = if query.is_empty() {
                tag.parent
                    .as_ref()
                    .and_then(|id| ends.get(id.as_str()))
                    .copied()
                    .unwrap_or(f32::INFINITY)
            } else {
                f32::INFINITY
            };
            let height = (end - y).clamp(0., stride);
            y += height;
            let branch = branches.get(tag.id.as_str());
            if let Some((_, children)) = branch {
                ends.insert(tag.id.as_str(), end.min(y + children * stride));
            }
            if height > 0. {
                tags = tags.child(
                    div()
                        .flex_shrink_0()
                        .h(px(height))
                        .overflow_hidden()
                        .opacity(height / stride)
                        .child(div().pt_1().child(self.tag_row(
                            index,
                            tag,
                            branch.map(|(p, _)| *p),
                            cx,
                        ))),
                );
            }
        }
        nav.child(
            h_flex()
                .px_3()
                .pt_4()
                .pb_2()
                .on_drop(cx.listener(|this, drag: &TagDrag, window, cx| {
                    this.edit_tag(
                        shadow_notes::TagChange::Move {
                            id: drag.id.clone(),
                            parent: None,
                        },
                        window,
                        cx,
                    )
                }))
                .child(
                    div()
                        .flex_1()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(muted)
                        .child(tr("tags")),
                )
                .child(self.goto("new_tag", Glyph::Plus, Page::CreateTag(None), cx)),
        )
        .child(
            div().px_2().pb_2().child(
                Input::new(&self.tag_query)
                    .small()
                    .cleanable(true)
                    .aria_label(tr("search_tags")),
            ),
        )
        .child(tags)
        .child(shortcut(2, Folder::Archive, Glyph::Archive, cx))
        .child(shortcut(3, Folder::Trash, Glyph::Trash, cx))
        .child(
            h_flex()
                .border_t_1()
                .border_color(cx.theme().sidebar_border)
                .p_2()
                .justify_between()
                .child(
                    self.goto("settings", Glyph::Settings, Page::Settings, cx)
                        .label(tr("settings")),
                )
                .child(
                    tool("lock", Glyph::Lock, cx)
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
        let directory = matches!(folder, Folder::Directory(_));
        let active = self.folder == folder;
        let colors = cx.theme();
        let tint = appearance::function_color(&glyph, cx);
        let hover = tint.map_or(colors.sidebar_accent, |color| color.opacity(0.12));
        let key = match &folder {
            Folder::Directory(id) => format!("directory:{id}"),
            _ => format!("nav:{index}"),
        };
        let row = h_flex()
            .id(("folder", index))
            .test_support()
            .when(
                matches!(folder, Folder::All | Folder::Directory(_)) && glyph != Glyph::Lock,
                |row| {
                    let dest = match &folder {
                        Folder::Directory(id) => Some(id.clone()),
                        _ => None,
                    };
                    row.on_drop(cx.listener(move |this, drag: &NoteDrag, window, cx| {
                        this.batch(
                            BTreeSet::from([drag.0.clone()]),
                            NoteAction::Folder(dest.clone()),
                            window,
                            cx,
                        );
                    }))
                },
            )
            .h(px(34.))
            .px_3()
            .gap_2()
            .rounded_md()
            .cursor_pointer()
            .flex_shrink_0()
            .when(active, |row| {
                row.text_color(colors.sidebar_accent_foreground)
                    .font_weight(FontWeight::SEMIBOLD)
            })
            .child(
                Icon::new(glyph)
                    .size(px(16.))
                    .text_color(tint.unwrap_or(if active {
                        colors.primary
                    } else {
                        colors.muted_foreground
                    })),
            )
            .child(div().flex_1().truncate().child(folder.title(&self.folders)))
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
            }));
        motion::Highlight {
            directory,
            key,
            active,
            color: hover,
            row: row.into_any_element(),
        }
        .into_any_element()
    }

    pub(super) fn note_list(&self, cx: &mut Context<Self>) -> AnyElement {
        let colors = cx.theme();
        let mut pane =
            v_flex()
                .w_full()
                .h_full()
                .flex_shrink_0()
                .border_r_1()
                .border_color(colors.border)
                .child(
                    h_flex()
                        .h(px(64.))
                        .px_4()
                        .gap_2()
                        .child(self.breadcrumbs(cx))
                        .when(self.folder == Folder::Trash, |header| {
                            let count = self.entries.iter().filter(|e| e.trashed).count();
                            header.child(
                                Button::new("empty_trash")
                                    .small()
                                    .ghost()
                                    .icon(
                                        Icon::new(Glyph::Trash).text_color(
                                            appearance::function_color(&Glyph::Trash, cx)
                                                .unwrap_or(colors.danger),
                                        ),
                                    )
                                    .accessibility_label(Self::empty_trash_label())
                                    .tooltip(Self::empty_trash_label())
                                    .disabled(self.busy || count == 0)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.prepare_empty_trash(window, cx);
                                    })),
                            )
                        })
                        .child(self.display_button(cx))
                        .child(tool("new_note", Glyph::SquarePen, cx).primary().on_click(
                            cx.listener(|this, _, window, cx| this.new_note(window, cx)),
                        )),
                )
                .child(
                    h_flex()
                        .px_3()
                        .pb_3()
                        .gap_1()
                        .child(
                            div().min_w_0().flex_1().child(
                                Input::new(&self.search)
                                    .aria_label(tr("search"))
                                    .cleanable(true)
                                    .prefix(Icon::new(Glyph::Search).small()),
                            ),
                        )
                        .child(self.filter_button(cx)),
                );
        let count = self
            .list_motion
            .as_ref()
            .map_or(self.visible.len(), |list| list.count);
        if count == 0 {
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
                    count,
                    cx.processor(|this, range: Range<usize>, window, cx| {
                        let Some(list) = &this.list_motion else {
                            return range
                                .map(|row| {
                                    this.note_row(&this.entries[this.visible[row]], window, cx)
                                })
                                .collect();
                        };
                        let progress = list.progress(cx);
                        // Paint the row travelling furthest (usually the pinned
                        // note) on top, without instantiating off-screen notes.
                        let mut rows = range.clone().collect::<Vec<_>>();
                        rows.sort_by_key(|&i| {
                            list.origins
                                .get(i)
                                .copied()
                                .flatten()
                                .map_or(0, |old| (old - i as f32).abs().round() as usize)
                        });
                        range
                            .zip(rows)
                            .map(|pair| this.note_slot(pair, list, progress, window, cx))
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

    fn row_height(&self) -> f32 {
        93. - if self.list_options.hide_preview {
            22.
        } else {
            0.
        } - if self.list_options.hide_date && self.list_options.hide_tags {
            20.
        } else {
            0.
        }
    }

    fn note_slot(
        &self,
        (slot_index, index): (usize, usize),
        list: &motion::ListMotion,
        p: f32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        // Keep UniformList's measured stride fixed. Clip and translate the
        // contents only, so the scroll range never depends on which row it measures.
        let height = self.row_height();
        let mut slot = div().relative().w_full().h(px(height));
        if let Some((entry, y)) = list.exit_at(index, p) {
            let note = &self.entries[entry];
            slot = slot.child(
                div()
                    .absolute()
                    .top(px((y - slot_index as f32) * height))
                    .w_full()
                    .overflow_hidden()
                    .h(px((1. - p) * height))
                    .opacity(1. - p)
                    .child(self.note_card(note, 0., cx)),
            );
        }
        if let Some(i) = self.visible.get(index) {
            let offset = list.position(index, p) - slot_index as f32;
            let fraction = if list.origins[index].is_some() { 1. } else { p };
            slot = slot.child(
                div()
                    .relative()
                    .top(px(offset * height))
                    .w_full()
                    .h(px(fraction * height))
                    .overflow_hidden()
                    .opacity(fraction)
                    .child(self.note_row(&self.entries[*i], window, cx)),
            );
        }
        slot.into_any_element()
    }

    fn row_title(note: &Entry) -> String {
        if note.title.trim().is_empty() {
            tr("untitled")
        } else {
            note.title.clone()
        }
    }

    fn note_card(&self, note: &Entry, active: f32, cx: &Context<Self>) -> Div {
        let colors = cx.theme();
        let title = Self::row_title(note);
        v_flex()
            .w_full()
            .h(px(self.row_height()))
            .bg(colors.background.blend(colors.list_active.opacity(active)))
            .px_4()
            .py_3()
            .gap_1()
            .border_b_1()
            .border_color(colors.border)
            .when(active > 0., |row| {
                row.border_l(px(2. * active))
                    .border_color(colors.border.blend(colors.primary.opacity(active)))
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
                        row.child(Icon::new(Glyph::Pin).xsmall().text_color(
                            appearance::function_color(&Glyph::Pin, cx).unwrap_or(colors.primary),
                        ))
                    })
                    .when(note.protected, |row| {
                        row.child(Icon::new(Glyph::Lock).xsmall())
                    }),
            )
            .when(!self.list_options.hide_preview, |row| {
                let preview = if note.protected && note.preview.is_empty() {
                    tr("note_locked")
                } else {
                    note.preview.lines().next().unwrap_or_default().to_string()
                };

                row.child(
                    div()
                        .h(px(18.))
                        .truncate()
                        .text_color(colors.muted_foreground)
                        .child(preview),
                )
            })
            .when(
                !self.list_options.hide_date || !self.list_options.hide_tags,
                |row| {
                    row.child(
                        h_flex()
                            .gap_2()
                            .text_xs()
                            .text_color(colors.muted_foreground)
                            .when(!self.list_options.hide_date, |r| {
                                r.child(format_date(
                                    if self.list_options.order == NoteOrder::Created {
                                        note.created
                                    } else {
                                        note.updated
                                    },
                                ))
                            })
                            .when(!self.list_options.hide_tags, |r| {
                                r.child(div().flex_1().truncate().child(note.tags.join("  ")))
                            }),
                    )
                },
            )
    }

    fn note_row(&self, note: &Entry, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let weak = cx.weak_entity();
        let target = note.id.clone();
        let selected = self.selected.contains(&note.id)
            || self.selected.is_empty()
                && self
                    .draft
                    .as_ref()
                    .is_some_and(|d| d.note.entry.id == note.id);
        let id = note.id.clone();
        let active = gpui_kit::base::transition(
            (id.clone(), "selection"),
            f32::from(selected),
            gpui_kit::base::Transition::new(motion::SELECT),
            window,
            cx,
        );
        let hover = cx.theme().list_hover;
        self.note_card(note, active, cx)
            .id(SharedString::from(id.clone()))
            .test_support()
            .cursor_pointer()
            .when(!note.trashed, |row| {
                row.on_drag(
                    NoteDrag(id.clone(), Self::row_title(note)),
                    |drag, _, _, cx| cx.new(|_| drag.clone()),
                )
            })
            .when(!selected, |row| row.hover(move |row| row.bg(hover)))
            .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                if event.modifiers().platform || event.modifiers().control {
                    if this.selected.is_empty()
                        && let Some(active) = this.active_id()
                        && this.visible.iter().any(|i| this.entries[*i].id == active)
                    {
                        this.selected.insert(active);
                    }
                    if !this.selected.remove(&id) {
                        this.selected.insert(id.clone());
                    }
                    cx.notify();
                } else {
                    this.selected.clear();
                    this.select_note(&id, window, cx);
                    cx.notify();
                }
            }))
            .context_menu(move |menu, window, cx| {
                let Some(entity) = weak.upgrade() else {
                    return menu;
                };
                let view = entity.read(cx);
                let ids = if view.selected.contains(&target) {
                    view.selected.clone()
                } else {
                    BTreeSet::from([target.clone()])
                };
                let entries = view
                    .entries
                    .iter()
                    .filter(|e| ids.contains(&e.id))
                    .cloned()
                    .collect::<Vec<_>>();
                let tags = view.tags();
                Desktop::selection_menu(ids, entries, tags, menu, window, cx, weak.clone())
            })
            .into_any_element()
    }

    fn breadcrumb_folders(&self) -> Vec<Folder> {
        let mut path = vec![Folder::All];
        if let Folder::Directory(id) = &self.folder {
            let mut next = Some(id.as_str());
            while let Some(id) = next {
                let Some(node) = self.folders.iter().find(|f| f.id == id) else {
                    break;
                };
                if path.len() > self.folders.len() {
                    break;
                }
                path.push(Folder::Directory(node.id.clone()));
                next = node.parent.as_deref();
            }
            path[1..].reverse();
        } else if self.folder != Folder::All {
            path.push(self.folder.clone());
        }
        path
    }

    fn breadcrumbs(&self, cx: &Context<Self>) -> impl IntoElement {
        use gpui_component::{
            breadcrumb::{Breadcrumb, BreadcrumbItem},
            sidebar::SidebarToggleButton,
        };
        let mut trail = Breadcrumb::new().flex_1().min_w_0().overflow_hidden();
        for folder in self.breadcrumb_folders() {
            let mut item = BreadcrumbItem::new(folder.title(&self.folders))
                .min_w_0()
                .truncate();
            if folder == self.folder {
                item = item
                    .text_lg()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(cx.theme().foreground);
            }
            if self.draft.is_some() || folder != self.folder {
                item = item.on_click(cx.listener(move |this, _, window, cx| {
                    this.change_folder(folder.clone(), window, cx)
                }));
            }
            trail = trail.child(item);
        }
        if let Some(draft) = &self.draft {
            let title = draft.title.read(cx).text().to_string();
            let label = if title.trim().is_empty() {
                tr("untitled")
            } else {
                title
            };
            trail = trail.child(BreadcrumbItem::new(label).min_w_0().truncate());
        }
        h_flex()
            .flex_1()
            .min_w_0()
            .gap_2()
            .child(
                SidebarToggleButton::new()
                    .collapsed(self.sidebar_collapsed)
                    .accessibility_label(tr("folders"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.sidebar_collapsed = !this.sidebar_collapsed;
                        cx.notify();
                    })),
            )
            .child(trail)
    }

    pub(super) fn library(&self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let editor = match &self.draft {
            Some(draft) => self.editor(draft, window, cx),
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
                self.panes(window, cx).child(
                    gpui_component::resizable::resizable_panel()
                        .size_range(px(300.)..px(f32::MAX))
                        .child(h_flex().size_full().child(editor)),
                ),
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
                                .on_click(cx.listener(|this, _, window, cx| {
                                    if this.busy {
                                        return;
                                    }
                                    match std::mem::take(&mut this.retry) {
                                        Retry::Read(id) => this.select_note(&id, window, cx),
                                        Retry::Search => {
                                            this.failure = None;
                                            this.refresh_filter(cx);
                                        }
                                        Retry::Save => {
                                            this.flush(cx);
                                        }
                                    }
                                })),
                        ),
                )
            })
            .when_some(self.notice.clone(), |view, message| {
                view.child(div().px_4().py_2().child(message))
            })
            .into_any_element()
    }

    fn editor(&self, draft: &Draft, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let entry = &draft.note.entry;
        let formats = [
            ("plain", "plain_text", Glyph::Type),
            ("markdown", "markdown", Glyph::FileCode),
            ("checklist", "checklist", Glyph::ListChecks),
        ];
        let selected = formats
            .iter()
            .position(|(value, _, _)| entry.format == *value)
            .unwrap_or_default();
        let position = gpui_kit::base::transition(
            (entry.id.clone(), "format"),
            selected as f32,
            motion::movement(200),
            window,
            cx,
        );
        let colors = cx.theme();
        let mut toolbar = h_flex().w_full().h(px(52.)).px_4().gap_1();
        if entry.trashed {
            toolbar = toolbar
                .child(
                    Button::new("restore")
                        .icon(Glyph::Undo)
                        .label(tr("restore"))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.update_entry(|e| e.trashed = false, window, cx);
                        })),
                )
                .child(
                    self.goto("delete_forever", Glyph::Trash, Page::Purge, cx)
                        .danger(),
                );
        } else {
            let tint = appearance::function_color(&formats[selected].2, cx)
                .map_or(colors.secondary, |color| color.opacity(0.2));
            let step = window.rem_size() * 1.75;
            let mut strip = h_flex().relative().gap_1().child(
                div()
                    .id("format-highlight")
                    .test_support()
                    .absolute()
                    .left(step * position)
                    .size_6()
                    .rounded(colors.radius)
                    .bg(tint),
            );
            for (value, label, icon) in formats {
                let button = tool(label, icon, cx)
                    .disabled(self.busy || entry.read_only)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if this.update_entry(|e| e.format = value.to_owned(), window, cx) {
                            this.task_target = None;
                            this.set_preview(value == "checklist", cx);
                            if this.preview {
                                this.focus.focus(window, cx);
                            }
                        }
                    }));
                strip = strip.child(motion::Tool(label, icon, button));
            }
            toolbar = toolbar.child(strip);
            if matches!(entry.format.as_str(), "markdown" | "checklist") {
                let (key, icon) = if self.preview {
                    ("edit", Glyph::Pencil)
                } else {
                    ("preview", Glyph::Eye)
                };
                toolbar = toolbar.child(motion::Tool(
                    key,
                    icon,
                    tool(key, icon, cx).on_click(cx.listener(|this, _, window, cx| {
                        if this.flush(cx) {
                            this.set_preview(!this.preview, cx);
                            this.task_target = None;
                            if this.preview {
                                this.focus.focus(window, cx);
                            }
                            cx.notify();
                        }
                    })),
                ));
            }
            toolbar = toolbar.child(div().flex_1());
            for (key, icon, page) in [
                ("created", Glyph::Calendar, Page::Created),
                ("attachments", Glyph::Paperclip, Page::Attachments),
                ("tags", Glyph::Tag, Page::Tags),
                (
                    "note_password",
                    if entry.protected {
                        Glyph::Lock
                    } else {
                        Glyph::LockOpen
                    },
                    Page::NotePassword,
                ),
            ] {
                let button = self
                    .goto(key, icon, page, cx)
                    .disabled(self.busy || (key == "created" && entry.read_only));
                toolbar = toolbar.child(motion::Tool(key, icon, button));
            }
            let (pin_key, pin) = if entry.pinned {
                ("unpin", Glyph::PinOff)
            } else {
                ("pin", Glyph::Pin)
            };
            let (archive_key, archive) = if entry.archived {
                ("unarchive", Glyph::ArchiveRestore)
            } else {
                ("archive", Glyph::Archive)
            };
            type Action = (&'static str, Glyph, fn(&mut Entry));
            let actions: [Action; 3] = [
                (pin_key, pin, |e| e.pinned = !e.pinned),
                (archive_key, archive, |e| e.archived = !e.archived),
                ("move_to_trash", Glyph::Trash, |e| e.trashed = true),
            ];
            let (side, list) = self.pane_widths();
            if window.viewport_size().width < px(side + list + 340.) {
                let weak = cx.weak_entity();
                let target = entry.id.clone();
                toolbar = toolbar.child(super::dropdown::dropdown(
                    "editor-more",
                    tool("more", Glyph::Ellipsis, cx).disabled(self.busy),
                    move |mut menu, _, _| {
                        for (key, _, apply) in actions {
                            let weak = weak.clone();
                            let id = target.clone();
                            menu = menu.item(PopupMenuItem::new(tr(key)).on_click(
                                move |_, window, cx| {
                                    let _ = weak.update(cx, |view, cx| {
                                        if view.page == Page::Library
                                            && view.active_id().as_ref() == Some(&id)
                                        {
                                            view.update_entry(apply, window, cx);
                                        }
                                    });
                                },
                            ));
                        }
                        menu
                    },
                ));
            } else {
                for (key, icon, apply) in actions {
                    let button = tool(key, icon, cx)
                        .disabled(self.busy)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.update_entry(apply, window, cx);
                        }));
                    toolbar = toolbar.child(motion::Tool(key, icon, button));
                }
            }
        }

        let a = self.list_options.appearance;
        let column = || match a.width {
            1 => div().w_full().max_w(px(512.)).mx_auto(),
            2 => div().w_full().max_w(px(720.)).mx_auto(),
            3 => div().w(relative(0.8)).mx_auto(),
            _ => div().w_full(),
        };
        let mut pane = v_flex().h_full().min_w_0().flex_1().child(toolbar).child(
            column().px_6().pt_1().child(
                Input::new(&draft.title)
                    .appearance(false)
                    .bordered(false)
                    .focus_bordered(false)
                    .readonly(entry.trashed || entry.read_only)
                    .text_2xl()
                    .line_height(relative(1.25))
                    .font_weight(FontWeight::SEMIBOLD)
                    .aria_label(tr("title")),
            ),
        );
        pane = pane.child(
            column().px_6().pb_2().flex_shrink_0().child(
                Textarea::new(&draft.remarks)
                    .aria_label(tr("remarks"))
                    .appearance(false)
                    .bordered(false)
                    .text_size(px(14.))
                    .text_color(colors.muted_foreground)
                    .readonly(entry.trashed || entry.read_only),
            ),
        );
        if !entry.tags.is_empty() {
            pane = pane.child(
                column()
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
            (true, "markdown") => div()
                .size_full()
                .when_some(appearance::family(a, cx), |body, font| {
                    body.font_family(font)
                })
                .font_weight(appearance::weight(a))
                .text_size(rems(appearance::font_rem(a)))
                .line_height(relative(appearance::leading(a)))
                .child(self.markdown_preview(draft, cx))
                .into_any_element(),
            (true, "checklist") => self.checklist(draft, cx),
            _ => self
                .body_input(draft, cx)
                .aria_label(tr("body"))
                .h(relative(1.))
                .appearance(false)
                .bordered(false)
                .readonly(entry.trashed || entry.read_only)
                .when_some(appearance::family(a, cx), |body, font| {
                    body.font_family(font)
                })
                .font_weight(appearance::weight(a))
                .text_size(rems(appearance::font_rem(a)))
                .line_height(relative(appearance::leading(a)))
                .into_any_element(),
        };
        pane.child(
            column()
                .id("note-content")
                .flex_1()
                .min_h_0()
                .px_6()
                .pb_3()
                .on_drop(cx.listener(|this, item: &inline::Drag, window, cx| {
                    this.drop_inline(item, None, window, cx);
                }))
                .when(self.preview, |view| {
                    view.on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.task_target = None;
                            this.focus.focus(window, cx);
                        }),
                    )
                })
                .opacity(0.65 + 0.35 * Self::progress(self.note_entered, motion::NOTE, cx))
                .child(body),
        )
        .child(
            h_flex()
                .border_t_1()
                .border_color(colors.border)
                .px_4()
                .h(px(42.))
                .gap_3()
                .text_xs()
                .text_color(colors.muted_foreground)
                .child(
                    Button::new("created-footer")
                        .ghost()
                        .small()
                        .label(crate::ui::created_label(entry.created))
                        .disabled(self.busy || entry.trashed || entry.read_only)
                        .on_click(
                            cx.listener(|this, _, window, cx| this.go(Page::Created, window, cx)),
                        ),
                )
                .when(!draft.note.attachments.is_empty(), |row| {
                    row.child(tr_count("attachments_count", draft.note.attachments.len()))
                })
                .child(div().flex_1())
                .when(!entry.trashed, |row| row.child(draft.status.clone())),
        )
        // Batch and paste move focus out of the editor. Block re-entry without
        // toggling GPUI's readonly flag, which discards the entire undo stack.
        .when(self.busy, |pane| {
            pane.relative()
                .child(div().absolute().inset_0().block_mouse_except_scroll())
        })
        .into_any_element()
    }

    fn checklist(&self, draft: &Draft, cx: &Context<Self>) -> AnyElement {
        let mut list = v_flex()
            .id("checklist")
            .size_full()
            .overflow_y_scroll()
            .gap_2();
        let editable = !draft.note.entry.trashed && !draft.note.entry.read_only && !self.busy;
        let mut start = 0;
        for (index, line) in draft.note.body.split('\n').enumerate() {
            let base = start;
            start += line.len() + 1;
            let (checked, text) = task_line(line);
            if text.trim().is_empty() {
                continue;
            }
            let (label, files) = self.inline_row(draft, text, base + line.len() - text.len(), cx);
            let mut row = v_flex()
                .id(("task-row", index))
                .test_support()
                .gap_1()
                .w_full()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        this.task_target = Some(index);
                        this.focus.focus(window, cx);
                        cx.stop_propagation();
                    }),
                );
            if !label.trim().is_empty() {
                let checkbox = Checkbox::new(("task", index))
                    .checked(checked)
                    .when(checked, |item| {
                        item.bg(appearance::function_color(&Glyph::ListChecks, cx)
                            .unwrap_or(cx.theme().foreground)
                            .opacity(0.12))
                    })
                    .label(label.clone())
                    .disabled(!editable)
                    .on_change(cx.listener(move |this, checked, window, cx| {
                        if this.busy {
                            return;
                        }
                        let Some(draft) = &this.draft else {
                            return;
                        };
                        let body = toggle(&draft.note.body, index, *checked);
                        this.change_tasks(body, window, cx);
                    }));
                row = row.child(checkbox);
            }
            if let Some(files) = files {
                row = row.child(files);
            }
            if editable {
                let drag = inline::TaskDrag {
                    note: draft.note.entry.id.clone(),
                    index,
                    label,
                };
                row = row
                    .on_drag(drag, |item, _, _, cx| cx.new(|_| item.clone()))
                    .on_drop(
                        cx.listener(move |this, item: &inline::TaskDrag, window, cx| {
                            this.drop_task(item, index, window, cx);
                        }),
                    )
                    .on_drop(cx.listener(move |this, item: &inline::Drag, window, cx| {
                        this.drop_inline(item, Some(index), window, cx);
                    }));
            }
            list = list.child(row);
        }
        if !draft.note.entry.trashed && !draft.note.entry.read_only {
            // Let the input keep focus instead of bubbling the click to the preview.
            let composer = div().flex_1().on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.task_target = None;
                    cx.stop_propagation();
                }),
            );
            list = list.child(
                h_flex()
                    .gap_2()
                    .child(
                        composer.child(
                            Input::new(&self.fields.name)
                                .aria_label(tr("add_task"))
                                .on_paste({
                                    let weak = cx.weak_entity();
                                    move |item, window, cx| {
                                        let files = inline::files(item);
                                        if files.is_empty() {
                                            return false;
                                        }
                                        let _ = weak.update(cx, |this, cx| {
                                            this.paste_files(files, None, window, cx)
                                        });
                                        true
                                    }
                                }),
                        ),
                    )
                    .child(
                        tool("add_task", Glyph::Plus, cx)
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
        if self.busy
            || !self.preview
            || draft.note.entry.format != "checklist"
            || text.trim().is_empty()
            || draft.note.entry.trashed
            || draft.note.entry.read_only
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

    pub(super) fn change_tasks(
        &mut self,
        body: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(draft) = &mut self.draft {
            draft.note.body.zeroize();
            draft.note.body = body.clone();
            draft.body.update(cx, |state, cx| {
                state.replace_all(body, window, cx);
                let _ = state.set_tokens(
                    inline::content(&draft.note.body, &draft.note.attachments),
                    cx,
                );
            });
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
#[cfg(test)]
mod option_tests {
    use super::{BTreeSet, Entry, Filters, Folder, ListPreferences, NoteOrder, sort_entries};
    #[test]
    fn edited_row_matches_full_sort() {
        for order in [NoteOrder::Title, NoteOrder::Created, NoteOrder::Modified] {
            for reverse in [true, false] {
                let options = ListPreferences {
                    order,
                    reverse,
                    ..Default::default()
                };
                let mut entries = (0..30)
                    .map(|i| Entry {
                        id: i.to_string(),
                        title: format!("A{}", i % 4),
                        pinned: i % 3 == 0,
                        updated: i % 6,
                        created: i % 7,
                        ..Default::default()
                    })
                    .collect::<Vec<_>>();
                sort_entries(&mut entries, options);
                for id in 0..30 {
                    let mut expected = entries.clone();
                    let changed = expected
                        .iter_mut()
                        .find(|e| e.id == id.to_string())
                        .unwrap();
                    changed.title = if id % 2 == 0 {
                        "a2".into()
                    } else {
                        "标题".into()
                    };
                    changed.updated = 42;
                    assert!(super::replace_entry(&mut entries, changed.clone(), options));
                    sort_entries(&mut expected, options);
                    assert!(entries == expected);
                }
            }
        }
    }
    #[test]
    fn order_and_filters_preserve_scopes() {
        let mut entries = [
            Entry {
                id: "1".into(),
                title: "B".into(),
                created: 3,
                updated: 1,
                tags: vec!["one".into()],
                ..Default::default()
            },
            Entry {
                id: "2".into(),
                title: "a".into(),
                created: 2,
                updated: 4,
                ..Default::default()
            },
        ];
        let mut o = ListPreferences::default();
        for (order, first) in [
            (NoteOrder::Title, "2"),
            (NoteOrder::Created, "1"),
            (NoteOrder::Modified, "2"),
        ] {
            o.order = order;
            o.reverse = false;
            sort_entries(&mut entries, o);
            assert_eq!(entries[0].id, first);
            o.reverse = true;
            sort_entries(&mut entries, o);
            assert_ne!(entries[0].id, first);
        }
        let mut f = Filters {
            tags: BTreeSet::from(["one".into(), "two".into()]),
            ..Default::default()
        };
        assert!(f.accepts(&entries[0], &Folder::All, o, false));
        assert!(!f.accepts(&entries[1], &Folder::All, o, false));
        entries[0].archived = true;
        assert!(!f.accepts(&entries[0], &Folder::All, o, false));
        f.archived = true;
        assert!(f.accepts(&entries[0], &Folder::All, o, false));
        entries[0].trashed = true;
        assert!(!f.accepts(&entries[0], &Folder::All, o, true));
    }
}

#[derive(Clone)]
struct NoteDrag(String, String);
impl Render for NoteDrag {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div().bg(cx.theme().background).px_2().child(self.1.clone())
    }
}
#[derive(Clone)]
struct FolderDrag(String, String);
impl Render for FolderDrag {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .rounded_md()
            .bg(cx.theme().sidebar_accent)
            .text_color(cx.theme().sidebar_accent_foreground)
            .text_sm()
            .px_2()
            .child(self.1.clone())
    }
}
impl Desktop {
    fn drop_folder(
        &mut self,
        id: &str,
        parent: Option<String>,
        anchor: Option<(String, bool)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.folder_hover = None;
        if self.busy || !self.flush(cx) {
            return;
        }
        let id = id.to_owned();
        self.work(
            window,
            cx,
            "save_failed",
            move |vault| {
                vault
                    .place_folder(
                        &id,
                        parent,
                        anchor.as_ref().map(|(id, after)| (id.as_str(), *after)),
                    )
                    .map_err(|e| {
                        if e.to_string() == "locked" {
                            anyhow::anyhow!("folder_locked_move")
                        } else {
                            e
                        }
                    })
            },
            |this, (), _, cx| this.refresh(cx),
        );
    }
}
#[derive(Clone)]
struct TagDrag {
    id: String,
    name: String,
}
impl Render for TagDrag {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .bg(cx.theme().background)
            .px_2()
            .child(self.name.clone())
    }
}
impl Desktop {
    pub(super) fn edit_folder(
        &mut self,
        change: shadow_notes::TagChange,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy || !self.flush(cx) {
            return;
        }
        let leaving = matches!((&change,&self.folder),(shadow_notes::TagChange::Delete(id),Folder::Directory(current)) if current==id);
        self.work(
            window,
            cx,
            "save_failed",
            move |vault| {
                vault.change_folder(change)?;
                Ok(leaving && vault.leave_folders(None)?)
            },
            |this, closed, window, cx| {
                if closed {
                    this.reset_folder_scope(window, cx);
                    this.folder = Folder::All;
                }
                this.go(Page::Library, window, cx);
                this.refresh(cx);
                if let Some(draft) = this.draft.as_mut()
                    && let Some(entry) = this.entries.iter().find(|e| e.id == draft.note.entry.id)
                {
                    draft.note.entry.folder_id.clone_from(&entry.folder_id);
                }
            },
        );
    }
    pub(super) fn edit_tag(
        &mut self,
        change: shadow_notes::TagChange,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy || !self.flush(cx) {
            return;
        }
        self.loading = None;
        let selected = self
            .tree
            .iter()
            .find(|t| self.folder == Folder::Tag(t.path.clone()))
            .map(|t| t.id.clone());
        let filters: HashSet<_> = self
            .tree
            .iter()
            .filter(|t| self.filters.tags.contains(&t.path))
            .map(|t| t.id.clone())
            .collect();
        let parent = match &change {
            shadow_notes::TagChange::Create { parent, .. }
            | shadow_notes::TagChange::Move { parent, .. } => parent.clone(),
            _ => None,
        };
        self.work(
            window,
            cx,
            "save_failed",
            move |v| v.change_tag(change),
            move |this, _, window, cx| {
                if let Some(parent) = parent {
                    this.collapsed.remove(&parent);
                }
                this.go(Page::Library, window, cx);
                this.refresh(cx);
                if let Some(id) = selected {
                    this.folder = this
                        .tree
                        .iter()
                        .find(|t| t.id == id)
                        .map(|t| Folder::Tag(t.path.clone()))
                        .unwrap_or_default();
                }
                this.filters.tags = this
                    .tree
                    .iter()
                    .filter(|t| filters.contains(&t.id))
                    .map(|t| t.path.clone())
                    .collect();
                if let Some(d) = this.draft.as_mut()
                    && let Some(entry) = this.entries.iter().find(|e| e.id == d.note.entry.id)
                {
                    d.note.entry.tags.clone_from(&entry.tags);
                }
                this.refresh_filter(cx);
            },
        );
    }
    // One spring per parent. Sum the *visible* heights bottom-up, so a child
    // folding while its parent opens cannot leave a gap. No recursive views.
    fn tag_branches(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> HashMap<&str, (f32, f32)> {
        let mut branches = HashMap::<&str, (f32, f32)>::new();
        for tag in self.tree.iter().rev() {
            let children = if let Some((p, count)) = branches.get_mut(tag.id.as_str()) {
                *p = motion::branch(&tag.id, !self.collapsed.contains(&tag.id), window, cx);
                *count *= *p;
                *count
            } else {
                0.
            };
            if let Some(parent) = tag.parent.as_deref() {
                branches.entry(parent).or_default().1 += 1. + children;
            }
        }
        branches
    }

    fn tag_row(
        &self,
        index: usize,
        tag: &shadow_notes::TagInfo,
        branch: Option<f32>,
        cx: &Context<Self>,
    ) -> AnyElement {
        let weak = cx.weak_entity();
        let id = tag.id.clone();
        let dest = id.clone();
        let toggle = id.clone();
        let folder = Folder::Tag(tag.path.clone());
        let purple = appearance::function_color(&Glyph::Hash, cx).unwrap_or(cx.theme().foreground);
        let depth = tag.path.matches('/').count().min(6);
        let active = self.folder == folder;
        let key = format!("tag:{id}");
        let row = h_flex()
            .id(("tree-tag", index))
            .h(px(34.))
            .pl(px(6. + depth as f32 * 14.))
            .gap_1()
            .rounded_md()
            .cursor_pointer()
            .flex_shrink_0()
            .test_support()
            .when_some(branch, |r, angle| {
                r.child(
                    Button::new(("fold", index))
                        .ghost()
                        .xsmall()
                        .icon(
                            Icon::new(Glyph::ChevronRight)
                                .rotate(radians(angle * std::f32::consts::FRAC_PI_2)),
                        )
                        .accessibility_label(tag.name.clone())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            if !this.collapsed.remove(&toggle) {
                                this.collapsed.insert(toggle.clone());
                            }
                            cx.notify();
                        })),
                )
            })
            .when(branch.is_none(), |r| {
                r.child(Icon::new(Glyph::Hash).small().text_color(purple))
            })
            .child(div().flex_1().truncate().child(tag.name.clone()))
            .on_click(cx.listener(move |this, _, window, cx| {
                this.change_folder(folder.clone(), window, cx)
            }))
            .on_drag(
                TagDrag {
                    id: id.clone(),
                    name: tag.name.clone(),
                },
                |drag, _, _, cx| cx.new(|_| drag.clone()),
            )
            .on_drop(cx.listener(move |this, drag: &TagDrag, window, cx| {
                this.edit_tag(
                    shadow_notes::TagChange::Move {
                        id: drag.id.clone(),
                        parent: Some(dest.clone()),
                    },
                    window,
                    cx,
                )
            }))
            .context_menu(move |mut menu, _, _| {
                for (label, page) in [
                    ("rename_tag", Page::RenameTag(id.clone())),
                    ("subtag", Page::CreateTag(Some(id.clone()))),
                    ("delete_tag", Page::DeleteTag(id.clone())),
                ] {
                    let w = weak.clone();
                    menu = menu.item(PopupMenuItem::new(tr(label)).on_click(
                        move |_, window, cx| {
                            let _ = w.update(cx, |v, cx| v.go(page.clone(), window, cx));
                        },
                    ));
                }
                menu
            });
        motion::Highlight {
            directory: false,
            key,
            active,
            color: purple.opacity(0.12),
            row: row.into_any_element(),
        }
        .into_any_element()
    }
}
