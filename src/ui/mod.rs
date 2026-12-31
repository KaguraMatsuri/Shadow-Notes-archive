//! Native GPUI window. Sensitive input models live only for the active page.
mod appearance;
mod dropdown;
mod format;
mod inline;
mod library;
mod media;
mod motion;
mod panels;
#[cfg(all(target_os = "macos", not(test)))]
mod privacy;
mod recovery;
#[cfg(all(test, feature = "desktop-tests"))]
mod tests;
#[cfg(target_os = "macos")]
mod titlebar;
#[cfg(target_os = "macos")]
mod video;
mod workflows;

use anyhow::Result;
use gpui_kit::{
    assets::IconName as Glyph,
    component::{
        self as gpui_component, ActiveTheme, Disableable, Icon, Sizable,
        button::{Button, ButtonVariants},
        checkbox::Checkbox,
        h_flex,
        input::{self, Input, InputEvent, InputState, Textarea, TextareaState},
        menu::AppMenuBar,
        text::TextView,
        v_flex,
    },
    prelude::FluentBuilder as _,
    *,
};
use library::{Draft, Folder};
use panels::tool;
#[cfg(all(not(test), unix))]
use shadow_notes::ipc::{
    CompatibilityWarning, CopyPermit, Media, RecoverySetup, TrashPlan, Vault, import,
};
use shadow_notes::{
    Attachment, BackupState, Entry, Note, Tier, WebDav, data_dir,
    i18n::{self, format_date, tr, tr_count},
};
#[cfg(any(test, not(unix)))]
use shadow_notes::{
    CompatibilityWarning, CopyPermit, Media, RecoverySetup, TrashPlan, Vault, import,
};
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use workflows::{Fields, Transfer};
use zeroize::Zeroizing;

const NAME: &str = "Shadow Notes";
gpui_kit::actions!(
    shadow,
    [
        NewNote,
        Save,
        SearchNotes,
        Settings,
        Lock,
        Quit,
        Palette,
        Shortcuts,
        ToggleFolders,
        AppearanceSettings,
        NoteDate,
        NoteTags,
        NoteFiles,
        NotePassword
    ]
);

fn created_label(timestamp: i64) -> String {
    jiff::Timestamp::from_second(timestamp)
        .map(|t| {
            format!(
                "{} {}",
                format_date(timestamp),
                jiff::tz::TimeZone::system()
                    .to_datetime(t)
                    .strftime("%H:%M")
            )
        })
        .unwrap_or_default()
}

fn init_ui(cx: &mut App) {
    // GPUI tests may start multiple applications in the same process.
    static I18N: std::sync::Once = std::sync::Once::new();
    I18N.call_once(|| {
        rust_i18n::extend!(gpui_component);
    });
    gpui_kit::init(cx);
    let [new, save, search, settings, lock, quit] = if cfg!(target_os = "macos") {
        ["cmd-n", "cmd-s", "cmd-f", "cmd-,", "cmd-shift-l", "cmd-q"]
    } else {
        [
            "ctrl-n",
            "ctrl-s",
            "ctrl-f",
            "ctrl-,",
            "ctrl-shift-l",
            "ctrl-q",
        ]
    };
    cx.bind_keys(
        format::KEYS
            .iter()
            .map(|(op, key, _)| KeyBinding::new(key, *op, None)),
    );
    cx.bind_keys([
        KeyBinding::new("cmd-/", Shortcuts, None),
        KeyBinding::new("cmd-v", input::Paste, None),
        KeyBinding::new("cmd-shift-;", Palette, None),
        KeyBinding::new(new, NewNote, None),
        KeyBinding::new(save, Save, None),
        KeyBinding::new(search, SearchNotes, None),
        KeyBinding::new(settings, Settings, None),
        KeyBinding::new(lock, Lock, None),
        KeyBinding::new(quit, Quit, None),
    ]);
}

pub fn run() -> Result<()> {
    let vault = Arc::new(Vault::open_active(data_dir()?)?);
    let preference = i18n::load_preference();
    i18n::set_language(&preference);
    gpui_kit::application()
        .with_assets(assets::AllAssets)
        .run(move |cx| {
            init_ui(cx);
            let bounds = Bounds::centered(None, size(px(1180.), px(780.)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(900.), px(580.))),
                titlebar: Some(TitlebarOptions {
                    title: Some(NAME.into()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let open = gpui_kit::open_window(options, cx, move |window, cx| {
                cx.new(|cx| Desktop::new(vault, preference, window, cx))
            });
            cx.spawn(async move |cx| {
                if open.await.is_err() {
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();
        });
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
enum Page {
    Auth,
    SaveRecovery,
    ConfirmRecovery,
    Upgrade,
    UpgradePassword,
    Upgrading,
    Verifying,
    Migration(shadow_notes::MigrationPrompt),
    Library,
    Settings,
    Language,
    Appearance,
    Shortcuts,
    MasterPassword,
    Created,
    NotePassword,
    Duplicate(String),
    UnlockCopy(String),
    UnlockFolder(String),
    FolderPassword(String),
    CreateFolder(Option<String>),
    RenameFolder(String),
    DeleteFolder(String),
    CreateTag(Option<String>),
    RenameTag(String),
    DeleteTag(String),
    UnlockNote(String),
    Tags,
    Attachments,
    AddAttachment(PathBuf),
    Export(AttachmentRef),
    Media(AttachmentRef),
    AttachmentPassword(AttachmentRef),
    RemoveAttachment(AttachmentRef),
    RemoveInline(AttachmentRef),
    AttachmentProperties(AttachmentRef, Option<(u32, u32)>),
    Purge,
    EmptyTrash,
    UnlockTrash(String),
    Backups,
    WebDav,
    Import,
    Restore,
    RestoreWebDav,
    RestoreBound,
    RestoreBoundWebDav,
}

#[derive(Clone, PartialEq, Eq)]
struct AttachmentRef {
    id: String,
    name: String,
    protected: bool,
}

impl From<&Attachment> for AttachmentRef {
    fn from(a: &Attachment) -> Self {
        Self {
            id: a.id.clone(),
            name: a.name.clone(),
            protected: a.protected,
        }
    }
}

struct Desktop {
    #[cfg(all(not(test), unix))]
    worker_lost: bool,
    vault: Arc<Vault>,
    #[cfg(target_os = "macos")]
    _titlebar: Option<titlebar::Monitor>,
    unlocked: bool,
    exists: bool,
    quick: bool,
    app_system: bool,
    page: Page,
    trash_plan: Option<TrashPlan>,
    copy_permit: Option<CopyPermit>,
    lock_pending: bool,
    cold_pending: bool,
    picker_task: Option<Task<()>>,
    busy: bool,
    attachment_job: Option<Arc<shadow_notes::AttachmentTransfer>>,
    moving_storage: bool,
    sidebar_collapsed: bool,
    format_enabled: bool,
    folder_hover: Option<(String, i8)>,
    system_prompt: Option<workflows::SystemPrompt>,
    system_enabled: bool,
    system_pending: bool,
    folder_touch: bool,
    #[cfg(target_os = "macos")]
    touch_available: bool,
    failure: Option<String>,
    history_pending: bool,
    notice: Option<String>,
    preference: String,
    palette: Option<Entity<gpui_component::command::CommandState>>,
    paste_focus: Option<FocusHandle>,
    task_target: Option<usize>,
    media: media::Previews,
    menu: Entity<AppMenuBar>,
    focus: FocusHandle,
    fields: Fields,
    recovery: recovery::Recovery,
    tier: Tier,
    transfer: Transfer,
    timer: Option<Task<()>>,
    loading: Option<library::Pending>,
    filtering: Option<library::Pending>,
    search: Entity<InputState>,
    folder: Folder,
    list_options: shadow_notes::ListPreferences,
    filters: library::Filters,
    selected: std::collections::BTreeSet<String>,
    entries: Vec<Entry>,
    visible: Vec<usize>,
    draft: Option<Draft>,
    paused: Option<()>,
    route: Option<library::FolderRoute>,
    retry: library::Retry,
    preview: bool,
    folders: Vec<shadow_notes::TagInfo>,
    tree: Vec<shadow_notes::TagInfo>,
    leaving_settings: bool,
    note_entered: Option<Instant>,
    list_motion: Option<motion::ListMotion>,
    palette_closing: bool,
    collapsed: std::collections::BTreeSet<String>,
    tag_query: Entity<InputState>,
    _tag_listener: Subscription,
    _search_listener: Subscription,
}

impl Desktop {
    #[cfg(all(not(test), unix))]
    fn watch_worker(vault: &Arc<Vault>, window: &mut Window, cx: &mut Context<Self>) -> Result<()> {
        let (tx, rx) = gpui_kit::base::async_util::unbounded();
        let watched = Arc::downgrade(vault);
        vault.watch(move || {
            let _ = tx.try_send(());
        })?;
        cx.spawn_in(window, async move |weak, cx| {
            if rx.recv().await.is_err() {
                return;
            }
            let _ = weak.update_in(cx, |this, window, cx| {
                if !watched
                    .upgrade()
                    .is_some_and(|v| v.same_worker(&this.vault))
                {
                    return;
                }
                this.busy = false;
                this.picker_task = None;
                this.attachment_job = None;
                this.paste_focus = None;
                this.system_pending = false;
                this.moving_storage = false;
                this.paused = None;
                this.lock_pending = false;
                this.worker_lost = true;
                #[cfg(target_os = "macos")]
                this.recovery.clear_clipboard();
                this.clear_session(false, false, window, cx);
                this.problem("storage_error", cx);
                cx.notify();
            });
        })
        .detach();
        Ok(())
    }
    fn new(
        vault: Arc<Vault>,
        preference: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let (tag_query, tag_listener) = Self::make_tag_query(window, cx);
        let (search, search_listener) = Self::make_search(window, cx);
        #[cfg(all(target_os = "macos", not(test)))]
        privacy::install(window, cx);
        let fields = Fields::new(window, cx);
        let menu = AppMenuBar::new(cx);
        let list_options = vault.list_preferences();
        appearance::set_theme(list_options.appearance.theme, window, cx);
        cx.observe_window_appearance(window, |this, window, cx| {
            appearance::set_theme(this.list_options.appearance.theme, window, cx)
        })
        .detach();
        cx.observe_window_activation(window, |_, window, cx| {
            if window.is_window_active() {
                gpui_kit::base::apply_system_reduce_motion(cx);
                cx.notify();
            }
        })
        .detach();
        #[cfg(all(not(test), unix))]
        if Self::watch_worker(&vault, window, cx).is_err() {
            cx.quit();
        }
        let this = Self {
            #[cfg(all(not(test), unix))]
            worker_lost: false,
            palette: None,
            paste_focus: None,
            task_target: None,
            media: Default::default(),
            list_options,
            filters: Default::default(),
            selected: Default::default(),
            exists: vault.exists(),
            quick: false,
            app_system: false,
            vault,
            #[cfg(target_os = "macos")]
            _titlebar: titlebar::Monitor::install(),
            unlocked: false,
            page: Page::Auth,
            trash_plan: None,
            copy_permit: None,
            lock_pending: false,
            cold_pending: false,
            picker_task: None,
            busy: false,
            attachment_job: None,
            moving_storage: false,
            sidebar_collapsed: false,
            format_enabled: false,
            folder_hover: None,
            system_prompt: None,
            system_enabled: false,
            system_pending: false,
            folder_touch: false,
            #[cfg(target_os = "macos")]
            touch_available: false,
            failure: None,
            history_pending: false,
            notice: None,
            preference,
            menu,
            focus: cx.focus_handle(),
            fields,
            recovery: recovery::Recovery::new(),
            tier: Tier::Medium,
            transfer: Transfer::default(),
            timer: None,
            loading: None,
            filtering: None,
            search,
            folder: Folder::All,
            entries: vec![],
            visible: vec![],
            draft: None,
            paused: None,
            route: None,
            retry: Default::default(),
            preview: false,
            folders: vec![],
            tree: vec![],
            leaving_settings: false,
            note_entered: None,
            list_motion: None,
            palette_closing: false,
            collapsed: Default::default(),
            tag_query,
            _tag_listener: tag_listener,
            _search_listener: search_listener,
        };
        this.refresh_menu(cx);
        this.fields
            .password
            .update(cx, |field, cx| field.focus(window, cx));
        let weak = cx.weak_entity();
        window.on_window_should_close(cx, move |_, cx| {
            weak.update(cx, |this, cx| this.prepare_exit(cx))
                .unwrap_or(true)
        });
        cx.on_app_quit(|this, cx| {
            // An OS session shutdown can skip the normal window-close path.
            if this.unlocked && !this.busy {
                this.flush(cx);
                let _ = this.vault.lock();
            }
            async {}
        })
        .detach();
        this
    }

    fn make_tag_query(
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> (Entity<InputState>, Subscription) {
        let input = cx.new(|cx| InputState::new(window, cx).placeholder(tr("search_tags")));
        let listener = cx.subscribe_in(&input, window, |_, _, event, _, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        });
        (input, listener)
    }
    fn make_search(
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> (Entity<InputState>, Subscription) {
        let search = cx.new(|cx| InputState::new(window, cx).placeholder(tr("search")));
        let search_listener = cx.subscribe_in(&search, window, |this, _, event, _, cx| {
            if matches!(event, InputEvent::Change) && this.unlocked {
                this.refresh_filter(cx);
                cx.notify();
            }
        });
        (search, search_listener)
    }

    fn refresh_menu(&self, cx: &mut App) {
        let enabled = self.unlocked && self.page == Page::Library;
        let menus = || {
            vec![
                Menu {
                    name: NAME.into(),
                    disabled: false,
                    items: vec![
                        MenuItem::action(tr("palette"), Palette).disabled(!enabled),
                        MenuItem::action(tr("shortcuts"), Shortcuts).disabled(!enabled),
                        MenuItem::action(tr("settings"), Settings).disabled(!enabled),
                        MenuItem::action(tr("lock"), Lock).disabled(!self.unlocked),
                        MenuItem::separator(),
                        MenuItem::action(tr("quit"), Quit),
                    ],
                },
                Menu {
                    name: tr("file").into(),
                    disabled: false,
                    items: vec![
                        MenuItem::action(tr("new_note"), NewNote).disabled(!enabled),
                        MenuItem::action(tr("save"), Save).disabled(!enabled),
                        MenuItem::action(tr("search"), SearchNotes).disabled(!enabled),
                    ],
                },
                Menu {
                    name: tr("view").into(),
                    disabled: !enabled,
                    items: vec![
                        MenuItem::action(tr("folders"), ToggleFolders),
                        MenuItem::action(tr("appearance"), AppearanceSettings),
                    ],
                },
                Menu {
                    name: tr("format").into(),
                    disabled: !self.can_format(),
                    items: format::FORMATS
                        .iter()
                        .map(|op| MenuItem::action(op.label(), *op))
                        .collect(),
                },
                Menu {
                    name: tr("edit").into(),
                    disabled: false,
                    items: vec![
                        MenuItem::action(tr("undo"), input::Undo),
                        MenuItem::action(tr("redo"), input::Redo),
                        MenuItem::separator(),
                        MenuItem::action(tr("cut"), input::Cut),
                        MenuItem::action(tr("copy"), input::Copy),
                        MenuItem::action(tr("paste"), input::Paste),
                        MenuItem::action(tr("select_all"), input::SelectAll),
                    ],
                },
            ]
        };
        cx.set_menus(menus());
        gpui_component::GlobalState::global_mut(cx)
            .set_app_menus(menus().into_iter().map(|m| m.owned()).collect());
        self.menu.update(cx, |menu, cx| menu.reload(cx));
    }

    fn prepare_exit(&mut self, cx: &mut Context<Self>) -> bool {
        if self.busy || self.paused.is_some() {
            return false;
        }
        if self.unlocked {
            if !self.flush(cx) {
                return false;
            }
            if let Err(error) = self.vault.lock() {
                self.fail(error, "lock_failed", cx);
                return false;
            }
            self.unlocked = false;
        }
        true
    }

    fn progress(start: Option<Instant>, duration: Duration, cx: &Context<Self>) -> f32 {
        motion::ENTER.sample(Self::elapsed_fraction(start, duration, cx))
    }

    fn elapsed_fraction(start: Option<Instant>, duration: Duration, cx: &Context<Self>) -> f32 {
        let Some(start) = start.filter(|_| !cx.reduce_motion() && !duration.is_zero()) else {
            return 1.;
        };
        let elapsed = cx
            .background_executor()
            .now()
            .saturating_duration_since(start);
        (elapsed.as_secs_f32() / duration.as_secs_f32()).min(1.)
    }

    fn go(&mut self, page: Page, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || !self.flush(cx) {
            return;
        }
        if !matches!(page, Page::UnlockFolder(_)) && self.route.is_some() {
            // Keep the interrupted route until all open ancestors are sealed.
            if self.unlocked {
                if let Err(error) = self.vault.leave_folders(None) {
                    self.fail(error, "lock_failed", cx);
                    return;
                }
                self.reset_folder_scope(window, cx);
                self.folder = Folder::All;
                self.refresh(cx);
            }
            self.route = None;
        }
        if self.page == Page::UpgradePassword && page != Page::Upgrading {
            self.recovery.prompt.take();
        }
        if self.unlocked && matches!(page, Page::Settings | Page::Shortcuts | Page::Appearance) {
            if self.draft.as_ref().is_some_and(|d| d.note.entry.protected)
                && !self.close_editor(window, cx)
            {
                return;
            }
            match self.vault.leave_folders(None) {
                Ok(true) => {
                    self.reset_folder_scope(window, cx);
                    self.folder = Folder::All;
                    self.refresh(cx);
                }
                Ok(false) => {}
                Err(error) => {
                    self.fail(error, "lock_failed", cx);
                    return;
                }
            }
        }
        self.media.clear(window);
        self.timer = None;
        self.loading = None;
        self.failure = None;
        self.notice = None;
        self.close_system_prompt(window, cx);
        self.fields = Fields::new(window, cx);
        self.history_pending = false;
        self.recovery.transition(&page);
        self.transfer = Transfer::default();
        // A factor prompt owns the worker request stream until answered.
        self.tier = if matches!(
            page,
            Page::Upgrading | Page::UpgradePassword | Page::Verifying
        ) {
            self.tier
        } else if self.unlocked {
            self.vault.tier().unwrap_or_default()
        } else {
            Tier::Medium
        };
        self.palette = None;
        self.task_target = None;
        self.leaving_settings =
            self.unlocked && self.page == Page::Settings && page != Page::Library;
        self.palette_closing = false;
        self.note_entered = None;
        self.list_motion = None;
        self.trash_plan = None;
        self.retry = Default::default();
        self.copy_permit = None;
        #[cfg(target_os = "macos")]
        if matches!(page, Page::FolderPassword(_) | Page::UnlockFolder(_)) {
            self.touch_available = shadow_notes::folder_available();
        }
        self.folder_touch = match &page {
            Page::FolderPassword(id) | Page::UnlockFolder(id) => {
                self.vault.folder_touch_enabled(id)
            }
            _ => false,
        };
        self.system_enabled = self
            .system_item(&page)
            .is_some_and(|item| self.vault.system_enabled(&item));
        self.page = page;
        self.enter_page(window, cx);
    }

    fn enter_page(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.focus.focus(window, cx);
        match &self.page {
            Page::UnlockNote(_) | Page::UnlockFolder(_) | Page::Media(_) | Page::Export(_)
                if self.system_enabled && self.unlocked =>
            {
                self.unlock_system(window, cx)
            }
            Page::Media(file) if file.protected => {
                self.fields
                    .password
                    .update(cx, |input, cx| input.focus(window, cx));
            }
            Page::Auth
            | Page::Upgrade
            | Page::UpgradePassword
            | Page::ConfirmRecovery
            | Page::Migration(_)
            | Page::Duplicate(_)
            | Page::UnlockCopy(_)
            | Page::UnlockFolder(_)
            | Page::UnlockNote(_)
            | Page::UnlockTrash(_)
            | Page::Export(_) => {
                self.fields
                    .password
                    .update(cx, |input, cx| input.focus(window, cx));
            }
            Page::FolderPassword(id) => {
                let field = if self.folders.iter().any(|f| &f.id == id && f.protected) {
                    &self.fields.old
                } else {
                    &self.fields.password
                };
                field.update(cx, |input, cx| input.focus(window, cx));
            }
            Page::Created => {
                if let Some(draft) = self.draft.as_ref() {
                    let picker = cx.new(|cx| {
                        gpui_component::date_picker::DatePickerState::new(window, cx)
                            .time_precision(gpui_component::time_field::TimePrecision::Minute)
                    });
                    let value = jiff::Timestamp::from_second(draft.note.entry.created)
                        .ok()
                        .and_then(|t| {
                            jiff::tz::TimeZone::system()
                                .to_datetime(t)
                                .with()
                                .second(0)
                                .build()
                                .ok()
                        });
                    picker.update(cx, |p, cx| {
                        p.set_date_time(
                            gpui_component::date_picker::DateTime::Single(value),
                            window,
                            cx,
                        )
                    });
                    self.fields.created = Some(picker);
                }
            }
            Page::RenameTag(id) | Page::RenameFolder(id) => {
                let nodes = if matches!(self.page, Page::RenameFolder(_)) {
                    &self.folders
                } else {
                    &self.tree
                };
                let name = nodes
                    .iter()
                    .find(|t| &t.id == id)
                    .map(|t| t.name.clone())
                    .unwrap_or_default();
                self.fields.name.update(cx, |input, cx| {
                    input.set_value(name, window, cx);
                    input.focus(window, cx);
                });
            }
            Page::CreateFolder(_) | Page::CreateTag(_) | Page::Tags => self
                .fields
                .name
                .update(cx, |input, cx| input.focus(window, cx)),
            Page::Backups => self.watch_backups(cx),
            Page::WebDav => self.fill_webdav(window, cx),
            _ => {}
        }
        self.refresh_menu(cx);
        cx.notify();
    }

    fn back(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let page = match self.page {
            Page::SaveRecovery | Page::ConfirmRecovery if !self.unlocked => Page::Auth,
            Page::SaveRecovery | Page::ConfirmRecovery => Page::Upgrade,
            Page::Upgrade | Page::UpgradePassword => Page::Settings,
            Page::Media(_) => Page::Library,
            Page::Migration(_) => {
                if self.busy {
                    return;
                }
                self.vault.cancel_upgrade();
                Page::Auth
            }
            Page::Language if !self.unlocked => Page::Auth,
            Page::Appearance
            | Page::Language
            | Page::MasterPassword
            | Page::Backups
            | Page::Import => Page::Settings,
            Page::Restore => Page::Auth,
            Page::RestoreWebDav => Page::Restore,
            Page::RestoreBound => Page::Auth,
            Page::RestoreBoundWebDav => Page::RestoreBound,
            Page::WebDav => Page::Backups,
            Page::RemoveAttachment(_)
            | Page::AttachmentPassword(_)
            | Page::Export(_)
            | Page::AddAttachment(_) => Page::Attachments,
            _ => Page::Library,
        };
        self.go(page, window, cx);
    }

    fn attachment_work<T: Send + 'static>(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        job: impl FnOnce(Arc<Vault>, &shadow_notes::AttachmentTransfer) -> Result<T> + Send + 'static,
        done: impl FnOnce(&mut Self, T, &mut Window, &mut Context<Self>) + 'static,
    ) {
        if self.busy {
            return;
        }
        let progress = Arc::new(shadow_notes::AttachmentTransfer::default());
        self.attachment_job = Some(progress.clone());
        let weak_task = Arc::downgrade(&progress);
        cx.spawn(async move |weak, cx| {
            let mut previous = None;
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(100))
                    .await;
                let Some(task) = weak_task.upgrade() else {
                    break;
                };
                let (done, total) = task.progress();
                let state = (done, total, task.cancellable());
                if total >= 1024 * 1024 && previous != Some(state) {
                    previous = Some(state);
                    if weak.update(cx, |_, cx| cx.notify()).is_err() {
                        break;
                    }
                }
            }
        })
        .detach();
        self.work(
            window,
            cx,
            "error_attachment",
            move |vault| job(vault, &progress),
            done,
        );
    }

    /// Expensive operations own their inputs and run outside the GPUI event loop.
    /// Busy state serializes credential changes, import and file operations.
    fn work<T: Send + 'static>(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        failure: &'static str,
        job: impl FnOnce(Arc<Vault>) -> Result<T> + Send + 'static,
        done: impl FnOnce(&mut Self, T, &mut Window, &mut Context<Self>) + 'static,
    ) {
        if self.busy {
            return;
        }
        if self.page != Page::Library {
            self.fields.clear_secrets(window, cx);
        }
        self.run_job(window, cx, failure, job, done);
    }

    // Callers clear the input fields owned by their operation before dispatch.
    fn run_job<T: Send + 'static>(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        failure: &'static str,
        job: impl FnOnce(Arc<Vault>) -> Result<T> + Send + 'static,
        done: impl FnOnce(&mut Self, T, &mut Window, &mut Context<Self>) + 'static,
    ) {
        self.busy = true;
        self.failure = None;
        self.notice = None;
        cx.notify();
        let vault = self.vault.clone();
        #[cfg(all(not(test), unix))]
        let origin = vault.clone();
        let transfer = self.attachment_job.clone();
        let prompt = self.system_prompt.as_ref().map(|p| p.id);
        let task = cx.background_executor().spawn(async move { job(vault) });
        cx.spawn_in(window, async move |weak, cx| {
            let outcome = task.await;
            let _ = weak.update_in(cx, |this, window, cx| {
                #[cfg(all(not(test), unix))]
                if this.worker_lost || !origin.same_worker(&this.vault) {
                    return;
                }
                if prompt.is_some() && prompt != this.system_prompt.as_ref().map(|p| p.id) {
                    return;
                }
                if let Some(job) = transfer
                    && !this
                        .attachment_job
                        .as_ref()
                        .is_some_and(|active| Arc::ptr_eq(active, &job))
                {
                    return;
                }
                this.busy = false;
                this.moving_storage = false;
                let system = std::mem::take(&mut this.system_pending);
                if this.cold_pending && system {
                    // A late system authorization must not reopen any page.
                    this.finish_pending_lock(window, cx);
                    return;
                }
                if system && outcome.is_err() && (this.unlocked || this.page == Page::Auth) {
                    this.fields
                        .password
                        .update(cx, |input, cx| input.focus(window, cx));
                }
                let cancelled = this
                    .attachment_job
                    .take()
                    .is_some_and(|job| job.cancelled());
                if let Some(focus) = this.paste_focus.take() {
                    focus.focus(window, cx);
                }
                match outcome {
                    Ok(value) => done(this, value, window, cx),
                    Err(_) if cancelled => (),
                    Err(error) if system && error.to_string() == "system_cancelled" => (),
                    Err(error) => {
                        if this.page == Page::ConfirmRecovery {
                            this.exists = this.vault.exists();
                            this.go(Page::Auth, window, cx);
                        }
                        if matches!(this.page, Page::Migration(_))
                            && !matches!(
                                error.to_string().as_str(),
                                "invalid_password" | "password_required"
                            )
                        {
                            this.go(Page::Auth, window, cx);
                        }
                        this.fail(error, failure, cx);
                    }
                }
                this.finish_pending_lock(window, cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn fail(&mut self, err: anyhow::Error, fallback: &str, cx: &mut Context<Self>) {
        self.retry = Default::default();
        let code = err.to_string();
        self.history_pending |= code == "rollback_detected";
        let message = match code.as_str() {
            "locked"
            | "invalid_password"
            | "password_required"
            | "legacy_vault"
            | "rollback_detected"
            | "storage_offline"
            | "system_failed"
            | "folder_locked_move"
            | "touch_failed"
            | "authentication_failed"
            | "invalid_data"
            | "already_exists"
            | "not_found"
            | "invalid_target"
            | "save_failed"
            | "storage_error"
            | "conflict"
            | "busy"
            | "unsupported"
            | "too_large"
            | "import_invalid"
            | "import_password_required"
            | "import_authentication_failed"
            | "import_unsupported_version"
            | "import_limit"
            | "import_attachment_invalid" => tr(&code),
            _ => tr(fallback),
        };
        self.failure = Some(message);
        cx.notify();
    }

    fn problem(&mut self, key: &str, cx: &mut Context<Self>) {
        self.failure = Some(tr(key));
        cx.notify();
    }
}

impl Render for Desktop {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.lock_pending || self.cold_pending {
            return v_flex().size_full().bg(cx.theme().background);
        }
        if self.format_enabled != self.can_format() {
            self.format_enabled = self.can_format();
            self.refresh_menu(cx);
        }
        let page = if self.unlocked {
            motion::PageMotion::sample(&self.page, window, cx)
        } else {
            motion::PageMotion {
                opacity: 1.,
                ..Default::default()
            }
        };
        if page.opacity == 1. {
            self.leaving_settings = false;
        }
        let show_palette = self.palette.is_some() && !self.palette_closing;
        // Seed the closed value before first use and discard it immediately on lock.
        let palette_progress = gpui_kit::base::transition(
            "command-palette",
            f32::from(show_palette),
            motion::fade(
                show_palette,
                220,
                if self.palette.is_some() { 140 } else { 0 },
            ),
            window,
            cx,
        );
        if self.palette_closing && palette_progress == 0. {
            self.palette = None;
            self.palette_closing = false;
        }
        if let Some(list) = &self.list_motion {
            if list.progress(cx) < 1. {
                window.request_animation_frame();
            } else {
                self.list_motion = None;
            }
        }
        if Self::progress(self.note_entered, motion::NOTE, cx) < 1. {
            window.request_animation_frame();
        } else {
            self.note_entered = None;
        }
        let colors = cx.theme();
        let mut frame = v_flex()
            .size_full()
            .bg(colors.background)
            .text_color(colors.foreground)
            .text_sm()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                use gpui_component::WindowExt as _;
                if event.keystroke.key == "escape"
                    && event.keystroke.modifiers == Modifiers::default()
                    && !matches!(this.page, Page::Auth | Page::Library)
                    && !this.busy
                    && !window.has_active_dialog(cx)
                {
                    this.back(window, cx);
                    cx.stop_propagation();
                }
            }))
            .on_action(cx.listener(|this, _: &input::Paste, window, cx| {
                if this.page != Page::Library
                    || !this.preview
                    || !this.focus.is_focused(window)
                    || !this.paste_preview(window, cx)
                {
                    cx.propagate();
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleFolders, _, cx| {
                if this.unlocked && this.page == Page::Library {
                    this.sidebar_collapsed = !this.sidebar_collapsed;
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &AppearanceSettings, window, cx| {
                if this.unlocked && this.page == Page::Library {
                    this.go(Page::Appearance, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &NoteDate, window, cx| {
                this.note_tool(Page::Created, window, cx)
            }))
            .on_action(
                cx.listener(|this, _: &NoteTags, window, cx| {
                    this.note_tool(Page::Tags, window, cx)
                }),
            )
            .on_action(cx.listener(|this, _: &NoteFiles, window, cx| {
                this.note_tool(Page::Attachments, window, cx)
            }))
            .on_action(cx.listener(|this, _: &NotePassword, window, cx| {
                this.note_tool(Page::NotePassword, window, cx)
            }))
            .on_action(cx.listener(|this, op: &format::Format, window, cx| {
                if this.palette.is_some()
                    || this
                        .draft
                        .as_ref()
                        .is_some_and(|d| d.body.read(cx).has_selection_focus(window, cx))
                {
                    this.format_body(*op, window, cx);
                } else {
                    cx.propagate();
                }
            }))
            .on_action(cx.listener(|this, _: &Palette, window, cx| this.toggle_palette(window, cx)))
            .on_action(
                cx.listener(|this, _: &Shortcuts, window, cx| match this.page {
                    Page::Library => this.go(Page::Shortcuts, window, cx),
                    Page::Shortcuts => this.back(window, cx),
                    _ => (),
                }),
            )
            .on_action(cx.listener(|this, _: &Quit, _, cx| {
                if this.prepare_exit(cx) {
                    cx.quit();
                }
            }))
            .on_action(cx.listener(|this, _: &NewNote, window, cx| {
                if this.page == Page::Library {
                    this.new_note(window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &Lock, window, cx| this.lock(window, cx)))
            .on_action(cx.listener(|this, _: &Save, _, cx| {
                this.flush(cx);
            }))
            .on_action(cx.listener(|this, _: &SearchNotes, window, cx| {
                if this.page == Page::Library {
                    this.search.update(cx, |field, cx| field.focus(window, cx));
                }
            }))
            .on_action(cx.listener(|this, _: &Settings, window, cx| {
                if this.page == Page::Library {
                    this.go(Page::Settings, window, cx);
                }
            }));
        #[cfg(target_os = "macos")]
        if self.unlocked {
            frame = frame
                .capture_action(
                    cx.listener(|this, _: &input::Copy, window, cx| this.watch_copy(window, cx)),
                )
                .capture_action(
                    cx.listener(|this, _: &input::Cut, window, cx| this.watch_copy(window, cx)),
                );
        }
        if !cfg!(target_os = "macos") {
            frame = frame.child(
                div()
                    .w_full()
                    .flex_shrink_0()
                    .h(px(32.))
                    .child(self.menu.clone()),
            );
        }
        if let Some(job) = &self.attachment_job {
            let (done, total) = job.progress();
            if total >= 1024 * 1024 {
                frame = frame.child(
                    h_flex()
                        .w_full()
                        .flex_shrink_0()
                        .px_3()
                        .gap_2()
                        .child(
                            div().flex_1().child(
                                gpui_component::progress::Progress::new("attachment-progress")
                                    .accessibility_label(tr("attachments"))
                                    .value(100. * done as f32 / total as f32),
                            ),
                        )
                        .child(
                            Button::new("cancel-attachment")
                                .small()
                                .ghost()
                                .label(tr("cancel"))
                                .disabled(!job.cancellable())
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if let Some(job) = &this.attachment_job {
                                        job.cancel();
                                        cx.notify();
                                    }
                                })),
                        ),
                );
            }
        }
        if matches!(
            self.page,
            Page::Library | Page::Attachments | Page::AttachmentProperties(_, None)
        ) {
            self.load_thumbnails(window, cx);
        }
        if self.page == Page::Library {
            let library = self.library(window, cx);
            frame
                .overflow_hidden()
                .child(
                    v_flex()
                        .flex_1()
                        .min_h_0()
                        .relative()
                        .left(px(page.x))
                        .opacity(page.opacity)
                        .child(library),
                )
                .when(page.dim > 0., |frame| {
                    frame.child(
                        div()
                            .absolute()
                            .inset_0()
                            .bg(black().opacity(page.dim * 0.12)),
                    )
                })
                .when_some(self.format_bar(window, cx), |frame, bar| frame.child(bar))
                .when_some(self.palette.as_ref(), |frame, state| {
                    frame.child(self.command_palette(state, palette_progress, cx))
                })
        } else {
            frame.child(self.panel(page, cx))
        }
    }
}
