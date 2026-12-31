use super::*;
use gpui_component::WindowExt as _;
use zeroize::Zeroize;

fn created_minute(value: jiff::civil::DateTime, zone: &jiff::tz::TimeZone) -> Option<i64> {
    let local = value.with().second(0).subsec_nanosecond(0).build().ok()?;
    // A skipped or doubled wall-clock minute must remain an input error.
    zone.to_ambiguous_timestamp(local)
        .unambiguous()
        .ok()
        .map(|t| t.as_second())
}

// GPUI can rebuild the dialog multiple times. Only a deliberate OK consumes
// the pending action; Escape, Cancel and dismissal drop it without resuming.
pub(super) fn warn_compatible(
    window: &mut Window,
    cx: &mut App,
    proceed: impl FnOnce(&mut Window, &mut App) + 'static,
) {
    confirm_action(
        window,
        cx,
        tr("security"),
        tr("lower_device_security"),
        proceed,
    )
}

fn confirm_action(
    window: &mut Window,
    cx: &mut App,
    title: String,
    description: String,
    proceed: impl FnOnce(&mut Window, &mut App) + 'static,
) {
    use std::{cell::RefCell, rc::Rc};
    if window.has_active_dialog(cx) {
        return;
    }
    let proceed = Rc::new(RefCell::new(Some(proceed)));
    window.open_alert_dialog(cx, move |alert, _, _| {
        let proceed = proceed.clone();
        alert
            .confirm()
            .title(title.clone())
            .description(description.clone())
            .on_ok(move |_, window, cx| {
                if let Some(job) = proceed.borrow_mut().take() {
                    job(window, cx)
                }
                true
            })
    });
}

#[derive(Default)]
pub(super) struct Transfer {
    pub source: Option<PathBuf>,
    pub candidates: Vec<PathBuf>,
    pub attachments: Option<PathBuf>,
    pub preview: Option<Arc<import::Preview>>,
}

pub(super) struct SystemPrompt {
    pub(super) id: gpui_component::dialog::DialogId,
    enabled: bool,
    pub(super) error: Option<String>,
}

pub(super) struct Fields {
    pub system: Entity<InputState>,
    pub created: Option<Entity<gpui_component::date_picker::DatePickerState>>,
    pub name: Entity<InputState>,
    pub old: Entity<InputState>,
    pub password: Entity<InputState>,
    pub confirm: Entity<InputState>,
    pub url: Entity<InputState>,
    pub username: Entity<InputState>,
    pub credential: Entity<InputState>,
    _events: Vec<Subscription>,
}

impl Fields {
    pub fn new(window: &mut Window, cx: &mut Context<Desktop>) -> Self {
        let mut field = |masked| cx.new(|cx| InputState::new(window, cx).masked(masked));
        let name = field(false);
        let old = field(true);
        let system = field(true);
        let password = field(true);
        let confirm = field(true);
        let url = field(false);
        let username = field(false);
        let credential = field(true);
        let _events: Vec<Subscription> = [&name, &password, &confirm, &credential, &system]
            .into_iter()
            .map(|field| {
                cx.subscribe_in(field, window, |this, field, event, window, cx| {
                    if !matches!(event, InputEvent::PressEnter { .. }) || this.busy {
                        return;
                    }
                    if field == &this.fields.system {
                        this.submit_system_prompt(window, cx);
                    } else if field == &this.fields.name && this.page == Page::Library {
                        this.add_task(window, cx);
                    } else if field == &this.fields.password && this.confirm_required() {
                        this.fields.confirm.update(cx, |f, cx| f.focus(window, cx));
                    } else if field == &this.fields.credential
                        && matches!(this.page, Page::RestoreWebDav | Page::RestoreBoundWebDav)
                    {
                        this.fields.password.update(cx, |f, cx| f.focus(window, cx));
                    } else {
                        this.submit(window, cx);
                    }
                })
            })
            .collect();
        #[cfg(all(target_os = "macos", not(test)))]
        let _events = {
            let mut events = _events;
            privacy::input(false);
            let sync = |this: &mut Desktop, window: &mut Window, cx: &mut Context<Desktop>| {
                let fields = &this.fields;
                privacy::input(
                    [
                        &fields.system,
                        &fields.old,
                        &fields.password,
                        &fields.confirm,
                        &fields.credential,
                    ]
                    .iter()
                    .any(|field| field.read(cx).focus_handle(cx).is_focused(window)),
                );
            };
            for field in [&old, &password, &confirm, &credential, &system] {
                let handle = field.read(cx).focus_handle(cx);
                events.push(cx.on_focus(&handle, window, sync));
                events.push(cx.on_blur(&handle, window, sync));
            }
            events
        };
        Self {
            created: None,
            system,
            name,
            old,
            password,
            confirm,
            url,
            username,
            credential,
            _events,
        }
    }

    pub(super) fn value(&self, cx: &App) -> Zeroizing<String> {
        Zeroizing::new(self.password.read(cx).text().to_string())
    }

    pub(super) fn clear_secrets(&self, window: &mut Window, cx: &mut Context<Desktop>) {
        // set_value also resets the input's undo manager and IME state.
        for field in [
            &self.system,
            &self.old,
            &self.password,
            &self.confirm,
            &self.credential,
        ] {
            field.update(cx, |input, cx| input.set_value("", window, cx));
        }
    }

    fn connection(&self, cx: &App) -> WebDav {
        WebDav {
            url: self.url.read(cx).value().trim().to_owned(),
            username: self.username.read(cx).text().to_string(),
            password: self.credential.read(cx).text().to_string(),
        }
    }
}

pub(super) enum Picker {
    RecoveryKey,
    AddFile,
    BackupFolder,
    ImportFile,
    ImportDirectory,
    Restore,
    Export(AttachmentRef, Option<Box<Media>>),
}

impl Desktop {
    fn confirm_required(&self) -> bool {
        match self.page {
            Page::Auth => !self.exists,
            Page::RestoreBound | Page::RestoreBoundWebDav => true,
            Page::MasterPassword
            | Page::Duplicate(_)
            | Page::NotePassword
            | Page::FolderPassword(_)
            | Page::AttachmentPassword(_)
            | Page::AddAttachment(_) => true,
            Page::Import => self.transfer.preview.is_some(),
            _ => false,
        }
    }

    fn verified_password(
        &mut self,
        allow_empty: bool,
        cx: &mut Context<Self>,
    ) -> Option<Zeroizing<String>> {
        let password = self.fields.value(cx);
        if !allow_empty && password.is_empty() {
            self.problem("password_required", cx);
            return None;
        }
        if !password.is_empty() && !crate::valid_new_password(&password) {
            self.problem("invalid_password", cx);
            return None;
        }
        if self.fields.confirm.read(cx).text() != password.as_str() {
            self.problem("password_mismatch", cx);
            return None;
        }
        Some(password)
    }

    fn after_password(
        &mut self,
        prompt: Option<shadow_notes::MigrationPrompt>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match prompt {
            Some(p) => self.go(Page::Migration(p), window, cx),
            None => self.enter(window, cx),
        }
    }

    pub(super) fn enter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.recovery.bound = matches!(self.vault.is_bound(), Ok(true));
        self.exists = true;
        self.unlocked = true;
        self.quick = false;
        self.folder = Folder::All;
        self.go(Page::Library, window, cx);
        self.refresh(cx);
        self.prepare_system_session(window, cx);
    }

    fn prepare_system_session(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.app_system = self.vault.app_unlock_enabled();
        if !self.cold_pending && !self.app_system && matches!(self.vault.is_bound(), Ok(true)) {
            self.work(
                window,
                cx,
                "unlock_failed",
                |v| {
                    v.prepare_app_unlock()?;
                    Ok(v.app_unlock_enabled())
                },
                |this, enabled, _, _| this.app_system = enabled,
            );
        }
    }

    pub(super) fn prompt_app(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy
            || self.unlocked
            || !self.app_system
            || self.page != Page::Auth
            || self.paused.is_some()
        {
            return;
        }
        self.system_pending = true;
        self.work(
            window,
            cx,
            "unlock_failed",
            |v| v.unlock_app_system(),
            |this, (), window, cx| this.enter(window, cx),
        );
    }

    #[cfg(target_os = "macos")]
    pub(super) fn suspend_session(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // A native picker can wait indefinitely and own decrypted export media.
        if self.picker_task.take().is_some() {
            self.busy = false;
        }
        self.loading = None;
        self.filtering = None;
        if let Some(job) = &self.attachment_job {
            job.cancel();
        }
        self.recovery.clear_clipboard();
        self.media.clear(window);
        self.cold_pending = true;
        self.lock_pending = true;
        if self.system_pending && !self.unlocked {
            // Revoke the ticket now, even if the authentication dialog is still visible.
            if let Err(error) = self.vault.cold_lock() {
                self.fail(error, "lock_failed", cx);
            }
        }
        self.fields.clear_secrets(window, cx);
        self.focus.focus(window, cx);
        #[cfg(all(not(test), unix))]
        if self.attachment_job.is_some()
            || self.system_prompt.is_some()
            || matches!(self.page, Page::Upgrading | Page::UpgradePassword)
        {
            self.lock(window, cx);
            return;
        }
        self.finish_pending_lock(window, cx);
        cx.notify();
    }

    pub(super) fn finish_pending_lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.busy && std::mem::take(&mut self.lock_pending) {
            self.lock(window, cx);
            cx.notify();
        }
    }

    pub(super) fn lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        #[cfg(all(not(test), unix))]
        let enrolling = self.system_prompt.is_some() && self.busy;
        self.close_system_prompt(window, cx);
        #[cfg(target_os = "macos")]
        self.recovery.clear_clipboard();
        if !self.unlocked && !self.cold_pending {
            return;
        }
        #[cfg(all(not(test), unix))]
        if enrolling || matches!(self.page, Page::Upgrading | Page::UpgradePassword) {
            // The control channel revokes the session while the device prompt
            // is pending. A late authentication must not publish an enrollment.
            self.recovery.prompt.take();
            self.busy = false;
            self.lock_pending = false;
            match self.vault.interrupt_transfer(self.cold_pending) {
                Ok((quick, system)) => self.clear_session(quick, system, window, cx),
                Err(err) => self.fail(err, "lock_failed", cx),
            }
            cx.notify();
            return;
        }
        #[cfg(all(not(test), unix))]
        if let Some(job) = self.attachment_job.take() {
            // All transfer entry points flush the editor before taking focus.
            job.cancel();
            self.paste_focus = None;
            self.busy = false;
            self.lock_pending = false;
            match self.vault.interrupt_transfer(self.cold_pending) {
                Ok((quick, system)) => self.clear_session(quick, system, window, cx),
                Err(err) => self.fail(err, "lock_failed", cx),
            }
            cx.notify();
            return;
        }
        if self.busy {
            self.lock_pending = true;
            self.focus.focus(window, cx);
            cx.notify();
            return;
        }
        let saved = self.flush(cx);
        let result = if saved && self.cold_pending {
            self.vault.cold_lock()
        } else if saved {
            self.vault.lock()
        } else {
            let Some(draft) = &self.draft else { return };
            self.vault
                .pause_editor(&draft.live_note(cx), &(&self.folder, self.preview))
        };
        if let Err(error) = result {
            self.fail(error, "lock_failed", cx);
            return;
        }
        if !saved {
            self.paused = Some(());
        }
        if self.cold_pending {
            self.exists = self.vault.exists();
        }
        self.clear_session(
            self.vault.quick_available(),
            saved && self.vault.app_unlock_enabled(),
            window,
            cx,
        );
    }
    pub(super) fn clear_session(
        &mut self,
        quick: bool,
        system: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.close_system_prompt(window, cx);
        self.media.clear(window);
        self.palette = None;
        self.unlocked = false;
        self.filters = Default::default();
        self.selected.clear();
        self.filtering = None;
        self.loading = None;
        self.quick = quick;
        self.entries.zeroize();
        self.folders.zeroize();
        self.tree.zeroize();
        self.collapsed.clear();
        self.visible.clear();
        self.draft = None;
        self.folder = Folder::All;
        self.preview = false;
        // Replace the search editor too: merely setting an empty value can leave undo history.
        (self.tag_query, self._tag_listener) = Self::make_tag_query(window, cx);
        (self.search, self._search_listener) = Self::make_search(window, cx);
        self.app_system = system;
        if self.cold_pending {
            self.cold_pending = false;
            #[cfg(all(target_os = "macos", not(test)))]
            privacy::finish(window);
        }
        self.go(Page::Auth, window, cx);
    }

    pub(super) fn quick_unlock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.page != Page::Auth || !self.quick {
            return;
        }
        self.system_pending = true;
        self.work(
            window,
            cx,
            "unlock_failed",
            |vault| vault.quick_unlock(),
            |this, _, window, cx| this.enter(window, cx),
        );
    }

    pub(super) fn prepare_empty_trash(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.folder != Folder::Trash || !self.flush(cx) {
            return;
        }
        match self.vault.prepare_empty_trash() {
            Ok(plan) if plan.count() > 0 => {
                self.go(Page::EmptyTrash, window, cx);
                self.trash_plan = Some(plan);
            }
            Ok(_) => self.refresh(cx),
            Err(error) => self.fail(error, "error_open", cx),
        }
    }

    fn continue_empty_trash(
        &mut self,
        plan: TrashPlan,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(id) = plan.next_locked() {
            self.go(Page::UnlockTrash(id.to_owned()), window, cx);
            self.trash_plan = Some(plan);
            return;
        }
        self.work(
            window,
            cx,
            "save_failed",
            move |v| v.empty_trash(plan),
            |this, _, window, cx| {
                if this
                    .draft
                    .as_ref()
                    .is_some_and(|draft| draft.note.entry.trashed)
                {
                    this.close_editor(window, cx);
                }
                this.go(Page::Library, window, cx);
                this.refresh(cx);
            },
        );
    }

    fn unlock_after_warning(
        &mut self,
        approval: Option<CompatibilityWarning>,
        password: Zeroizing<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Auth || !self.exists || self.busy {
            return;
        }
        self.work(
            window,
            cx,
            "unlock_failed",
            move |v| {
                let result = v.unlock_desktop(&password)?;
                if let Some(warning) = approval
                    && let Err(err) = warning.acknowledge()
                {
                    v.lock()?;
                    return Err(err);
                }
                Ok(result)
            },
            Self::after_password,
        );
    }

    pub(super) fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        #[cfg(all(not(test), unix))]
        if self.worker_lost {
            let mut open = || -> Result<Arc<Vault>> {
                let vault = Arc::new(Vault::open_active(data_dir()?)?);
                Self::watch_worker(&vault, window, cx)?;
                Ok(vault)
            };
            match open() {
                Ok(vault) => {
                    self.vault = vault;
                    self.worker_lost = false;
                    let exists = self.vault.exists();
                    if self.exists != exists {
                        self.exists = exists;
                        self.go(Page::Auth, window, cx);
                        return;
                    }
                }
                Err(err) => return self.fail(err, "storage_error", cx),
            }
        }
        if self.device_confirmation(window, cx) {
            return;
        }
        self.submit_approved(window, cx);
    }

    pub(super) fn submit_approved(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tier = self.tier;
        match self.page.clone() {
            Page::Upgrade => self.start_recovery(self.fields.value(cx), window, cx),
            Page::SaveRecovery => self.go(Page::ConfirmRecovery, window, cx),
            Page::ConfirmRecovery => self.confirm_recovery(window, cx),
            Page::UpgradePassword => self.answer_upgrade(window, cx),
            Page::Created => {
                let Some(draft) = self.draft.as_ref() else {
                    return;
                };
                let date = self
                    .fields
                    .created
                    .as_ref()
                    .and_then(|p| p.read(cx).date_time().start())
                    .and_then(|v| created_minute(v, &jiff::tz::TimeZone::system()));
                let Some(date) = date else {
                    self.problem("invalid_data", cx);
                    return;
                };
                if draft.note.entry.created.div_euclid(60) == date.div_euclid(60) {
                    self.back(window, cx);
                    return;
                }
                let id = draft.note.entry.id.clone();
                self.work(
                    window,
                    cx,
                    "save_failed",
                    move |vault| vault.set_created(&id, date),
                    |this, note, window, cx| {
                        if let Some(draft) = this.draft.as_mut() {
                            draft.note.zeroize();
                            draft.note = note;
                            draft.minimize(this.preview);
                        }
                        this.refresh(cx);
                        this.back(window, cx);
                    },
                );
            }
            Page::Auth => {
                let create = !self.exists;
                let password = if create {
                    let Some(p) = self.verified_password(false, cx) else {
                        return;
                    };
                    p
                } else {
                    self.fields.value(cx)
                };
                if password.is_empty() {
                    self.problem("password_required", cx);
                    return;
                }
                if self.paused.is_some() {
                    self.work(
                        window,
                        cx,
                        "unlock_failed",
                        move |v| v.resume_editor::<(Folder, bool)>(&password),
                        |this, (note, (folder, preview)), window, cx| {
                            this.paused = None;
                            this.unlocked = true;
                            this.go(Page::Library, window, cx);
                            this.folder = folder;
                            this.focus_note(note, window, cx);
                            if let Some(draft) = &mut this.draft {
                                draft.dirty_since = Some(std::time::Instant::now());
                            }
                            this.set_preview(preview, cx);
                            this.refresh(cx);
                            if this.flush(cx) {
                                this.prepare_system_session(window, cx);
                            }
                        },
                    );
                    return;
                }
                if create {
                    if !self.recovery.device.supports_bound() {
                        self.problem("device_unavailable", cx);
                        return;
                    }
                    self.start_recovery(password, window, cx);
                } else {
                    self.fields.clear_secrets(window, cx);
                    match self.vault.compatibility_warning() {
                        Ok(None) => self.unlock_after_warning(None, password, window, cx),
                        Ok(Some(warning)) => {
                            let weak = cx.weak_entity();
                            warn_compatible(window, cx, move |window, cx| {
                                let _ = weak.update(cx, |this, cx| {
                                    this.unlock_after_warning(Some(warning), password, window, cx)
                                });
                            });
                        }
                        Err(err) => self.fail(err, "unlock_failed", cx),
                    }
                }
            }
            Page::Migration(_) => {
                let password = self.fields.value(cx);
                if password.is_empty() {
                    self.problem("password_required", cx);
                    return;
                }
                self.work(
                    window,
                    cx,
                    "unlock_failed",
                    move |v| v.continue_upgrade(&password),
                    Self::after_password,
                );
            }
            Page::UnlockCopy(id) => {
                let password = self.fields.value(cx);
                let source = id.clone();
                self.work(
                    window,
                    cx,
                    "unlock_failed",
                    move |v| v.prepare_copy(&source, &password),
                    move |this, permit, window, cx| {
                        this.go(Page::Duplicate(id), window, cx);
                        this.copy_permit = Some(permit);
                    },
                );
            }
            Page::UnlockNote(id) => {
                let password = self.fields.value(cx);
                self.work(
                    window,
                    cx,
                    "unlock_failed",
                    move |v| v.read(&id, Some(&password)),
                    |this, note, window, cx| {
                        this.go(Page::Library, window, cx);
                        this.focus_note(note, window, cx);
                        this.refresh(cx);
                    },
                );
            }
            Page::UnlockFolder(id) => self.open_folder(id, false, window, cx),
            Page::FolderPassword(_)
            | Page::MasterPassword
            | Page::AttachmentPassword(_)
            | Page::NotePassword => self.protect(false, window, cx),
            Page::Duplicate(id) => {
                let permit = self.copy_permit.clone();
                let Some(password) = self.verified_password(false, cx) else {
                    return;
                };
                self.work(
                    window,
                    cx,
                    "save_failed",
                    move |v| v.duplicate_with_permit(&id, &password, tier, permit),
                    |this, note, window, cx| {
                        this.go(Page::Library, window, cx);
                        this.focus_note(note, window, cx);
                        this.refresh(cx);
                    },
                );
            }
            Page::CreateFolder(parent) => self.edit_folder(
                shadow_notes::TagChange::Create {
                    parent,
                    name: self.fields.name.read(cx).value().to_string(),
                },
                window,
                cx,
            ),
            Page::RenameFolder(id) => self.edit_folder(
                shadow_notes::TagChange::Rename {
                    id,
                    name: self.fields.name.read(cx).value().to_string(),
                },
                window,
                cx,
            ),
            Page::DeleteFolder(id) => {
                self.edit_folder(shadow_notes::TagChange::Delete(id), window, cx)
            }
            Page::CreateTag(parent) => self.edit_tag(
                shadow_notes::TagChange::Create {
                    parent,
                    name: self.fields.name.read(cx).value().to_string(),
                },
                window,
                cx,
            ),
            Page::RenameTag(id) => self.edit_tag(
                shadow_notes::TagChange::Rename {
                    id,
                    name: self.fields.name.read(cx).value().to_string(),
                },
                window,
                cx,
            ),
            Page::DeleteTag(id) => self.edit_tag(shadow_notes::TagChange::Delete(id), window, cx),
            Page::Tags => {
                let mut tag = self.fields.name.read(cx).value().trim().to_owned();
                if let Some(existing) = self
                    .tree
                    .iter()
                    .find(|t| t.path.to_lowercase() == tag.to_lowercase())
                {
                    tag.clone_from(&existing.path);
                }
                if tag.is_empty() {
                    return;
                }
                if self.update_entry(
                    |entry| {
                        if !entry.tags.contains(&tag) {
                            entry.tags.push(tag);
                        }
                    },
                    window,
                    cx,
                ) {
                    self.fields
                        .name
                        .update(cx, |state, cx| state.set_value("", window, cx));
                }
            }
            Page::AddAttachment(path) => {
                let Some(id) = self.active_id() else {
                    return;
                };
                let Some(password) = self.verified_password(true, cx) else {
                    return;
                };
                self.attachment_work(
                    window,
                    cx,
                    move |v, task| {
                        v.add_attachment_tracked(
                            &id,
                            &path,
                            (!password.is_empty()).then_some(password.as_str()),
                            tier,
                            task,
                        )
                    },
                    |this, _, window, cx| this.reload_note(Page::Attachments, window, cx),
                );
            }
            Page::Media(file) => self.preview_file(file, window, cx),
            Page::Export(file) => self.pick(Picker::Export(file, None), window, cx),
            Page::RemoveAttachment(file) | Page::RemoveInline(file) => {
                let target = if matches!(self.page, Page::RemoveInline(_)) {
                    Page::Library
                } else {
                    Page::Attachments
                };
                let Some(id) = self.active_id() else {
                    return;
                };
                self.work(
                    window,
                    cx,
                    "error_attachment",
                    move |v| v.remove_attachment(&id, &file.id),
                    move |this, _, window, cx| this.reload_note(target, window, cx),
                );
            }
            Page::EmptyTrash => {
                if let Some(plan) = self.trash_plan.clone() {
                    self.continue_empty_trash(plan, window, cx);
                }
            }
            Page::UnlockTrash(_) => {
                let Some(mut plan) = self.trash_plan.clone() else {
                    return;
                };
                let password = self.fields.value(cx);
                if password.is_empty() {
                    self.problem("password_required", cx);
                    return;
                }
                self.work(
                    window,
                    cx,
                    "unlock_failed",
                    move |v| {
                        v.unlock_trash_note(&mut plan, &password)?;
                        Ok(plan)
                    },
                    Self::continue_empty_trash,
                );
            }
            Page::Purge => {
                let Some(id) = self.active_id() else {
                    return;
                };
                match self.vault.purge(&id) {
                    Ok(()) => {
                        self.close_editor(window, cx);
                        self.go(Page::Library, window, cx);
                        self.refresh(cx);
                    }
                    Err(err) => self.fail(err, "save_failed", cx),
                }
            }
            Page::Restore | Page::RestoreWebDav | Page::RestoreBound | Page::RestoreBoundWebDav => {
                let password = self.fields.value(cx);
                if password.is_empty() {
                    self.problem("password_required", cx);
                    return;
                }
                let source = self.transfer.source.clone();
                let webdav = matches!(self.page, Page::RestoreWebDav | Page::RestoreBoundWebDav)
                    .then(|| self.fields.connection(cx));
                if webdav.is_none() && source.is_none() {
                    self.problem("choose_folder", cx);
                    return;
                }
                let key = if self.page.bound_restore() {
                    let Some(key) = recovery::decode(self.fields.confirm.read(cx).value().as_ref())
                    else {
                        self.problem("bound_restore_failed", cx);
                        return;
                    };
                    Some(key)
                } else {
                    None
                };
                self.work(
                    window,
                    cx,
                    if key.is_some() {
                        "bound_restore_failed"
                    } else {
                        "restore_failed"
                    },
                    move |v| {
                        let result = match (source, webdav, key.as_ref()) {
                            (_, Some(dav), Some(key)) => {
                                v.restore_webdav_bound(&dav, &password, key)
                            }
                            (Some(folder), None, Some(key)) => {
                                v.restore_bound(&folder, &password, key)
                            }
                            (_, Some(dav), None) => v.restore_webdav(&dav, &password),
                            (Some(folder), None, None) => v.restore(&folder, &password),
                            _ => anyhow::bail!("invalid_target"),
                        };
                        if key.is_some() {
                            result.map_err(|_| anyhow::anyhow!("bound_restore_failed"))
                        } else {
                            result
                        }
                    },
                    |this, missing, window, cx| {
                        this.enter(window, cx);
                        this.notice = Some(if missing == 0 {
                            tr("restore_success")
                        } else {
                            format!(
                                "{} · {} ({missing})",
                                tr("restore_success"),
                                tr("import_missing_attachment")
                            )
                        });
                    },
                );
            }
            Page::WebDav => {
                let connection = self.fields.connection(cx);
                self.work(
                    window,
                    cx,
                    "error_backup",
                    move |v| {
                        let mut targets = v.targets()?;
                        targets.webdav = Some(connection);
                        v.set_targets(targets)
                    },
                    |this, _, window, cx| this.go(Page::Backups, window, cx),
                );
            }
            Page::Import => self.import(window, cx),
            _ => {}
        }
    }

    pub(super) fn system_item(&self, page: &Page) -> Option<shadow_notes::SystemItem> {
        use shadow_notes::SystemItem;
        Some(match page {
            Page::FolderPassword(id) | Page::UnlockFolder(id) => SystemItem::Folder(id.clone()),
            Page::NotePassword => SystemItem::Note(self.active_id()?),
            Page::UnlockNote(id) => SystemItem::Note(id.clone()),
            Page::Media(f) | Page::Export(f) | Page::AttachmentPassword(f) if f.protected => {
                SystemItem::Attachment(self.active_id()?, f.id.clone())
            }
            _ => return None,
        })
    }

    pub(super) fn toggle_system(
        &mut self,
        enabled: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy
            || !self.unlocked
            || self.system_prompt.is_some()
            || window.has_active_dialog(cx)
            || self.system_item(&self.page).is_none()
            || enabled == self.system_enabled
        {
            return;
        }
        let id = self.system_dialog(enabled, window, cx);
        self.system_prompt = Some(SystemPrompt {
            id,
            enabled,
            error: None,
        });
        self.fields.system.update(cx, |f, cx| f.focus(window, cx));
        cx.notify();
    }

    pub(super) fn close_system_prompt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(prompt) = self.system_prompt.take() {
            self.fields.system.update(cx, |f, cx| {
                f.set_value("", window, cx);
                f.set_masked(true, window, cx);
            });
            window.close_dialog_by_id(prompt.id, cx);
            cx.notify();
        }
    }

    pub(super) fn submit_system_prompt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || !self.unlocked {
            return;
        }
        let Some(item) = self.system_item(&self.page) else {
            return;
        };
        let Some(prompt) = &mut self.system_prompt else {
            return;
        };
        let password = Zeroizing::new(self.fields.system.read(cx).text().to_string());
        if password.is_empty() {
            prompt.error = Some(tr("password_required"));
            self.fields.system.update(cx, |f, cx| f.focus(window, cx));
            window.refresh();
            return;
        }
        let enabled = prompt.enabled;
        prompt.error = None;
        self.fields.system.update(cx, |f, cx| {
            f.set_value("", window, cx);
            f.set_masked(true, window, cx);
        });
        window.refresh();
        self.run_job(
            window,
            cx,
            "system_failed",
            move |v| Ok(v.set_system_unlock(&item, &password, enabled)),
            move |this, result, window, cx| {
                let Some(prompt) = this.system_prompt.as_mut() else {
                    return;
                };
                match result {
                    Ok(()) => {
                        this.system_enabled = enabled;
                        this.close_system_prompt(window, cx);
                    }
                    Err(e) if e.to_string() == "system_cancelled" => {
                        this.close_system_prompt(window, cx)
                    }
                    Err(e) => {
                        prompt.error = Some(tr(match e.to_string().as_str() {
                            "invalid_password" => "invalid_password",
                            "password_required" => "password_required",
                            _ => "system_failed",
                        }));
                        window.refresh();
                        this.fields.system.update(cx, |f, cx| f.focus(window, cx));
                    }
                }
            },
        );
    }

    pub(super) fn unlock_system(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.system_enabled || !self.unlocked || self.busy {
            return;
        }
        self.system_pending = true;
        match self.page.clone() {
            Page::UnlockFolder(id) => self.work(
                window,
                cx,
                "system_failed",
                {
                    let source = id.clone();
                    move |v| v.unlock_folder_system(&source)
                },
                move |this, (), window, cx| {
                    this.folder_opened(id, window, cx);
                },
            ),
            Page::UnlockNote(id) => self.work(
                window,
                cx,
                "system_failed",
                move |v| v.read_system(&id),
                |this, note, window, cx| {
                    this.go(Page::Library, window, cx);
                    this.focus_note(note, window, cx);
                    this.refresh(cx);
                },
            ),
            Page::Media(file) => self.preview_file_with(file, true, window, cx),
            Page::Export(file) => {
                if let Some(id) = self.active_id() {
                    let part = file.id.clone();
                    self.work(
                        window,
                        cx,
                        "system_failed",
                        move |v| v.open_media_system(&id, &part),
                        move |this, media, window, cx| {
                            this.pick(Picker::Export(file, Some(Box::new(media))), window, cx)
                        },
                    );
                }
            }
            _ => (),
        }
        if !self.busy {
            self.system_pending = false;
        }
    }

    pub(super) fn open_folder(
        &mut self,
        id: String,
        touch: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let password = (!touch).then(|| self.fields.value(cx));
        let target = id.clone();
        self.work(
            window,
            cx,
            if touch {
                "touch_failed"
            } else {
                "unlock_failed"
            },
            move |v| {
                #[cfg(target_os = "macos")]
                if touch {
                    return v.unlock_folder_touch(&id);
                }
                v.unlock_folder(&id, password.as_deref().map_or("", String::as_str))
            },
            move |this, _, window, cx| {
                this.folder_opened(target, window, cx);
            },
        );
    }

    #[cfg(target_os = "macos")]
    pub(super) fn toggle_folder_touch(
        &mut self,
        enabled: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Page::FolderPassword(id) = self.page.clone() else {
            return;
        };
        let password = Zeroizing::new(self.fields.old.read(cx).text().to_string());
        if password.is_empty() {
            self.problem("password_required", cx);
            return;
        }
        self.work(
            window,
            cx,
            "touch_failed",
            move |v| v.set_folder_touch(&id, &password, enabled),
            move |this, _, window, cx| {
                this.folder_touch = enabled;
                this.fields
                    .old
                    .update(cx, |field, cx| field.set_value("", window, cx));
            },
        );
    }

    pub(super) fn protect(&mut self, remove: bool, window: &mut Window, cx: &mut Context<Self>) {
        let tier = self.tier;
        let old = Zeroizing::new(self.fields.old.read(cx).text().to_string());
        let new = if remove {
            Zeroizing::new(String::new())
        } else {
            let Some(password) = self.verified_password(false, cx) else {
                return;
            };
            password
        };
        if matches!(self.vault.is_bound(), Ok(true)) {
            use shadow_notes::{Rotation, SystemItem};
            let (item, protected) = match &self.page {
                Page::FolderPassword(id) => (
                    Some(SystemItem::Folder(id.clone())),
                    self.folders.iter().any(|f| f.id == *id && f.protected),
                ),
                Page::MasterPassword if !remove => (None, true),
                Page::AttachmentPassword(a) => {
                    let Some(id) = self.active_id() else {
                        return;
                    };
                    (Some(SystemItem::Attachment(id, a.id.clone())), a.protected)
                }
                Page::NotePassword => {
                    let Some(draft) = &self.draft else {
                        return;
                    };
                    (
                        Some(SystemItem::Note(draft.note.entry.id.clone())),
                        draft.note.entry.protected,
                    )
                }
                _ => return,
            };
            if protected && old.is_empty() {
                self.problem("password_required", cx);
                return;
            }
            let edit = Rotation::new(
                item,
                protected.then_some(old.as_str()),
                (!remove).then_some(new.as_str()),
                tier,
            );
            self.rotate_keys(edit, None, window, cx);
            return;
        }
        if let Page::FolderPassword(id) = self.page.clone() {
            let protected = self.folders.iter().any(|f| f.id == id && f.protected);
            if protected && old.is_empty() {
                self.problem("password_required", cx);
                return;
            }
            let parent = self
                .folders
                .iter()
                .find(|f| f.id == id)
                .and_then(|f| f.parent.clone());
            self.work(
                window,
                cx,
                "password_error",
                move |v| {
                    v.protect_folder(
                        &id,
                        protected.then_some(old.as_str()),
                        (!remove).then_some(new.as_str()),
                        tier,
                    )
                },
                move |this, _, window, cx| {
                    this.reset_folder_scope(window, cx);
                    this.folder = parent.map_or(Folder::All, Folder::Directory);
                    this.go(Page::Library, window, cx);
                    this.refresh(cx);
                    this.app_system = this.vault.app_unlock_enabled();
                    this.notice = Some(tr("password_saved"));
                },
            );
            return;
        }
        if self.page == Page::MasterPassword {
            if remove || old.is_empty() {
                self.problem("password_required", cx);
                return;
            }
            self.work(
                window,
                cx,
                "password_error",
                move |v| v.change_password(&old, &new, tier),
                |this, _, window, cx| {
                    this.go(Page::Settings, window, cx);
                    this.app_system = this.vault.app_unlock_enabled();
                    this.notice = Some(tr("password_saved"));
                },
            );
            return;
        }
        let Some(draft) = &self.draft else {
            return;
        };
        let id = draft.note.entry.id.clone();
        let (file, protected) = match &self.page {
            Page::AttachmentPassword(a) => (Some(a.id.clone()), a.protected),
            Page::NotePassword => (None, draft.note.entry.protected),
            _ => return,
        };
        if protected && old.is_empty() {
            self.problem("password_required", cx);
            return;
        }
        let return_page = if file.is_some() {
            Page::Attachments
        } else {
            Page::Library
        };
        self.work(
            window,
            cx,
            "password_error",
            move |v| {
                v.protect(
                    &id,
                    file.as_deref(),
                    protected.then_some(old.as_str()),
                    (!remove).then_some(new.as_str()),
                    tier,
                )
            },
            move |this, _, window, cx| {
                this.reload_note(return_page, window, cx);
                this.notice = Some(tr("password_saved"));
            },
        );
    }

    pub(super) fn reload_note(&mut self, page: Page, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.active_id() else {
            return;
        };
        match self.vault.read(&id, None) {
            Ok(note) => {
                if let Some(draft) = &mut self.draft {
                    if draft.body.read(cx).text() != note.body.as_str() {
                        // An explicit deletion must also invalidate stale undo entries.
                        draft.body.update(cx, |body, cx| {
                            body.set_value(
                                inline::content(&note.body, &note.attachments),
                                window,
                                cx,
                            );
                        });
                        draft.mark_body_reloaded(cx);
                    }
                    draft.note.zeroize();
                    draft.note = note;
                    draft.minimize(self.preview);
                }
                self.go(page, window, cx);
                self.refresh(cx);
            }
            Err(err) => self.fail(err, "error_open", cx),
        }
    }

    fn import(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(preview) = self.transfer.preview.clone() {
            let protected = preview.notes.iter().any(|note| note.protected);
            let Some(pass) = self.verified_password(!protected, cx) else {
                return;
            };
            let tier = self.tier;
            self.work(
                window,
                cx,
                "import_failed",
                move |v| v.import_notes(&preview, protected.then_some(pass.as_str()), tier),
                |this, n, window, cx| {
                    this.close_editor(window, cx);
                    this.folder = Folder::All;
                    this.search
                        .update(cx, |field, cx| field.set_value("", window, cx));
                    this.go(Page::Library, window, cx);
                    this.refresh(cx);
                    this.notice = Some(format!(
                        "{} · {}",
                        tr("import_success"),
                        tr_count("notes_count", n)
                    ));
                },
            );
        } else {
            let Some(path) = self.transfer.source.clone() else {
                self.problem("choose_file", cx);
                return;
            };
            let dir = self.transfer.attachments.clone();
            let password = self.fields.value(cx);
            self.work(
                window,
                cx,
                "import_failed",
                move |v| v.preview_import(&path, &password, dir.as_deref()),
                |this, preview, window, cx| {
                    // The source credential is not the new note credential.
                    this.fields = Fields::new(window, cx);
                    this.transfer.preview = Some(Arc::new(preview));
                    this.focus.focus(window, cx);
                },
            );
        }
    }

    pub(super) fn confirm_storage(
        &mut self,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Backups {
            return;
        }
        let desktop = cx.weak_entity();
        confirm_action(
            window,
            cx,
            tr("storage_location"),
            format!("{}\n{}", tr("move_confirm"), path.display()),
            move |window, cx| {
                let _ = desktop.update(cx, |this, cx| {
                    if this.busy || this.page != Page::Backups || !this.flush(cx) {
                        return;
                    }
                    this.moving_storage = true;
                    this.work(
                        window,
                        cx,
                        "move_failed",
                        move |v| {
                            v.relocate(&path)
                                .map_err(|err| match err.to_string().as_str() {
                                    "storage_error" | "storage_offline" => err,
                                    _ => err.context("move_failed"),
                                })
                        },
                        |this, _, _, cx| this.watch_backups(cx),
                    );
                });
            },
        );
    }

    pub(super) fn request_key_export(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let weak = cx.weak_entity();
        confirm_action(
            window,
            cx,
            tr("export_file"),
            tr("export_warning"),
            move |window, cx| {
                let _ = weak.update(cx, |this, cx| {
                    if this.page == Page::SaveRecovery && this.recovery.display.is_some() {
                        this.pick(Picker::RecoveryKey, window, cx);
                    }
                });
            },
        );
    }

    pub(super) fn pick(&mut self, task: Picker, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        cx.notify();
        let picker_task = cx.spawn_in(window, async move |weak, cx| {
            let picker = rfd::AsyncFileDialog::new();
            let file = match &task {
                Picker::RecoveryKey => {
                    picker
                        .add_filter("TXT", &["txt"])
                        .set_file_name(format!("{}.txt", tr("recovery_key")))
                        .save_file()
                        .await
                }
                Picker::ImportDirectory | Picker::BackupFolder | Picker::Restore => {
                    picker.pick_folder().await
                }
                Picker::Export(file, _) => {
                    let name = std::path::Path::new(&file.name)
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or("");
                    picker.set_file_name(name).save_file().await
                }
                Picker::AddFile | Picker::ImportFile => picker.pick_file().await,
            };
            let _ = weak.update_in(cx, |this, window, cx| {
                this.picker_task = None;
                this.busy = false;
                cx.notify();
                if this.lock_pending {
                    this.finish_pending_lock(window, cx);
                    return;
                }
                let Some(file) = file else {
                    return;
                };
                let path = file.path().to_owned();
                match task {
                    Picker::RecoveryKey => {
                        let Some(key) = this.recovery.display.clone() else {
                            return;
                        };
                        this.work(
                            window,
                            cx,
                            "storage_error",
                            move |_| recovery::export_key(&path, &key),
                            |this, (), _, _| this.notice = Some(tr("export_success")),
                        );
                    }
                    Picker::AddFile => this.go(Page::AddAttachment(path), window, cx),
                    Picker::ImportFile => this.transfer.source = Some(path),
                    Picker::Restore if this.page.bound_restore() => {
                        this.transfer.source = Some(path)
                    }
                    Picker::Restore => {
                        this.transfer.source = None;
                        this.transfer.candidates.clear();
                        this.work(
                            window,
                            cx,
                            "restore_failed",
                            move |_| {
                                let choices = shadow_notes::local_candidates(&path)?;
                                Ok((path, choices))
                            },
                            |this, (path, choices), _, _| {
                                if choices.len() > 1 {
                                    this.transfer.candidates = choices;
                                } else {
                                    this.transfer.source =
                                        Some(choices.into_iter().next().unwrap_or(path));
                                }
                            },
                        );
                    }
                    Picker::ImportDirectory => this.transfer.attachments = Some(path),
                    Picker::BackupFolder => this.confirm_storage(path, window, cx),
                    Picker::Export(file, system) => {
                        let Some(id) = this.active_id() else {
                            return;
                        };
                        let password = this.fields.value(cx);
                        this.attachment_work(
                            window,
                            cx,
                            move |v, task| {
                                if let Some(media) = system {
                                    return v.export_open_media(*media, &path, task);
                                }
                                v.export_attachment_tracked(
                                    &id,
                                    &file.id,
                                    file.protected.then_some(password.as_str()),
                                    &path,
                                    task,
                                )
                            },
                            |this, _, window, cx| {
                                this.go(Page::Attachments, window, cx);
                                this.notice = Some(tr("export_success"));
                            },
                        );
                    }
                }
            });
        });
        self.picker_task = Some(picker_task);
    }

    pub(super) fn fill_webdav(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Ok(targets) = self.vault.targets()
            && let Some(dav) = targets.webdav.as_ref()
        {
            self.fields
                .url
                .update(cx, |f, cx| f.set_value(dav.url.clone(), window, cx));
            self.fields
                .username
                .update(cx, |f, cx| f.set_value(dav.username.clone(), window, cx));
        }
    }

    pub(super) fn remove_target(
        &mut self,
        path: Option<PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.work(
            window,
            cx,
            "error_backup",
            move |v| {
                let mut targets = v.targets()?;
                if let Some(folder) = path {
                    targets.folders.retain(|p| p != &folder);
                } else {
                    targets.webdav = None;
                }
                v.set_targets(targets)
            },
            |this, _, _, cx| this.watch_backups(cx),
        );
    }

    pub(super) fn watch_backups(&mut self, cx: &mut Context<Self>) {
        self.timer = Some(cx.spawn(async move |weak, cx| {
            let mut delay = Duration::from_millis(650);
            loop {
                cx.background_executor().timer(delay).await;
                let next = weak.update(cx, |this, cx| {
                    cx.notify();
                    let states = this.vault.backup_status();
                    if states
                        .iter()
                        .any(|s| matches!(s.state, BackupState::Pending | BackupState::Writing))
                    {
                        Some(Duration::from_millis(650))
                    } else if states
                        .iter()
                        .any(|s| matches!(s.state, BackupState::Failed))
                    {
                        // A failed replica may recover on the background retry.
                        Some(Duration::from_secs(5))
                    } else {
                        None
                    }
                });
                let Ok(Some(next)) = next else {
                    break;
                };
                delay = next;
            }
        }));
        cx.notify();
    }
}

#[cfg(all(test, feature = "desktop-tests"))]
mod tests {
    use super::created_minute;
    #[test]
    fn created_minute_rejects_dst_gaps_and_folds() {
        let ny = jiff::tz::TimeZone::get("America/New_York").unwrap();
        for value in ["2024-03-10T02:30", "2024-11-03T01:30"] {
            assert_eq!(created_minute(value.parse().unwrap(), &ny), None);
        }
        let shanghai = jiff::tz::TimeZone::get("Asia/Shanghai").unwrap();
        let minute = created_minute("2024-02-29T13:42:59.99".parse().unwrap(), &shanghai);
        assert_eq!(
            minute,
            Some(
                "2024-02-29T05:42:00Z"
                    .parse::<jiff::Timestamp>()
                    .unwrap()
                    .as_second()
            )
        );
    }
}
