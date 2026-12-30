//! Device enrollment and independent upgrades. Only the current step owns
//! the display key or a reply channel for a protected item.
use super::*;
use gpui_kit::base::async_util::{Sender, unbounded};
use shadow_notes::{DeviceSecurity, UpgradePassword};

type Key = Zeroizing<[u8; 32]>;

struct Pending {
    setup: RecoverySetup,
    password: Zeroizing<String>,
    tier: Tier,
}

pub(super) struct Prompt {
    pub label: &'static str,
    pub name: Zeroizing<String>,
    reply: Sender<Zeroizing<String>>,
}

fn ask_factor(events: &Sender<Event>, request: UpgradePassword<'_>) -> Result<Zeroizing<String>> {
    let (label, name) = match request {
        UpgradePassword::Folder(name) => ("password", name.to_owned()),
        UpgradePassword::Note(name) => ("note_password", name.to_owned()),
        UpgradePassword::Attachment { note, name } => {
            ("attachment_password", format!("{note} · {name}"))
        }
    };
    let (reply, answer) = unbounded();
    events
        .try_send(Event::Prompt(Prompt {
            label,
            name: Zeroizing::new(name),
            reply,
        }))
        .map_err(|_| anyhow::anyhow!("locked"))?;
    answer
        .recv_blocking()
        .map_err(|_| anyhow::anyhow!("locked"))
}
enum Event {
    Prompt(Prompt),
    Verifying,
    Finished(Result<Arc<Vault>>),
    Rotated(Page, Result<()>),
}

pub(super) struct Recovery {
    #[cfg(target_os = "macos")]
    pub copied: bool,
    #[cfg(target_os = "macos")]
    clip: Option<isize>,
    pub device: DeviceSecurity,
    pub bound: bool,
    pub display: Option<Key>,
    pending: Option<Pending>,
    pub prompt: Option<Prompt>,
    task: Option<Task<()>>,
}

impl Recovery {
    pub fn new() -> Self {
        let device = DeviceSecurity::current();
        Self {
            #[cfg(target_os = "macos")]
            copied: false,
            #[cfg(target_os = "macos")]
            clip: None,
            device,
            bound: true,
            display: None,
            pending: None,
            prompt: None,
            task: None,
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn clear_clipboard(&mut self) {
        if let Some(change) = self.clip.take() {
            clipboard::clear(change);
        }
        self.copied = false;
    }

    pub fn transition(&mut self, page: &Page) {
        if *page != Page::SaveRecovery {
            self.display = None;
            #[cfg(target_os = "macos")]
            {
                self.copied = false;
            }
        }
        if !matches!(page, Page::SaveRecovery | Page::ConfirmRecovery) {
            self.pending = None;
        }
        if *page != Page::UpgradePassword {
            // Leaving without an answer closes the worker's receive channel.
            self.prompt = None;
        }
        if !matches!(
            page,
            Page::Upgrading | Page::Verifying | Page::UpgradePassword
        ) {
            self.task = None;
        }
    }
}

impl Page {
    pub(super) fn bound_restore(&self) -> bool {
        matches!(self, Page::RestoreBound | Page::RestoreBoundWebDav)
    }
}

pub(super) fn decode(text: &str) -> Option<Key> {
    let mut digits = Zeroizing::new([0u8; 64]);
    let mut count = 0;
    for byte in text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'-')
    {
        *digits.get_mut(count)? = byte;
        count += 1;
    }
    let mut key = Key::default();
    hex::decode_to_slice(&digits[..count], key.as_mut_slice()).ok()?;
    Some(key)
}

impl Desktop {
    pub(super) fn device_confirmation(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if !(self.page == Page::Auth && !self.exists
            || self.page == Page::Upgrade
            || self.page.bound_restore())
        {
            return false;
        }
        match self.recovery.device {
            DeviceSecurity::Native => return false,
            DeviceSecurity::Unavailable => self.problem("device_unavailable", cx),
            DeviceSecurity::Compatible => {
                let page = self.page.clone();
                let weak = cx.weak_entity();
                workflows::warn_compatible(window, cx, move |window, cx| {
                    let _ = weak.update(cx, |this, cx| {
                        if this.page == page && !this.busy {
                            this.submit_approved(window, cx);
                        }
                    });
                });
            }
        }
        true
    }

    pub(super) fn start_recovery(
        &mut self,
        password: Zeroizing<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if password.is_empty() {
            self.problem("password_required", cx);
            return;
        }
        let (setup, key) = match self.vault.generate_setup() {
            Ok(result) => result,
            Err(err) => return self.fail(err, "error_open", cx),
        };
        let tier = self.tier;
        self.go(Page::SaveRecovery, window, cx);
        if self.page == Page::SaveRecovery {
            self.recovery.pending = Some(Pending {
                setup,
                password,
                tier,
            });
            self.recovery.display = Some(key);
        }
    }

    pub(super) fn confirm_recovery(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let key = decode(self.fields.password.read(cx).value().as_ref());
        let Some(key) = key.filter(|key| {
            self.recovery
                .pending
                .as_ref()
                .is_some_and(|p| p.setup.verify(key).is_ok())
        }) else {
            self.problem("recovery_mismatch", cx);
            return;
        };
        let Some(mut pending) = self.recovery.pending.take() else {
            return;
        };
        if self.unlocked {
            if matches!(self.vault.is_bound(), Ok(true)) {
                let edit =
                    shadow_notes::Rotation::new(None, Some(&pending.password), None, pending.tier);
                self.rotate_keys(edit, Some((pending.setup, key)), window, cx);
            } else {
                self.upgrade(pending, key, window, cx);
            }
        } else {
            self.fields = Fields::new(window, cx);
            self.work(
                window,
                cx,
                "unlock_failed",
                move |vault| {
                    pending
                        .setup
                        .create(&vault, &pending.password, pending.tier, &key)
                },
                |this, (), window, cx| this.enter(window, cx),
            );
        }
    }

    pub(super) fn rotate_keys(
        &mut self,
        edit: shadow_notes::Rotation,
        mut recovery: Option<(RecoverySetup, Key)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let origin = self.page.clone();
        self.go(Page::Upgrading, window, cx);
        if self.page != Page::Upgrading {
            return;
        }
        let source = self.vault.clone();
        let (events, receiver) = unbounded();
        let job = std::thread::Builder::new().spawn(move || {
            let result = source.rotate(
                &edit,
                recovery.as_mut().map(|(s, k)| (s, &**k)),
                |request| ask_factor(&events, request),
            );
            let _ = events.try_send(Event::Rotated(origin, result));
        });
        if job.is_err() {
            self.go(Page::Settings, window, cx);
            self.problem("save_failed", cx);
            return;
        }
        self.observe_rotation(receiver, window, cx);
    }
    fn upgrade(
        &mut self,
        mut pending: Pending,
        key: Key,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.go(Page::Upgrading, window, cx);
        if self.page != Page::Upgrading {
            return;
        }
        let source = self.vault.clone();
        let (events, receiver) = unbounded();
        // A prompt can wait indefinitely for a human. Keep it off GPUI's
        // executor and never hold a vault session lock while waiting.
        let job = std::thread::Builder::new().spawn(move || {
            let result = pending.setup.upgrade_active(
                &source,
                &pending.password,
                &key,
                |request| ask_factor(&events, request),
                || {
                    let _ = events.try_send(Event::Verifying);
                },
            );
            let _ = events.try_send(Event::Finished(result.map(Arc::new)));
        });
        if job.is_err() {
            self.go(Page::Upgrade, window, cx);
            self.problem("upgrade_failed", cx);
            return;
        }
        self.observe_rotation(receiver, window, cx);
    }
    fn observe_rotation(
        &mut self,
        receiver: gpui_kit::base::async_util::Receiver<Event>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.busy = true;
        self.recovery.task = Some(cx.spawn_in(window, async move |weak, cx| {
            loop {
                let event = receiver
                    .recv()
                    .await
                    .unwrap_or_else(|_| Event::Finished(Err(anyhow::anyhow!("upgrade_failed"))));
                let last = matches!(event, Event::Finished(_) | Event::Rotated(..));
                if weak
                    .update_in(cx, |this, window, cx| this.upgrade_event(event, window, cx))
                    .is_err()
                    || last
                {
                    break;
                }
            }
        }));
    }

    pub(super) fn answer_upgrade(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let password = self.fields.value(cx);
        if password.is_empty() {
            self.problem("password_required", cx);
            return;
        }
        let Some(prompt) = self.recovery.prompt.take() else {
            return;
        };
        self.go(Page::Upgrading, window, cx);
        self.busy = true;
        let _ = prompt.reply.try_send(password);
    }

    fn upgrade_event(&mut self, event: Event, window: &mut Window, cx: &mut Context<Self>) {
        self.busy = false;
        match event {
            Event::Prompt(prompt) => {
                self.go(Page::UpgradePassword, window, cx);
                self.recovery.prompt = Some(prompt);
            }
            Event::Verifying => {
                self.page = Page::Verifying;
                self.busy = true;
            }
            Event::Rotated(page, outcome) => {
                let recovery = page == Page::ConfirmRecovery;
                match outcome {
                    Err(e) => {
                        self.go(if recovery { Page::Upgrade } else { page }, window, cx);
                        self.fail(e, "save_failed", cx);
                    }
                    Ok(()) => {
                        match page {
                            Page::NotePassword => self.reload_note(Page::Library, window, cx),
                            Page::AttachmentPassword(_) => {
                                self.reload_note(Page::Attachments, window, cx)
                            }
                            Page::FolderPassword(id) => {
                                let parent = self
                                    .folders
                                    .iter()
                                    .find(|f| f.id == id)
                                    .and_then(|f| f.parent.clone());
                                self.reset_folder_scope(window, cx);
                                self.folder = parent.map_or(Folder::All, Folder::Directory);
                                self.go(Page::Library, window, cx);
                                self.refresh(cx);
                            }
                            _ => {
                                self.clear_session(false, false, window, cx);
                                self.enter(window, cx);
                            }
                        }
                        self.notice = Some(tr(if recovery {
                            "recovery_rotated"
                        } else {
                            "password_saved"
                        }));
                    }
                }
            }
            Event::Finished(Ok(target)) => {
                #[cfg(any(test, not(unix)))]
                self.lock(window, cx);
                #[cfg(all(not(test), unix))]
                self.clear_session(false, false, window, cx);
                #[cfg(any(test, not(unix)))]
                {
                    self.vault = target;
                }
                #[cfg(all(not(test), unix))]
                debug_assert!(target.same_worker(&self.vault));
                self.enter(window, cx);
                self.notice = Some(tr("upgrade_success"));
            }
            Event::Finished(Err(_)) => {
                self.go(Page::Upgrade, window, cx);
                self.problem("upgrade_failed", cx);
            }
        }
        self.finish_pending_lock(window, cx);
        cx.notify();
    }
}

fn grouped(key: &[u8; 32]) -> Zeroizing<String> {
    use std::fmt::Write;
    let mut text = Zeroizing::new(String::with_capacity(71));
    for (i, byte) in key.iter().enumerate() {
        if i != 0 && i % 4 == 0 {
            text.push(' ');
        }
        write!(text, "{byte:02x}").expect("string write");
    }
    text
}

pub(super) fn export_key(path: &std::path::Path, key: &[u8; 32]) -> Result<()> {
    use anyhow::{Context as _, ensure};
    use std::io::Write;
    ensure!(
        path.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("txt")),
        "invalid_target"
    );
    let parent = path.parent().context("invalid_target")?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(grouped(key).as_bytes())?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path).map_err(|e| {
        if e.error.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow::anyhow!("already_exists")
        } else {
            anyhow::anyhow!("storage_error")
        }
    })?;
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) mod clipboard {
    use objc2::{
        class, msg_send,
        rc::Retained,
        runtime::{AnyObject, Bool},
    };
    use objc2_foundation::NSString;

    // All calls originate on the AppKit thread. Tests never use the general board.
    fn board() -> Retained<AnyObject> {
        #[cfg(test)]
        unsafe {
            let name = NSString::from_str(&format!("shadow-test-{}", std::process::id()));
            msg_send![class!(NSPasteboard), pasteboardWithName: &*name]
        }
        #[cfg(not(test))]
        unsafe {
            msg_send![class!(NSPasteboard), generalPasteboard]
        }
    }

    thread_local! {
        static LAST_WRITE: std::cell::Cell<Option<isize>> = const { std::cell::Cell::new(None) };
    }

    pub fn owns(change: isize) -> bool {
        LAST_WRITE.get() == Some(change)
    }

    pub fn write(text: &str) -> Option<isize> {
        let board = board();
        let value = NSString::from_str(text);
        let kind = NSString::from_str("public.utf8-plain-text");
        // NSPasteboardContentsCurrentHostOnly. Record ownership before supplying data.
        unsafe {
            let change: isize = msg_send![&*board, prepareForNewContentsWithOptions: 1usize];
            let ok: Bool = msg_send![&*board, setString: &*value, forType: &*kind];
            let owned = ok.as_bool().then_some(change);
            LAST_WRITE.set(owned);
            owned
        }
    }

    pub fn change() -> isize {
        let board = board();
        unsafe { msg_send![&*board, changeCount] }
    }

    pub fn clear(change: isize) {
        let board = board();
        // Compare the ownership counter without reading anyone else's data.
        unsafe {
            let current: isize = msg_send![&*board, changeCount];
            if current == change {
                let _: isize = msg_send![&*board, clearContents];
            }
        }
    }

    #[cfg(test)]
    pub fn text() -> Option<String> {
        let board = board();
        let kind = NSString::from_str("public.utf8-plain-text");
        let value: Option<Retained<NSString>> =
            unsafe { msg_send![&*board, stringForType: &*kind] };
        value.map(|s| s.to_string())
    }
}

impl Desktop {
    #[cfg(target_os = "macos")]
    pub(super) fn watch_copy(&self, window: &Window, cx: &mut Context<Self>) {
        let before = clipboard::change();
        cx.defer_in(window, move |this, _, cx| {
            let change = clipboard::change();
            if before.checked_add(1) != Some(change) {
                return;
            }
            if clipboard::owns(change) {
                if !this.unlocked || this.lock_pending || this.cold_pending {
                    clipboard::clear(change);
                    return;
                }
                this.recovery.clip = Some(change);
            }
            cx.spawn(async move |_, cx| {
                cx.background_executor()
                    .timer(Duration::from_secs(30))
                    .await;
                clipboard::clear(change);
            })
            .detach();
        });
    }

    #[cfg(target_os = "macos")]
    pub(super) fn copy_recovery(&mut self, cx: &mut Context<Self>) {
        let Some(key) = self.recovery.display.as_ref().filter(|_| !self.busy) else {
            return;
        };
        let Some(change) = clipboard::write(&grouped(key)) else {
            self.problem("storage_error", cx);
            return;
        };
        self.failure = None;
        self.recovery.copied = true;
        self.recovery.clip = Some(change);
        cx.notify();
        cx.spawn(async move |weak, cx| {
            cx.background_executor().timer(Duration::from_secs(2)).await;
            let _ = weak.update(cx, |this, cx| {
                if this.recovery.clip == Some(change) {
                    this.recovery.copied = false;
                    cx.notify();
                }
            });
            cx.background_executor()
                .timer(Duration::from_secs(28))
                .await;
            clipboard::clear(change);
        })
        .detach();
    }
}

#[cfg(target_os = "macos")]
impl Drop for Recovery {
    fn drop(&mut self) {
        self.clear_clipboard();
    }
}
