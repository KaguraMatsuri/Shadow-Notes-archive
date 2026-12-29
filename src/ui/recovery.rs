//! Device enrollment and independent upgrades. Only the current step owns
//! the display key or a reply channel for a protected item.
use super::*;
use gpui_kit::base::async_util::{Sender, unbounded};
use shadow_notes::{DeviceSecurity, RecoverySetup, UpgradePassword};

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

enum Event {
    Prompt(Prompt),
    Verifying,
    Finished(Result<Arc<Vault>>),
}

pub(super) struct Recovery {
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
            device,
            bound: device.supports_bound(),
            display: None,
            pending: None,
            prompt: None,
            task: None,
        }
    }

    pub fn transition(&mut self, page: &Page) {
        if *page != Page::SaveRecovery {
            self.display = None;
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
        if !(self.page == Page::Auth && !self.exists && self.recovery.bound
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
        let (setup, key) = match RecoverySetup::generate() {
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
            self.upgrade(pending, key, window, cx);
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
                |request| {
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
                },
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
        self.busy = true;
        self.recovery.task = Some(cx.spawn_in(window, async move |weak, cx| {
            loop {
                let event = receiver
                    .recv()
                    .await
                    .unwrap_or_else(|_| Event::Finished(Err(anyhow::anyhow!("upgrade_failed"))));
                let last = matches!(event, Event::Finished(_));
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
            Event::Finished(Ok(target)) => {
                self.lock(window, cx);
                self.vault = target;
                self.enter(window, cx);
                self.notice = Some(tr("upgrade_success"));
            }
            Event::Finished(Err(_)) => {
                self.go(Page::Upgrade, window, cx);
                self.problem("upgrade_failed", cx);
            }
        }
        cx.notify();
    }
}
