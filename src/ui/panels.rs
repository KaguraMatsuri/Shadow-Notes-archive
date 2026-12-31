use super::*;
use gpui_component::menu::ContextMenuExt;
use workflows::Picker;

pub(super) fn tool(key: &'static str, icon: Glyph, cx: &App) -> Button {
    let color = appearance::function_color(&icon, cx);
    let title = tr(key);
    Button::new(key)
        .small()
        .ghost()
        .icon(icon)
        .when_some(color, |button, color| {
            button.custom(
                gpui_component::button::ButtonCustomVariant::new(cx)
                    .foreground(color)
                    .hover(color.opacity(0.1))
                    .active(color.opacity(0.2)),
            )
        })
        .accessibility_label(title.clone())
        .tooltip(title)
}

// Give outgoing buttons distinct identities and no tooltip or input handlers.
fn leaving_tool(key: &'static str, icon: Glyph) -> Button {
    Button::new(SharedString::from(format!("leaving:{key}")))
        .small()
        .ghost()
        .icon(icon)
        .tab_stop(false)
}

fn hint(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .text_sm()
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

impl Desktop {
    pub(super) fn goto(
        &self,
        key: &'static str,
        icon: Glyph,
        page: Page,
        cx: &Context<Self>,
    ) -> Button {
        tool(key, icon, cx)
            .disabled(self.busy)
            .on_click(cx.listener(move |this, _, window, cx| {
                this.go(page.clone(), window, cx);
            }))
    }

    fn confirm(&self, key: &'static str, cx: &Context<Self>) -> Button {
        Button::new(key)
            .label(tr(key))
            .primary()
            .loading(self.busy)
            .disabled(self.busy)
            .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx)))
    }

    fn field(
        &self,
        key: &'static str,
        input: &Entity<InputState>,
        password: bool,
        cx: &App,
    ) -> Div {
        v_flex()
            .gap_1()
            .w_full()
            .flex_shrink_0()
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(cx.theme().muted_foreground)
                    .child(tr(key)),
            )
            .child(
                Input::new(input)
                    .aria_label(tr(key))
                    .disabled(self.busy)
                    .when(password, |input| input.mask_toggle()),
            )
    }

    fn tier_picker(&self, cx: &Context<Self>) -> Div {
        let mut choices = h_flex().w_full().gap_2().flex_wrap();
        for (level, label) in [
            (Tier::Low, "low"),
            (Tier::Medium, "medium"),
            (Tier::High, "high"),
        ] {
            let active = level == self.tier;
            choices = choices.child(
                Button::new(label)
                    .label(format!("{} MiB", level.mib()))
                    .tooltip(tr(label))
                    .aria_selected(active)
                    .disabled(self.busy)
                    .flex_1()
                    .when(active, |button| button.primary())
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.tier = level;
                        cx.notify();
                    })),
            );
        }
        v_flex()
            .gap_2()
            .w_full()
            .child(hint(tr("password_tier"), cx))
            .child(choices)
    }

    fn new_password(&self, key: &'static str, cx: &Context<Self>) -> Div {
        v_flex()
            .gap_3()
            .w_full()
            .child(self.field(key, &self.fields.password, true, cx))
            .child(self.field("confirm_password", &self.fields.confirm, true, cx))
            .child(self.tier_picker(cx))
    }

    pub(super) fn empty_trash_label() -> String {
        if i18n::active_locale() == "zh_CN" {
            "清空回收站".to_owned()
        } else {
            format!("{} · {}", tr("trash"), tr("delete_forever"))
        }
    }

    fn title(&self) -> String {
        let key = match &self.page {
            Page::Auth => return NAME.to_string(),
            Page::SaveRecovery => "save_recovery_key",
            Page::ConfirmRecovery => "reenter_recovery_key",
            Page::Upgrade | Page::UpgradePassword | Page::Upgrading | Page::Verifying => {
                if matches!(
                    self.page,
                    Page::UpgradePassword | Page::Upgrading | Page::Verifying
                ) {
                    "rotating_keys"
                } else if self.recovery.bound {
                    "rotate_recovery"
                } else {
                    "upgrade_vault"
                }
            }
            Page::Migration(p) => {
                if p.attachment.is_some() {
                    "unlock_attachment"
                } else {
                    "unlock_note"
                }
            }
            Page::Settings => "settings",
            Page::Appearance => "appearance",
            Page::Shortcuts => "shortcuts",
            Page::Language => "language",
            Page::MasterPassword => "app_password",
            Page::Duplicate(_) => "duplicate",
            Page::CreateTag(Some(_)) => "subtag",
            Page::CreateTag(None) => "new_tag",
            Page::RenameTag(_) => "rename_tag",
            Page::DeleteTag(_) => "delete_tag",
            Page::Created => "created",
            Page::NotePassword => "note_password",
            Page::UnlockCopy(_) | Page::UnlockNote(_) => "unlock_note",
            Page::Tags => "tags",
            Page::Attachments => "attachments",
            Page::AddAttachment(_) => "add_attachment",
            Page::Export(_) => "export_attachment",
            Page::Media(_) => "preview",
            Page::AttachmentPassword(_) => "attachment_password",
            Page::RemoveAttachment(_) | Page::RemoveInline(_) => "remove_attachment",
            Page::AttachmentProperties(..) => "properties",
            Page::Purge => "delete_forever",
            Page::EmptyTrash => return Self::empty_trash_label(),
            Page::UnlockTrash(_) => "unlock_note",
            Page::Backups => "backup_targets",
            Page::WebDav => "webdav",
            Page::Import if self.transfer.preview.is_some() => "import_preview",
            Page::Import => "import",
            Page::Restore => "restore_backup",
            Page::RestoreBound => "restore_bound",
            Page::RestoreWebDav | Page::RestoreBoundWebDav => "webdav",
            Page::Library => "general",
            Page::UnlockFolder(_) => "unlock",
            Page::FolderPassword(id) => {
                if self.folders.iter().any(|f| &f.id == id && f.protected) {
                    "change_password"
                } else {
                    "set_password"
                }
            }
            Page::CreateFolder(_) => "add_folder",
            Page::RenameFolder(_) => "rename",
            Page::DeleteFolder(_) => "delete",
        };
        tr(key)
    }

    pub(super) fn panel(&self, motion: motion::PageMotion, cx: &Context<Self>) -> AnyElement {
        let auth = self.page == Page::Auth;
        let theme = cx.theme();
        let body = match &self.page {
            Page::Auth if self.system_pending => v_flex().child(hint(tr("locked"), cx)),
            _ if self.system_pending => v_flex().child(hint(tr("system_hint"), cx)),
            Page::Created => v_flex()
                .gap_3()
                .when_some(self.fields.created.as_ref(), |v, p| {
                    v.child(
                        gpui_component::date_picker::DatePicker::new(p)
                            .cleanable(false)
                            .accessibility_label(tr("created")),
                    )
                })
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("cancel")
                                .label(tr("cancel"))
                                .on_click(cx.listener(|this, _, window, cx| this.back(window, cx))),
                        )
                        .child(self.confirm("save", cx)),
                ),
            Page::Auth => self.login(cx),
            Page::SaveRecovery => self.save_recovery(cx),
            Page::ConfirmRecovery => v_flex()
                .gap_4()
                .child(self.field("recovery_key", &self.fields.password, true, cx))
                .child(self.confirm(
                    if self.unlocked {
                        if self.recovery.bound {
                            "rotate_recovery"
                        } else {
                            "upgrade_vault"
                        }
                    } else {
                        "confirm_create"
                    },
                    cx,
                )),
            Page::Upgrade => v_flex()
                .gap_3()
                .child(tr(if self.recovery.bound {
                    "rotate_hint"
                } else {
                    "upgrade_hint"
                }))
                .when(self.recovery.bound, |v| {
                    v.child(hint(tr("rotation_cost"), cx))
                })
                .when(!self.recovery.bound, |v| {
                    v.child(hint(tr("upgrade_space"), cx))
                        .child(hint(tr("upgrade_passwords"), cx))
                })
                .when(!self.recovery.device.supports_bound(), |v| {
                    v.child(tr("device_unavailable"))
                })
                .child(self.field("app_password", &self.fields.password, true, cx))
                .child(
                    self.confirm(
                        if self.recovery.bound {
                            "rotate_recovery"
                        } else {
                            "upgrade_vault"
                        },
                        cx,
                    )
                    .disabled(self.busy || !self.recovery.device.supports_bound()),
                ),
            Page::UpgradePassword => v_flex()
                .gap_4()
                .when_some(self.recovery.prompt.as_ref(), |v, p| {
                    v.child(div().truncate().child(p.name.to_string()))
                        .child(self.field(p.label, &self.fields.password, true, cx))
                })
                .child(self.confirm("unlock", cx)),
            Page::Upgrading | Page::Verifying => {
                v_flex().child(tr(if self.page == Page::Verifying {
                    "verifying_upgrade"
                } else {
                    "rotating_keys"
                }))
            }
            Page::Migration(p) => v_flex()
                .gap_4()
                .child(div().truncate().child(p.title.clone()))
                .when_some(p.attachment.clone(), |v, name| {
                    v.child(div().truncate().child(name))
                })
                .child(self.field(
                    if p.attachment.is_some() {
                        "attachment_password"
                    } else {
                        "note_password"
                    },
                    &self.fields.password,
                    true,
                    cx,
                ))
                .child(self.confirm("unlock", cx)),
            Page::Appearance => self.appearance(cx),
            Page::Shortcuts => self.shortcuts(),
            Page::Language => self.languages(cx),
            Page::Settings => self.settings(cx),
            Page::UnlockFolder(id) | Page::FolderPassword(id) => {
                let mut panel = v_flex().gap_4();
                if let Some(folder) = self.folders.iter().find(|f| f.id == *id) {
                    panel = panel.child(
                        div()
                            .truncate()
                            .font_weight(FontWeight::MEDIUM)
                            .child(folder.path.clone()),
                    );
                }
                if matches!(self.page, Page::UnlockFolder(_)) {
                    #[cfg(target_os = "macos")]
                    if self.folder_touch && self.touch_available && !self.system_enabled {
                        let target = id.clone();
                        panel = panel.child(
                            Button::new("folder-touch-open")
                                .label(tr("touch_open"))
                                .disabled(self.busy)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.open_folder(target.clone(), true, window, cx)
                                })),
                        );
                    }
                    panel
                        .when(self.system_enabled, |v| v.child(self.system_button(cx)))
                        .child(self.field("password", &self.fields.password, true, cx))
                        .when(!self.system_enabled && !self.folder_touch, |v| {
                            self.system_option(v, cx)
                        })
                        .child(self.confirm("unlock", cx))
                } else {
                    panel.child(self.password_form(cx))
                }
            }
            Page::MasterPassword | Page::NotePassword | Page::AttachmentPassword(_) => {
                self.password_form(cx)
            }
            Page::UnlockCopy(id) | Page::UnlockNote(id) | Page::UnlockTrash(id) => v_flex()
                .gap_4()
                .when_some(self.entries.iter().find(|e| e.id == *id), |view, entry| {
                    view.child(
                        div()
                            .truncate()
                            .font_weight(FontWeight::MEDIUM)
                            .child(entry.title.clone()),
                    )
                })
                .when(self.system_enabled, |v| v.child(self.system_button(cx)))
                .child(self.field("note_password", &self.fields.password, true, cx))
                .child(self.confirm("unlock", cx)),
            Page::Duplicate(id) => v_flex()
                .gap_3()
                .when_some(self.entries.iter().find(|e| &e.id == id), |v, e| {
                    v.child(div().truncate().child(e.title.clone()))
                })
                .child(self.new_password("new_password", cx))
                .child(hint(tr("password_no_recovery"), cx))
                .child(self.confirm("duplicate", cx)),
            Page::DeleteFolder(id) => v_flex()
                .gap_3()
                .when_some(self.folders.iter().find(|f| &f.id == id), |v, f| {
                    v.child(div().truncate().child(f.path.clone()))
                })
                .child(self.confirm("delete", cx).danger()),
            Page::CreateFolder(_)
            | Page::RenameFolder(_)
            | Page::CreateTag(_)
            | Page::RenameTag(_) => v_flex()
                .gap_3()
                .child(Input::new(&self.fields.name).aria_label(self.title()))
                .child(self.confirm("save", cx)),
            Page::DeleteTag(id) => v_flex()
                .gap_3()
                .when_some(self.tree.iter().find(|t| &t.id == id), |v, t| {
                    v.child(div().truncate().child(t.path.clone()))
                })
                .child(tr("confirm_tag_delete"))
                .child(self.confirm("delete_tag", cx).danger()),
            Page::Tags => self.tag_picker(cx),
            Page::Attachments => self.attachments(cx),
            Page::AddAttachment(path) => v_flex()
                .gap_3()
                .child(
                    div().truncate().child(
                        path.file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned(),
                    ),
                )
                .child(hint(tr("attachment_optional"), cx))
                .child(self.new_password("attachment_password", cx))
                .child(self.confirm("add_attachment", cx)),
            Page::Media(file) => {
                let mut view = v_flex().gap_3();
                if let Some(media) = self.media.current.as_ref() {
                    if let Some(draft) = &self.draft {
                        view = view.child(
                            div()
                                .id("attachment-preview")
                                .child(media.element())
                                .context_menu(inline::attachment_menu(
                                    cx.weak_entity(),
                                    draft.note.entry.id.clone(),
                                    file.id.clone(),
                                    !draft.note.entry.read_only
                                        && !draft.note.entry.trashed
                                        && !self.busy,
                                )),
                        );
                    }
                } else if file.protected {
                    view = view
                        .when(self.system_enabled, |v| v.child(self.system_button(cx)))
                        .child(self.field("attachment_password", &self.fields.password, true, cx))
                        .child(self.confirm("unlock", cx));
                }
                view
            }
            Page::Export(file) => v_flex()
                .gap_3()
                .child(div().truncate().child(file.name.clone()))
                .child(hint(tr("export_warning"), cx))
                .when(file.protected, |view| {
                    view.child(self.field("attachment_password", &self.fields.password, true, cx))
                })
                .when(self.system_enabled, |v| v.child(self.system_button(cx)))
                .child(self.confirm("export", cx)),
            Page::AttachmentProperties(file, pixels) => {
                let mut panel = v_flex().gap_3();
                let property = |key: &str, value: String| {
                    v_flex()
                        .gap_1()
                        .child(hint(tr(key), cx))
                        .child(div().w_full().child(value))
                };
                if let Some(item) = self
                    .draft
                    .as_ref()
                    .and_then(|d| d.note.attachments.iter().find(|f| f.id == file.id))
                {
                    panel = panel
                        .child(property("file_name", file.name.clone()))
                        .child(property("file_type", media::mime(&file.name)))
                        .child(property("file_size", format!("{} B", item.size)));
                    if let Some((w, h)) = pixels.or_else(|| {
                        self.media
                            .thumbnails
                            .get(&file.id)
                            .and_then(Option::as_ref)
                            .and_then(|p| p.original)
                    }) {
                        panel = panel.child(property("resolution", format!("{w} × {h}")));
                    }
                    panel = panel.child(property(
                        "encryption_status",
                        tr(if file.protected {
                            "attachment_password"
                        } else {
                            "app_password"
                        }),
                    ));
                }
                panel
            }
            Page::RemoveAttachment(_) | Page::RemoveInline(_) => v_flex()
                .gap_3()
                .child(self.confirm("remove_attachment", cx).danger()),
            Page::EmptyTrash => v_flex()
                .gap_3()
                .child(tr("delete_confirm"))
                .child(tr_count(
                    "notes_count",
                    self.trash_plan.as_ref().map_or(0, |plan| plan.count()),
                ))
                .child(self.confirm("delete_forever", cx).danger()),
            Page::Purge => v_flex()
                .gap_3()
                .child(tr("delete_confirm"))
                .when_some(self.draft.as_ref(), |view, draft| {
                    view.child(div().truncate().child(draft.note.entry.title.clone()))
                })
                .child(self.confirm("delete_forever", cx).danger()),
            Page::Backups => self.backup_panel(cx),
            Page::WebDav | Page::RestoreWebDav | Page::RestoreBoundWebDav => self.connection(cx),
            Page::Import => self.import_panel(cx),
            Page::Restore | Page::RestoreBound => self.restore_panel(cx),
            Page::Library => unreachable!(),
        };
        let width = match self.page {
            Page::Media(_) => 720.,
            Page::Backups | Page::Attachments | Page::Import => 630.,
            Page::Auth => 418.,
            _ => 488.,
        };
        let header = if auth {
            v_flex()
                .items_center()
                .gap_3()
                .w_full()
                .child(
                    Icon::new(Glyph::BookOpenText)
                        .size(px(38.))
                        .text_color(theme.primary),
                )
                .child(
                    div()
                        .text_2xl()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(NAME),
                )
                .child(hint(
                    tr(if self.exists {
                        "unlock_vault"
                    } else {
                        "create_vault"
                    }),
                    cx,
                ))
        } else {
            h_flex()
                .gap_2()
                .w_full()
                .child(
                    tool("back", Glyph::ArrowLeft, cx)
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _, window, cx| this.back(window, cx))),
                )
                .child(
                    div()
                        .flex_1()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_xl()
                        .child(self.title()),
                )
                .when(self.unlocked, |h| {
                    h.child(
                        tool("lock", Glyph::Lock, cx)
                            .disabled(self.busy)
                            .on_click(cx.listener(|this, _, window, cx| this.lock(window, cx))),
                    )
                })
        };
        let surface = |width| {
            v_flex()
                .w(px(width))
                .gap_4()
                .p_6()
                .rounded(theme.radius_lg)
                .bg(theme.background)
                .border_1()
                .border_color(theme.border)
        };
        let card = surface(width)
            .relative()
            .left(px(motion.x))
            .opacity(motion.opacity)
            .child(header)
            .when_some(self.failure.clone(), |view, error| {
                view.child(div().text_color(theme.danger).child(error))
            })
            .when_some(self.notice.clone(), |view, text| {
                view.child(div().text_color(theme.success).child(text))
            })
            .child(body);
        // Use a scrollable parent so that long translations and small windows
        // never push the password confirmation or recovery actions out of reach.
        div()
            .id(SharedString::from(self.title()))
            .flex_1()
            .min_h_0()
            .w_full()
            .bg(theme.sidebar.blend(black().opacity(motion.dim * 0.12)))
            .overflow_y_scroll()
            .child(
                v_flex()
                    .min_h_full()
                    .w_full()
                    .py_6()
                    .items_center()
                    .justify_center()
                    // Only the static settings menu can leave behind a visual layer.
                    // Never keep the previous page's fields, draft or focus handlers.
                    .when(self.leaving_settings, |stack| {
                        stack.child(
                            v_flex()
                                .id("leaving-settings")
                                .absolute()
                                .inset_0()
                                .items_center()
                                .justify_center()
                                .opacity(1. - motion.opacity)
                                .child(
                                    surface(488.)
                                        .relative()
                                        .left(px(-10. * motion.opacity))
                                        .child(
                                            h_flex()
                                                .gap_2()
                                                .w_full()
                                                .child(leaving_tool("back", Glyph::ArrowLeft))
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_xl()
                                                        .child(tr("settings")),
                                                )
                                                .child(leaving_tool("lock", Glyph::Lock)),
                                        )
                                        .child(self.settings(cx)),
                                )
                                .child(div().absolute().inset_0().occlude()),
                        )
                    })
                    .child(card.flex_shrink_0()),
            )
            .into_any_element()
    }

    fn protection(&self, cx: &Context<Self>) -> Div {
        let available = self.recovery.device.supports_bound();
        v_flex()
            .gap_2()
            .w_full()
            .child(
                gpui_component::radio::Radio::new("device_bound")
                    .label(tr("device_bound"))
                    .checked(true)
                    .disabled(true),
            )
            .child(hint(
                tr(if available {
                    "device_bound_hint"
                } else {
                    "device_unavailable"
                }),
                cx,
            ))
    }

    fn save_recovery(&self, cx: &Context<Self>) -> Div {
        let mut key = v_flex()
            .gap_1()
            .p_3()
            .items_center()
            .rounded(cx.theme().radius)
            .bg(cx.theme().muted)
            .font_family(cx.theme().mono_font_family.clone());
        if let Some(bytes) = &self.recovery.display {
            for row in bytes.as_chunks::<16>().0 {
                key = key.child(
                    h_flex().gap_3().children(
                        row.as_chunks::<4>()
                            .0
                            .iter()
                            .map(|group| div().child(hex::encode(group))),
                    ),
                );
            }
        }
        v_flex()
            .gap_4()
            .child(tr("recovery_once"))
            .child(key)
            .child(
                h_flex()
                    .gap_2()
                    .children({
                        #[cfg(target_os = "macos")]
                        let button = Some(
                            Button::new("copy-recovery")
                                .label(tr("copy"))
                                .flex_1()
                                .disabled(self.busy)
                                .when(self.recovery.copied, |b| b.icon(Glyph::Check))
                                .on_click(cx.listener(|this, _, _, cx| this.copy_recovery(cx))),
                        );
                        #[cfg(not(target_os = "macos"))]
                        let button = None::<Button>;
                        button
                    })
                    .child(
                        Button::new("export_file")
                            .label(tr("export_file"))
                            .icon(Glyph::Download)
                            .flex_1()
                            .disabled(self.busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.request_key_export(window, cx)
                            })),
                    ),
            )
            .child(
                div()
                    .text_color(cx.theme().danger)
                    .child(tr("recovery_loss")),
            )
            .child(hint(tr("recovery_password"), cx))
            .child(self.confirm("recovery_saved", cx))
    }

    fn login(&self, cx: &Context<Self>) -> Div {
        let mut content = v_flex().w_full().gap_4();
        if self.exists {
            content = content
                .child(hint(
                    tr(if self.paused.is_some() {
                        "save_error"
                    } else {
                        "locked"
                    }),
                    cx,
                ))
                .child(self.field("app_password", &self.fields.password, true, cx))
                .child(self.confirm("unlock", cx));
            if self.history_pending {
                content = content.child(
                    Button::new("accept_history")
                        .label(tr("accept_history"))
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _, window, cx| {
                            let password = this.fields.value(cx);
                            if password.is_empty() {
                                this.problem("password_required", cx);
                                return;
                            }
                            this.work(
                                window,
                                cx,
                                "unlock_failed",
                                move |v| v.accept_history(&password),
                                |this, (), window, cx| this.enter(window, cx),
                            );
                        })),
                );
            }
            if self.app_system {
                content = content.child(
                    Button::new("app-system-open")
                        .label(tr("system_open"))
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _, window, cx| this.prompt_app(window, cx))),
                );
            }
            if self.quick {
                content = content.child(
                    Button::new("quick")
                        .label(tr("quick_unlock"))
                        .icon(Glyph::ShieldCheck)
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _, window, cx| this.quick_unlock(window, cx))),
                );
            }
        } else {
            content = content
                .child(self.protection(cx))
                .child(self.new_password("app_password", cx))
                .child(hint(tr("password_no_recovery"), cx))
                .child(
                    self.confirm("create_vault", cx)
                        .disabled(self.busy || !self.recovery.device.supports_bound()),
                )
                .child(
                    self.goto(
                        "restore_backup",
                        Glyph::CloudDownload,
                        Page::RestoreBound,
                        cx,
                    )
                    .label(tr("restore_backup")),
                );
        }
        content.child(
            self.goto("language", Glyph::Languages, Page::Language, cx)
                .label(tr("language")),
        )
    }

    fn settings(&self, cx: &Context<Self>) -> Div {
        let mut list = v_flex().gap_2();
        for (key, icon, page) in [
            ("appearance", Glyph::SlidersHorizontal, Page::Appearance),
            ("language", Glyph::Languages, Page::Language),
            ("app_password", Glyph::KeyRound, Page::MasterPassword),
            ("upgrade_vault", Glyph::ShieldCheck, Page::Upgrade),
            ("backup", Glyph::CloudUpload, Page::Backups),
            ("import", Glyph::FileInput, Page::Import),
        ] {
            let key = if page == Page::Upgrade && self.recovery.bound {
                "rotate_recovery"
            } else {
                key
            };
            list = list.child(
                (if self.page == Page::Settings {
                    self.goto(key, icon, page, cx)
                } else {
                    leaving_tool(key, icon)
                })
                .w_full()
                .h(px(42.))
                .label(tr(key))
                .justify_start(),
            );
        }
        if self.recovery.bound {
            list = list.child(hint(tr("security"), cx)).child(
                Checkbox::new("app-system-enable")
                    .label(tr("system_enable"))
                    .checked(self.app_system)
                    .disabled(
                        self.busy
                            || self.page != Page::Settings
                            || (!self.app_system && !self.recovery.device.supports_bound()),
                    )
                    .on_change(cx.listener(|this, enabled, window, cx| {
                        let enabled = *enabled;
                        this.work(
                            window,
                            cx,
                            "password_error",
                            move |v| v.set_app_unlock(enabled),
                            move |this, (), _, _| this.app_system = enabled,
                        );
                    })),
            );
        }
        list
    }

    pub(super) fn apply_language(
        &mut self,
        code: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.preference = code.to_owned();
        i18n::set_language(code);
        self.tag_query
            .update(cx, |s, cx| s.set_placeholder(tr("search_tags"), window, cx));
        self.search
            .update(cx, |s, cx| s.set_placeholder(tr("search"), window, cx));
        if let Some(draft) = &self.draft {
            draft
                .title
                .update(cx, |s, cx| s.set_placeholder(tr("title"), window, cx));
            draft
                .remarks
                .update(cx, |s, cx| s.set_placeholder(tr("remarks"), window, cx));
            draft
                .body
                .update(cx, |s, cx| s.set_placeholder(tr("body"), window, cx));
        }
        self.failure = None;
        self.refresh_menu(cx);
        cx.refresh_windows();
        cx.notify();
    }

    fn languages(&self, cx: &Context<Self>) -> Div {
        let mut list = v_flex().gap_1();
        for &(code, label) in i18n::languages() {
            let active = code == self.preference;
            list = list.child(
                Button::new(code)
                    .ghost()
                    .label(label)
                    .justify_start()
                    .w_full()
                    .aria_selected(active)
                    .when(active, |b| b.icon(Glyph::Check).secondary())
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if let Err(err) = i18n::save_preference(code) {
                            this.fail(err, "save_failed", cx);
                            return;
                        }
                        this.apply_language(code, window, cx);
                    })),
            );
        }
        list
    }

    pub(super) fn system_dialog(
        &self,
        enabled: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui_component::dialog::DialogId {
        use gpui_component::WindowExt as _;
        let weak = cx.weak_entity();
        let field = self.fields.system.clone();
        window.open_dialog(cx, move |dialog, window, cx| {
            let Some(view) = weak.upgrade() else {
                return dialog;
            };
            let this = view.read(cx);
            if this.fields.system != field || this.system_prompt.is_none() {
                return dialog;
            }
            let cancel = weak.clone();
            let cancel_button = Button::new("system-cancel")
                .label(tr("cancel"))
                .disabled(this.busy)
                .on_click(window.listener_for(&view, |this, _, window, cx| {
                    if !this.busy {
                        this.close_system_prompt(window, cx);
                    }
                }));
            let save = Button::new("system-save")
                .label(tr(if enabled { "system_enable" } else { "remove" }))
                .primary()
                .loading(this.busy)
                .disabled(this.busy)
                .on_click(window.listener_for(&view, |this, _, window, cx| {
                    this.submit_system_prompt(window, cx)
                }));
            dialog
                .centered()
                .close_button(false)
                .overlay_closable(false)
                .title(tr(if enabled {
                    "system_enable"
                } else {
                    "system_open"
                }))
                .child(this.field("current_password", &field, true, cx))
                .when_some(
                    this.system_prompt.as_ref().and_then(|p| p.error.clone()),
                    |v, e| v.child(div().text_sm().text_color(cx.theme().danger).child(e)),
                )
                .footer(h_flex().gap_2().child(cancel_button).child(save))
                // InputEvent::PressEnter submits asynchronously. Never let the
                // dialog's default Enter action dismiss an unverified request.
                .on_ok(|_, _, _| false)
                .on_cancel(move |_, window, cx| {
                    let _ = cancel.update(cx, |this, cx| {
                        if !this.busy {
                            this.close_system_prompt(window, cx);
                        }
                    });
                    false
                })
        })
    }

    fn system_option(&self, panel: Div, cx: &Context<Self>) -> Div {
        panel
            .child(
                Checkbox::new("system-enable")
                    .label(tr("system_enable"))
                    .checked(self.system_enabled)
                    .disabled(
                        self.busy
                            || (!self.system_enabled && !self.recovery.device.supports_bound()),
                    )
                    .on_change(cx.listener(|this, checked, window, cx| {
                        this.toggle_system(*checked, window, cx)
                    })),
            )
            .child(hint(tr("system_hint"), cx))
    }
    fn system_button(&self, cx: &Context<Self>) -> Button {
        Button::new("system-open")
            .label(tr("system_open"))
            .disabled(self.busy)
            .on_click(cx.listener(|this, _, window, cx| this.unlock_system(window, cx)))
    }

    fn password_form(&self, cx: &Context<Self>) -> Div {
        let (protected, removable) = match &self.page {
            Page::MasterPassword => (true, false),
            Page::AttachmentPassword(file) => (file.protected, true),
            Page::FolderPassword(id) => (
                self.folders.iter().any(|f| &f.id == id && f.protected),
                true,
            ),
            _ => (
                self.draft
                    .as_ref()
                    .is_some_and(|draft| draft.note.entry.protected),
                true,
            ),
        };
        v_flex()
            .gap_3()
            .when(protected, |view| {
                view.child(self.field("current_password", &self.fields.old, true, cx))
            })
            .when(
                protected && self.folder_touch && matches!(self.page, Page::FolderPassword(_)),
                |view| {
                    #[cfg(target_os = "macos")]
                    let view = view.child(
                        Checkbox::new("folder-touch")
                            .label(tr("touch_enable"))
                            .checked(self.folder_touch)
                            .disabled(self.busy || (!self.folder_touch && !self.touch_available))
                            .on_change(cx.listener(|this, checked, window, cx| {
                                this.toggle_folder_touch(*checked, window, cx)
                            })),
                    );
                    view
                },
            )
            .when(
                protected && !self.folder_touch && self.system_item(&self.page).is_some(),
                |v| self.system_option(v, cx),
            )
            .child(self.new_password("new_password", cx))
            .child(hint(tr("password_no_recovery"), cx))
            .child(self.confirm(
                if protected {
                    "change_password"
                } else {
                    "set_password"
                },
                cx,
            ))
            .when(protected && removable, |view| {
                view.child(
                    Button::new("remove-password")
                        .disabled(self.busy)
                        .label(tr("remove_password"))
                        .ghost()
                        .on_click(
                            cx.listener(|this, _, window, cx| this.protect(true, window, cx)),
                        ),
                )
            })
    }

    fn tag_picker(&self, cx: &Context<Self>) -> Div {
        let mut list = v_flex().gap_3().child(
            h_flex()
                .gap_2()
                .child(
                    div()
                        .flex_1()
                        .child(Input::new(&self.fields.name).aria_label(tr("new_tag"))),
                )
                .child(self.confirm("add_tag", cx).icon(Glyph::Plus)),
        );
        let Some(draft) = &self.draft else {
            return list;
        };
        for (index, tag) in self.tags().into_iter().enumerate() {
            let selected = draft.note.entry.tags.contains(&tag);
            list = list.child(
                Checkbox::new(("tag", index))
                    .label(tag.clone())
                    .checked(selected)
                    .on_change(cx.listener(move |this, checked, window, cx| {
                        this.update_entry(
                            |e| {
                                if *checked && !e.tags.contains(&tag) {
                                    e.tags.push(tag.clone());
                                } else if !*checked {
                                    e.tags.retain(|t| t != &tag);
                                }
                            },
                            window,
                            cx,
                        );
                    })),
            );
        }
        list
    }

    fn attachments(&self, cx: &Context<Self>) -> Div {
        let blocked = self.busy
            || self
                .draft
                .as_ref()
                .is_none_or(|d| d.note.entry.read_only || d.note.entry.trashed);
        let mut list = v_flex().gap_3().child(
            Button::new("attach")
                .primary()
                .icon(Glyph::Plus)
                .label(tr("add_attachment"))
                .disabled(blocked)
                .on_click(
                    cx.listener(|this, _, window, cx| this.pick(Picker::AddFile, window, cx)),
                ),
        );
        let Some(draft) = &self.draft else {
            return list;
        };
        for (index, file) in draft.note.attachments.iter().enumerate() {
            let export = AttachmentRef::from(file);
            let change = export.clone();
            let remove = export.clone();
            let insert = file.id.clone();
            list = list.child(
                h_flex()
                    .id(("file", index))
                    .gap_2()
                    .py_1()
                    .child(media::icon(
                        file.protected,
                        self.media.thumbnails.get(&file.id).and_then(Option::as_ref),
                        px(48.),
                    ))
                    .child(div().flex_1())
                    .when(
                        !draft.note.entry.trashed && !draft.note.entry.read_only,
                        |row| {
                            row.child(
                                Button::new(("reinsert", index))
                                    .ghost()
                                    .small()
                                    .icon(Glyph::Plus)
                                    .accessibility_label(tr("add_attachment"))
                                    .tooltip(tr("add_attachment"))
                                    .disabled(self.busy)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.reinsert(&insert, window, cx)
                                    })),
                            )
                        },
                    )
                    .child(
                        tool("export_attachment", Glyph::Download, cx)
                            .disabled(self.busy)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.go(Page::Export(export.clone()), window, cx)
                            })),
                    )
                    .child(
                        tool(
                            "attachment_password",
                            if file.protected {
                                Glyph::Lock
                            } else {
                                Glyph::LockOpen
                            },
                            cx,
                        )
                        .disabled(blocked)
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
                                this.go(Page::AttachmentPassword(change.clone()), window, cx)
                            },
                        )),
                    )
                    .child(
                        tool("remove_attachment", Glyph::Trash, cx)
                            .disabled(blocked)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.go(Page::RemoveAttachment(remove.clone()), window, cx)
                            })),
                    )
                    .context_menu(inline::attachment_menu(
                        cx.weak_entity(),
                        draft.note.entry.id.clone(),
                        file.id.clone(),
                        !blocked,
                    )),
            );
        }
        list
    }

    fn connection(&self, cx: &Context<Self>) -> Div {
        let mut form = v_flex()
            .gap_3()
            .child(self.field("server_url", &self.fields.url, false, cx))
            .child(self.field("username", &self.fields.username, false, cx))
            .child(self.field("webdav_password", &self.fields.credential, true, cx));
        if self.page == Page::WebDav {
            return form.child(self.confirm("save", cx));
        }
        if self.page.bound_restore() {
            form = form.child(hint(tr("restore_bound_hint"), cx));
        }
        self.restore_fields(form, true, cx)
    }

    fn backup_panel(&self, cx: &Context<Self>) -> Div {
        if self.moving_storage {
            return v_flex().child(tr("move_progress"));
        }
        let mut panel = v_flex()
            .gap_3()
            .child(tr("storage_location"))
            .child(hint(self.vault.storage_path().display().to_string(), cx))
            .child(hint(tr("backup_folder_hint"), cx));
        let Ok(targets) = self.vault.targets() else {
            return panel.child(tr("error_backup"));
        };
        let statuses = self.vault.backup_status();
        let mut destinations: Vec<_> = targets
            .folders
            .iter()
            .map(|folder| (folder.display().to_string(), Some(folder.clone())))
            .collect();
        if let Some(dav) = targets.webdav.as_ref() {
            destinations.push((dav.url.clone(), None));
        }
        for (index, (target, folder)) in destinations.iter().enumerate() {
            let status = statuses.iter().find(|s| s.target == *target);
            let (label, color) = match status.map(|s| &s.state) {
                Some(BackupState::Saved) => ("backup_success", cx.theme().success),
                Some(BackupState::Failed) => ("backup_failed", cx.theme().danger),
                Some(BackupState::Writing) => ("backup_writing", cx.theme().muted_foreground),
                _ => ("backup_pending", cx.theme().muted_foreground),
            };
            let folder = folder.clone();
            panel =
                panel.child(
                    h_flex()
                        .id(("target", index))
                        .gap_3()
                        .py_2()
                        .child(
                            Icon::new(if folder.is_some() {
                                Glyph::Folder
                            } else {
                                Glyph::Cloud
                            })
                            .small(),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap_1()
                                .child(div().truncate().child(target.clone()))
                                .child(div().text_xs().text_color(color).child(tr(label))),
                        )
                        .when(folder.is_none(), |row| {
                            row.child(self.goto("edit", Glyph::Pencil, Page::WebDav, cx))
                        })
                        .child(tool("remove", Glyph::X, cx).disabled(self.busy).on_click(
                            cx.listener(move |this, _, window, cx| {
                                this.remove_target(folder.clone(), window, cx)
                            }),
                        )),
                );
        }
        panel
            .child(
                h_flex()
                    .gap_2()
                    .flex_wrap()
                    .child(
                        Button::new("choose-backup")
                            .label(tr("choose_folder"))
                            .icon(Glyph::FolderPlus)
                            .disabled(self.busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.pick(Picker::BackupFolder, window, cx)
                            })),
                    )
                    .when(targets.webdav.is_none(), |row| {
                        row.child(
                            self.goto("add_webdav", Glyph::Cloud, Page::WebDav, cx)
                                .label(tr("add_webdav")),
                        )
                    }),
            )
            .when(!destinations.is_empty(), |view| {
                view.child(
                    Button::new("retry")
                        .primary()
                        .label(tr("backup_now"))
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.work(
                                window,
                                cx,
                                "backup_failed",
                                |v| v.retry_backup(),
                                |this, _, _, cx| this.watch_backups(cx),
                            )
                        })),
                )
            })
    }

    fn source(&self, folder: bool, cx: &Context<Self>) -> Div {
        h_flex()
            .gap_2()
            .child(
                Button::new("choose")
                    .icon(if folder {
                        Glyph::FolderOpen
                    } else {
                        Glyph::FileInput
                    })
                    .label(tr(if folder {
                        "choose_folder"
                    } else {
                        "choose_file"
                    }))
                    .disabled(self.busy)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.pick(
                            if folder {
                                Picker::Restore
                            } else {
                                Picker::ImportFile
                            },
                            window,
                            cx,
                        );
                    })),
            )
            .when_some(self.transfer.source.as_ref(), |row, path| {
                row.child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .child(path.display().to_string()),
                )
            })
    }

    fn restore_fields(&self, form: Div, ready: bool, cx: &Context<Self>) -> Div {
        let form = form.child(self.field("app_password", &self.fields.password, true, cx));
        if !self.page.bound_restore() {
            return form.child(
                self.confirm("restore_backup", cx)
                    .disabled(self.busy || !ready),
            );
        }
        let available = self.recovery.device.supports_bound();
        form.child(self.field("recovery_key", &self.fields.confirm, true, cx))
            .child(hint(tr("restore_bind_hint"), cx))
            .when(!available, |v| v.child(tr("device_unavailable")))
            .child(
                self.confirm("restore_and_bind", cx)
                    .disabled(self.busy || !ready || !available),
            )
    }

    fn restore_panel(&self, cx: &Context<Self>) -> Div {
        let bound = self.page.bound_restore();
        let form = v_flex()
            .gap_3()
            .when(bound, |v| v.child(hint(tr("restore_bound_hint"), cx)))
            .child(self.source(true, cx))
            .children(
                self.transfer
                    .candidates
                    .iter()
                    .enumerate()
                    .map(|(i, path)| {
                        let source = path.clone();
                        Button::new(("restore-source", i))
                            .w_full()
                            .label(path.display().to_string())
                            .disabled(self.busy)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.transfer.source = Some(source.clone());
                                this.transfer.candidates.clear();
                                this.failure = None;
                                cx.notify();
                            }))
                    }),
            );
        let webdav = if bound {
            Page::RestoreBoundWebDav
        } else {
            Page::RestoreWebDav
        };
        self.restore_fields(form, self.transfer.source.is_some(), cx)
            .child(
                self.goto("webdav", Glyph::CloudDownload, webdav, cx)
                    .label(tr("webdav")),
            )
            .when(!bound, |v| {
                v.child(
                    self.goto("restore_bound", Glyph::ShieldCheck, Page::RestoreBound, cx)
                        .label(tr("restore_bound")),
                )
            })
    }

    fn import_panel(&self, cx: &Context<Self>) -> Div {
        if let Some(preview) = &self.transfer.preview {
            let files = preview
                .notes
                .iter()
                .map(|note| note.attachments.len())
                .sum();
            let mut panel = v_flex().gap_3().child(
                h_flex()
                    .gap_3()
                    .flex_wrap()
                    .child(tr_count("notes_count", preview.notes.len()))
                    .child(tr_count("attachments_count", files)),
            );
            if !preview.warnings.is_empty() {
                panel = panel.child(
                    div()
                        .text_color(cx.theme().warning)
                        .child(tr_count("warning_count", preview.warnings.len())),
                );
                for code in &preview.warnings {
                    panel = panel.child(hint(tr(code), cx));
                }
            }
            if !preview.notes.is_empty() {
                let notes = preview.clone();
                panel = panel.child(
                    uniform_list("import-notes", notes.notes.len(), move |range, _, _| {
                        range
                            .map(|index| {
                                let note = &notes.notes[index];
                                let title = if note.title.is_empty() {
                                    tr("untitled")
                                } else {
                                    note.title.clone()
                                };
                                h_flex()
                                    .h(px(27.))
                                    .gap_2()
                                    .child(
                                        Icon::new(if note.protected {
                                            Glyph::Lock
                                        } else {
                                            Glyph::FileText
                                        })
                                        .xsmall(),
                                    )
                                    .child(div().flex_1().min_w_0().truncate().child(title))
                            })
                            .collect()
                    })
                    .h(px((preview.notes.len().min(6) * 27) as f32))
                    .w_full(),
                );
            }
            if preview.notes.iter().any(|note| note.protected) {
                panel = panel
                    .child(hint(tr("protected_import"), cx))
                    .child(self.new_password("note_password", cx));
            }
            panel
                .child(
                    self.confirm("import_confirm", cx)
                        .disabled(self.busy || preview.notes.is_empty()),
                )
                .child(
                    Button::new("choose-again")
                        .ghost()
                        .label(tr("back"))
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.fields = Fields::new(window, cx);
                            this.transfer.preview = None;
                            this.failure = None;
                            cx.notify();
                        })),
                )
        } else {
            v_flex()
                .gap_3()
                .child(self.source(false, cx))
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("import-dir")
                                .icon(Glyph::FolderOpen)
                                .label(tr("import_attachments"))
                                .disabled(self.busy)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.pick(Picker::ImportDirectory, window, cx)
                                })),
                        )
                        .when_some(self.transfer.attachments.as_ref(), |row, path| {
                            row.child(
                                div()
                                    .truncate()
                                    .min_w_0()
                                    .flex_1()
                                    .child(path.display().to_string()),
                            )
                            .child(
                                tool("remove", Glyph::X, cx).disabled(self.busy).on_click(
                                    cx.listener(|this, _, _, cx| {
                                        this.transfer.attachments = None;
                                        cx.notify();
                                    }),
                                ),
                            )
                        }),
                )
                .child(hint(tr("import_optional"), cx))
                .child(self.field("import_notes_password", &self.fields.password, true, cx))
                .child(
                    self.confirm("import_preview", cx)
                        .disabled(self.busy || self.transfer.source.is_none()),
                )
        }
    }
}
