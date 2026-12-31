use super::*;
use gpui_component::{
    Theme, ThemeMode,
    command::{Command, CommandItem, CommandState},
    menu::PopupMenuItem,
    resizable::{ResizablePanelGroup, h_resizable, resizable_panel},
};
use shadow_notes::Appearance;

pub(super) fn function_color(icon: &Glyph, cx: &App) -> Option<Hsla> {
    let (light, dark) = match icon {
        Glyph::Tag | Glyph::Hash => (0x9254F5, 0xC49AFF),
        Glyph::Pin | Glyph::PinOff => (0xEE8800, 0xFFC15C),
        Glyph::Paperclip | Glyph::FileCode | Glyph::Download => (0x1680FF, 0x65B5FF),
        Glyph::ListChecks => (0x0CA66B, 0x5DE6AD),
        Glyph::Archive | Glyph::ArchiveRestore => (0x009DA6, 0x56E4EB),
        Glyph::Trash => (0xF04455, 0xFF8993),
        _ => return None,
    };
    Some(rgb(if cx.theme().is_dark() { dark } else { light }).into())
}

pub(super) fn set_theme(mode: u8, window: &mut Window, cx: &mut App) {
    match mode {
        1 => Theme::change(ThemeMode::Light, Some(window), cx),
        2 => Theme::change(ThemeMode::Dark, Some(window), cx),
        _ => Theme::sync_system_appearance(Some(window), cx),
    }
    let theme = Theme::global_mut(cx);
    let border = if theme.is_dark() { 0x383838 } else { 0xE5E5E5 };
    let ring = if theme.is_dark() { 0xA3A3A3 } else { 0x737373 };
    theme.radius = px(6.);
    theme.radius_lg = px(10.);
    theme.border = rgb(border).into();
    theme.input = theme.border;
    theme.ring = rgb(ring).into();
    theme.motion.duration_fast = Duration::from_millis(150);
    theme.motion.duration_normal = Duration::from_millis(200);
    theme.motion.distance_short = rems(0.25);
}
impl Desktop {
    fn save_appearance(
        &mut self,
        appearance: Appearance,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let next = shadow_notes::ListPreferences {
            appearance,
            ..self.list_options
        };
        if let Err(e) = self.vault.save_list_preferences(&next) {
            self.fail(e, "save_failed", cx);
            return;
        }
        if appearance.theme != self.list_options.appearance.theme {
            set_theme(appearance.theme, window, cx);
        }
        if appearance.paragraph_gap != self.list_options.appearance.paragraph_gap
            && let Some(d) = &self.draft
        {
            d.body.update(cx, |s, cx| {
                s.set_paragraph_gap(appearance.paragraph_gap.min(2) as usize, cx)
            });
        }
        self.list_options = next;
        cx.notify();
    }

    fn sidebar_width(&self) -> f32 {
        match self.list_options.appearance.sidebar {
            0 => 200.,
            width => width as f32,
        }
    }

    pub(super) fn pane_widths(&self) -> (f32, f32) {
        let a = self.list_options.appearance;
        (
            if self.sidebar_collapsed {
                0.
            } else {
                self.sidebar_width()
            },
            if a.list == 0 { 288. } else { a.list as f32 },
        )
    }

    pub(super) fn panes(&self, window: &mut Window, cx: &mut Context<Self>) -> ResizablePanelGroup {
        let (_, list) = self.pane_widths();
        let weak = cx.weak_entity();
        h_resizable("library-panes")
            .child(
                resizable_panel()
                    .visible(!self.sidebar_collapsed)
                    .size(px(self.sidebar_width()))
                    .size_range(px(160.)..px(f32::MAX))
                    .fixed()
                    .child(self.sidebar(window, cx)),
            )
            .child(
                resizable_panel()
                    .size(px(list))
                    .size_range(px(220.)..px(f32::MAX))
                    .fixed()
                    .child(self.note_list(cx)),
            )
            .on_resize(move |state, window, cx| {
                if let [left, list, _] = state.read(cx).sizes().as_slice() {
                    let sidebar = f32::from(*left).round() as u16;
                    let list = f32::from(*list).round() as u16;
                    let _ = weak.update(cx, |this, cx| {
                        this.save_appearance(
                            Appearance {
                                sidebar: if this.sidebar_collapsed {
                                    this.list_options.appearance.sidebar
                                } else {
                                    sidebar
                                },
                                list,
                                ..this.list_options.appearance
                            },
                            window,
                            cx,
                        )
                    });
                }
            })
    }

    pub(super) fn appearance(&self, cx: &Context<Self>) -> Div {
        let a = self.list_options.appearance;
        let owner = cx.weak_entity();
        let label = family(a, cx)
            .map(|name| name.to_string())
            .unwrap_or_else(|| tr("auto"));
        let mut rows =
            v_flex()
                .gap_3()
                .child(h_flex().justify_between().child(tr("font")).child(
                    super::dropdown::dropdown(
                        "font",
                        Button::new("font").max_w(px(260.)).label(label),
                        move |mut menu, _, cx| {
                            menu = menu.scrollable(true);
                            for (id, name) in
                                std::iter::once((0, tr("auto"))).chain(families(cx).iter().cloned())
                            {
                                let weak = owner.clone();
                                menu = menu.item(
                                    PopupMenuItem::new(name)
                                        .checked(!a.mono && id == a.font_id)
                                        .on_click(move |_, window, cx| {
                                            let _ = weak.update(cx, |this, cx| {
                                                this.save_appearance(
                                                    Appearance {
                                                        font_id: id,
                                                        mono: false,
                                                        ..this.list_options.appearance
                                                    },
                                                    window,
                                                    cx,
                                                )
                                            });
                                        }),
                                );
                            }
                            menu
                        },
                    ),
                ));
        // The zero value keeps the defaults for preference files predating appearance settings.
        for (key, choices, current) in [
            (
                "font_weight",
                &["regular", "weight_medium", "semibold", "bold"][..],
                a.weight,
            ),
            (
                "paragraph_gap",
                &["none", "normal", "large"][..],
                a.paragraph_gap,
            ),
            ("themes", &["auto", "light", "dark"][..], a.theme),
            (
                "font_size",
                &["normal", "extra_small", "small", "medium", "large"],
                a.font_size,
            ),
            (
                "line_height",
                &["normal", "none", "tight", "snug", "relaxed", "loose"],
                a.line_height,
            ),
            (
                "editor_width",
                &["full_width", "narrow", "wide", "dynamic"],
                a.width,
            ),
        ] {
            let weak = cx.weak_entity();
            let current = if current as usize >= choices.len() {
                0
            } else {
                current
            };
            rows = rows.child(h_flex().justify_between().child(tr(key)).child(
                super::dropdown::dropdown(
                    key,
                    Button::new(key).label(tr(choices[current as usize])),
                    move |mut menu, _, _| {
                        for (index, choice) in choices.iter().enumerate() {
                            let w = weak.clone();
                            let value = index as u8;
                            menu = menu.item(
                                PopupMenuItem::new(tr(choice))
                                    .checked(value == current)
                                    .on_click(move |_, window, cx| {
                                        let _ = w.update(cx, |this, cx| {
                                            let mut a = this.list_options.appearance;
                                            match key {
                                                "font_weight" => a.weight = value,
                                                "paragraph_gap" => a.paragraph_gap = value,
                                                "themes" => a.theme = value,
                                                "font_size" => a.font_size = value,
                                                "line_height" => a.line_height = value,
                                                _ => a.width = value,
                                            }
                                            this.save_appearance(a, window, cx);
                                        });
                                    }),
                            );
                        }
                        menu
                    },
                ),
            ));
        }
        rows.child(
            Checkbox::new("mono")
                .label(tr("mono"))
                .checked(a.mono)
                .on_change(cx.listener(|this, checked, window, cx| {
                    this.save_appearance(
                        Appearance {
                            mono: *checked,
                            ..this.list_options.appearance
                        },
                        window,
                        cx,
                    )
                })),
        )
    }

    fn commands() -> [(&'static str, &'static str, Box<dyn Action>); 7] {
        [
            ("new_note", "⌘N", Box::new(NewNote)),
            ("save", "⌘S", Box::new(Save)),
            ("search", "⌘F", Box::new(SearchNotes)),
            ("settings", "⌘,", Box::new(Settings)),
            ("shortcuts", "⌘/", Box::new(Shortcuts)),
            ("lock", "⇧⌘L", Box::new(Lock)),
            ("quit", "⌘Q", Box::new(Quit)),
        ]
    }
    pub(super) fn shortcuts(&self) -> Div {
        let mut rows = v_flex().gap_3();
        for (key, shortcut) in Self::commands()
            .into_iter()
            .map(|(k, s, _)| (k, s))
            .chain([("palette", "⇧⌘;")])
        {
            rows = rows.child(h_flex().justify_between().child(tr(key)).child(shortcut));
        }
        for (op, _, keys) in super::format::KEYS {
            rows = rows.child(h_flex().justify_between().child(op.label()).child(*keys));
        }
        rows
    }
    pub(super) fn toggle_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.unlocked || self.busy || self.page != Page::Library {
            return;
        }
        if self.palette.is_some() && !self.palette_closing {
            self.palette_closing = true;
            self.focus.focus(window, cx);
        } else {
            let state = cx.new(|cx| CommandState::new(window, cx));
            state.update(cx, |model, cx| model.focus(window, cx));
            self.palette_closing = false;
            self.palette = Some(state);
        }
        cx.notify();
    }
    pub(super) fn note_tool(&mut self, page: Page, window: &mut Window, cx: &mut Context<Self>) {
        if self.unlocked
            && !self.busy
            && self.page == Page::Library
            && self.draft.as_ref().is_some_and(|draft| {
                let entry = &draft.note.entry;
                !entry.trashed && (!entry.read_only || page != Page::Created)
            })
        {
            self.go(page, window, cx);
        }
    }

    pub(super) fn command_palette(
        &self,
        state: &Entity<CommandState>,
        progress: f32,
        cx: &Context<Self>,
    ) -> Div {
        let weak = cx.weak_entity();
        let cancel = weak.clone();
        let mut commands = Self::commands()
            .into_iter()
            .map(|(key, _, action)| CommandItem::new().label(tr(key)).action(action))
            .collect::<Vec<_>>();
        commands.push(
            CommandItem::new()
                .label(tr("folders"))
                .action(Box::new(ToggleFolders)),
        );
        commands.push(
            CommandItem::new()
                .label(tr("appearance"))
                .action(Box::new(AppearanceSettings)),
        );
        if let Some(draft) = &self.draft
            && !draft.note.entry.trashed
        {
            if !draft.note.entry.read_only {
                commands.push(
                    CommandItem::new()
                        .label(tr("created"))
                        .action(Box::new(NoteDate)),
                );
            }
            commands.push(
                CommandItem::new()
                    .label(tr("tags"))
                    .action(Box::new(NoteTags)),
            );
            commands.push(
                CommandItem::new()
                    .label(tr("attachments"))
                    .action(Box::new(NoteFiles)),
            );
            commands.push(
                CommandItem::new()
                    .label(tr("note_password"))
                    .action(Box::new(NotePassword)),
            );
        }
        if self.can_format() {
            commands.extend(
                super::format::FORMATS
                    .iter()
                    .map(|op| CommandItem::new().label(op.label()).action(Box::new(*op))),
            );
        }
        div()
            .absolute()
            .inset_0()
            .flex()
            .justify_center()
            .pt_16()
            .occlude()
            .child(
                div()
                    .id("palette-surface")
                    .test_support()
                    .opacity(progress)
                    .relative()
                    .top(px(12. * (1. - progress)))
                    .w(px(480.))
                    .h(px(360.))
                    .bg(cx.theme().background)
                    .shadow_lg()
                    .child(
                        Command::new(state)
                            .searchable(true)
                            .filterable(true)
                            .placeholder(tr("search"))
                            .items(commands)
                            .on_cancel(move |window, cx| {
                                let _ = cancel.update(cx, |this, cx| {
                                    this.palette_closing = true;
                                    this.focus.focus(window, cx);
                                    cx.notify();
                                });
                            })
                            .on_confirm(move |_, _, cx| {
                                let _ = weak.update(cx, |this, cx| {
                                    this.palette = None;
                                    cx.notify();
                                });
                            }),
                    ),
            )
    }
}

// Keep the preference copyable and independent of the order of installed fonts.
fn families(cx: &App) -> &'static [(u64, String)] {
    static FAMILIES: std::sync::OnceLock<Vec<(u64, String)>> = std::sync::OnceLock::new();
    FAMILIES.get_or_init(|| {
        use sha2::{Digest, Sha256};
        let mut names = cx.text_system().all_font_names();
        names.retain(|n| !n.is_empty() && !n.starts_with('.'));
        names.sort_unstable();
        names.dedup();
        names
            .into_iter()
            .map(|name| {
                let hash = Sha256::digest(name.as_bytes());
                (u64::from_le_bytes(hash[..8].try_into().unwrap()), name)
            })
            .collect()
    })
}
pub(super) fn family(a: Appearance, cx: &App) -> Option<SharedString> {
    if a.mono {
        return Some(cx.theme().mono_font_family.clone());
    }
    if a.font_id == 0 {
        return None;
    }
    families(cx)
        .iter()
        .find(|(id, _)| *id == a.font_id)
        .map(|(_, name)| name.clone().into())
}
pub(super) fn weight(a: Appearance) -> FontWeight {
    match a.weight {
        1 => FontWeight::MEDIUM,
        2 => FontWeight::SEMIBOLD,
        3 => FontWeight::BOLD,
        _ => FontWeight::NORMAL,
    }
}
pub(super) fn font_rem(a: Appearance) -> f32 {
    match a.font_size {
        1 => 0.75,
        2 => 0.875,
        3 => 1.125,
        4 => 1.25,
        _ => 1.,
    }
}
pub(super) fn leading(a: Appearance) -> f32 {
    match a.line_height {
        1 => 1.,
        2 => 1.25,
        3 => 1.375,
        4 => 1.625,
        5 => 2.,
        _ => 1.5,
    }
}
