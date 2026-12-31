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
        let mut rows = v_flex().gap_3();
        // The zero value keeps the defaults for preference files predating appearance settings.
        for (key, choices, current) in [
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
    pub(super) fn command_palette(
        &self,
        state: &Entity<CommandState>,
        progress: f32,
        cx: &Context<Self>,
    ) -> Div {
        let weak = cx.weak_entity();
        let cancel = weak.clone();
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
                            .items(Self::commands().into_iter().map(|(key, _, action)| {
                                CommandItem::new().label(tr(key)).action(action)
                            }))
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
