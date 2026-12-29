//! Animation state belongs to the window. Never retain a previous editor or password field.
use super::*;
use gpui_kit::base::{Spring, Transition, spring, transition};
use std::collections::HashMap;

pub(super) const HOVER: Duration = Duration::from_millis(100);
pub(super) const SELECT: Duration = Duration::from_millis(120);
pub(super) const FORMAT: Duration = Duration::from_millis(160);
pub(super) const REVEAL: Duration = Duration::from_millis(180);
pub(super) const NAVIGATE: Duration = Duration::from_millis(220);
pub(super) const REORDER: Duration = Duration::from_millis(240);

pub(super) fn branch(id: &str, open: bool, window: &mut Window, cx: &mut App) -> f32 {
    spring(
        (id.to_owned(), "expand"),
        f32::from(open),
        Spring::new(if open { NAVIGATE } else { REVEAL }),
        window,
        cx,
    )
    .clamp(0., 1.)
}

#[derive(Default, Clone, Copy)]
pub(super) struct PageMotion {
    pub x: f32,
    pub opacity: f32,
    pub dim: f32,
}

impl PageMotion {
    pub fn sample(page: &Page, window: &mut Window, cx: &mut App) -> Self {
        let confirmation = matches!(
            page,
            Page::Purge
                | Page::EmptyTrash
                | Page::DeleteTag(_)
                | Page::DeleteFolder(_)
                | Page::RemoveAttachment(_)
        );
        let depth = match page {
            Page::Library => 0.,
            Page::Appearance
            | Page::Upgrade
            | Page::Language
            | Page::MasterPassword
            | Page::Backups
            | Page::Import
            | Page::AddAttachment(_)
            | Page::AttachmentPassword(_)
            | Page::Export(_) => 2.,
            Page::WebDav
            | Page::SaveRecovery
            | Page::ConfirmRecovery
            | Page::UpgradePassword
            | Page::Upgrading
            | Page::Verifying => 3.,
            _ if confirmation => 0.,
            _ => 1.,
        };
        let offset = depth - transition("page-depth", depth, Transition::new(NAVIGATE), window, cx);
        let dim = transition(
            "confirm-backdrop",
            f32::from(confirmation),
            Transition::new(REVEAL),
            window,
            cx,
        );
        let offset = if confirmation {
            0.
        } else {
            offset.clamp(-1., 1.)
        };
        Self {
            x: offset * 20.,
            opacity: if confirmation { dim } else { 1. - offset.abs() },
            dim,
        }
    }
}

// The wrapper listens for hover so the button's own listener remains available
// to GPUI's managed tooltip, including keyboard dismissal and anchor tracking.
fn hover(
    key: &str,
    window: &mut Window,
    cx: &mut App,
) -> (f32, impl Fn(&bool, &mut Window, &mut App) + 'static) {
    let state =
        window.use_keyed_state(SharedString::from(format!("hover:{key}")), cx, |_, _| false);
    let p = transition(
        (key.to_owned(), "hover"),
        f32::from(*state.read(cx)),
        Transition::new(HOVER),
        window,
        cx,
    );
    (p, move |value, _, cx| {
        state.update(cx, |hovered, cx| {
            *hovered = *value;
            cx.notify();
        })
    })
}

#[derive(IntoElement)]
pub(super) struct Highlight {
    pub key: String,
    pub active: bool,
    pub color: Hsla,
    pub row: AnyElement,
}

impl RenderOnce for Highlight {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let (hovered, on_hover) = hover(&self.key, window, cx);
        let active = transition(
            (self.key.clone(), "active"),
            f32::from(self.active),
            Transition::new(cx.theme().motion.duration_fast),
            window,
            cx,
        );
        div()
            .id(SharedString::from(self.key))
            .flex_shrink_0()
            .mx_2()
            .rounded_md()
            .child(self.row)
            .bg(self.color.opacity(active.max(hovered)))
            .on_hover(on_hover)
    }
}

#[derive(IntoElement)]
pub(super) struct Tool(pub &'static str, pub Glyph, pub Button);

impl RenderOnce for Tool {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let (p, on_hover) = hover(self.0, window, cx);
        let theme = cx.theme();
        let color = appearance::function_color(&self.1, cx);
        let fg = color.unwrap_or(theme.foreground);
        let bg = color.map_or(theme.accent, |t| t.opacity(0.1));
        let style = gpui_component::button::ButtonCustomVariant::new(cx)
            .foreground(
                fg.blend(
                    theme
                        .accent_foreground
                        .opacity(p * if color.is_some() { 0.12 } else { 1. }),
                ),
            )
            .hover(theme.transparent)
            .active(color.map_or(theme.secondary, |t| t.opacity(0.2)));
        div()
            .id(SharedString::from(format!("toolbar:{}", self.0)))
            .rounded(theme.radius)
            .bg(bg.opacity(p))
            .on_hover(on_hover)
            .child(self.2.custom(style))
    }
}

// Rows are virtualized. Keep only coordinates and indices into the *current*
// catalog, never a second copy of a title, a snippet or a decrypted draft.
pub(super) struct PreviousRows {
    duration: Duration,
    rows: HashMap<String, (usize, f32)>,
}

impl PreviousRows {
    // Capture the current positions only after the vault accepts the change.
    // A new action can interrupt an unfinished reorder.
    pub fn capture(desktop: &Desktop, duration: Duration, cx: &Context<Desktop>) -> Option<Self> {
        if duration.is_zero() || cx.reduce_motion() || desktop.page != Page::Library {
            return None;
        }
        let motion = desktop.list_motion.as_ref();
        let p = motion.map_or(1., |m| m.progress(cx));
        let rows = desktop
            .visible
            .iter()
            .enumerate()
            .map(|(index, i)| {
                let position = motion.map_or(index as f32, |m| m.position(index, p));
                (desktop.entries[*i].id.clone(), (index, position))
            })
            .collect();
        Some(Self { rows, duration })
    }
}

pub(super) struct ListMotion {
    start: Instant,
    duration: Duration,
    pub count: usize,
    pub origins: Vec<Option<f32>>,
    pub exiting: Vec<(usize, usize, f32)>,
}

impl ListMotion {
    pub fn progress(&self, cx: &Context<Desktop>) -> f32 {
        Desktop::progress(Some(self.start), self.duration, cx)
    }

    pub fn position(&self, index: usize, p: f32) -> f32 {
        let target = index as f32;
        let from = self.origins[index].unwrap_or(target);
        from + (target - from) * p
    }

    // For a batch removal each exiting card also travels up by the
    // number of other removed rows that preceded it.
    pub fn exit_at(&self, index: usize, p: f32) -> Option<(usize, f32)> {
        let preceding = self
            .exiting
            .binary_search_by_key(&index, |(row, _, _)| *row)
            .ok()?;
        let (_, entry, from) = self.exiting[preceding];
        let target = (index - preceding) as f32;
        Some((entry, from + (target - from) * p))
    }

    pub fn between(before: PreviousRows, desktop: &Desktop, cx: &Context<Desktop>) -> Option<Self> {
        if desktop.page != Page::Library || cx.reduce_motion() {
            return None;
        }
        let PreviousRows {
            duration,
            rows: mut previous,
        } = before;
        let count = previous.len().max(desktop.visible.len());
        let origins: Vec<_> = desktop
            .visible
            .iter()
            .map(|i| previous.remove(&desktop.entries[*i].id).map(|(_, pos)| pos))
            .collect();
        if previous.is_empty()
            && origins
                .iter()
                .enumerate()
                .all(|(i, pos)| *pos == Some(i as f32))
        {
            return None;
        }
        let mut exiting = Vec::with_capacity(previous.len());
        if !previous.is_empty() {
            for (i, entry) in desktop.entries.iter().enumerate() {
                if let Some((row, from)) = previous.get(&entry.id) {
                    exiting.push((*row, i, *from));
                }
            }
        }
        exiting.sort_unstable_by_key(|(row, _, _)| *row);
        Some(Self {
            start: cx.background_executor().now(),
            duration,
            count,
            origins,
            exiting,
        })
    }
}
