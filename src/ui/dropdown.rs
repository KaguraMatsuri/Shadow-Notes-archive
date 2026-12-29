use super::*;
use gpui_component::{menu::PopupMenu, popover::Popover};
use gpui_kit::base::transition;

// The stock dropdown unmounts immediately on dismissal. Keep the native
// PopupMenu alive until the fade finishes, including on Escape.
#[derive(Default)]
struct State {
    open: bool,
    menu: Option<Entity<PopupMenu>>,
}

type Builder = Box<dyn Fn(PopupMenu, &mut Window, &mut Context<PopupMenu>) -> PopupMenu>;

#[derive(IntoElement)]
pub(super) struct Dropdown {
    key: &'static str,
    trigger: Button,
    build: Builder,
}

pub(super) fn dropdown<F>(key: &'static str, trigger: Button, build: F) -> Dropdown
where
    F: Fn(PopupMenu, &mut Window, &mut Context<PopupMenu>) -> PopupMenu + 'static,
{
    Dropdown {
        key,
        trigger,
        build: Box::new(build),
    }
}

impl RenderOnce for Dropdown {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let state = window.use_keyed_state(
            SharedString::from(format!("dropdown-state:{}", self.key)),
            cx,
            |_, _| State::default(),
        );
        let open = state.read(cx).open;
        // Sample the outgoing curve before retargeting on a reversal.
        let progress = transition(
            (self.key, "dropdown-fade"),
            f32::from(open),
            motion::fade(open, 180, 110),
            window,
            cx,
        );
        let mounted = open || progress > 0.;
        if !mounted && state.read(cx).menu.is_some() {
            state.update(cx, |s, _| s.menu = None);
        }
        // During exit the popover is mounted for painting, so another trigger
        // press reports "close" even though the user's target is open again.
        let exiting = !open && mounted;
        let toggle = state.clone();
        let build = self.build;
        Popover::new(SharedString::from(format!("dropdown:{}", self.key)))
            .trigger(self.trigger)
            .appearance(false)
            .overlay_closable(false)
            .open(mounted)
            .on_open_change(move |open, window, cx| {
                toggle.update(cx, |s, _| {
                    s.open = *open || (exiting && !window.last_input_was_keyboard());
                    if s.open {
                        s.menu = None;
                    }
                });
                window.refresh();
            })
            .content(move |_, window, cx| {
                let menu = state.read(cx).menu.clone().unwrap_or_else(|| {
                    let menu = PopupMenu::build(window, cx, &build);
                    menu.focus_handle(cx).focus(window, cx);
                    let weak = state.downgrade();
                    window
                        .subscribe(&menu, cx, move |menu, _: &DismissEvent, window, cx| {
                            let _ = weak.update(cx, |s, _| {
                                if s.menu.as_ref() == Some(&menu) {
                                    s.open = false;
                                }
                            });
                            window.refresh();
                        })
                        .detach();
                    state.update(cx, |s, _| s.menu = Some(menu.clone()));
                    menu
                });
                div()
                    .id("menu-surface")
                    .test_support()
                    .opacity(progress)
                    .relative()
                    .top(px(-8. * (1. - progress)))
                    .child(menu)
                    .when(!open, |view| {
                        view.child(div().absolute().inset_0().occlude())
                    })
            })
    }
}
