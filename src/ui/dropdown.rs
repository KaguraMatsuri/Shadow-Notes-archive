use super::*;
use gpui_component::{menu::PopupMenu, popover::Popover};
use gpui_kit::base::{Presence, Transition};

// The stock dropdown unmounts immediately on dismissal. Keep the native
// PopupMenu alive until Presence finishes its exit, including on Escape.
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
        let motion = Presence::new(self.key, open)
            .transition(Transition::new(if open {
                motion::FORMAT
            } else {
                motion::SELECT
            }))
            .sample(window, cx);
        if !motion.should_render() && state.read(cx).menu.is_some() {
            state.update(cx, |s, _| s.menu = None);
        }
        // During exit the popover is mounted for painting, so another trigger
        // press reports "close" even though the user's target is open again.
        let exiting = !open && motion.should_render();
        let toggle = state.clone();
        let build = self.build;
        Popover::new(SharedString::from(format!("dropdown:{}", self.key)))
            .trigger(self.trigger)
            .appearance(false)
            .overlay_closable(false)
            .open(motion.should_render())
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
                    .opacity(motion.progress)
                    .relative()
                    .top(px(-8. * (1. - motion.progress)))
                    .child(menu)
                    .when(!open, |view| {
                        view.child(div().absolute().inset_0().occlude())
                    })
            })
    }
}
