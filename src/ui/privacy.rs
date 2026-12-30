//! Native notifications are delivered on the main queue. Defer GPUI updates to
//! its executor to avoid re-entering a window during an AppKit notification.
use super::*;
use gpui_kit::base::async_util::{Sender, unbounded};
use std::sync::OnceLock;

unsafe extern "C" {
    fn shadow_privacy_install(lock: extern "C" fn());
    fn shadow_privacy_finish();
    fn shadow_secure_input(wanted: i32);
}

static SIGNAL: OnceLock<Sender<()>> = OnceLock::new();

extern "C" fn suspend() {
    if let Some(tx) = SIGNAL.get() {
        let _ = tx.try_send(());
    }
}

pub(super) fn install(window: &mut Window, cx: &mut Context<Desktop>) {
    let (tx, rx) = unbounded();
    if SIGNAL.set(tx).is_err() {
        return;
    }
    // SAFETY: GPUI runs here on the main thread; the callback is static.
    unsafe { shadow_privacy_install(suspend) };
    cx.spawn_in(window, async move |weak, cx| {
        while rx.recv().await.is_ok() {
            if weak
                .update_in(cx, |this, window, cx| this.suspend_session(window, cx))
                .is_err()
            {
                break;
            }
        }
    })
    .detach();
    cx.on_release(|_, _| input(false)).detach();
}

pub(super) fn input(wanted: bool) {
    // SAFETY: Only called by main-thread focus and lifecycle handlers.
    unsafe { shadow_secure_input(wanted.into()) }
}

pub(super) fn finish(window: &mut Window) {
    // Keep the native cover until GPUI has replaced the previous Metal frame.
    window.on_next_frame(|_, _| {
        // SAFETY: the next frame runs on the AppKit thread.
        unsafe { shadow_privacy_finish() }
    });
}
