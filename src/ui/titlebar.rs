//! AppKit handles the native title bar. Keep a restore frame only for the
//! system Fill action, which can leave a window filled on repeated clicks.
use block2::RcBlock;
use objc2::{
    class, msg_send,
    rc::Retained,
    runtime::{AnyObject, Bool},
};
use objc2_foundation::{NSPoint, NSRect, NSString, NSUserDefaults};
use std::{cell::Cell, ptr};

pub(super) struct Monitor(Retained<AnyObject>);

#[derive(Default, Clone, Copy)]
struct Fill {
    original: Option<NSRect>,
    window: isize,
}

impl Fill {
    fn double_click(&mut self, window: isize, current: NSRect, visible: NSRect) -> Option<NSRect> {
        let filled = (current.size.width - visible.size.width).abs() <= 32.
            && (current.size.height - visible.size.height).abs() <= 32.
            && (current.origin.x - visible.origin.x).abs() <= 16.
            && (current.origin.y - visible.origin.y).abs() <= 16.;
        let restore = self
            .original
            .take()
            .filter(|old| self.window == window && filled && *old != current);
        self.window = window;
        if restore.is_none() && !filled {
            self.original = Some(current);
        }
        restore
    }
}

impl Monitor {
    pub fn install() -> Option<Self> {
        // AppKit local monitors run on the main thread and see only this app's
        // events. The event and its window are borrowed for this callback only.
        let state = Cell::new(Fill::default());
        let handler = RcBlock::new(move |event: *mut AnyObject| -> *mut AnyObject {
            unsafe {
                let count: isize = msg_send![event, clickCount];
                if count != 2 {
                    return event;
                }
                let window: *mut AnyObject = msg_send![event, window];
                if window.is_null() {
                    return event;
                }
                let title: Retained<NSString> = msg_send![window, title];
                if title.to_string() != super::NAME {
                    return event;
                }
                let style: usize = msg_send![window, styleMask];
                if style & (1 << 14) != 0 {
                    return event;
                }
                let frame: NSRect = msg_send![window, frame];
                let content: NSRect = msg_send![window, contentRectForFrameRect: frame];
                let point: NSPoint = msg_send![event, locationInWindow];
                if point.y < content.size.height || point.y >= frame.size.height {
                    return event;
                }
                let action = NSUserDefaults::standardUserDefaults()
                    .stringForKey(&NSString::from_str("AppleActionOnDoubleClick"));
                if action.is_none_or(|s| s.to_string() != "Fill") {
                    state.set(Fill::default());
                    return event;
                }
                let screen: *mut AnyObject = msg_send![window, screen];
                if screen.is_null() {
                    return event;
                }
                let visible: NSRect = msg_send![screen, visibleFrame];
                let number: isize = msg_send![window, windowNumber];
                let mut fill = state.get();
                let restore = fill.double_click(number, frame, visible);
                state.set(fill);
                if let Some(original) = restore {
                    let _: () = msg_send![window, setFrame: original, display: Bool::YES, animate: Bool::YES];
                    return ptr::null_mut();
                }
                event
            }
        });
        // NSEventMaskLeftMouseDown. AppKit copies the block and owns it until removal.
        let token: Option<Retained<AnyObject>> = unsafe {
            msg_send![class!(NSEvent), addLocalMonitorForEventsMatchingMask: 2usize, handler: &*handler]
        };
        token.map(Self)
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        // SAFETY: the token came from addLocalMonitor and is removed exactly once.
        unsafe {
            let _: () = msg_send![class!(NSEvent), removeMonitor: &*self.0];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use objc2_foundation::NSSize;

    #[test]
    fn fill_restores_only_the_same_window_and_respects_manual_resize() {
        let rect = |w, h| NSRect::new(NSPoint::new(12., 12.), NSSize::new(w, h));
        let screen = rect(1800., 1100.);
        let small = rect(1180., 780.);
        let mut fill = Fill::default();
        assert_eq!(fill.double_click(1, small, screen), None);
        assert_eq!(fill.double_click(1, screen, screen), Some(small));
        assert_eq!(fill.double_click(1, small, screen), None);
        let resized = rect(1300., 940.);
        assert_eq!(fill.double_click(1, resized, screen), None);
        assert_eq!(fill.double_click(1, screen, screen), Some(resized));
        assert_eq!(fill.double_click(1, small, screen), None);
        assert_eq!(fill.double_click(2, screen, screen), None);
    }
}
