import AppKit
import Carbon

// One GPUI window. Keep the cover outside its Metal surface, including native video.
@MainActor private final class Privacy {
    static let shared = Privacy()
    private let cover = NSView()
    private weak var window: NSWindow?
    private var secure = false
    private var requested = false
    private var pending = false

    private var visible: Bool {
        NSApp.isActive && window?.isKeyWindow == true && !pending
    }

    func updateInput(_ wanted: Bool) {
        requested = wanted
        let active = wanted && visible
        guard active != secure else { return }
        if (active ? EnableSecureEventInput() : DisableSecureEventInput()) == noErr {
            secure = active
        }
    }

    private func refresh() {
        updateInput(requested)
        guard let content = window?.contentView else { return }
        if visible {
            cover.removeFromSuperview()
        } else if cover.superview == nil {
            cover.frame = content.bounds
            cover.autoresizingMask = [.width, .height]
            cover.wantsLayer = true
            cover.layer?.backgroundColor = NSColor.windowBackgroundColor.cgColor
            cover.layer?.zPosition = 10000
            content.addSubview(cover, positioned: .above, relativeTo: nil)
        }
    }

    func finish() {
        pending = false
        refresh()
    }

    func install(_ lock: @escaping @convention(c) () -> Void) {
        window = NSApp.mainWindow
        let center = NotificationCenter.default
        for name in [NSApplication.didResignActiveNotification, NSApplication.didBecomeActiveNotification] {
            _ = center.addObserver(forName: name, object: nil, queue: .main) { _ in
                MainActor.assumeIsolated { self.refresh() }
            }
        }
        for name in [NSWindow.didBecomeMainNotification, NSWindow.didResignKeyNotification,
                     NSWindow.didBecomeKeyNotification] {
            _ = center.addObserver(forName: name, object: nil, queue: .main) { notification in
                MainActor.assumeIsolated {
                    guard let candidate = notification.object as? NSWindow,
                          !(candidate is NSPanel) else { return }
                    if self.window == nil { self.window = candidate }
                    if candidate === self.window { self.refresh() }
                }
            }
        }
        let suspend: @Sendable (Notification) -> Void = { _ in
            MainActor.assumeIsolated {
                if !self.pending {
                    self.pending = true
                    self.refresh()
                    lock()
                }
            }
        }
        let workspace = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            _ = workspace.addObserver(forName: name, object: nil, queue: .main, using: suspend)
        }
        // A lock notification is only allowed to revoke access, never to grant it.
        _ = DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main, using: suspend)
        refresh()
    }
}

@MainActor @_cdecl("shadow_privacy_install")
public func installPrivacy(_ lock: @escaping @convention(c) () -> Void) {
    Privacy.shared.install(lock)
}

@MainActor @_cdecl("shadow_privacy_finish")
public func finishPrivacy() { Privacy.shared.finish() }

@MainActor @_cdecl("shadow_secure_input")
public func secureInput(_ wanted: Int32) { Privacy.shared.updateInput(wanted != 0) }
