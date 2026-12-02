#if os(macOS)
import AppKit
import ChainCore

/// Public macOS workspace notifications. The parent app must also send session.lock
/// on its own lock/screen-lock transition; session-inactive is not every screen lock.
@available(macOSApplicationExtension, unavailable)
@MainActor public final class OwnerSessionMonitor {
    private var observers: [NSObjectProtocol] = []
    public convenience init(session: OwnerSession) {
        self.init(onLock: { reason in session.lock(reason: reason) })
    }
    public init(onLock: @escaping @MainActor @Sendable (String) -> Void) {
        let center = NSWorkspace.shared.notificationCenter
        for (name, reason) in [(NSWorkspace.willSleepNotification, "sleep"),
                               (NSWorkspace.screensDidSleepNotification, "displaySleep"),
                               (NSWorkspace.sessionDidResignActiveNotification, "sessionInactive")] {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { _ in
                MainActor.assumeIsolated { onLock(reason) }
            })
        }
    }
    public func stop() {
        observers.forEach { NSWorkspace.shared.notificationCenter.removeObserver($0) }
        observers = []
    }
}
#endif
