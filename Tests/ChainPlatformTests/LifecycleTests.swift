import XCTest
import AppKit
@testable import ChainApple

final class LifecycleTests: XCTestCase {
    @MainActor func testWorkspaceEventsInvalidateHostAndStopRemovesObservers() {
        var reasons: [String] = []
        let monitor = OwnerSessionMonitor(onLock: { reasons.append($0) })
        let center = NSWorkspace.shared.notificationCenter
        for event in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification,
                      NSWorkspace.sessionDidResignActiveNotification] { center.post(name: event, object: nil) }
        XCTAssertEqual(reasons, ["sleep", "displaySleep", "sessionInactive"])
        monitor.stop()
        center.post(name: NSWorkspace.willSleepNotification, object: nil)
        XCTAssertEqual(reasons.count, 3)
    }
}
