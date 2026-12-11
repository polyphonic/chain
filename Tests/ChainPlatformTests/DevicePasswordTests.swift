import XCTest
@testable import ChainApple

final class DevicePasswordTests: XCTestCase {
    func testPasswordReminderRequiresFirstUnlockAndExpiresAtSevenDays() {
        let now = Date()
        let week: TimeInterval = 7 * 24 * 3600
        XCTAssertTrue(AppleDeviceAuthenticator.passwordDue(lastVerified: nil, now: now))
        XCTAssertFalse(AppleDeviceAuthenticator.passwordDue(lastVerified: now, now: now))
        XCTAssertFalse(AppleDeviceAuthenticator.passwordDue(lastVerified: now.addingTimeInterval(1 - week), now: now))
        XCTAssertTrue(AppleDeviceAuthenticator.passwordDue(lastVerified: now.addingTimeInterval(-week), now: now))
        XCTAssertTrue(AppleDeviceAuthenticator.passwordDue(lastVerified: now.addingTimeInterval(1), now: now))
    }
}
