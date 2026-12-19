import XCTest
import Security
import ChainCore
@testable import ChainApple

final class NativeStoragePolicyTests: XCTestCase {
    func testLocalNativeQueriesNeverSilentlyEnableSync() throws {
        let store = KeychainStore()
        XCTAssertEqual(store.query("record", policy: .localOnly)[kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertEqual(store.query("record", policy: nil)[kSecAttrSynchronizable as String] as? String, kSecAttrSynchronizableAny as String)
        let local = try store.storageAttributes(.localOnly)
        XCTAssertEqual(local[kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertEqual(local[kSecAttrAccessible as String] as? String, kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        XCTAssertEqual(try store.storageAttributes(.iCloud)[kSecAttrSynchronizable as String] as? Bool, true)
        XCTAssertThrowsError(try KeychainStore(disposableFixture: "chain.fixture.v1").storageAttributes(.localOnly))
    }
}
