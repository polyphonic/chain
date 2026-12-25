import XCTest
import Security
import ChainCore
@testable import ChainApple

final class NativeStoragePolicyTests: XCTestCase {
    func testNewCredentialsRequireICloudAndCannotImpersonateSignerReferences() throws {
        let store = KeychainStore()
        let fields = ["value": String(repeating: "A", count: 40)]
        try store.validateInsertion(SecretItem(label: "Synthetic", category: .secureNote, fields: fields))
        for metadata: [String: JSONValue] in [[:], ["openPGPSignerV1": .object(["fingerprint": .string(fields["value"]!)])]] {
            let item = try SecretItem(label: "OpenPGP: synthetic", category: .secureNote,
                                      fields: fields, metadata: metadata, storagePolicy: .localOnly)
            XCTAssertThrowsError(try store.validateInsertion(item)) { XCTAssertEqual($0 as? ChainError, .localCustodyUnsupported) }
        }
    }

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
