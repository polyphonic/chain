import XCTest
import Security
import ChainCore
@testable import ChainApple

final class NativeStoragePolicyTests: XCTestCase {
    func testLegacyKeychainTypesOpenWithoutChangingTheStoredHeader() throws {
        for old in ["password", "credit-card", "debit-card"] {
            let isLogin = old == "password"
            let fields = isLogin ? ["password": "synthetic"] : ["number": "4111111111111111", "expiry": "08/2030"]
            let item = try SecretItem(label: "Synthetic", category: isLogin ? .login : .card, fields: fields,
                                      tags: ["Demo"], now: Date(timeIntervalSince1970: 1_800_000_000))
            var payload = try XCTUnwrap(JSONValue.encoded(item).object)
            var summary = try XCTUnwrap(payload["summary"]?.object)
            summary["category"] = .string(old)
            payload["summary"] = .object(summary)
            if !isLogin {
                payload["fields"] = .object(["number": .string(fields["number"]!), "expiryMonth": .string("8"), "expiryYear": .string("2030")])
            }
            let header = try Codec.encode(summary)
            let raw = try Codec.encode(payload)
            XCTAssertThrowsError(try Codec.decode(SecretItem.self, raw))
            XCTAssertThrowsError(try KeychainStore.storedRecord(raw, header: Codec.encode(item.summary)))
            let reviewed = try KeychainStore.storedSummary(header)
            XCTAssertEqual(reviewed, item.summary)
            let opened = try KeychainStore.storedRecord(raw, header: header)
            XCTAssertEqual(opened.summary, reviewed)
            XCTAssertEqual(opened.tags, item.tags)
            if isLogin { XCTAssertEqual(opened.fields, fields) }
            else {
                XCTAssertEqual(opened.fields["expiry"], "08/2030")
                XCTAssertEqual(opened.fields["cardType"], old == "credit-card" ? "credit" : "debit")
                var mixed = payload["fields"]!.object!
                mixed["expiry"] = .string("01/2040")
                payload["fields"] = .object(mixed)
                XCTAssertThrowsError(try KeychainStore.storedRecord(Codec.encode(payload), header: header))
            }
            summary["category"] = .string("future")
            XCTAssertThrowsError(try KeychainStore.storedSummary(Codec.encode(summary)))
        }
    }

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
