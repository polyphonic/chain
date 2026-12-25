import XCTest
import Crypto
@testable import ChainCore

final class UnifiedModelTests: XCTestCase {
    func testNamesUseDisplayCategoriesAndPreserveTitle() {
        XCTAssertEqual(KeychainNaming.vault("Personal"), "Chain • Personal")
        XCTAssertEqual(KeychainNaming.item(vault: "Personal", category: .secureNote, title: "Secure Note Instructions"),
            "Chain • Personal • Secure Note • Secure Note Instructions")
        XCTAssertEqual(Category.wifi.keychainKind, "Chain Wi-Fi Password")
        for category in Category.allCases {
            XCTAssertTrue(category.keychainKind.hasPrefix("Chain "))
        }
    }
    func testPasskeyRoundTripAndAgentDenial() throws {
        let key = StoredPasskey(credentialID: Data(repeating: 1, count: 32), relyingParty: "example.test", userName: "synthetic",
            userHandle: Data([1, 2]), privateKey: P256.Signing.PrivateKey().rawRepresentation, lastUsedAt: Date(timeIntervalSince1970: 100))
        let item = try key.record().item(id: key.id, now: key.createdAt)
        XCTAssertEqual(try StoredPasskey(item: Codec.decode(SecretItem.self, Codec.encode(item))), key)
        XCTAssertTrue(item.fieldType("privateKey").concealed)
        XCTAssertFalse(item.summary.category.agentReadable)
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        try access.create(item, caller: .human)
        XCTAssertThrowsError(try access.grant(Grant(agent: "synthetic", itemIDs: [key.id], fields: ["privateKey"], expiresAt: Date().addingTimeInterval(60)), caller: .human))
        var fields = item.fields; fields["privateKey"] = "invalid"
        XCTAssertThrowsError(try CredentialRecord(label: "Synthetic", category: .passkey, fields: fields))
        XCTAssertThrowsError(try CredentialRecord(label: "Synthetic", category: .passkey, fields: item.fields, fieldTypes: ["privateKey": .plaintext]))
        XCTAssertThrowsError(try CredentialRecord(label: "Synthetic", category: .passkey, fields: item.fields, storagePolicy: .localOnly))
    }
    func testOTPURIAndDeviceOnlyLinkedImport() throws {
        let profile = try TOTPCredential(secret: "JBSWY3DPEHPK3PXP", algorithm: .sha256, digits: 8, period: 60, issuer: "Example & Test", account: "synthetic@example.test")
        let decoded = try TOTPCredential(uri: profile.uri)
        XCTAssertEqual(try profile.code(time: Date(timeIntervalSince1970: 123)), try decoded.code(time: Date(timeIntervalSince1970: 123)))
        let colon = try TOTPCredential(secret: profile.secret, issuer: "Synthetic:issuer", account: "account:part")
        XCTAssertEqual(try TOTPCredential(uri: colon.uri).account, colon.account)
        XCTAssertEqual(try TOTPCredential(uri: colon.uri).issuer, colon.issuer)
        XCTAssertEqual(decoded.issuer, profile.issuer); XCTAssertEqual(decoded.account, profile.account)
        let store = MemoryStore(), access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let owned = AccessController(store: store, audit: MemoryAudit())
        let login = try CredentialRecord(label: "Synthetic", category: .password, fields: ["password": "synthetic"], storagePolicy: .localOnly).item()
        try owned.create(login, caller: .human)
        let otp = try owned.importOTP(uri: profile.uri, label: "Synthetic", loginID: login.summary.id, storagePolicy: .localOnly, caller: .human)
        XCTAssertEqual(otp.item.storagePolicy, .localOnly)
        XCTAssertEqual(otp.item.summary.linkedLoginID, login.summary.id)
        XCTAssertEqual(try TOTPCredential(item: otp.item).uri, profile.uri)
        let synced = try CredentialRecord(label: "Synced", category: .password, fields: ["password": "synthetic"]).item()
        try owned.create(synced, caller: .human)
        XCTAssertThrowsError(try owned.linkOTP(otp.item.summary.id, loginID: synced.summary.id, caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .conflict)
        }
        XCTAssertThrowsError(try owned.importOTP(uri: profile.uri, label: "Other", loginID: login.summary.id, caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .conflict)
        }
        XCTAssertEqual(try store.read(otp.item.summary.id).summary.linkedLoginID, login.summary.id)
        XCTAssertEqual(try store.summaries().count, 3)
        XCTAssertThrowsError(try access.importOTP(uri: profile.uri, label: "Synthetic", loginID: UUID(), storagePolicy: .localOnly, caller: .human))
    }
}
