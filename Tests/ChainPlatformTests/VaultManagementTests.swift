import XCTest
import Security
@testable import ChainCore
@testable import ChainApple
@testable import ChainCLI

final class VaultManagementTests: XCTestCase {
    func testSharedGroupConfigurationIsExplicitAndValidated() throws {
        let config = try KeychainConfiguration(namespace: "chain.v1", accessGroup: "SYNTHETIC.io.example.chain")
        let q = config.store().query("record", UUID())
        XCTAssertEqual(q[kSecAttrAccessGroup as String] as? String, "SYNTHETIC.io.example.chain")
        XCTAssertEqual(q[kSecAttrSynchronizable as String] as? Bool, true)
        XCTAssertEqual(try Codec.decode(KeychainConfiguration.self, Codec.encode(config)), config)
        for invalid in ["", "*", "$(AppIdentifierPrefix)io.example.chain", "name with spaces", "x\n"] {
            XCTAssertThrowsError(try KeychainConfiguration(accessGroup: invalid))
        }
        XCTAssertThrowsError(try Codec.decode(KeychainConfiguration.self, Data(#"{"namespace":"bad*","accessGroup":null}"#.utf8)))
    }
    func testProductionQueriesAreSyncEligibleAndVaultScoped() throws {
        let first = KeychainStore(), second = KeychainStore(vaultID: UUID())
        let query = first.query("record", UUID()), other = second.query("record")
        XCTAssertEqual(query[kSecAttrSynchronizable as String] as? Bool, true)
        XCTAssertEqual(query[kSecUseDataProtectionKeychain as String] as? Bool, true)
        XCTAssertEqual(query[kSecUseAuthenticationUI as String] as? String, kSecUseAuthenticationUIFail as String)
        XCTAssertEqual(query[kSecAttrService as String] as? String, "chain.v1.keychain.\(VaultDefaults.defaultID.uuidString.lowercased()).record")
        XCTAssertNotEqual(query[kSecAttrService as String] as? String, other[kSecAttrService as String] as? String)
        XCTAssertEqual(first.query("vault")[kSecAttrSynchronizable as String] as? Bool, true)
        XCTAssertEqual(first.query("grant")[kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertNil(KeychainStore(disposableFixture: "chain.fixture.v1").query("record")[kSecAttrSynchronizable as String])
    }
    func testSearchableNamesContainNoPayloadFields() throws {
        let item = try SecretItem(label: "Synthetic Card", category: .creditCard, fields: ["value": "synthetic-secret"])
        let attributes = try KeychainStore().itemAttributes(item.summary, vaultName: "Personal")
        let label = attributes[kSecAttrLabel as String] as! String
        XCTAssertEqual(label, "Chain • Personal • Payment Card • Synthetic Card")
        XCTAssertEqual(attributes[kSecAttrDescription as String] as? String, "Chain Payment Card")
        XCTAssertTrue((attributes[kSecAttrComment as String] as! String).contains("category:credit-card"))
        XCTAssertFalse(String(describing: attributes).contains("synthetic-secret"))
    }

    func testFileAndNamedSecretUseTheirConcreteKindOnWritesAndRenames() throws {
        let file = try CredentialAttachment(name: "fixture.txt", data: Data("sample".utf8))
        let items = [
            try SecretItem(label: "Fixture", category: .secureNote, fields: ["value": "fixture.txt", "attachment": file.value()],
                           fieldTypes: ["attachment": .attachment], metadata: ["chain": .object(["kind": .string("file")])]),
            try SecretItem(label: "Fixture", category: .apiKey, fields: ["value": "sample"],
                           metadata: ["chain": .object(["kind": .string("secret")])]),
        ]
        let store = KeychainStore()
        for (item, kind) in zip(items, ["Chain File", "Chain Secret"]) {
            XCTAssertEqual(try store.itemAttributes(item, vaultName: "Personal")[kSecAttrDescription as String] as? String, kind)
            XCTAssertEqual(try store.itemAttributes(item.summary, vaultName: "Renamed", existingKind: kind)[kSecAttrDescription as String] as? String, kind)
        }
    }

}
