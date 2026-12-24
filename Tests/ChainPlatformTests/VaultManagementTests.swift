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
        let key = try CredentialAttachment(name: "private.key", data: Data("-----BEGIN ENCRYPTED PRIVATE KEY-----\nsynthetic".utf8))
        let items = [
            try SecretItem(label: "Fixture", category: .secureNote, fields: ["value": "fixture.txt", "attachment": file.value()],
                           fieldTypes: ["attachment": .attachment], metadata: ["chain": .object(["kind": .string("file")])]),
            try SecretItem(label: "Fixture", category: .apiKey, fields: ["value": "sample"],
                           metadata: ["chain": .object(["kind": .string("secret")])]),
            try SecretItem(label: "Fixture", category: .secureNote, fields: ["value": key.name, "attachment": key.value()],
                           fieldTypes: ["attachment": .attachment], metadata: ["chain": .object(["kind": .string("file")])]),
            try SecretItem(label: "Fixture", category: .secureNote, fields: ["value": "synthetic"],
                           metadata: ["openPGPSignerV1": .object([:])], storagePolicy: .localOnly),
            try SecretItem(label: "Fixture", category: .secureNote, fields: ["value": "synthetic"]),
        ]
        let store = KeychainStore()
        for (item, title) in zip(items, ["File", "Secret", "Key File", "OpenPGP Link", "Secure Note"]) {
            let kind = "Chain " + title
            let written = try store.itemAttributes(item, vaultName: "Personal")
            let renamed = try store.itemAttributes(item.summary, vaultName: "Renamed", existingKind: kind)
            if title == "Key File" || title == "OpenPGP Link" {
                let changes = try store.keyLabelAttributes(item, vaultName: "Personal")
                XCTAssertEqual(Set(changes.keys), [kSecAttrLabel as String, kSecAttrDescription as String])
            } else {
                XCTAssertThrowsError(try store.keyLabelAttributes(item, vaultName: "Personal"))
            }
            for (attributes, vault) in [(written, "Personal"), (renamed, "Renamed")] {
                XCTAssertEqual(attributes[kSecAttrDescription as String] as? String, kind)
                XCTAssertEqual(attributes[kSecAttrLabel as String] as? String, "Chain • \(vault) • \(title) • Fixture")
                XCTAssertEqual(attributes[kSecAttrGeneric as String] as? Data, try Codec.encode(item.summary))
                XCTAssertFalse(String(describing: attributes).contains(key.name))
            }
        }
        let unknown = try store.itemAttributes(items[0].summary, vaultName: "Personal", existingKind: "Chain Untrusted")
        XCTAssertEqual(unknown[kSecAttrDescription as String] as? String, "Chain Secure Note")
    }

}
