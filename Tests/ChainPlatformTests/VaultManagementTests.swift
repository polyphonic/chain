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

    func testFiveHundredUnchangedLabelsNeedNoWrites() throws {
        let store = KeychainStore(vaultID: UUID())
        var updates = 0
        for i in 0..<500 {
            let item = try SecretItem(label: "Example \(i)", category: .password, fields: ["password": "synthetic"])
            let current = try store.itemAttributes(item, vaultName: "Test")
            if try store.itemDisplayChanges(item.summary, current: current, vaultName: "Test", reviewed: item) != nil { updates += 1 }
            XCTAssertEqual(current[kSecAttrComment as String] as? String, "category:password schema:1")
            XCTAssertEqual(current[kSecAttrLabel as String] as? String, "Chain • Test • Login • Example \(i)")
        }
        XCTAssertEqual(updates, 0)
    }

    func testEveryCategoryHasAReadableTitleAndCompactComment() throws {
        let store = KeychainStore(vaultID: UUID())
        let now = Date()
        for category in Category.allCases {
            let summary = ItemSummary(id: UUID(), label: "Example", category: category, createdAt: now, updatedAt: now)
            let attributes = try store.itemAttributes(summary, vaultName: "Personal")
            XCTAssertEqual(attributes[kSecAttrLabel as String] as? String, "Chain • Personal • \(category.keychainCategory) • Example")
            XCTAssertEqual(attributes[kSecAttrDescription as String] as? String, category.keychainKind)
            XCTAssertEqual(attributes[kSecAttrComment as String] as? String, "category:\(category.rawValue)")
        }
        XCTAssertEqual(Category.softwareLicense.keychainKind, "Chain Software License")
        let folders = ItemSummary(id: FolderCatalog.recordID, label: "Internal", category: .secureNote, createdAt: now, updatedAt: now)
        let catalog = try store.itemAttributes(folders, vaultName: "Personal")
        XCTAssertEqual(catalog[kSecAttrLabel as String] as? String, "Chain • Personal • Folders")
        XCTAssertEqual(catalog[kSecAttrDescription as String] as? String, "Chain Folder Catalog")
        XCTAssertEqual(catalog[kSecAttrComment as String] as? String, "category:folder-catalog")
    }

    func testVersionedPayloadsShareStableLowercaseAddressesAndDisplayOnlyRepairs() throws {
        let vault = try XCTUnwrap(UUID(uuidString: "AAAAAAAA-1234-4000-8000-000000000001"))
        let id = try XCTUnwrap(UUID(uuidString: "BBBBBBBB-1234-4000-8000-000000000002"))
        let store = KeychainStore(vaultID: vault)
        let query = store.query("record", id)
        XCTAssertEqual(query[kSecAttrService as String] as? String, "chain.v1.keychain.aaaaaaaa-1234-4000-8000-000000000001.record")
        XCTAssertEqual(query[kSecAttrAccount as String] as? String, "bbbbbbbb-1234-4000-8000-000000000002")
        XCTAssertEqual(store.query("vault", vault)[kSecAttrService as String] as? String, "chain.v1.keychain")
        XCTAssertEqual(store.query("grant", id)[kSecAttrService as String] as? String, "chain.v1.keychain.aaaaaaaa-1234-4000-8000-000000000001.grant")
        let fields = ["value": "synthetic-secret"]
        let items = [
            try SecretItem(id: id, label: "Example", category: .secureNote, fields: fields),
            try SecretItem(id: id, label: "Example", category: .secureNote, fields: fields, fieldTypes: ["value": .password]),
            try SecretItem(id: id, label: "Example", category: .secureNote, fields: fields, metadata: ["chain": .object(["favorite": .bool(true)])]),
            try SecretItem(id: id, label: "Example", category: .secureNote, fields: fields, storagePolicy: .localOnly)
        ]
        for (version, item) in zip(1...4, items) {
            let decoded = try Codec.decode(SecretItem.self, Codec.encode(item))
            XCTAssertEqual(decoded.schemaVersion, version)
            let attributes = try store.itemAttributes(decoded, vaultName: "Test Vault")
            let comment = "category:secure-note schema:\(version)"
            XCTAssertEqual(attributes[kSecAttrComment as String] as? String, comment)
            XCTAssertNil(KeychainStore.displayChanges(attributes, current: attributes))
            var stale = attributes
            stale[kSecAttrComment as String] = "vault:Test Vault category:secure-note id:\(id.uuidString.lowercased()) schema:1"
            stale[kSecAttrGeneric as String] = Data()
            XCTAssertEqual(KeychainStore.displayChanges(attributes, current: stale), [kSecAttrComment as String: comment])
            XCTAssertEqual(try store.itemDisplayChanges(decoded.summary, current: attributes, vaultName: "Renamed", reviewed: nil),
                           [kSecAttrLabel as String: "Chain • Renamed • Secure Note • Example"])
            let renamed = try store.itemAttributes(decoded.summary, vaultName: "Renamed")
            XCTAssertFalse(try XCTUnwrap(renamed[kSecAttrComment as String] as? String).contains("schema:"))
        }
        var future = try XCTUnwrap(JSONSerialization.jsonObject(with: Codec.encode(items[0])) as? [String: Any])
        future["schemaVersion"] = 5
        let bytes = try JSONSerialization.data(withJSONObject: future)
        XCTAssertThrowsError(try Codec.decode(SecretItem.self, bytes))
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
                let category = title.lowercased().replacingOccurrences(of: " ", with: "-")
                let version = vault == "Personal" ? " schema:\(item.schemaVersion)" : ""
                XCTAssertEqual(attributes[kSecAttrComment as String] as? String, "category:\(category)\(version)")
                XCTAssertEqual(attributes[kSecAttrLabel as String] as? String, "Chain • \(vault) • \(title) • Fixture")
                XCTAssertEqual(attributes[kSecAttrGeneric as String] as? Data, try Codec.encode(item.summary))
                XCTAssertFalse(String(describing: attributes).contains(key.name))
            }
        }
        let unknown = try store.itemAttributes(items[0].summary, vaultName: "Personal", existingKind: "Chain Untrusted")
        XCTAssertEqual(unknown[kSecAttrDescription as String] as? String, "Chain Secure Note")
    }

}
