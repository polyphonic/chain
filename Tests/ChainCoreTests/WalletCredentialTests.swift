import XCTest
@testable import ChainCore

final class WalletCredentialTests: XCTestCase {
    func testWalletSecretsAreTypedConcealedAndRoundTripExactlyWithoutAgentAccess() throws {
        let fields = ["recoveryPhrase": " synthetic  phrase\nwith exact spacing ",
                      "mnemonicPassphrase": " e\u{301} synthetic ", "privateKey": "synthetic opaque key\n",
                      "keyFormat": "opaque", "network": "Ethereum / Solana", "address": "synthetic-public-address",
                      "ens": "synthetic.eth", "sns": "synthetic.sol", "wallet": "Synthetic wallet", "notes": "Storage only"]
        let record = try CredentialRecord(label: "Synthetic", category: .walletRecovery, fields: fields)
        XCTAssertEqual(record.version, 2)
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let receipt = try access.createRecord(record, caller: .human)
        let presentation = try access.presentation(receipt.item.id, caller: .human)
        for key in WalletCredential.protectedFields {
            XCTAssertEqual(record.fieldTypes[key], .password)
            XCTAssertNil(presentation.fields.first { $0.key == key }?.value)
            let grant = try Grant(agent: "synthetic", itemIDs: [receipt.item.id], fields: [key], expiresAt: Date().addingTimeInterval(60))
            XCTAssertThrowsError(try access.grant(grant, caller: .human))
        }
        XCTAssertEqual(presentation.fields.first { $0.key == "network" }?.value, "Ethereum / Solana")
        let restored = AccessController(store: MemoryStore(), audit: MemoryAudit())
        _ = try restored.restore(Codec.decode(RecoveryBundle.self, Codec.encode(access.recoveryBundle(caller: .human))), caller: .human)
        let actual = try restored.record(receipt.item.id, caller: .human).item
        for (key, value) in fields { XCTAssertEqual(Array(actual.fields[key]!.utf8), Array(value.utf8)) }
    }
    func testPhraseOnlyPrivateKeyOnlyAndLegacyRecordsAreSupported() throws {
        for fields in [["value": "legacy synthetic phrase"], ["recoveryPhrase": "synthetic phrase"],
                       ["privateKey": "00ff", "keyFormat": "hex"], ["privateKey": "synthetic", "keyFormat": "opaque"],
                       ["privateKey": "123abc", "keyFormat": "base58"],
                       ["privateKey": "[" + Array(repeating: "0", count: 32).joined(separator: ",") + "]", "keyFormat": "json-bytes"]] {
            XCTAssertNoThrow(try CredentialRecord(label: "Synthetic", category: .walletRecovery, fields: fields))
        }
    }
    func testAmbiguousFormatsOrUnprotectedNewFieldsAreRejected() throws {
        for fields in [["notes": "no material"], ["value": "one", "recoveryPhrase": "two"],
                       ["privateKey": "x", "mnemonicPassphrase": "not linked to phrase"],
                       ["privateKey": "xyz", "keyFormat": "hex"], ["privateKey": "0OIl", "keyFormat": "base58"],
                       ["privateKey": "[256]", "keyFormat": "json-bytes"], ["privateKey": "x", "keyFormat": "unknown"],
                       ["recoveryPhrase": "synthetic", "ens": "misleading\u{202e}.eth"]] {
            XCTAssertThrowsError(try CredentialRecord(label: "Synthetic", category: .walletRecovery, fields: fields))
        }
        XCTAssertThrowsError(try CredentialRecord(label: "Synthetic", category: .walletRecovery, fields: ["privateKey": "synthetic"], fieldTypes: ["privateKey": .plaintext]))
        let untyped = try SecretItem(label: "Synthetic", category: .walletRecovery, fields: ["privateKey": "synthetic"])
        XCTAssertThrowsError(try AccessController(store: MemoryStore(), audit: MemoryAudit()).create(untyped, caller: .human))
        XCTAssertNil(try AccessController(store: MemoryStore(), audit: MemoryAudit()).list(.agent("synthetic")).first)
    }
}
