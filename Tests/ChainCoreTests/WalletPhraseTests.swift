import XCTest
@testable import ChainCore

final class WalletPhraseTests: XCTestCase {
    private func vectors() throws -> [String] {
        let url = RecordParityTests.fixtures.deletingLastPathComponent().appendingPathComponent("wallet/bip39-english.json")
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        return (json["mnemonics"] as! [String]) + (json["additional_zero_entropy_160_224"] as! [String])
    }
    func testUpstreamVectorsAllLengths() throws {
        let samples = try vectors()
        XCTAssertEqual(samples.count, 26)
        XCTAssertEqual(Set(samples.map { $0.split(separator: " ").count }), [12, 15, 18, 21, 24])
        for phrase in samples {
            let count = phrase.split(separator: " ").count
            XCTAssertEqual(try WalletPhrase.assess(phrase, format: .bip39English), WalletPhraseAssessment(status: .valid, wordCount: count))
        }
    }
    func testValidationIsBoundedRedactedAndNeverNormalizesInput() throws {
        let phrase = try vectors()[0]
        for changed in [" " + phrase, phrase + " ", phrase.uppercased(), phrase.replacingOccurrences(of: " ", with: "  "),
                        phrase.replacingOccurrences(of: " ", with: "\t"), phrase.replacingOccurrences(of: " ", with: "\u{3000}"),
                        "\u{200B}" + phrase, "\u{212A}" + phrase, phrase + "\n", ""] {
            let original = Data(changed.utf8)
            XCTAssertEqual(try WalletPhrase.assess(changed, format: .bip39English).status, .nonCanonical)
            XCTAssertEqual(try WalletPhrase.assess(changed, format: .opaque).status, .unverified)
            XCTAssertEqual(Data(changed.utf8), original)
        }
        XCTAssertEqual(try WalletPhrase.assess("synthetic", format: .bip39English).status, .invalidCount)
        let unknown = Array(repeating: "syntheticunknown", count: 12).joined(separator: " ")
        let assessment = try WalletPhrase.assess(unknown, format: .bip39English)
        XCTAssertEqual(assessment.status, .invalidWord)
        XCTAssertFalse(String(decoding: try Codec.encode(assessment), as: UTF8.self).contains("syntheticunknown"))
        for format in [WalletPhraseFormat.opaque, .bip39English] {
            XCTAssertEqual(try WalletPhrase.assess(String(repeating: "\u{0315}", count: 10_000), format: format).status, .tooLarge)
        }
    }
    func testExplicitFormatValidatesWritesButOpaqueAndHistoricalBytesRoundTrip() throws {
        let phrase = try vectors()[0]
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        for (value, format) in [(phrase, "bip39-english"), ("  e\u{301}\tSynthetic opaque\n", "opaque")] {
            let record = try CredentialRecord(label: "Synthetic public vector \(format)", category: .walletRecovery,
                fields: ["recoveryPhrase": value, "phraseFormat": format, "mnemonicPassphrase": " synthetic-only "],
                tags: ["synthetic"], metadata: ["synthetic": .string("provenance")], storagePolicy: .localOnly)
            XCTAssertEqual(record.fieldTypes["phraseFormat"], .plaintext)
            let saved = try access.createRecord(record, caller: .human)
            let hidden = try access.presentation(saved.item.id, caller: .human)
            XCTAssertNil(hidden.fields.first { $0.key == "recoveryPhrase" }?.value)
            XCTAssertThrowsError(try access.read(saved.item.id, field: "recoveryPhrase", caller: .agent("synthetic")))
            let recovered = AccessController(store: MemoryStore(), audit: MemoryAudit())
            _ = try recovered.restore(Codec.decode(RecoveryBundle.self, Codec.encode(access.recoveryBundle(caller: .human))), caller: .human)
            let actual = try recovered.record(saved.item.id, caller: .human).item
            XCTAssertEqual(Data(actual.fields["recoveryPhrase"]!.utf8), Data(value.utf8))
            XCTAssertEqual(actual.fields["phraseFormat"], format)
            XCTAssertEqual(actual.storagePolicy, .localOnly)
            XCTAssertEqual(actual.metadata, record.metadata)
        }
        for fields in [["recoveryPhrase": phrase.uppercased(), "phraseFormat": "bip39-english"],
                       ["recoveryPhrase": phrase, "phraseFormat": "unknown"],
                       ["privateKey": "synthetic", "phraseFormat": "opaque"],
                       ["recoveryPhrase": "", "privateKey": "synthetic", "phraseFormat": "opaque"]] {
            XCTAssertThrowsError(try CredentialRecord(label: "Synthetic", category: .walletRecovery, fields: fields)) {
                XCTAssertEqual($0 as? ChainError, .invalidInput)
            }
        }
        XCTAssertNoThrow(try CredentialRecord(label: "Historical", category: .walletRecovery, fields: ["value": " original e\u{301}\n"]))
    }
}
