import XCTest
import Foundation
@testable import ChainCore

/// Shared golden fixtures for the record engine, recorded from the retired Swift
/// engine and now frozen; this suite and the Rust engine's own tests must
/// reproduce them exactly. Inputs are synthetic.
final class RecordParityTests: XCTestCase {
    private static func restoredBytes(_ item: SecretItem) throws -> String {
        text(try RustRecord.request(RustRecord.Operation.lifecycle.rawValue, .object([
            "previous": try .encoded(item), "action": .string("restoreProjection"), "revision": .string(fixedRevision.uuidString)
        ])))
    }
    static let fixtures = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Fixtures/parity")
    static let restoreTime = Date(timeIntervalSince1970: 1_772_755_200) // 2026-03-06T00:00:00Z
    static let fixedID = UUID(uuidString: "6F9619FF-8B86-D011-B42D-00C04FC964FF")!
    static let fixedRevision = UUID(uuidString: "11111111-2222-4333-8444-555555555555")!
    static let fixedNow = Date(timeIntervalSince1970: 1_767_323_045) // 2026-01-02T03:04:05Z

    func testSwiftAndRustRecordEnginesMatchGoldenOutcomes() throws {
        let input = try JSONSerialization.jsonObject(with: Data(contentsOf: Self.fixtures.appendingPathComponent("records.input.json"))) as! [String: Any]
        let cases = input["cases"] as! [[String: Any]]
        XCTAssertGreaterThan(cases.count, 500)
        var outcomes: [String: Any] = [:]
        for row in cases {
            let id = row["id"] as! String
            let data = (row["inputBase64"] as? String).flatMap { Data(base64Encoded: $0) } ?? Data((row["input"] as! String).utf8)
            outcomes[id] = Self.outcome(op: row["op"] as! String, data: data, row: row)
        }
        let expectedURL = Self.fixtures.appendingPathComponent("records.expected.json")
        if ProcessInfo.processInfo.environment["CHAIN_REGENERATE_PARITY"] == "1" {
            XCTFail("The golden was recorded from the retired Swift engine and is frozen; edit it deliberately, with review.")
            return
        }
        let expected = try JSONSerialization.jsonObject(with: Data(contentsOf: expectedURL)) as! [String: Any]
        let golden = expected["outcomes"] as! [String: Any]
        XCTAssertEqual(Set(golden.keys), Set(outcomes.keys), "Regenerate records.expected.json after changing the corpus")
        var mismatches = 0
        for (id, value) in outcomes.sorted(by: { $0.key < $1.key }) {
            guard let reference = golden[id] else { continue }
            if try !Self.equalJSON(value, reference) {
                mismatches += 1
                if mismatches <= 20 { XCTFail("\(id): \(value) != \(reference)") }
            }
        }
        XCTAssertEqual(mismatches, 0)
    }

    // Compare the actual JSON types on both Foundation implementations.
    // AnyObject.isEqual requires Objective-C; Linux also distinguishes native
    // Bool from a decoded NSNumber when using NSDictionary equality directly.
    static func equalJSON(_ value: Any, _ reference: Any) throws -> Bool {
        let options: JSONSerialization.WritingOptions = [.sortedKeys, .fragmentsAllowed, .withoutEscapingSlashes]
        return try JSONSerialization.data(withJSONObject: value, options: options)
            == JSONSerialization.data(withJSONObject: reference, options: options)
    }

    static func code(_ error: Error) -> String {
        if let error = error as? ChainError { return error.rawValue }
        if error is DecodingError || error is EncodingError { return "invalidInput" }
        return "other"
    }
    static func attempt(_ body: () throws -> Any) -> Any {
        do { return try body() } catch { return ["error": code(error)] }
    }
    static func text(_ data: Data) -> String { String(decoding: data, as: UTF8.self) }

    static func outcome(op: String, data: Data, row: [String: Any]) -> Any {
        switch op {
        case "item": return item(data)
        case "record":
            return attempt {
                let record = try Codec.decode(CredentialRecord.self, data)
                var item = try record.item(id: fixedID, now: fixedNow)
                item.summary.revision = fixedRevision
                return ["ok": text(try Codec.encode(item))]
            }
        case "url":
            guard let parts = URLComponents(string: text(data)) else { return "nil" }
            func value(_ text: String?) -> Any { text ?? NSNull() }
            return ["scheme": value(parts.scheme), "host": value(parts.host), "user": value(parts.user),
                    "password": value(parts.password), "port": parts.port ?? NSNull(), "path": parts.path,
                    "query": value(parts.query), "fragment": value(parts.fragment),
                    "queryItems": parts.queryItems.map { $0.map { [$0.name, value($0.value)] } } ?? NSNull()]
        case "search":
            return attempt { try MetadataSearch.matches(Codec.decode(SecretItem.self, data), query: row["query"] as! String) }
        case "value":
            // A decoded item mutated in memory, as host code and fixtures can do.
            return attempt {
                var item = try Codec.decode(SecretItem.self, data)
                switch row["mutation"] as! String {
                case "types": item.fieldTypes[item.fields.keys.sorted()[0]] = .plaintext
                case "metadata": item.metadata["chain.app"] = .object(["favorite": .bool(true)])
                case "linked": item.summary.linkedLoginID = UUID(uuidString: "0A0B0C0D-0E0F-4010-8111-121314151617")
                case "dates": item.summary.updatedAt = Date(timeIntervalSince1970: 0)
                case "conceal": item.fieldTypes["username"] = .password
                default: preconditionFailure("unknown mutation")
                }
                let restored: Any = attempt { try restoredBytes(item) }
                return ["encoded": text(try Codec.encode(item)),
                        "favorite": attempt { try FavoriteMetadata.isFavorite(item) },
                        "folders": attempt { text(try Codec.encode(FolderCatalog.decode(item))) },
                        "trash": attempt { text(try Codec.encode(TrashRecord.receipt(item, at: restoreTime))) },
                        "restored": restored,
                        "restorable": attempt { try FolderCatalog.validateRestoredRecord(item); return "ok" },
                        "search": attempt { try MetadataSearch.matches(item, query: "synthetic") }]
            }
        case "website":
            return attempt { try LoginCredential.validateWebsite(text(data)); return "ok" }
        case "totpURI":
            return attempt {
                let value = try TOTPCredential(uri: text(data))
                return ["secret": value.secret, "algorithm": value.algorithm.rawValue, "digits": value.digits,
                        "period": value.period, "issuer": value.issuer, "account": value.account, "uri": value.uri]
            }
        case "csv":
            return attempt {
                let format = CredentialImportFormat(rawValue: row["format"] as! String)!
                let parsed = try CredentialImport(data: data, format: format)
                let records: [Any] = try parsed.records.map { entry in
                    var item = try entry.record.item(id: fixedID, now: fixedNow)
                    item.summary.revision = fixedRevision
                    return ["row": entry.row, "item": text(try Codec.encode(item))]
                }
                return ["records": records, "invalid": parsed.invalid.map(\.row)]
            }
        default: preconditionFailure("unknown parity op")
        }
    }

    static func item(_ data: Data) -> Any {
        let item: SecretItem
        do { item = try Codec.decode(SecretItem.self, data) } catch { return ["decode": code(error)] }
        var out: [String: Any] = ["decode": "ok"]
        out["encoded"] = attempt { text(try Codec.encode(item)) }
        out["revision"] = attempt { try RecordRevision.token(item.summary) }
        out["validate"] = attempt { try CredentialRecord.validate(item); return "ok" }
        out["mutation"] = attempt { try CredentialRecord.validateMutation(item); return "ok" }
        out["restorable"] = attempt { try FolderCatalog.validateRestoredRecord(item); return "ok" }
        out["types"] = Dictionary(uniqueKeysWithValues: item.fields.keys.map { ($0, item.fieldType($0).rawValue) })
        out["favorite"] = attempt { try FavoriteMetadata.isFavorite(item) }
        out["folders"] = attempt { text(try Codec.encode(FolderCatalog.decode(item))) }
        out["trash"] = attempt { text(try Codec.encode(TrashRecord.receipt(item, at: restoreTime))) }
        out["restored"] = attempt {
            try restoredBytes(item)
        }
        return out
    }
}
