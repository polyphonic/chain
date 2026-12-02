import XCTest
@testable import ChainCore

/// Validation errors name the field and never echo its value. Synthetic values only.
final class FieldErrorTests: XCTestCase {
    private func record(_ category: String, _ fields: [String: String], label: String = "Synthetic", tags: [String]? = nil) -> JSONValue {
        var row: [String: JSONValue] = ["version": .integer(1), "label": .string(label), "category": .string(category),
                                        "fields": .object(fields.mapValues(JSONValue.string))]
        if let tags { row["tags"] = .array(tags.map(JSONValue.string)) }
        return .object(row)
    }

    func testOneInvalidFieldIsNamedInEachEngine() {
        let card = ["number": "4111111111111111", "expiryMonth": "12", "expiryYear": "2030"]
        let cases: [(JSONValue, String?)] = [
            (record("credit-card", card), nil),
            (record("credit-card", card.merging(["expiryMonth": "13"]) { $1 }), "expiryMonth"),
            (record("credit-card", card.merging(["number": "12"]) { $1 }), "number"),
            (record("credit-card", card.merging(["securityCode": "12345"]) { $1 }), "securityCode"),
            (record("credit-card", ["number": "4111111111111111", "expiryYear": "2030"]), "expiryMonth"),
            (record("wifi", ["ssid": "Synthetic", "authentication": "WPA", "password": "short"]), "password"),
            (record("wifi", ["ssid": "Synthetic", "authentication": "nopass", "password": "synthetic-pass"]), "password"),
            (record("wifi", ["ssid": "Synthetic", "authentication": "WPA3-synthetic", "password": "synthetic-pass"]), "authentication"),
            (record("password", ["username": "synthetic"]), "password"),
            (record("password", ["password": ""]), "password"),
            (record("password", ["password": "synthetic", "url": "ftp://synthetic.invalid"]), "url"),
            (record("api-key", ["value": "synthetic", "colour": "blue"]), "colour"),
            (record("secure-note", ["value": "synthetic"], label: " "), "label"),
            (record("secure-note", ["value": "synthetic"], tags: [""]), "tags"),
            (record("synthetic-category", ["value": "synthetic"]), "category"),
            (.object(["version": .integer(1), "label": .string("Synthetic"), "category": .string("secure-note"), "fields": .object(["value": .integer(7)])]), "value"),
        ]
        for (payload, expected) in cases {
            XCTAssertEqual(CredentialFieldDiagnosis.invalidField(in: payload), expected, "\(payload.object?["fields"] ?? .null)")
        }
    }

    func testFieldNamesThatAreNotPlainIdentifiersAreNeverEchoed() {
        for key in ["synthetic secret", "x\u{1b}]52;c;c3ludGhldGlj\u{07}", "\u{202e}drowssap", "line\nbreak", String(repeating: "k", count: 65), "9lives"] {
            let field = CredentialFieldDiagnosis.invalidField(in: record("api-key", ["value": "synthetic", key: "synthetic"]))
            XCTAssertEqual(field, "fields")
            XCTAssertEqual(FieldInputFailure(field: key).field, "fields")
        }
    }

    @MainActor func testHostileValuesNeverAppearInOwnerOrCLIErrors() async throws {
        let session = try OwnerSession(vault: { let v = OwnedVault(store: MemoryStore(), audit: MemoryAudit()); try v.initialize(caller: .human); return v }(),
                                       authenticate: {})
        func rpc(_ method: String, _ params: [String: JSONValue]) async throws -> Data {
            let input = try Codec.encode(JSONValue.object(["jsonrpc": .string("2.0"), "id": .integer(1), "method": .string(method), "params": .object(params)]))
            return await session.handle(input)
        }
        _ = try await rpc("session.unlock", [:])
        let long = String(repeating: "synthetic-long-", count: 4_000)
        let hostile = [long, "synthetic\nmulti\nline", "syntheticé漢字🔐", "synthetic\u{1b}]52;c;c3ludGhldGlj\u{07}", "synthetic\u{202e}\u{9b}31m", "13\u{0}synthetic"]
        for value in hostile {
            let payloads: [(JSONValue, String)] = [
                (record("credit-card", ["number": "4111111111111111", "expiryMonth": value, "expiryYear": "2030"]), "expiryMonth"),
                (record("wifi", ["ssid": "Synthetic", "authentication": "WPA", "password": value + "\u{7}"]), "password"),
                (record("secure-note", ["value": "synthetic"], label: value + "\u{1}"), "label"),
            ]
            for (payload, expected) in payloads {
                for (method, params) in [("record.create", ["record": payload]), ("record.validate", ["record": payload]),
                                         ("record.batchCreate", ["records": .array([.object(["id": .string(UUID().uuidString), "record": payload])])])] as [(String, [String: JSONValue])] {
                    let data = try await rpc(method, params)
                    let text = String(decoding: data, as: UTF8.self)
                    let problem = try XCTUnwrap(Codec.decode(JSONValue.self, data).object?["error"]?.object?["data"]?.object)
                    XCTAssertEqual(problem["code"]?.string, "invalidInput", method)
                    XCTAssertEqual(problem["field"]?.string, expected, method)
                    for fragment in ["synthetic-long", "multi", "漢字", "]52", "\\u001b", "c3ludGhldGlj", "\u{202e}", "\\u202e", "31m"] {
                        XCTAssertFalse(text.contains(fragment), "\(method) echoed \(fragment.debugDescription)")
                    }
                }
            }
            let cli = String(decoding: try Codec.encode(["error": MachineError(CredentialFieldDiagnosis.attribute(ChainError.invalidInput,
                record: record("wifi", ["ssid": "Synthetic", "authentication": "WPA", "password": value + "\u{7}"])))]), as: UTF8.self)
            XCTAssertTrue(cli.contains("\"field\":\"password\""))
            XCTAssertFalse(cli.contains("synthetic-long") || cli.contains("multi") || cli.contains("c3ludGhldGlj"))
        }
        session.close()
    }

    func testOlderConsumersStillDecodeAndUnattributedErrorsAreUnchanged() throws {
        let plain = try Codec.encode(MachineError(ChainError.invalidInput))
        XCTAssertFalse(String(decoding: plain, as: UTF8.self).contains("field"))
        let named = try Codec.encode(MachineError(FieldInputFailure(field: "expiryMonth")))
        let decoded = try Codec.decode(MachineError.self, named)
        XCTAssertEqual(decoded.code, "invalidInput")
        XCTAssertEqual(decoded.message, MachineError(ChainError.invalidInput).message)
        XCTAssertEqual(decoded.field, "expiryMonth")
        let old = Data(#"{"code":"invalidInput","message":"Chain operation failed: invalidInput","mayHaveCommitted":false}"#.utf8)
        XCTAssertNil(try Codec.decode(MachineError.self, old).field)
        // Only invalidInput is ever attributed.
        XCTAssertEqual(CredentialFieldDiagnosis.attribute(ChainError.conflict, record: record("wifi", ["ssid": "S", "authentication": "WPA", "password": "x"])) as? ChainError, .conflict)
    }
}
