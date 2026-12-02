import XCTest
@testable import ChainCore

final class JSONInputTests: XCTestCase {
    func testProtocolLiteralsCompareExactBytesWithoutUnicodeNormalization() {
        XCTAssertTrue(JSONInput.matches("2.0", "2.0"))
        XCTAssertFalse(JSONInput.matches(nil, "2.0"))
        XCTAssertFalse(JSONInput.matches("２.０", "2.0"))
        XCTAssertFalse(JSONInput.matches("session.Lock", "session.lock"))
        let long = "session.lock" + String(repeating: "\u{0315}", count: 100_000) + String(repeating: "\u{0300}", count: 100_000)
        XCTAssertFalse(JSONInput.matches(long, "session.lock"))
    }

    func testKeyByteLimitPrecedesUnicodeComparisonAndCountsDecodedBytes() throws {
        for key in [String(repeating: "a", count: 1024), String(repeating: #"\u0061"#, count: 1024), String(repeating: "😀", count: 256)] {
            XCTAssertNoThrow(try Codec.decode(JSONValue.self, Data("{\"\(key)\":0}".utf8)))
        }
        let pathological = "x" + String(repeating: "\u{0315}", count: 100_000) + String(repeating: "\u{0300}", count: 100_000)
        for key in [String(repeating: "a", count: 1025), String(repeating: #"\u0061"#, count: 1025), String(repeating: "😀", count: 257), pathological] {
            XCTAssertThrowsError(try Codec.decode(JSONValue.self, Data("{\"\(key)\":0}".utf8))) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
        }
        let decoded = try Codec.decode(JSONValue.self, Data("{\"value\":\"\(pathological)\"}".utf8))
        let value = try XCTUnwrap(decoded.object?["value"]?.string)
        XCTAssertEqual(Data(value.utf8), Data(pathological.utf8), "The key bound must not normalize or limit values")
    }

    func testDuplicateEscapedKeysAndExcessiveNestingFailClosed() throws {
        for raw in [#"{"id":1,"id":2}"#, #"{"id":1,"\u0069d":2}"#,
                    #"{"nested":{"key":1,"key":2}}"#, String(repeating: "[", count: 65) + "0" + String(repeating: "]", count: 65)] {
            XCTAssertThrowsError(try Codec.decode(JSONValue.self, Data(raw.utf8)))
            let server = try MCPServer(access: AccessController(store: MemoryStore(), audit: MemoryAudit()), agent: "synthetic")
            XCTAssertNotNil(server.handle(Data(raw.utf8))?["error"])
        }
    }
    func testKeysInSeparateScopesAndEscapedStringsRemainByteExact() throws {
        let values: [JSONValue] = [.object(["same": .string("synthetic \" , : { } [ ] \\ value")]), .object(["same": .string("e\u{301}")])]
        let data = try Codec.encode(values)
        XCTAssertEqual(try Codec.decode([JSONValue].self, data), values)
        let depth = String(repeating: "[", count: 64) + "0" + String(repeating: "]", count: 64)
        XCTAssertNoThrow(try Codec.decode(JSONValue.self, Data(depth.utf8)))
        XCTAssertThrowsError(try JSONInput.preflight(data, maximumBytes: data.count - 1))
    }
    func testUnknownRecordKeysAreNotSilentlyDiscarded() throws {
        let record = try CredentialRecord(label: "Synthetic", category: .password, fields: ["password": "synthetic"])
        var json = try XCTUnwrap(JSONValue.encoded(record).object)
        json["pasword"] = .string("synthetic-typo")
        XCTAssertThrowsError(try JSONValue.object(json).decoded(CredentialRecord.self))
    }
    func testDeterministicMalformedCorpusIsBoundedAndDoesNotCrash() throws {
        var state: UInt64 = 0x434841494e
        let alphabet = Array("{}[],:\\\"012truefalsenull \t\n".utf8)
        let server = try MCPServer(access: AccessController(store: MemoryStore(), audit: MemoryAudit()), agent: "synthetic")
        for length in 0..<512 {
            let input = Data((0..<length).map { _ in
                state = state &* 6364136223846793005 &+ 1
                return alphabet[Int(state >> 32) % alphabet.count]
            })
            _ = try? Codec.decode(JSONValue.self, input)
            _ = server.handle(input)
        }
    }
}
