import XCTest
@testable import ChainCore
@testable import ChainCLI

/// An import with invalid rows stays all or nothing, and is reported as invalid input
/// with the row numbers only. Synthetic values only.
final class ImportInvalidRowsTests: XCTestCase {
    private let marker = "synthetic-invalid-marker"

    private func csv() -> String {
        "name,url,username,password,note\n" +
            "example.test,https://example.test,alice,synthetic-a,\n" +
            "\(marker),https://\(marker).test,\(marker)-user,,\(marker)-note\n" +
            "other.example.test,https://other.example.test,bob,synthetic-b,\n" +
            "\(marker)-two,\(marker)://bad,\(marker)-user,\(marker)-password,\n"
    }

    func testInvalidRowsRefuseTheWholeImportByRowNumber() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let input = try CredentialImport(data: Data(csv().utf8), format: .chromeCSV)
        let preview = try access.importCredentials(input, caller: .human)
        XCTAssertEqual(preview.filter { $0.status == "invalidInput" }.map(\.row), [3, 5])
        XCTAssertThrowsError(try access.importCredentials(input, apply: true, caller: .human)) { error in
            XCTAssertEqual((error as? ImportRowsFailure)?.rows, [3, 5])
            let problem = MachineError(error)
            XCTAssertEqual(problem.code, "invalidInput")
            XCTAssertEqual(problem.invalidRows, [3, 5])
            XCTAssertFalse(problem.mayHaveCommitted, "refused before any write")
            // The owner session reports every failed mutation conservatively; this refusal is exact.
            XCTAssertFalse(MachineError(error, mayHaveCommitted: true).mayHaveCommitted)
            let encoded = String(decoding: (try? Codec.encode(problem)) ?? Data(), as: UTF8.self)
            XCTAssertTrue(encoded.contains(#""invalidRows":[3,5]"#))
            XCTAssertFalse(encoded.contains(self.marker) || String(describing: error).contains(self.marker))
        }
        XCTAssertTrue(try store.summaries().isEmpty, "nothing was written")
    }

    func testInvalidRowsAreReportedBeforeConflicts() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let first = "name,url,username,password,note\nexample.test,https://example.test,alice,synthetic-a,\n"
        _ = try access.importCredentials(CredentialImport(data: Data(first.utf8), format: .chromeCSV), apply: true, caller: .human)
        // Row 2 conflicts (same account, new password); row 3 is invalid.
        let next = "name,url,username,password,note\nexample.test,https://example.test,alice,synthetic-changed,\n\(marker),,\(marker),,\n"
        XCTAssertThrowsError(try access.importCredentials(CredentialImport(data: Data(next.utf8), format: .chromeCSV), apply: true, caller: .human)) {
            XCTAssertEqual(($0 as? ImportRowsFailure)?.rows, [3])
        }
        // Without invalid rows, a conflict is still a conflict.
        let conflicting = "name,url,username,password,note\nexample.test,https://example.test,alice,synthetic-changed,\n"
        XCTAssertThrowsError(try access.importCredentials(CredentialImport(data: Data(conflicting.utf8), format: .chromeCSV), apply: true, caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .conflict)
        }
        XCTAssertEqual(try store.summaries().count, 1)
    }

    func testTerminalGuidanceNamesRowsAndMatchesTheRustCLI() throws {
        XCTAssertEqual(ImportRowsFailure(rows: [4]).guidance, "fix or remove row 4 in the export, then import again. Nothing was imported.")
        XCTAssertEqual(ImportRowsFailure(rows: [7, 3]).guidance, "fix or remove rows 3, 7 in the export, then import again. Nothing was imported.")
        XCTAssertTrue(ImportRowsFailure(rows: Array(2..<27)).guidance.hasSuffix(", 21 and 5 more in the export, then import again. Nothing was imported."))
        let old = Data(#"{"code":"invalidInput","message":"Chain operation failed: invalidInput","mayHaveCommitted":false}"#.utf8)
        XCTAssertNil(try Codec.decode(MachineError.self, old).invalidRows)
        XCTAssertFalse(String(decoding: try Codec.encode(MachineError(ChainError.invalidInput)), as: UTF8.self).contains("invalidRows"))
        #if CHAIN_RUST_ENGINE
        let failure = ImportRowsFailure(rows: [3, 7])
        XCTAssertEqual(RustCLI.errorLine(failure).map { String(decoding: $0, as: UTF8.self) }, "chain: invalidInput; " + failure.guidance + "\n")
        XCTAssertEqual(RustCLI.errorLine(ChainError.invalidInput).map { String(decoding: $0, as: UTF8.self) }, "chain: invalidInput; Check the arguments and input format with chain help COMMAND.\n")
        #endif
    }
}
