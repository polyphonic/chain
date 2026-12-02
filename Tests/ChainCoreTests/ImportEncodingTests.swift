import XCTest
@testable import ChainCore

final class ImportEncodingTests: XCTestCase {
    func testOnlyTheFilePrefixBOMIsConsumedAndCredentialBytesSurviveImport() throws {
        let password = "\u{feff}synthetic-password", notes = "\u{feff}synthetic-notes"
        let csv = "\u{feff}title,password,notes\nSynthetic,\(password),\(notes)\n"
        let input = try CredentialImport(data: Data(csv.utf8), format: .genericCSV)
        XCTAssertTrue(input.invalid.isEmpty)
        let record = try XCTUnwrap(input.records.first?.record)
        XCTAssertEqual(Array(record.fields["password"]!.utf8), Array(password.utf8))
        XCTAssertEqual(Array(record.fields["notes"]!.utf8), Array(notes.utf8))
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        _ = try access.importCredentials(input, apply: true, caller: .human)
        let saved = try store.read(XCTUnwrap(store.summaries().first?.id))
        XCTAssertEqual(Array(saved.fields["password"]!.utf8), Array(password.utf8))
        XCTAssertEqual(try access.importCredentials(input, caller: .human).map(\.status), ["unchanged"])
        for header in ["title,\u{feff}password", "title,password,\u{feff}notes"] {
            XCTAssertThrowsError(try CredentialImport(data: Data((header + "\nSynthetic,synthetic\n").utf8), format: .genericCSV)) {
                XCTAssertEqual($0 as? ChainError, .unsupported)
            }
        }
    }

    func testInvalidPercentEncodedOTPTextCannotDisappearFromTheAccountLabel() throws {
        let seed = "JBSWY3DPEHPK3PXP"
        for value in ["%FF", "%C0%AF", "%ED%A0%80", "%F4%90%80%80", "Sy\u{0315}nthetic:p%FFerson"] {
            XCTAssertThrowsError(try TOTPCredential(uri: "otpauth://totp/\(value)?secret=\(seed)&issuer=Synthetic")) {
                XCTAssertEqual($0 as? ChainError, .invalidInput)
            }
            XCTAssertThrowsError(try TOTPCredential(uri: "otpauth://totp/person?secret=\(seed)&issuer=\(value)"))
        }
        XCTAssertEqual(try TOTPCredential(uri: "otpauth://totp/%E2%9C%93?secret=\(seed)").account, "✓")
        XCTAssertEqual(try TOTPCredential(uri: "otpauth://totp/%zz?secret=\(seed)").account, "%zz")
        let csv = "Title,URL,Username,Password,OTPAuth\nSynthetic,https://example.invalid,person,synthetic,otpauth://totp/%FF?secret=\(seed)\n"
        let input = try CredentialImport(appleCSV: Data(csv.utf8))
        XCTAssertTrue(input.records.isEmpty); XCTAssertEqual(input.invalid.map(\.row), [2])
    }

    func testEncodedHostControlsCannotBecomeImportedLoginWebsites() throws {
        for escape in ["%00", "%01", "%09", "%0a", "%0D", "%1f", "%7f"] {
            let url = "https://examp\(escape)le.invalid"
            XCTAssertThrowsError(try LoginCredential.validateWebsite(url))
            let csv = "url,username,password\n\(url),person,synthetic\n"
            let input = try CredentialImport(data: Data(csv.utf8), format: .firefoxCSV)
            XCTAssertTrue(input.records.isEmpty); XCTAssertEqual(input.invalid.map(\.row), [2])
        }
        for url in ["https://example.invalid", "https://exämple.invalid", "https://[::1]/", "https://[fe80::1%25en0]/"] {
            XCTAssertNoThrow(try LoginCredential.validateWebsite(url))
        }
    }
}
