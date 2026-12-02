import XCTest
@testable import ChainCore

/// Browsers title every login by its site, so a second account on the same site is
/// imported as "<title> (<username>)". Synthetic values only.
final class ImportTitleClashTests: XCTestCase {
    private let header = "name,url,username,password,note\n"

    private func plan(_ csv: String, _ access: AccessController, format: CredentialImportFormat = .chromeCSV, apply: Bool = false) throws -> [ImportRow] {
        try access.importCredentials(CredentialImport(data: Data(csv.utf8), format: format), apply: apply, caller: .human)
    }
    private func labels(_ store: MemoryStore) throws -> [String] { try store.summaries().map(\.label).sorted() }

    func testSecondAccountOnASiteIsTitledByUsernameAndRerunsChangeNothing() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let csv = header + "github.com,https://github.com/login,alice@example.test,synthetic-a,\n" +
            "github.com,https://github.com/login,bob@example.test,synthetic-b,\n" +
            "github.com,https://github.com/login,carol,synthetic-c,\n"
        let preview = try plan(csv, access)
        XCTAssertEqual(preview.map(\.status), ["insert", "insert", "insert"])
        XCTAssertEqual(preview.map(\.label), [nil, "github.com (bob@example.test)", "github.com (carol)"], "the preview shows the final titles")
        XCTAssertTrue(try store.summaries().isEmpty)
        _ = try plan(csv, access, apply: true)
        XCTAssertEqual(try labels(store), ["github.com", "github.com (bob@example.test)", "github.com (carol)"])
        let bob = try XCTUnwrap(try store.summaries().first { $0.label == "github.com (bob@example.test)" })
        XCTAssertEqual(try store.read(bob.id).fields["password"], "synthetic-b")
        for apply in [false, true] {
            XCTAssertEqual(try plan(csv, access, apply: apply).map(\.status), ["unchanged", "unchanged", "unchanged"])
        }
        XCTAssertEqual(try store.summaries().count, 3)
    }

    func testALaterExportForAnotherAccountIsTitledAgainstTheVault() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        _ = try plan(header + "github.com,https://github.com/,alice,synthetic-a,\n", access, apply: true)
        let later = header + "github.com,https://github.com/,bob,synthetic-b,\n"
        XCTAssertEqual(try plan(later, access).map(\.label), ["github.com (bob)"])
        _ = try plan(later, access, apply: true)
        XCTAssertEqual(try plan(later, access).map(\.status), ["unchanged"])
        XCTAssertEqual(try labels(store), ["github.com", "github.com (bob)"])
    }

    func testClashesThatCannotBeToldApartStayConflictsAndWriteNothing() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        _ = try plan(header + "github.com,https://github.com/,alice,synthetic-a,\ngithub.com (bob),https://github.com/,bob,synthetic-old,\n", access, apply: true)
        let before = try store.summaries().map { try Codec.encode(store.read($0.id)) }
        for csv in [
            // The suffixed title already exists with different contents.
            header + "github.com,https://github.com/,bob,synthetic-new,\n",
            // Same account, different password: a real conflict, never a rename.
            header + "github.com,https://github.com/,alice,synthetic-changed,\n",
            // No username: nothing distinguishes the accounts.
            header + "github.com,https://github.com/,,synthetic-empty,\n",
        ] {
            let rows = try plan(csv, access)
            XCTAssertEqual(rows.map(\.status), ["conflict"])
            XCTAssertEqual(rows.map(\.label), [nil])
            XCTAssertThrowsError(try plan(csv, access, apply: true))
        }
        XCTAssertEqual(try store.summaries().map { try Codec.encode(store.read($0.id)) }, before, "nothing was written")
        // Two logins with no username in one file stay a conflict too.
        let empty = MemoryStore(), emptyAccess = AccessController(store: empty, audit: MemoryAudit())
        let rows = try plan(header + "router.local,http://router.local,,synthetic-1,\nrouter.local,http://router.local,,synthetic-2,\n", emptyAccess)
        XCTAssertEqual(rows.map(\.status), ["insert", "conflict"])
    }

    func testARenamedLoginKeepsItsOneTimeCodeLinked() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let csv = "title,username,password,otpauth\n" +
            "Synthetic VPN,alice,synthetic-a,otpauth://totp/VPN:alice?secret=JBSWY3DPEHPK3PXP\n" +
            "Synthetic VPN,bob,synthetic-b,otpauth://totp/VPN:bob?secret=KRSXG5CTMVRXEZLU\n"
        let preview = try plan(csv, access, format: .genericCSV)
        XCTAssertEqual(preview.map(\.status), ["insert", "insert", "insert", "insert"])
        XCTAssertEqual(preview.compactMap(\.label), ["Synthetic VPN (bob)"])
        _ = try plan(csv, access, format: .genericCSV, apply: true)
        XCTAssertEqual(try labels(store), ["Synthetic VPN", "Synthetic VPN (bob)", "Synthetic VPN (bob) TOTP", "Synthetic VPN TOTP"])
        let summaries = try store.summaries()
        let bob = try XCTUnwrap(summaries.first { $0.label == "Synthetic VPN (bob)" })
        XCTAssertEqual(summaries.first { $0.label == "Synthetic VPN (bob) TOTP" }?.linkedLoginID, bob.id)
        XCTAssertEqual(try plan(csv, access, format: .genericCSV).map(\.status), ["unchanged", "unchanged", "unchanged", "unchanged"])
    }

    func testOlderConsumersStillDecodeRowsWithoutATitle() throws {
        let plain = try Codec.encode(ImportRow(row: 2, status: "insert", category: .password))
        XCTAssertEqual(String(decoding: plain, as: UTF8.self), #"{"category":"password","row":2,"status":"insert"}"#)
        XCTAssertNil(try Codec.decode(ImportRow.self, plain).label)
    }
}
