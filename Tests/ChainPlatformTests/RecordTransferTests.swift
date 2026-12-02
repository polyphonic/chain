import XCTest
@testable import ChainCore
@testable import ChainCLI

final class RecordTransferTests: XCTestCase {
    private func directory() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        return root
    }
    private func export(_ access: AccessController, to file: URL) throws -> RecordExportReceipt {
        var args = Arguments(values: ["--json", "--reveal", "--output", file.path, "--format", "chain-json"])
        return try RecordExportCommand(&args).execute(access)
    }
    private func input(_ file: URL) throws -> PreparedRecordImport {
        var args = Arguments(values: ["chain-json", "--file", file.path])
        let command = try RecordImportCommand(&args)
        XCTAssertFalse(command.apply)
        return try command.load()
    }
    func testVersionedPlaintextRoundTripPreservesRecordsCatalogTrashAndLinksButNeverGrants() throws {
        let dir = try directory(); defer { try? FileManager.default.removeItem(at: dir) }
        let source = MemoryStore(), access = AccessController(store: source, audit: MemoryAudit())
        let folder = try VaultFolder(name: "Synthetic folder")
        _ = try access.replaceFolders([folder], expectedRevision: nil, caller: .human)
        let login = try SecretItem(label: "Synthetic login", category: .password,
            fields: ["password": " e\u{301} synthetic ", "username": "", "notes": "line one\r\nline two\n"], now: Date(timeIntervalSince1970: 100))
        let typed = try SecretItem(label: "Synthetic API", category: .apiKey,
            fields: ["value": "synthetic-api", "custom": "synthetic-hidden"], now: Date(timeIntervalSince1970: 200), fieldTypes: ["custom": .password])
        let note = try SecretItem(label: "Synthetic note", category: .secureNote,
            fields: ["value": " line one\nline two "], tags: ["synthetic"], now: Date(timeIntervalSince1970: 300),
            metadata: ["chain.app": .object(["folderID": .string(folder.id.uuidString)]), "synthetic.extra": .array([.integer(7), .string("e\u{301}")])])
        let local = try SecretItem(label: "Synthetic local", category: .password, fields: ["password": "synthetic-local"], now: Date(timeIntervalSince1970: 400), storagePolicy: .localOnly)
        XCTAssertEqual([login, typed, note, local].map(\.schemaVersion), [1, 2, 3, 4])
        for item in [login, typed, note, local] { try source.insert(item) }
        var otp = try TOTPCredential(uri: "otpauth://totp/Synthetic:test?secret=JBSWY3DPEHPK3PXP").item(label: "Synthetic OTP")
        otp.summary.linkedLoginID = login.summary.id; try source.insert(otp)
        _ = try access.moveToTrash(typed.summary.id, expectedRevision: RecordRevision.token(typed.summary), caller: .human)
        try source.insertGrant(Grant(agent: "synthetic-agent", itemIDs: [login.summary.id], fields: ["password"], expiresAt: Date().addingTimeInterval(60)))
        let original = try source.summaries().map { try source.read($0.id) }.sorted { $0.summary.id.uuidString < $1.summary.id.uuidString }
        let file = dir.appendingPathComponent("synthetic-chain.json")
        XCTAssertEqual(try export(access, to: file).records, original.count)
        let prepared = try input(file)
        XCTAssertEqual(String(describing: prepared), "PreparedRecordImport(redacted)")
        let destination = MemoryStore(), target = AccessController(store: destination, audit: MemoryAudit())
        guard case .records(let preview) = try prepared.execute(target, apply: false) else { return XCTFail("Expected restore plan") }
        XCTAssertEqual(preview.insert.count, original.count); XCTAssertTrue(preview.canApply)
        XCTAssertTrue(try destination.summaries().isEmpty)
        _ = try prepared.execute(target, apply: true)
        for item in original { XCTAssertEqual(try Codec.encode(destination.read(item.summary.id)), try Codec.encode(item)) }
        XCTAssertEqual(try target.folders(caller: .human).folders, [folder])
        XCTAssertTrue(try destination.grants().isEmpty)
        XCTAssertEqual(try target.recentlyDeletedSummaries(caller: .human).map(\.id), [typed.summary.id])
        guard case .records(let repeated) = try prepared.execute(target, apply: true) else { return XCTFail("Expected restore plan") }
        XCTAssertTrue(repeated.insert.isEmpty); XCTAssertEqual(repeated.unchanged.count, original.count)
        let text = String(decoding: try Codec.encode(RecordImportResult.records(preview)), as: UTF8.self)
        XCTAssertFalse(text.contains("synthetic")); XCTAssertFalse(text.contains("JBSWY"))
    }
    func testBrowserImportsRoundTripThroughChainRecordsAndRetainExactStoredBytes() throws {
        let dir = try directory(); defer { try? FileManager.default.removeItem(at: dir) }
        let password = " e\u{301},\"synthetic\" ", notes = "line 1\r\nline 2"
        func quote(_ value: String) -> String { "\"" + value.replacingOccurrences(of: "\"", with: "\"\"") + "\"" }
        let rows: [(String, String)] = [
            ("apple-csv", "Title,URL,Username,Password,Notes,OTPAuth\r\nSynthetic,https://example.test,,\(quote(password)),\(quote(notes)),otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP\r\n"),
            ("chrome-csv", "name,url,username,password,note\r\nSynthetic,https://example.test,,\(quote(password)),\(quote(notes))\r\n"),
            ("firefox-csv", "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\r\nhttps://example.test,,\(quote(password)),,,synthetic-guid,0,0,0\r\n"),
            ("generic-csv", "title,password,notes\r\nSynthetic,\(quote(password)),\(quote(notes))\r\n")
        ]
        for (format, csv) in rows {
            let source = MemoryStore(), access = AccessController(store: source, audit: MemoryAudit())
            let prepared = try PreparedRecordImport(data: Data(csv.utf8), format: format)
            _ = try prepared.execute(access, apply: true)
            guard case .csv(let rerun) = try prepared.execute(access, apply: true) else { return XCTFail("Expected CSV rows") }
            XCTAssertTrue(rerun.allSatisfy { $0.status == "unchanged" })
            let originals = try source.summaries().map { try source.read($0.id) }
            let login = try XCTUnwrap(originals.first { $0.summary.category == .password })
            XCTAssertEqual(Array(login.fields["password"]!.utf8), Array(password.utf8))
            if format != "firefox-csv" { XCTAssertEqual(login.fields["notes"], notes) }
            let file = dir.appendingPathComponent(format + ".json")
            _ = try export(access, to: file)
            let target = MemoryStore()
            _ = try input(file).execute(AccessController(store: target, audit: MemoryAudit()), apply: true)
            for item in originals { XCTAssertEqual(try Codec.encode(target.read(item.summary.id)), try Codec.encode(item)) }
        }
    }
    /// Multi-row exports shaped like each source's own layout (synthetic values only).
    private static let representativeExports: [(format: String, csv: String, logins: Int, codes: Int)] = [
        ("apple-csv", "Title,URL,Username,Password,Notes,OTPAuth\n" +
            "github.com (alice),https://github.com/,alice@example.test,synthetic-gh-1,,otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\n" +
            "github.com (bob),https://github.com/,bob@example.test,synthetic-gh-2,,\n" +
            "Café Crème 🔐,https://cafe.example.test/login?next=%2Fhome,\"o'brien, jr\",\"pa,ss \"\"quoted\"\" é\",\"line 1\nline 2\",\n" +
            "Router,http://192.168.1.1:8080,,synthetic-router,,\n", 4, 1),
        ("chrome-csv", "name,url,username,password,note\r\n" +
            "github.com,https://github.com/login,alice@example.test,synthetic-gh-1,\r\n" +
            "accounts.example.test,https://accounts.example.test/signin?continue=x,alice,\" leading and trailing \",\"multi\r\nline\"\r\n" +
            "xn--bcher-kva.example.test,https://xn--bcher-kva.example.test/,用户,синтетический-пароль,\r\n", 3, 0),
        ("firefox-csv", "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\r\n" +
            "\"https://github.com\",\"alice@example.test\",\"synthetic-gh-1\",,\"https://github.com\",\"{00000000-0000-0000-0000-0000000000f1}\",\"1700000000000\",\"1700000000000\",\"1700000000000\"\r\n" +
            "\"https://intranet.example.test\",\"carol\",\"synthetic,\"\"realm\"\"\",\"Synthetic Realm\",,\"{00000000-0000-0000-0000-0000000000f2}\",\"1700000000000\",\"1700000000000\",\"1700000000000\"\r\n", 2, 0),
        ("generic-csv", "title,url,username,password,notes,otpauth\n" +
            "Synthetic VPN,,vpn-user,\"tab\there\",,otpauth://totp/VPN?secret=JBSWY3DPEHPK3PXP&digits=8&period=60\n" +
            "Synthetic Mail,https://mail.example.test,mail-user,synthetic-mail,Recovery phone ends 00,\n", 2, 1),
    ]

    func testRepresentativeExportsImportOnceRerunUnchangedAndTransferExactly() throws {
        let dir = try directory(); defer { try? FileManager.default.removeItem(at: dir) }
        for export in Self.representativeExports {
            let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
            let prepared = try PreparedRecordImport(data: Data(export.csv.utf8), format: export.format)
            guard case .csv(let preview) = try prepared.execute(access, apply: false) else { return XCTFail(export.format) }
            XCTAssertEqual(preview.map(\.status), Array(repeating: "insert", count: export.logins + export.codes), export.format)
            XCTAssertTrue(try store.summaries().isEmpty, "preview writes nothing")
            _ = try prepared.execute(access, apply: true)
            let imported = try store.summaries().map { try store.read($0.id) }
            XCTAssertEqual(imported.filter { $0.summary.category == .password }.count, export.logins, export.format)
            XCTAssertEqual(imported.filter { $0.summary.category == .totp }.count, export.codes, export.format)
            for code in imported where code.summary.category == .totp {
                XCTAssertNotNil(imported.first { $0.summary.id == code.summary.linkedLoginID }, "OTP stays linked to its login")
            }
            // Every source password is stored byte for byte.
            let passwords = Set(imported.compactMap { $0.fields["password"] }.map { Array($0.utf8) })
            for expected in ["synthetic-gh-1", "pa,ss \"quoted\" é", " leading and trailing ", "синтетический-пароль", "synthetic,\"realm\"", "tab\there"]
                where export.csv.contains(expected.replacingOccurrences(of: "\"", with: "\"\"")) {
                XCTAssertTrue(passwords.contains(Array(expected.utf8)), "\(export.format): \(expected.debugDescription)")
            }
            // A rerun of the same export is idempotent.
            for apply in [false, true] {
                guard case .csv(let rerun) = try prepared.execute(access, apply: apply) else { return XCTFail(export.format) }
                XCTAssertTrue(rerun.allSatisfy { $0.status == "unchanged" }, "\(export.format) apply=\(apply)")
            }
            XCTAssertEqual(try store.summaries().count, imported.count)
            // Chain JSON carries the imported records to a fresh vault exactly, and again idempotently.
            let file = dir.appendingPathComponent(export.format + ".json")
            _ = try self.export(access, to: file)
            let target = MemoryStore(), targetAccess = AccessController(store: target, audit: MemoryAudit())
            _ = try input(file).execute(targetAccess, apply: true)
            for item in imported { XCTAssertEqual(try Codec.encode(target.read(item.summary.id)), try Codec.encode(item)) }
            _ = try input(file).execute(targetAccess, apply: true)
            XCTAssertEqual(try target.summaries().count, imported.count, "\(export.format): transfer rerun adds nothing")
        }
    }

    func testInvalidRowsAreNamedByNumberOnlyAndNothingIsWritten() throws {
        let marker = "synthetic-invalid-marker"
        let invalidRows = [
            ("apple-csv", "\(marker)-title,https://\(marker).test,\(marker)-user,,\(marker)-note,\n"),
            ("chrome-csv", "\(marker),https://\(marker).test,\(marker)-user,,\r\n"),
            ("firefox-csv", "\"https://\(marker).test\",\"\(marker)-user\",\"\",,,\"{\(marker)}\",\"0\",\"0\",\"0\"\r\n"),
            ("generic-csv", "\(marker),,\(marker)-user,\(marker)-password,,otpauth://totp/\(marker)?secret=\(marker)-not-base32\n"),
        ]
        for (format, row) in invalidRows {
            let export = try XCTUnwrap(Self.representativeExports.first { $0.format == format })
            let csv = export.csv + row
            let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
            let prepared = try PreparedRecordImport(data: Data(csv.utf8), format: format)
            guard case .csv(let preview) = try prepared.execute(access, apply: false) else { return XCTFail(format) }
            let bad = preview.filter { $0.status == "invalidInput" }
            XCTAssertEqual(bad.map(\.row), [export.logins + 2], format)
            XCTAssertNil(bad.first?.category)
            XCTAssertFalse(String(decoding: try Codec.encode(preview), as: UTF8.self).contains(marker), format)
            XCTAssertThrowsError(try prepared.execute(access, apply: true), format) { error in
                XCTAssertFalse(String(describing: error).contains(marker))
                XCTAssertFalse(String(decoding: (try? Codec.encode(MachineError(error))) ?? Data(), as: UTF8.self).contains(marker))
            }
            XCTAssertTrue(try store.summaries().isEmpty, "\(format): a refused import writes nothing")
        }
    }

    func testUnsupportedDataAndConflictsNeverOverwriteOrRestorePermissions() throws {
        let item = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic-secret"])
        let bundle = try RecoveryBundle(items: [item]), data = try Codec.encode(bundle)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let items = try XCTUnwrap(root["items"] as? [Any])
        for invalid in ["version", "grants", "duplicates"] {
            var value = root
            if invalid == "version" { value["version"] = 99 }
            else if invalid == "grants" { value["grants"] = [] }
            else { value["items"] = items + items }
            XCTAssertThrowsError(try PreparedRecordImport(data: JSONSerialization.data(withJSONObject: value), format: "chain-json"))
        }
        let prepared = try PreparedRecordImport(data: data, format: "chain-json")
        for grants in [false, true] {
            let target = MemoryStore(), access = AccessController(store: target, audit: MemoryAudit())
            var existing = item
            if !grants { existing.fields["password"] = "synthetic-different" }
            try target.insert(existing)
            if grants { try target.insertGrant(Grant(agent: "synthetic-agent", itemIDs: [item.summary.id], fields: ["password"], expiresAt: Date().addingTimeInterval(60))) }
            XCTAssertThrowsError(try prepared.execute(access, apply: true)) { XCTAssertEqual($0 as? ChainError, .conflict) }
            XCTAssertEqual(try Codec.encode(target.read(item.summary.id)), try Codec.encode(existing))
        }
        var args = Arguments(values: ["snapshot-json", "--stdin"])
        XCTAssertThrowsError(try RecordImportCommand(&args))
    }
}
