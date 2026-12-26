import XCTest
@testable import ChainApple
@testable import ChainCLI
@testable import ChainCore

final class ConsoleTests: XCTestCase {
    func testVaultListDiagnosticsIdentifyTheStageWithoutPathsOrUnderlyingErrors() throws {
        let privateError = NSError(domain: "fixture", code: 1, userInfo: [NSLocalizedDescriptionKey: "/private/fixture.kdbx"])
        for stage in [Vaults.InventoryFailure.Stage.keychain, .catalog, .history] {
            let failure = Vaults.InventoryFailure(stage, privateError)
            let line = String(decoding: try XCTUnwrap(RustCLI.errorLine(failure)), as: UTF8.self)
            XCTAssertTrue(line.contains(stage.rawValue))
            XCTAssertFalse(line.contains("fixture"))
            XCTAssertFalse(failure.problem.mayHaveCommitted)
        }
        let history = Vaults.InventoryFailure(.history, AuditUnavailable())
        XCTAssertEqual(history.problem.code, "auditFailure")
        XCTAssertFalse(history.problem.mayHaveCommitted)
    }

    func testTerminalIdlePreferenceIsBoundedAndPrivate() throws {
        let manager = FileManager.default
        let root = manager.temporaryDirectory.appending(path: UUID().uuidString)
        try manager.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? manager.removeItem(at: root) }
        let file = root.appending(path: "terminal-idle.json")
        let environment = ["HOME": root.path, "CHAIN_HOME": root.path]
        func timeout() -> TimeInterval { Vaults.terminalIdleTimeout(environment: environment) }
        #if DEBUG || CHAIN_DEVELOPMENT
        XCTAssertEqual(timeout(), 3600)
        #else
        XCTAssertEqual(timeout(), 300)
        #endif
        for seconds in [60, 120, 300, 600, 900, 1800, 0, 301, 1801, 7200] {
            try Data(String(seconds).utf8).write(to: file)
            try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            let allowed = [60, 120, 300, 600, 900, 1800].contains(seconds)
            XCTAssertEqual(timeout(), allowed ? Double(seconds) : 300)
        }
        try Data("1800".utf8).write(to: file)
        try manager.setAttributes([.posixPermissions: 0o644], ofItemAtPath: file.path)
        XCTAssertEqual(timeout(), 300)
    }

    func testNativeFileDiscoveryPublishesOnlyFileAddressesWithoutResolvingBookmarks() throws {
        let root = URL(filePath: "/Synthetic/Group", directoryHint: .isDirectory)
        let local = UUID(), external = UUID()
        let data = Data("""
        {"version":1,"defaultOpenID":"\(external)","defaultSaveID":"\(local)","vaults":[
          {"id":"\(UUID())","storage":"keychain","name":"Personal"},
          {"id":"\(local)","storage":"keepass","name":"Local","localFilename":"Local.kdbx"},
          {"id":"\(external)","storage":"keepass","name":"Work","bookmark":"invalid","originalPath":"/Synthetic/Work.kdbx"},
          {"id":"\(UUID())","storage":"keepass","name":"Missing","bookmark":"invalid"},
          {"id":"\(UUID())","storage":"keepass","name":"Traversal","localFilename":"../other.kdbx"},
          {"id":"\(UUID())","storage":"keepass","name":"Relative","originalPath":"relative.kdbx"}
        ]}
        """.utf8)
        let files = try TerminalVaultIndex.nativeFiles(data, root: root)
        XCTAssertThrowsError(try TerminalVaultIndex.nativeFiles(Data(#"{"version":2,"vaults":[]}"#.utf8), root: root))
        XCTAssertEqual(files.map(\.id), [local, external])
        XCTAssertEqual(files.map(\.path), ["/Synthetic/Group/Local Vaults/Local.kdbx", "/Synthetic/Work.kdbx"])
        let terminalID = UUID()
        let terminal = try TerminalVaultIndex.nativeFiles(Data("""
        {"version":1,"vaults":[{"id":"\(terminalID)","storage":"keepass","name":"Old","originalPath":"/Synthetic/Work.kdbx"}]}
        """.utf8), root: root)
        let inventory = try TerminalVaultIndex.nativeInventory(data, root: root)
        XCTAssertEqual(inventory.defaultOpenID, external)
        let combined = Vaults.listedFiles(terminal, native: files, defaultOpenID: inventory.defaultOpenID)
        XCTAssertEqual(combined.filter { $0.macDefault == true }.map(\.id), [terminalID])
        XCTAssertTrue(Vaults.listedFiles(terminal, native: []).allSatisfy { $0.macDefault == nil })
        XCTAssertEqual(combined.map(\.id), [terminalID, local])
        XCTAssertEqual(combined.map(\.name), ["Work", "Local"])
        XCTAssertEqual(combined.map(\.nativeOnly), [false, true])
    }

    func testAliasesShareOneNamespaceButNeverConflateBackends() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let registry = VaultAliases(directory: root)
        let id = UUID()
        let apple = VaultAliases.Entry(id: id, name: "My Company", keepass: false)
        let db = VaultAliases.Entry(id: id, name: "My Company", keepass: true)
        let names = try registry.names(for: [apple, db])
        XCTAssertEqual(names[apple.key], "my-company")
        XCTAssertEqual(names[db.key], "my-company-2")
        XCTAssertThrowsError(try registry.names(for: [db], changing: (db, "my-company")))
        XCTAssertEqual(try registry.names(for: [apple], changing: (apple, "work"))[apple.key], "work")
        let renamed = VaultAliases.Entry(id: id, name: "New name", keepass: false)
        XCTAssertEqual(try registry.names(for: [renamed])[apple.key], "work")
        XCTAssertEqual(try registry.names(for: [db])[db.key], "my-company-2")
        XCTAssertThrowsError(try registry.names(for: [db], changing: (db, "my-company")))
    }

    func testKeychainAliasResolvesOnlyAtTheVaultSelector() throws {
        var apple = ListedVault(try VaultDescriptor(name: "My Company"))
        apple.alias = "my-company"
        let id = apple.id.uuidString
        let item = UUID().uuidString
        let console = Console(interactive: false, columns: 80, color: false)
        func resolve(_ words: [String]) throws -> [String] {
            try Vaults.resolve(words) { files in files ? [] : [apple] }
        }
        for words in [
            ["--vault", "my-company", "list"],
            ["tui", "--vault", "my-company"],
            ["key", "list", "--vault", "my-company"],
            ["git", "mcp", "--agent", "build", "--key", item, "--repo", "/Synthetic", "--vault", "my-company"],
            ["pass", "config", "--client", "hermes", "--agent", "build", "--item", item, "--vault", "my-company",
             "--operation", "aws-identity", "--target", "work"],
            ["pass", "mcp", "--agent", "build", "--item", item, "--vault", "my-company",
             "--operation", "https-basic", "--target", "example.org"],
            ["agent", "config", "--client", "opencode", "--agent", "build", "--vault", "my-company"],
            ["--vault", "my-company", "mcp", "--agent", "build"],
            ["vault", "alias", "--vault", "my-company", "--name", "work"]
        ] {
            let resolved = try resolve(words)
            XCTAssertEqual(resolved, words.map { $0 == "my-company" ? id : $0 })
            XCTAssertEqual(try RustCLI.plan(resolved, console: console).kind, "command")
        }
        XCTAssertThrowsError(try resolve(["mcp", "--db", "my-company", "--agent", "build"]))
        let untouched = ["--vault", "/Synthetic/File.kdbx", "search", "my-company"]
        XCTAssertEqual(try resolve(untouched), untouched)
        XCTAssertEqual(try resolve(["--vault", id, "get", "my-company"]), ["--vault", id, "get", "my-company"])
    }

    func testFileVaultInventoryIgnoresAppleRegistrationIDsAndRejectsUnsafeCatalogs() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appending(path: "vault-catalog.json")
        let id = UUID()
        let data = Data("""
        {"version":1,"entries":[
          {"id":"\(UUID())","name":"Apple","location":{"backend":"apple-keychain"}},
          {"id":"\(id)","name":"Test file","location":{"backend":"kdbx","path":"/Synthetic/Test.kdbx"}}
        ]}
        """.utf8)
        XCTAssertTrue(try TerminalVaultIndex.read(at: root).files.isEmpty)
        try data.write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        let rows = try TerminalVaultIndex.read(at: root).files.map { ListedVault($0) }
        XCTAssertEqual(rows.map(\.id), [id])
        XCTAssertEqual(rows.first?.backend, "keepass")
        XCTAssertEqual(rows.first?.path, "/Synthetic/Test.kdbx")
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: file.path)
        XCTAssertThrowsError(try TerminalVaultIndex.read(at: root))
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: root)
        XCTAssertThrowsError(try TerminalVaultIndex.read(at: root))
    }

    func testShowRevisionWorksForCurrentAndLegacyFieldEdits() throws {
        for legacy in [false, true] {
            var item = try SecretItem(label: "Synthetic", category: .password,
                                      fields: ["username": "owner", "password": "synthetic-private"])
            if legacy { item.summary.revision = nil }
            let store = MemoryStore(), controller = AccessController(store: store, audit: MemoryAudit())
            try store.insert(item)
            let receipt = try controller.inspectRecord(item.summary.id, caller: .human)
            let review = try ItemReview(receipt)
            let output = try Codec.encode(review)
            XCTAssertFalse(String(decoding: output, as: UTF8.self).contains("synthetic-private"))
            let token = try XCTUnwrap(Codec.decode(JSONValue.self, output).object?["revision"]?.string)
            XCTAssertEqual(token.hasPrefix("legacy-"), legacy)
            let console = Console(interactive: true, columns: 80, color: false)
            XCTAssertTrue(console.inspection(receipt).contains(token))
            let show = try RustCLI.plan(["show", review.id.uuidString], console: console)
            XCTAssertEqual(show.shortcut, "record inspect")
            let plan = try RustCLI.plan(["secret", "update", review.id.uuidString, "--field", "password",
                                         "--stdin", "--expected-revision", token], console: console)
            XCTAssertEqual(plan.kind, "command")
            _ = try controller.update(review.id, fields: ["password": "synthetic-new"],
                                      expectedRevision: token, caller: .human)
            XCTAssertThrowsError(try controller.update(review.id, fields: ["username": "stale"],
                                                       expectedRevision: token, caller: .human)) {
                XCTAssertEqual($0 as? ChainError, .conflict)
            }
            XCTAssertEqual(try store.read(review.id).fields, ["username": "owner", "password": "synthetic-new"])
        }
    }

    func testMetadataKeepsValuesAndTerminalControlsOffScreen() throws {
        var item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-private"])
        item.summary.label = "Title\u{1b}]52;c;text\u{7}\n\u{202e}Mixed"
        item.tags = ["test\u{9}\u{9}tag"]
        for width in [40, 100] {
            let console = Console(interactive: true, columns: width, color: false)
            let inspection = console.inspection(RecordReceipt(item))
            XCTAssertTrue(inspection.contains("Fields") && inspection.contains("value\n"))
            for text in [inspection, console.items([item.summary])] {
                XCTAssertTrue(text.contains(item.summary.id.uuidString))
                XCTAssertFalse(text.contains("synthetic-private"))
                XCTAssertFalse(text.contains("\n�Mixed"))
                XCTAssertNil(text.replacingOccurrences(of: "\n", with: "").rangeOfCharacter(from: .controlCharacters))
            }
        }
    }

    func testGrantReviewShowsSharedScopeApprovalAndLifetime() throws {
        let item = UUID()
        let grant = try Grant(agent: nil, audience: .anyAgent, lifetime: .untilRevoked, approval: .onUse,
                              itemIDs: [item], fields: ["value"], expiresAt: nil)
        let text = Console(interactive: true, columns: 80, color: false).grants([grant])
        for marker in ["All agents", grant.id.uuidString, item.uuidString, "value", "Each read", "Until revoked"] {
            XCTAssertTrue(text.contains(marker))
        }
    }

    func testNextStepsKeepTheExplicitVaultAndOnlyUseIDs() throws {
        let vault = try VaultDescriptor(name: "Synthetic")
        let other = try VaultDescriptor(id: VaultDefaults.defaultID, name: "Example")
        let console = Console(interactive: true, columns: 80, color: false, selectedVault: vault.id)
        let catalog = console.vaults([vault, other].map(ListedVault.init))
        XCTAssertTrue(catalog.contains("Example (CLI without --vault)"))
        XCTAssertFalse(catalog.contains("Synthetic (CLI without --vault)"))
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-private"])
        for (text, route) in [
            (console.items([item.summary]), "item inspect"),
            (console.inspection(RecordReceipt(item)), "item get"),
        ] {
            let hint = try XCTUnwrap(text.components(separatedBy: "\n\n").last)
            XCTAssertTrue(hint.split(separator: "\n").allSatisfy { $0.count <= 80 })
            let command = hint.split(separator: "\n").dropFirst().joined(separator: " ")
            var args = command.split(separator: " ").filter { $0 != "\\" }.map(String.init)
            XCTAssertEqual(args.prefix(3), ["chain", "--vault", vault.id.uuidString])
            XCTAssertTrue(args.contains(item.summary.id.uuidString))
            XCTAssertFalse(command.contains("Synthetic") || command.contains("synthetic-private"))
            if route == "item get" {
                args[try XCTUnwrap(args.firstIndex(of: "FIELD"))] = "value"
            }
            let plan = try RustCLI.plan(Array(args.dropFirst()), console: console)
            XCTAssertEqual(plan.shortcut, route)
        }
    }
}
