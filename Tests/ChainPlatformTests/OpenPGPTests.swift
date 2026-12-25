import Foundation
import XCTest
@testable import ChainCLI
@testable import ChainClient
import ChainApple
@testable import ChainCore

final class OpenPGPTests: XCTestCase {
    private let primary = String(repeating: "A", count: 40)
    private let subkey = String(repeating: "B", count: 40)

    func testSigningCapabilitiesAndCustodyBelongToIndividualKeys() throws {
        func parse(_ validity: String = "u", expiry: String = "", custody: String = "+", capabilities: String = "s") throws -> [GnuPG.Key] {
            let listing = """
            pub:\(validity):255:22:0000:1:\(expiry)::u:::cSC:::+::ed25519:::0:
            fpr:::::::::\(primary):
            uid:u::::1::AAAA::Synthetic <fixture@example.invalid>::::::::::0:
            sub:u:255:22:0001:1::::::\(capabilities):::\(custody)::ed25519::
            fpr:::::::::\(subkey):
            """
            return try GnuPG.parse(Data(listing.utf8), now: 100)
        }
        let keys = try parse()
        XCTAssertEqual(keys.map(\.status), ["cannot sign", "signer"])
        XCTAssertEqual(keys[1].primary, primary)
        XCTAssertEqual(keys[1].identity, keys[0].identity)
        XCTAssertEqual(try parse(custody: "D27600012401")[1].status, "token")
        XCTAssertEqual(try parse(custody: "")[1].status, "public only")
        for denied in try [parse("r"), parse("d"), parse("i"), parse("e"), parse(expiry: "99"),
                           parse(custody: "#"), parse(capabilities: "sD"), parse(capabilities: "eS")] {
            XCTAssertFalse(denied.contains(where: \.canSign))
        }
        for bad in ["fpr:::::::::\(primary):", "pub:u:", "sub:u:255:22:1:1:::::s:::+:::::", "pub:u:255:22:1:1:::::s:::+:::::\nfpr:::::::::1234:"] {
            XCTAssertThrowsError(try GnuPG.parse(Data(bad.utf8), now: 0))
        }
        for bad in ["12345678", "--local-user", primary + "!", "fixture@example.invalid"] {
            XCTAssertThrowsError(try GnuPG.fingerprint(bad))
        }
        XCTAssertFalse(GnuPG.safe("good\u{202e}bad"))
    }

    func testGitRejectsOtherPayloadsAndChangedSnapshots() throws {
        let tree = primary.lowercased(), parent = subkey.lowercased()
        let snapshot = GitCommit.Snapshot(root: "/example", branch: "refs/heads/main", parent: parent, tree: tree, message: "example")
        let who = "Synthetic <fixture@example.invalid> 1234567890 +0000"
        let body = "tree \(tree)\nparent \(parent)\nauthor \(who)\ncommitter \(who)\n\nexample\n"
        XCTAssertEqual(try snapshot.check(Data(body.utf8)), who)
        func onBranch(_ branch: String) -> GitCommit.Snapshot {
            .init(root: snapshot.root, branch: branch, parent: parent, tree: tree, message: snapshot.message)
        }
        XCTAssertNotEqual(onBranch("refs/heads/café"), onBranch("refs/heads/cafe\u{301}"))
        for other in ["plain text", body + "extra", body.replacingOccurrences(of: tree, with: parent),
                      body.replacingOccurrences(of: parent, with: tree), body.replacingOccurrences(of: "author ", with: "tagger "),
                      body.replacingOccurrences(of: "\n\n", with: "\nencoding utf-8\n\n"),
                      body.replacingOccurrences(of: "committer Synthetic", with: "committer Other")] {
            XCTAssertThrowsError(try snapshot.check(Data(other.utf8)))
        }
        XCTAssertThrowsError(try GitCommit(repository: URL(fileURLWithPath: "/example"), message: "spoof\nmore"))
    }

    func testEmptyAndLinkedDirectoriesAreNeverInitialized() throws {
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let home = base.appendingPathComponent("ring")
        try fm.createDirectory(at: home, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: base) }
        XCTAssertThrowsError(try GnuPG.resolve(provider: nil, directory: home.path))
        XCTAssertEqual(try fm.contentsOfDirectory(atPath: home.path), [])
        let link = base.appendingPathComponent("redirect")
        try fm.createSymbolicLink(at: link, withDestinationURL: home)
        try Data("synthetic".utf8).write(to: home.appendingPathComponent("pubring.kbx"))
        XCTAssertThrowsError(try GnuPG.resolve(provider: nil, directory: link.path))
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: home.path)
        XCTAssertThrowsError(try GnuPG.resolve(provider: nil, directory: home.path))
    }

    func testCallbackRefusesCallerSuppliedKeyAndProcessLimitsApplyAfterEOF() throws {
        XCTAssertThrowsError(try GitSigningPipe.relay(["--status-fd=2", "-bsau", "chain:forged"]))
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", "exec 1>&-; exec /bin/sleep 10"]
        XCTAssertThrowsError(try GnuPG.collect(process, limit: 64, timeout: 1)) {
            XCTAssertEqual($0 as? ChainError, .expired)
        }
        XCTAssertFalse(process.isRunning)
    }

    func testSigningConnectionRejectsReplacedWorktreeBeforeApproval() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString).resolvingSymlinksInPath()
        let repo = root.appendingPathComponent("repo")
        let dotGit = repo.appendingPathComponent(".git")
        try fm.createDirectory(at: dotGit, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }
        let server = try GitCommit.signingServer(directory: repo.path, id: UUID(), agent: "fixture",
            host: root.appendingPathComponent("unused"), access: AccessController(store: MemoryStore(), audit: MemoryAudit()),
            checkPolicy: {}, approve: { _, _ in XCTFail("Replaced repository reached approval") })
        try initialize(server)
        let old = root.appendingPathComponent("old")
        try fm.moveItem(at: dotGit, to: old)
        try fm.createDirectory(at: dotGit, withIntermediateDirectories: false)
        XCTAssertEqual(try requestCommit(server, id: 2, message: "subject"), "operationFailed")
        try fm.moveItem(at: repo, to: root.appendingPathComponent("previous"))
        try fm.createDirectory(at: repo, withIntermediateDirectories: false)
        try fm.moveItem(at: old, to: dotGit)
        XCTAssertEqual(try requestCommit(server, id: 3, message: "subject"), "operationFailed")
    }

    private func initialize(_ server: MCPServer) throws {
        let hello = #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}"#
        _ = try XCTUnwrap(server.handle(Data(hello.utf8))?["result"])
        XCTAssertNil(server.handle(Data(#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.utf8)))
    }

    private func requestCommit(_ server: MCPServer, id: Int, message: String) throws -> String {
        let call = #"{"jsonrpc":"2.0","id":\#(id),"method":"tools/call","params":{"name":"chain_git_commit","arguments":{"message":"\#(message)"}}}"#
        let result = try XCTUnwrap(server.handle(Data(call.utf8))?["result"] as? [String: Any])
        let parts = try XCTUnwrap(result["content"] as? [[String: String]])
        return try XCTUnwrap(parts.first?["text"])
    }

    func testDisposableSigningSubkey() throws {
        guard let provider = ProcessInfo.processInfo.environment["CHAIN_TEST_GPG_PROVIDER"] else {
            throw XCTSkip("Set CHAIN_TEST_GPG_PROVIDER to homebrew or macgpg for disposable Git and GnuPG integration")
        }
        let program = try XCTUnwrap(["homebrew": "/opt/homebrew/bin/gpg", "macgpg": "/usr/local/MacGPG2/bin/gpg"][provider])
        let fm = FileManager.default
        // Leave room for GnuPG's agent socket on Darwin.
        let root = fm.temporaryDirectory.appendingPathComponent("pgp-" + UUID().uuidString.prefix(12)).resolvingSymlinksInPath()
        let home = root.appendingPathComponent("ring"), repo = root.appendingPathComponent("repo")
        for directory in [root, home, repo] {
            try fm.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        }
        @discardableResult func run(_ path: String, _ args: [String], input: Data? = nil) throws -> Data {
            let task = Process()
            task.executableURL = URL(fileURLWithPath: path)
            task.currentDirectoryURL = repo
            task.arguments = args
            task.environment = ["PATH": "/usr/bin:/bin", "HOME": root.path, "GNUPGHOME": home.path, "GIT_CONFIG_NOSYSTEM": "1"]
            task.standardInput = FileHandle.nullDevice
            task.standardError = FileHandle.nullDevice
            if let input {
                let pipe = Pipe()
                task.standardInput = pipe
                try pipe.fileHandleForWriting.write(contentsOf: input)
                try pipe.fileHandleForWriting.close()
            }
            do { return try GnuPG.collect(task, limit: 16384) }
            catch {
                XCTFail("Failed disposable operation: \(args.first(where: { $0.hasPrefix("--quick-") }) ?? args[0])")
                throw error
            }
        }
        defer {
            _ = try? run(program + "conf", ["--homedir", home.path, "--kill", "gpg-agent"])
            try? fm.removeItem(at: root)
        }
        let flags = ["--no-options", "--batch", "--homedir", home.path, "--pinentry-mode", "loopback", "--passphrase", ""]
        try run(program, flags + ["--quick-gen-key", "Synthetic <fixture@example.invalid>", "ed25519", "cert", "1d"])
        let source = try GnuPG.resolve(provider: provider, directory: home.path)
        let certificate = try XCTUnwrap(source.discover().keys.first)
        try run(program, flags + ["--quick-add-key", certificate.fingerprint, "ed25519", "sign", "1d"])
        let inventory = try source.discover()
        let signer = try XCTUnwrap(inventory.keys.first(where: \.canSign))
        XCTAssertNotEqual(signer.fingerprint, certificate.fingerprint)
        XCTAssertThrowsError(try SigningLink.select("work", fingerprint: certificate.fingerprint, in: inventory))
        let link = try SigningLink.select("work", fingerprint: signer.fingerprint.lowercased(), in: inventory)
        try KeychainStore().validateInsertion(link.record().item())
        var organized = try link.record().item()
        organized.tags = ["work"]
        organized.metadata["chain"] = .object(["favorite": .bool(true)])
        organized.metadata[FolderCatalog.itemMetadataKey] = .string(UUID().uuidString.lowercased())
        try KeychainStore().validateInsertion(organized)
        organized.metadata["chain"] = .object(["notes": .string("synthetic")])
        XCTAssertThrowsError(try KeychainStore().validateInsertion(organized))
        let store = MemoryStore()
        let history = root.appendingPathComponent("history")
        try fm.createDirectory(at: history, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let audit = try RustAuditStore(directory: history, vaultID: UUID(), key: Data(repeating: 45, count: 32), create: true)
        let access = AccessController(store: store, audit: audit)
        let saved = try link.save(access)
        XCTAssertEqual(try SigningLink.named("work", access), saved)
        XCTAssertEqual(try SigningLink.all(access), [saved])
        XCTAssertThrowsError(try link.save(access))
        let item = try store.read(saved.id)
        try store.update(Codec.decode(SecretItem.self, Codec.encode(item)))
        XCTAssertEqual(try SigningLink.read(saved.id, access), saved)
        let duplicate = try SecretItem(label: "OpenPGP: WORK", category: .secureNote, fields: item.fields,
                                       metadata: item.metadata, storagePolicy: .localOnly)
        try store.insert(duplicate)
        XCTAssertThrowsError(try SigningLink.named("work", access)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        try store.delete(duplicate.summary.id)
        var modified = item
        modified.fields["value"] = certificate.fingerprint
        try store.update(modified)
        XCTAssertThrowsError(try SigningLink.read(saved.id, access))
        try store.update(item)
        XCTAssertEqual(item.storagePolicy, .localOnly)
        XCTAssertEqual(item.fields, ["value": signer.fingerprint])
        XCTAssertTrue(try store.grants().isEmpty)
        XCTAssertThrowsError(try access.read(saved.id, field: "value", caller: .agent("fixture")))
        let cli = "/usr/bin/git"
        try run(cli, ["init", "-q"])
        for (name, value) in [("user.name", "Synthetic"), ("user.email", "fixture@example.invalid"),
                              ("core.hooksPath", ".git/hooks"), ("commit.gpgsign", "true"),
                              ("user.signingkey", primary), ("gpg.program", "/usr/bin/false")] {
            try run(cli, ["config", "--local", name, value])
        }
        let config = repo.appendingPathComponent(".git/config")
        let original = try Data(contentsOf: config)
        let git = try GitCommit(repository: repo, message: "test: sign a synthetic commit", gitHome: root)
        let hook = repo.appendingPathComponent(".git/hooks/pre-commit")
        try Data("#!/bin/sh\necho checked > hook-proof\n".utf8).write(to: hook)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: hook.path)
        let relay = ProcessInfo.processInfo.environment["CHAIN_TEST_GIT_RELAY"].map { URL(fileURLWithPath: $0) }
            ?? Bundle(for: type(of: self)).bundleURL.deletingLastPathComponent().appendingPathComponent("chain")
        XCTAssertTrue(fm.isExecutableFile(atPath: relay.path))
        let listing = try run(relay.path, ["key", "discover", "--provider", provider, "--json"])
        XCTAssertEqual(try Codec.decode(GnuPG.Inventory.self, listing).keys, inventory.keys)
        var approvals = 0
        for round in 1...2 {
            try Data("synthetic \(round)".utf8).write(to: repo.appendingPathComponent("example"))
            try run(cli, ["add", "example"])
            let snapshot = try git.snapshot()
            func reviewSignature(_ review: String, _ cancelled: () -> Bool) {
                XCTAssertFalse(cancelled())
                XCTAssertTrue(review.contains(snapshot.tree))
                XCTAssertTrue(review.contains(snapshot.parent ?? "initial commit"))
                XCTAssertTrue(review.contains(signer.fingerprint))
                XCTAssertTrue(review.contains(provider))
                XCTAssertTrue(review.contains(snapshot.branch))
                XCTAssertTrue(review.contains(snapshot.message))
                XCTAssertTrue(review.contains("Synthetic <fixture@example.invalid>"))
                XCTAssertEqual(review.contains("Agent fixture:"), round == 2)
                approvals += 1
            }
            let oid: String
            if round == 1 {
                oid = try git.commit(signer: saved, access: access, executable: relay, approve: reviewSignature)
            } else {
                var enabled = false, launches = 0
                let server = try GitCommit.signingServer(directory: repo.path, id: saved.id, agent: "fixture",
                    host: relay, access: access, gitHome: root, checkPolicy: {
                        guard enabled else { throw ChainError.denied }
                    }, approve: { review, cancelled in
                        if review.contains("local hooks") {
                            XCTAssertTrue(review.contains("agent fixture"))
                            XCTAssertTrue(review.contains(repo.path))
                            launches += 1
                        } else {
                            XCTAssertEqual(launches, 1)
                            reviewSignature(review, cancelled)
                        }
                    })
                try initialize(server)
                XCTAssertEqual(try requestCommit(server, id: 2, message: git.message), "denied")
                XCTAssertEqual(launches, 0)
                enabled = true
                let output = try requestCommit(server, id: 3, message: git.message)
                let value = try Codec.decode([String: String].self, Data(output.utf8))
                oid = try XCTUnwrap(value["commit"])
                XCTAssertEqual(value, ["commit": oid])
                XCTAssertEqual(launches, 1)
                try server.validatePendingResponse()
                enabled = false
                XCTAssertThrowsError(try server.validatePendingResponse())
            }
            try run(cli, ["-c", "gpg.program=\(program)", "verify-commit", oid])
            let fingerprint = try run(cli, ["-c", "gpg.program=\(program)", "log", "-1", "--format=%GF", oid])
            XCTAssertEqual(String(decoding: fingerprint, as: UTF8.self), signer.fingerprint + "\n")
            XCTAssertTrue(fm.fileExists(atPath: repo.appendingPathComponent("hook-proof").path))
            XCTAssertThrowsError(try git.snapshot())
        }
        XCTAssertEqual(approvals, 2)
        let receipts = try audit.events().filter {
            $0.operation == .authentication && $0.actor == "agent:fixture" && $0.itemID == saved.id
        }
        XCTAssertEqual(receipts.filter { $0.outcome == .succeeded }.count, 2)
        try Data("synthetic 3".utf8).write(to: repo.appendingPathComponent("example"))
        try run(cli, ["add", "example"])
        let pending = try git.snapshot()
        var enabled = true, prompts = 0
        let revoked = try GitCommit.signingServer(directory: repo.path, id: saved.id, agent: "fixture",
            host: relay, access: access, gitHome: root, checkPolicy: {
                guard enabled else { throw ChainError.denied }
            }, approve: { _, _ in
                prompts += 1
                if prompts == 2 { enabled = false }
            })
        try initialize(revoked)
        XCTAssertEqual(try requestCommit(revoked, id: 2, message: git.message), "denied")
        XCTAssertEqual(prompts, 2)
        XCTAssertEqual(try git.snapshot(), pending)
        final class FailApprovalReceipt: AuditSink {
            func append(_ event: AuditEvent) throws {
                if event.operation == .authentication, event.outcome == .succeeded { throw ChainError.auditFailure }
            }
            func events() throws -> [AuditEvent] { [] }
        }
        let unavailable = AccessController(store: store, audit: FailApprovalReceipt())
        XCTAssertThrowsError(try git.commit(signer: saved, access: unavailable, executable: relay,
                                           approve: { _, _ in })) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
        XCTAssertEqual(try git.snapshot(), pending)
        XCTAssertThrowsError(try git.commit(signer: saved, access: access, executable: relay, approve: { _, _ in
            throw ChainError.denied
        })) { XCTAssertEqual($0 as? ChainError, .denied) }
        XCTAssertEqual(try git.snapshot(), pending)
        var cancelled = false
        XCTAssertThrowsError(try git.commit(signer: saved, access: access, executable: relay, checkpoint: {
            if cancelled { throw ChainError.cancelled }
        }, approve: { _, _ in cancelled = true })) { XCTAssertEqual($0 as? ChainError, .cancelled) }
        XCTAssertEqual(try git.snapshot(), pending)
        let messageHook = repo.appendingPathComponent(".git/hooks/commit-msg")
        try Data("#!/bin/sh\necho rewritten > \"$1\"\n".utf8).write(to: messageHook)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: messageHook.path)
        XCTAssertThrowsError(try git.commit(signer: saved, access: access, executable: relay, approve: { _, _ in
            XCTFail("Rewritten messages must never reach approval")
        })) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(try git.snapshot(), pending)
        try fm.removeItem(at: messageHook)
        let postHook = repo.appendingPathComponent(".git/hooks/post-commit")
        try Data("#!/bin/sh\n/usr/bin/git update-ref HEAD HEAD^\n".utf8).write(to: postHook)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: postHook.path)
        XCTAssertThrowsError(try git.commit(signer: saved, access: access, executable: relay,
                                           approve: { _, _ in })) { error in
            XCTAssertTrue(error is GitSigningPipe.UnconfirmedCommit)
            XCTAssertTrue(String(decoding: RustCLI.errorLine(error) ?? Data(), as: UTF8.self).contains("git log -1"))
        }
        try fm.removeItem(at: postHook)
        XCTAssertEqual(try git.snapshot(), pending)
        XCTAssertThrowsError(try git.commit(signer: saved, access: access, executable: relay, approve: { _, _ in
            try access.moveToTrash(saved.id, expectedRevision: saved.revision, caller: .human)
        }))
        XCTAssertEqual(try git.snapshot(), pending)
        XCTAssertEqual(try Data(contentsOf: config), original)
        XCTAssertThrowsError(try SigningLink.read(saved.id, access))
        XCTAssertTrue(try SigningLink.all(access).isEmpty)
        let removed = try XCTUnwrap(access.recentlyDeleted(caller: .human).first)
        try access.restoreDeleted(saved.id, expectedRevision: removed.revision, caller: .human)
        let restored = try SigningLink.named(link.name, access)
        XCTAssertEqual(restored.link, link)
        XCTAssertNotEqual(restored.revision, saved.revision)
        XCTAssertEqual(try source.discover().keys, inventory.keys)

        // Only the disposable agent gets a pinentry fixture. Exercise a real
        // passphrase request and propagate cancellation without opening UI.
        let pinentry = home.appendingPathComponent("cancel-pinentry")
        let cancelScript = """
        #!/bin/sh
        echo OK
        while IFS= read -r command; do
          case "$command" in
            GETPIN*) : > "$0.called"; echo 'ERR 83886179 Operation cancelled <Pinentry>' ;;
            BYE*) echo OK; exit 0 ;;
            *) echo OK ;;
          esac
        done
        """
        try Data(cancelScript.utf8).write(to: pinentry)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: pinentry.path)
        try Data("pinentry-program \(pinentry.path)\n".utf8).write(to: home.appendingPathComponent("gpg-agent.conf"))
        try run(program, ["--no-options", "--batch", "--homedir", home.path, "--pinentry-mode", "loopback",
                          "--passphrase-fd", "0", "--quick-gen-key", "Cancel <cancel@example.invalid>", "ed25519", "sign", "1d"],
                input: Data("disposable fixture only\n".utf8))
        try run(program + "conf", ["--homedir", home.path, "--kill", "gpg-agent"])
        let refreshed = try source.discover()
        let protected = try XCTUnwrap(refreshed.keys.first { $0.canSign && $0.primary != signer.primary })
        let cancelLink = try SigningLink.select("cancel", fingerprint: protected.fingerprint, in: refreshed).save(access)
        XCTAssertThrowsError(try git.commit(signer: cancelLink, access: access, executable: relay,
                                           approve: { _, _ in })) { XCTAssertEqual($0 as? ChainError, .processFailed) }
        XCTAssertTrue(fm.fileExists(atPath: pinentry.path + ".called"))
        XCTAssertEqual(try git.snapshot(), pending)
        XCTAssertEqual(try Data(contentsOf: config), original)
        let moved = root.appendingPathComponent("renamed")
        try fm.moveItem(at: home, to: moved)
        defer { try? fm.removeItem(at: home); try? fm.moveItem(at: moved, to: home) }
        try fm.createDirectory(at: home, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try Data("synthetic".utf8).write(to: home.appendingPathComponent("pubring.kbx"))
        XCTAssertThrowsError(try source.requireCurrent()) { XCTAssertEqual($0 as? ChainError, .conflict) }
    }
}
