import Foundation
import ChainCore
import ChainTransport
import ChainApple
import AppKit

private final class InterruptedImportAudit: AuditSink {
    let base = MemoryAudit()
    var completions = 0
    func append(_ event: AuditEvent) throws {
        if event.operation == .create && event.outcome == .succeeded {
            completions += 1
            if completions == 2 { throw ChainError.auditFailure }
        }
        try base.append(event)
    }
    func events() throws -> [AuditEvent] { try base.events() }
}

private final class SlowWriteAudit: AuditSink {
    let base = MemoryAudit()
    var blocked = false
    func append(_ event: AuditEvent) throws {
        try base.append(event)
        if !blocked && event.operation == .create && event.outcome == .succeeded {
            blocked = true
            try FileHandle.standardError.write(contentsOf: Data("synthetic-write-completed\n".utf8))
            Thread.sleep(forTimeInterval: 1)
        }
    }
    func events() throws -> [AuditEvent] { try base.events() }
}

/// A synthetic store for a vault the owner creates: initialization adopts this identity.
private final class IdentifiedStore: VaultStore, ConditionalSecretStore {
    let base = MemoryStore()
    let identity: UUID?
    init(identity: UUID) { self.identity = identity }
    func summaries() throws -> [ItemSummary] { try base.summaries() }
    func read(_ id: UUID) throws -> SecretItem { try base.read(id) }
    func insert(_ item: SecretItem) throws { try base.insert(item) }
    func update(_ item: SecretItem) throws { try base.update(item) }
    func delete(_ id: UUID) throws { try base.delete(id) }
    func replace(_ item: SecretItem, matching expected: SecretItem) throws { try base.replace(item, matching: expected) }
    func delete(_ id: UUID, matching expected: SecretItem) throws { try base.delete(id, matching: expected) }
    func grants() throws -> [Grant] { try base.grants() }
    func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
    func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
    func vaultDescriptor() throws -> VaultDescriptor { try base.vaultDescriptor() }
    func insertVaultDescriptor(_ descriptor: VaultDescriptor) throws { try base.insertVaultDescriptor(descriptor) }
    func updateVaultDescriptor(_ descriptor: VaultDescriptor) throws { try base.updateVaultDescriptor(descriptor) }
    func deleteVaultDescriptor() throws { try base.deleteVaultDescriptor() }
}

/// Synthetic process fixture only. It is never linked into or packaged with `chain`.
@main struct OwnerFixture {
    @MainActor static func main() async {
        do { try await run() } catch { exit(1) }
    }
    @MainActor static func run() async throws {
        #if CHAIN_SIGNED_SELECTOR_FIXTURE
        // The opt-in signed fixture links the CLI's actual parent check and
        // history service. The ordinary stdio fixture never opens this store.
        if CommandLine.arguments.dropFirst().elementsEqual(["--mac-keepass-history"]) {
            try KeePassPolicy.serveHistory()
            return
        }
        #endif
        if CommandLine.arguments.dropFirst().elementsEqual(["vault", "list"]) {
            let vault = try VaultDescriptor(id: VaultDefaults.defaultID, name: "Synthetic packaged vault")
            try FileHandle.standardOutput.write(contentsOf: Codec.encode([vault]) + Data([10]))
            return
        }
        if let mode = CommandLine.arguments.first(where: { $0.hasPrefix("--oversized-wire-") }) {
            guard let line = readLine(), let request = try Codec.decode(JSONValue.self, Data(line.utf8)).object,
                  let id = request["id"] else { throw ChainError.invalidInput }
            let long = String(repeating: "\u{0315}", count: 100_000) + String(repeating: "\u{0300}", count: 100_000)
            var reply: [String: JSONValue] = ["jsonrpc": .string("2.0"), "id": id]
            switch mode {
            case "--oversized-wire-version":
                reply["jsonrpc"] = .string("2.0" + long); reply["result"] = .object([:])
            case "--oversized-wire-methods":
                reply["result"] = .object(["protocolVersion": .integer(1), "ownerSession": .bool(true), "methods": .array([.string("record.get" + long)])])
            case "--oversized-wire-error":
                reply["error"] = .object(["code": .integer(-32000), "message": .string("Synthetic failure"), "data": .object([
                    "code": .string("invalidInput" + long), "message": .string("Synthetic failure"), "mayHaveCommitted": .bool(false)])])
            default: throw ChainError.invalidInput
            }
            try FileHandle.standardOutput.write(contentsOf: Codec.encode(JSONValue.object(reply)) + Data([10]))
            // Keep the pipe alive until the client rejects the synthetic reply.
            while readLine() != nil {}
            return
        }
        if CommandLine.arguments.contains("clipboard-lease") {
            let board = ProcessInfo.processInfo.environment["CHAIN_TEST_CLIPBOARD_BOARD"].map { NSPasteboard(name: NSPasteboard.Name($0)) }
            let clipboard = board.map { SecretClipboard(pasteboard: $0) }
            let log = ProcessInfo.processInfo.environment["CHAIN_TEST_CLIPBOARD"].map { URL(fileURLWithPath: $0) }
            func mark(_ value: String) { if let log { try? Data(value.utf8).write(to: log) } }
            try await ClipboardLeaseStdio.serve(copy: { value, lifetime in
                guard value.hasPrefix("synthetic-") || ([6, 8].contains(value.count) && value.utf8.allSatisfy { (48...57).contains($0) }) else { throw ChainError.invalidInput }
                try clipboard?.copy(value, lifetime: lifetime)
                mark("copied")
            }, clear: { clipboard?.clear(); mark("cleared") })
            return
        }
        var auditDirectory: URL?
        defer { if let auditDirectory { try? FileManager.default.removeItem(at: auditDirectory) } }
        let audit: any AuditSink
        if CommandLine.arguments.contains("--slow-write") { audit = SlowWriteAudit() }
        else if CommandLine.arguments.contains("--import-failure") { audit = InterruptedImportAudit() }
        else if CommandLine.arguments.contains("--encrypted-audit") {
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false,
                attributes: [.posixPermissions: 0o700])
            auditDirectory = dir
            audit = try RustAuditStore(directory: dir, vaultID: VaultDefaults.defaultID,
                key: Data(repeating: 17, count: 32), create: true)
        } else { audit = MemoryAudit() }
        let store = MemoryStore()
        // --vault-catalog offers a second synthetic vault; the helper honors --vault.
        let secondVault = UUID(uuidString: "00000000-0000-0000-0000-0000000000a2")!
        let arguments = CommandLine.arguments
        let requestedVault = arguments.firstIndex(of: "--vault").flatMap { arguments.indices.contains($0 + 1) ? UUID(uuidString: arguments[$0 + 1]) : nil }
        let useSecond = arguments.contains("--vault-catalog") && requestedVault == secondVault
        // Any other requested vault under --vault-catalog starts uninitialized.
        let newVault = arguments.contains("--vault-catalog") && requestedVault.map { $0 != secondVault && $0 != VaultDefaults.defaultID } == true
        if CommandLine.arguments.contains("--tui-fixture") {
            try store.insertVaultDescriptor(useSecond ? VaultDescriptor(id: secondVault, name: "Synthetic Second Vault")
                                                      : VaultDescriptor(id: VaultDefaults.defaultID, name: "Synthetic Owner Vault"))
        }
        // --acceptance-fixture: an empty, explicitly named test vault under the requested
        // non-default ID, for rehearsing the signed mutation acceptance script.
        let acceptance = arguments.contains("--acceptance-fixture") && requestedVault.map { $0 != VaultDefaults.defaultID } == true
        let vault: OwnedVault
        if acceptance {
            let identified = IdentifiedStore(identity: requestedVault!)
            try identified.insertVaultDescriptor(VaultDescriptor(id: requestedVault!, name: "Chain Acceptance Test (synthetic)"))
            vault = OwnedVault(store: identified, audit: audit)
        } else {
            vault = newVault ? OwnedVault(store: IdentifiedStore(identity: requestedVault!), audit: audit) : OwnedVault(store: store, audit: audit)
        }
        if !newVault { try vault.initialize(caller: .human) }
        if newVault || acceptance {
            // Nothing seeded: the owner client initializes it with the chosen name.
        } else if CommandLine.arguments.contains("--tui-fixture") && useSecond {
            _ = try vault.access.createRecord(CredentialRecord(label: "Synthetic Second Note", category: .secureNote,
                fields: ["value": "synthetic-second-vault-note"]), caller: .human)
        } else if CommandLine.arguments.contains("--tui-fixture") {
            let login = try CredentialRecord(label: "Synthetic Login", category: .password,
                fields: ["username": "synthetic-user", "password": "synthetic-live-secret"])
            _ = try vault.access.createRecord(login, id: UUID(uuidString: "00000000-0000-0000-0000-000000000100")!, caller: .human)
            let otp = try CredentialRecord(label: "Synthetic OTP", category: .totp,
                fields: ["value": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "algorithm": "SHA1", "period": "30", "digits": "6"])
            _ = try vault.access.createRecord(otp, id: UUID(uuidString: "00000000-0000-0000-0000-000000000101")!, caller: .human)
            _ = try vault.access.linkOTP(UUID(uuidString: "00000000-0000-0000-0000-000000000101")!,
                loginID: UUID(uuidString: "00000000-0000-0000-0000-000000000100")!, caller: .human)
            if CommandLine.arguments.contains("--access-fixture") {
                // One synthetic folder and one synthetic grant on the login's username.
                _ = try vault.access.replaceFolders([VaultFolder(id: UUID(uuidString: "00000000-0000-0000-0000-0000000000f1")!, name: "Synthetic Work")],
                                                    expectedRevision: nil, caller: .human)
                let file = try CredentialAttachment(name: "synthetic.txt", data: Data("synthetic attachment bytes".utf8)).value()
                _ = try vault.access.createRecord(CredentialRecord(label: "Synthetic Note Attachment", category: .secureNote,
                    fields: ["value": "synthetic note body", "file": file], fieldTypes: ["file": .attachment]),
                    id: UUID(uuidString: "00000000-0000-0000-0000-000000000102")!, caller: .human)
                try vault.access.grant(Grant(agent: "synthetic-agent", audience: .exact, lifetime: .untilRevoked, approval: .onUse,
                                             itemIDs: [UUID(uuidString: "00000000-0000-0000-0000-000000000100")!], fields: ["username"], expiresAt: nil),
                                       caller: .human)
            }
            if CommandLine.arguments.contains("--wifi-fixture") {
                // Synthetic network credential for Wi-Fi QR display/export.
                _ = try vault.access.createRecord(CredentialRecord(label: "Synthetic Wi-Fi", category: .wifi,
                    fields: ["ssid": "Synthetic Network", "authentication": "WPA", "password": "synthetic-wifi-pass"]),
                    id: UUID(uuidString: "00000000-0000-0000-0000-000000000103")!, caller: .human)
            }
            if CommandLine.arguments.contains("--hostile-fixture") {
                // Records as another client might sync them, bypassing local validation:
                // terminal escapes (CSI, OSC 52 clipboard, 8-bit C1) and bidi overrides.
                var note = try SecretItem(id: UUID(uuidString: "00000000-0000-0000-0000-0000000000e1")!,
                                          label: "Hostile Note", category: .secureNote, fields: ["value": "placeholder"])
                note.summary.label = "Hostile \u{1b}]52;c;c3ludGhldGlj\u{07}Note \u{1b}[2J\u{9b}31m\u{202e}txt.exe"
                note.fields["value"] = "body \u{1b}[8mhidden\u{1b}]8;;https://example.invalid\u{07}link\u{9d}0;title\u{07} end"
                note.tags = ["tag\u{1b}[5m", "\u{202e}reversed"]
                try store.insert(note)
                var login = try SecretItem(id: UUID(uuidString: "00000000-0000-0000-0000-0000000000e2")!,
                                           label: "Hostile Login", category: .password,
                                           fields: ["username": "placeholder", "password": "synthetic-hostile-pass"])
                login.fields["username"] = "user\u{1b}[1;1H\u{1b}[2Kforged"
                login.fields["url"] = "https://example.invalid/\u{1b}[31mred"
                try store.insert(login)
            }
            if CommandLine.arguments.contains("--legacy-tui-fixture") {
                var legacy = try store.read(UUID(uuidString: "00000000-0000-0000-0000-000000000100")!)
                legacy.summary.revision = nil
                try store.update(legacy)
            }
        }
        // Keep client-idle timing separate from large-response setup headroom.
        let idle: TimeInterval = CommandLine.arguments.contains("--snapshot-idle") || CommandLine.arguments.contains("--output-idle") ? 2 :
            (CommandLine.arguments.contains("--short-idle") ? 0.25 : 300)
        var catalog: (@Sendable () throws -> [VaultDescriptor])?
        if arguments.contains("--vault-catalog") {
            let vaults = [try VaultDescriptor(id: VaultDefaults.defaultID, name: "Synthetic Owner Vault"),
                          try VaultDescriptor(id: secondVault, name: "Synthetic Second Vault")]
            catalog = { @Sendable in vaults }
        }
        let session = try OwnerSession(vault: vault, idleTimeout: idle, catalog: catalog, qrDecoder: { path in
            let image = try RegularInputFile.read(URL(fileURLWithPath: path), limit: TOTPQRCode.maximumBytes, privateOnly: true)
            return try TOTPQRCode.decode(image).uri
        }, qrEncoder: { payload in
            let code = try WiFiQRCode(payload: payload)
            return OwnerQRSymbol(lines: code.lines, width: code.width, png: code.png)
        }) {
            if CommandLine.arguments.contains("--stalled-auth") { try await Task.sleep(for: .seconds(120)) }
            if CommandLine.arguments.contains("--cancel-auth") { throw ChainError.cancelled }
            if CommandLine.arguments.contains("--slow-auth") { try await Task.sleep(for: .milliseconds(300)) }
        }
        try await OwnerStdio.serve(session, exitOnLock: CommandLine.arguments.contains("--exit-on-lock"))
    }
}
