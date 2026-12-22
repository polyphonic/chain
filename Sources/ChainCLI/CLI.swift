import Foundation
import Security
import Darwin
import ChainCore
import ChainApple
import ChainClient
import ChainTransport

struct Arguments {
    var values: [String]
    mutating func flag(_ key: String) -> Bool {
        guard let index = values.firstIndex(where: { $0.utf8.elementsEqual(key.utf8) }) else { return false }
        values.remove(at: index); return true
    }
    mutating func option(_ key: String) throws -> String? {
        guard let index = values.firstIndex(where: { $0.utf8.elementsEqual(key.utf8) }) else { return nil }
        guard index + 1 < values.count, !values[index + 1].utf8.starts(with: [45, 45]) else { throw ChainError.invalidInput }
        let value = values.remove(at: index + 1); values.remove(at: index)
        // Bound wire choices/tokens before comparison and grant lists before
        // splitting/hashing. Labels and paths retain their own domain bounds.
        let limit: Int? = switch key {
        case "--category", "--outcome", "--kind", "--format", "--authentication", "--expected-revision": 128
        case "--field": 64
        case "--fields": 32 * 64 + 31
        case "--items": 100 * 36 + 99
        default: nil
        }
        if let limit { guard value.utf8.count <= limit else { throw ChainError.invalidInput } }
        return value
    }
    mutating func require(_ key: String) throws -> String {
        guard let value = try option(key) else { throw ChainError.invalidInput }; return value
    }
    mutating func positional() throws -> String {
        guard !values.isEmpty, !values[0].utf8.starts(with: [45, 45]) else { throw ChainError.invalidInput }
        return values.removeFirst()
    }
    mutating func command() throws -> String {
        let value = try positional()
        guard value.utf8.count <= 128 else { throw ChainError.invalidInput }
        return value
    }
    func only(_ literal: StaticString) -> Bool {
        values.count == 1 && JSONInput.matches(values.first, literal)
    }
    func finish() throws { guard values.isEmpty else { throw ChainError.invalidInput } }
}

@main struct ChainCLI {
    static var storageConfiguration: KeychainConfiguration {
        get throws { try KeychainConfiguration(accessGroup: KeychainConfiguration.sharedAccessGroup) }
    }
    @MainActor static func keychainStore(vaultID: UUID = VaultDefaults.defaultID) throws -> KeychainStore {
        try storageConfiguration.store(vaultID: vaultID)
    }
    static func output<T: Encodable>(_ value: T) throws {
        try FileHandle.standardOutput.write(contentsOf: Codec.encode(value) + Data([10]))
    }
    static func uuid(_ value: String) throws -> UUID {
        guard let id = UUID(uuidString: value) else { throw ChainError.invalidInput }; return id
    }
    private static func copyOnce(_ value: String, expiresAt: Date?) throws {
        guard let host = Bundle.main.executableURL?.resolvingSymlinksInPath() else { throw ChainError.dependencyMissing }
        let now = Date()
        let expires = min(expiresAt ?? now.addingTimeInterval(30), now.addingTimeInterval(30))
        guard expires > now else { throw ChainError.expired }
        let request = try Codec.encode(JSONValue.object([
            "value": .string(value), "expiresAt": .number(expires.timeIntervalSince1970), "standalone": .bool(true)
        ])) + Data([10])
        let child = Process(), input = Pipe(), reply = Pipe()
        child.executableURL = host; child.arguments = ["clipboard-lease", "--stdio"]
        child.standardInput = input; child.standardOutput = reply; child.standardError = FileHandle.nullDevice
        child.environment = ProcessInfo.processInfo.environment.filter { ["HOME", "USER", "LOGNAME", "TMPDIR", "PATH", "LANG", "LC_ALL"].contains($0.key) }
        try child.run()
        defer { try? input.fileHandleForWriting.close(); try? reply.fileHandleForReading.close() }
        try input.fileHandleForWriting.write(contentsOf: request)
        let receipt = Data("{\"copied\":true}\n".utf8)
        guard try reply.fileHandleForReading.read(upToCount: receipt.count) == receipt else { throw ChainError.processFailed }
        try output(["copied": true])
    }
    @MainActor static func audit(vaultID: UUID = VaultDefaults.defaultID) throws -> RustAuditStore {
        do { return try openAudit(vaultID: vaultID) } catch ChainError.auditFailure { throw AuditUnavailable() }
    }
    @MainActor private static func openAudit(vaultID: UUID) throws -> RustAuditStore {
        let directory: URL
        // A launcher cannot split the signed owner's history or enroll an
        // additional device key by changing its working directory or environment.
        if !AppleAuditLocation.hostHasKeychainEntitlement,
           let path = ProcessInfo.processInfo.environment["CHAIN_HOME"] {
            guard path.hasPrefix("/") else { throw ChainError.invalidInput }
            directory = URL(fileURLWithPath: path)
            return try AppleAuditLocation.openDevelopment(root: directory, vaultID: vaultID,
                configuration: storageConfiguration)
        } else if let group = Bundle.main.object(forInfoDictionaryKey: "ChainAuditAppGroup") as? String,
                  group == "group.chain.hub" {
            directory = try AppleAuditLocation.sharedRoot(group: group, configuration: storageConfiguration)
        } else {
            throw ChainError.auditFailure
        }
        return try AppleAuditLocation.open(root: directory, vaultID: vaultID, configuration: storageConfiguration)
    }
    @MainActor static func vault(id: UUID = VaultDefaults.defaultID) throws -> OwnedVault {
        OwnedVault(store: try keychainStore(vaultID: id), audit: try audit(vaultID: id), recovery: AppleRecoveryEngine())
    }
    /// Opening history can enroll a new database. A launcher-supplied UUID
    /// must identify a registered Keychain vault before that can happen.
    @MainActor static func agentVault(id: UUID) throws -> OwnedVault {
        guard (try? keychainStore(vaultID: id).vaultDescriptor().id) == id else { throw ChainError.denied }
        return try vault(id: id)
    }
    static func boundedStdin(limit: Int) throws -> Data {
        guard isatty(STDIN_FILENO) == 0 else { throw ChainError.invalidInput }
        var data = Data()
        while let chunk = try FileHandle.standardInput.read(upToCount: min(8192, limit + 1 - data.count)), !chunk.isEmpty {
            data.append(chunk)
            guard data.count <= limit else { throw ChainError.invalidInput }
        }
        return data
    }
    static func parseDate(_ value: String) throws -> Date {
        guard let date = ISO8601DateFormatter().date(from: value) else { throw ChainError.invalidInput }
        return date
    }
    static func stdinSecret() throws -> String {
        let data = try boundedStdin(limit: 16_385)
        guard var value = String(data: data, encoding: .utf8) else { throw ChainError.invalidInput }
        if value.hasSuffix("\n") { value.removeLast() }
        guard !value.isEmpty, value.utf8.count <= 16_384 else { throw ChainError.invalidInput }
        return value
    }
    static func recoveryPasswordStdin() throws -> String {
        let data = try boundedStdin(limit: 513)
        guard var password = String(data: data, encoding: .utf8) else { throw ChainError.invalidInput }
        if password.hasSuffix("\n") { password.removeLast() }
        guard (16...512).contains(password.utf8.count), !password.contains("\0"), !password.contains("\n"), !password.contains("\r") else { throw ChainError.invalidInput }
        return password
    }
    @MainActor static func main() async {
        umask(0o077)
        do { try await run(Array(CommandLine.arguments.dropFirst())) }
        catch let usage as RustCLI.UsageError {
            try? FileHandle.standardError.write(contentsOf: Data("chain: invalidInput\n  Try \(usage.hint)\n".utf8))
            exit(1)
        }
        catch {
            // If the shared renderer itself fails, emit a fixed non-secret failure.
            let machine = CommandLine.arguments.contains { JSONInput.matches($0, "--json-errors") } || error is CredentialImportFailure || error is RecoveryRestoreFailure
            let failure = machine ? "{\"error\":{\"code\":\"operationFailed\",\"message\":\"Run chain doctor and verify any changes before retrying.\",\"mayHaveCommitted\":true}}\n" : "chain: operationFailed; Run chain doctor and verify any changes before retrying.\n"
            try? FileHandle.standardError.write(contentsOf: RustCLI.errorLine(error) ?? Data(failure.utf8))
            exit(1)
        }
    }
    @MainActor static func run(_ input: [String]) async throws {
        if JSONInput.matches(input.first, "--status-fd=2") {
            try GitSigningPipe.relay(input)
            return
        }
        if input.count == 1 && JSONInput.matches(input.first, "--mac-keepass-history") {
            try KeePassPolicy.serveHistory()
            return
        }
        if input.count == 1 && JSONInput.matches(input.first, "--mac-keepass-policy") {
            try KeePassPolicy.serveTerminal()
            return
        }
        let values: [String]
        if input.count == 2 && JSONInput.matches(input.first, "--kdbx") { values = ["tui"] + input }
        else if input.count == 1 && input[0].utf8.count <= 4096 && URL(fileURLWithPath: input[0]).pathExtension.lowercased() == "kdbx" { values = ["tui", "--kdbx", input[0]] }
        else {
            // Only use a placeholder to ask the grammar for help. It must never
            // reach dispatch, even for a literal "-h" search or field value.
            if input.contains(where: { JSONInput.matches($0, "--vault") || JSONInput.matches($0, "--db") || JSONInput.matches($0, "--kdbx-vault") }),
               Console.current.interactive || input.contains(where: {
                   JSONInput.matches($0, "--help") || JSONInput.matches($0, "-h") ||
                   JSONInput.matches($0, "help") || JSONInput.matches($0, "menu")
               }) {
                var discovery = input
                for i in input.indices.dropLast() where JSONInput.matches(input[i], "--vault") {
                    if !input[i + 1].hasPrefix("/") { discovery[i + 1] = VaultDefaults.defaultID.uuidString }
                }
                let page = try RustCLI.plan(discovery, console: .current)
                if let text = page.text {
                    try FileHandle.standardOutput.write(contentsOf: Data(text.utf8))
                    return
                }
                if page.kind == "menu" { try RustTerminal.commandMenu() }
                if input.contains(where: { JSONInput.matches($0, "--help") }) {
                    if let hint = page.hint { throw RustCLI.UsageError(hint: hint) }
                    try page.require(at: "global")
                }
            }
            values = try Vaults.resolve(input)
        }
        var args = Arguments(values: values)
        // The Rust engine owns the command grammar, help and version text.
        var console = Console.current
        let plan = try RustCLI.plan(values, console: console)
        if let text = plan.text { try FileHandle.standardOutput.write(contentsOf: Data(text.utf8)); return }
        if plan.kind == "menu" { try RustTerminal.commandMenu() }
        if let hint = plan.hint { throw RustCLI.UsageError(hint: hint) }
        // Do not redirect an invocation meant for a different store into the shared vault.
        let environment = ProcessInfo.processInfo.environment
        guard environment["CHAIN_NAMESPACE"] == nil, environment["CHAIN_ACCESS_GROUP"] == nil else {
            throw ChainError.invalidInput
        }
        if plan.command == "db" { try RustTerminal.execute(values) }
        let jsonErrors = args.flag("--json-errors")
        let requestedVaultID = try args.option("--vault").map(uuid)
        console.selectedVault = requestedVaultID
        let vaultID = requestedVaultID ?? VaultDefaults.defaultID
        try plan.require(at: "global")
        let json = plan.readable == true && args.flag("--json")
        let human = plan.readable == true && console.interactive && !jsonErrors && !json
        if let path = plan.shortcut {
            _ = try args.command()
            if path == "secret totp" {
                guard args.flag("--totp"), args.flag("--reveal") else { throw ChainError.invalidInput }
            }
            args.values.insert(contentsOf: path.split(separator: " ").map(String.init), at: 0)
        }
        var command = args.values.isEmpty ? "tui" : try args.command()
        if command == "item" {
            let verb = try args.command()
            // Canonical resource/verb commands share existing validation and authorization.
            let routes = ["list": ("secret", "list"), "get": ("secret", "get"),
                          "delete": ("secret", "delete"), "create": ("record", "add"),
                          "edit": ("record", "replace"), "inspect": ("record", "inspect")]
            guard let route = routes[verb] else { throw ChainError.invalidInput }
            command = route.0; args.values.insert(route.1, at: 0)
        }
        try plan.require(at: "early")
        if command == "agent" {
            try await agentCommand(&args, vault: requestedVaultID)
            return
        }
        if command == "capabilities" {
            _ = args.flag("--json"); try args.finish(); try output(BackendCapabilities()); return
        }
        if command == "engine" {
            guard try args.command() == "self-test" else { throw ChainError.invalidInput }
            let requireRust = args.flag("--require-rust")
            try args.finish()
            try output(EngineDiagnostics.selfTest(requireRust: requireRust)); return
        }
        if command == "mcp", let catalogID = try args.option("--db") ?? args.option("--kdbx-vault") {
            try plan.require(at: "command")
            guard requestedVaultID == nil else { throw ChainError.invalidInput }
            let agent = try args.require("--agent")
            let noPrompt = args.flag("--no-prompt")
            try args.finish()
            try RustTerminal.agent(vault: uuid(catalogID), name: agent, noPrompt: noPrompt)
        }
        // MCP must never wait for a legacy Keychain authorization dialog.
        if command == "mcp" || (["git", "pass"].contains(command) && args.values.first == "mcp") {
            SecKeychainSetUserInteractionAllowed(false)
        }
        if command == "mcp" {
            try plan.require(at: "command")
            let agent = try args.require("--agent"), noPrompt = args.flag("--no-prompt")
            try args.finish()
            let cancellation = MCPCancellation()
            let access: Result<AccessController, ChainError>
            do {
                access = .success(try agentVault(id: vaultID).access(approveAgentAccess: noPrompt ? nil : { request in
                    try AppleAgentApproval.authorize(request, cancelled: { cancellation.isCancelled })
                }))
            } catch ChainError.denied {
                // Preserve protocol discovery and ping without opening storage.
                access = .failure(.denied)
            } catch is AuditUnavailable {
                access = .failure(.auditFailure)
            }
            try MCPStdio.serve(MCPServer(accessResult: access, agent: agent, requireAgentAccess: {
                try MacAgentAccess().requireEnabled(for: vaultID, in: .keychain)
            }), cancellation: cancellation)
            return
        }
        if command == "doctor" {
            try args.finish()
            let probe = try keychainStore()
            let availability: String
            do { _ = try probe.vaults(); availability = "metadata query succeeded; replication remains unverified" }
            catch { availability = "unavailable (OSStatus \(probe.lastStatus)); requires signed/provisioned host in a logged-in user session" }
            let signedFor = (Bundle.main.bundleIdentifier ?? "unbundled development binary") + "; Keychain access group " +
                KeychainConfiguration.sharedAccessGroup
            try console.write(["platform": "macOS", "iCloudKeychainAccess": availability, "keychain": "\(KeychainNaming.namespace); iCloud sync-eligible records; no local-only fallback",
                        "signedFor": signedFor,
                        "applePasswords": "No supported whole-store mirror implemented",
                        "mcp": "stdio; exact item/field grants; default deny",
                        "vault": "Use a UUID or local alias with --vault for Keychain or --db for KeePass agent access. Run chain vault list.",
                        "sync": "Requires a provisioned signed executable and iCloud Keychain; replication is not observable through SecItem",
                        "localState": "Vault catalog, device-bound grants and audit receipts",
                         "assurance": "POC; no audit or production-security claim"], human: human, format: console.doctor)
            return
        }
        if command == "demo" { try args.finish(); try demo(console, human: human); return }
        if command == "clipboard-lease" {
            guard args.flag("--stdio") else { throw ChainError.invalidInput }; try args.finish()
            let clipboard = SecretClipboard()
            try await ClipboardLeaseStdio.serve(copy: { try clipboard.copy($0, lifetime: $1) }, clear: { clipboard.clear() })
            return
        }
        if command == "tui" {
            let demo = args.flag("--demo")
            let file = try args.option("--kdbx")
            try args.finish()
            guard !(demo && file != nil), !(file != nil && requestedVaultID != nil) else { throw ChainError.invalidInput }
            try RustTerminal.run(demo: demo, vault: requestedVaultID, file: file, startup: input.isEmpty)
        }
        try plan.require(at: "command")
        if command == "audit", args.values.first == "capacity" {
            _ = try args.command()
            let increase = try args.option("--increase-mib")
            try args.finish()
            guard (try? keychainStore(vaultID: vaultID).vaultDescriptor().id) == vaultID else {
                throw ChainError.denied
            }
            let history = try audit(vaultID: vaultID)
            if let increase {
                let capacity = try history.capacity()
                guard let mib = Int64(increase), [1024, 2048, 4096, 8192].contains(mib),
                      let previous = capacity["limitMiB"], mib > previous,
                      let allocated = capacity["allocatedBytes"], mib * 1_048_576 > allocated
                else { throw ChainError.invalidInput }
                // Normal authentication writes a receipt before prompting. At the
                // limit, Rust must commit the new allowance and its receipts together.
                let reason = "Raise the history limit for vault \(vaultID.uuidString) from \(previous) to \(mib) MiB on this Mac"
                try await AppleDeviceAuthenticator().authenticate(reason: reason, cancelled: { Task.isCancelled })
                try history.increaseCapacity(to: mib)
            }
            try output(history.capacity())
            return
        }
        if command == "pass" {
            try await chainpass(&args, vault: requestedVaultID)
            return
        }
        if command == "git" {
            try await GitCommit.run(&args, vault: requestedVaultID)
            return
        }
        if command == "key", let action = args.values.first, ["discover", "link", "list"].contains(action) {
            try await SigningLink.run(&args, vault: requestedVaultID, console: console, human: human)
            return
        }
        if command == "key" {
            let use = try KeyUse(&args, vault: requestedVaultID)
            try await use.run()
            return
        }
        // Discovery runs before the first vault exists. An empty result and a
        // document folder lookup must not enroll a device history key.
        if command == "vault", args.values == ["drive-folder"] {
            let directory = try await Task.detached(priority: .userInitiated) { try Vaults.documentContainer() }.value
            try output(["path": directory.path])
            return
        }
        if command == "vault", args.values.first == "alias" {
            try plan.require(at: "command")
            _ = try args.command()
            let db = try args.option("--db").map(uuid)
            let name = try args.require("--name")
            try args.finish()
            guard let selected = db ?? requestedVaultID, (db == nil) != (requestedVaultID == nil),
                  (1...64).contains(name.utf8.count) else { throw ChainError.invalidInput }
            let rows = try Vaults.inventory(keepass: db != nil)
            guard let index = rows.firstIndex(where: { $0.id == selected }) else { throw Vaults.AliasError.unknown }
            let updated = try Vaults.named(rows, change: (rows[index].selector, name))
            try output(updated[index])
            return
        }
        if command == "vault", args.values == ["list"], AppleAuditLocation.hostHasKeychainEntitlement {
            let descriptors = try keychainStore().vaults()
            if descriptors.isEmpty {
                try console.write(Vaults.forDisplay(Vaults.registeredFiles()), human: human, format: console.vaults)
                return
            }
        }
        // A named creation has no source vault. Open only its own audit store.
        let ownerID = command == "vault" && args.values.first == "create" ? UUID() : vaultID
        let ownedVault = try vault(id: ownerID)
        let controller = ownedVault.access
        func authenticate(_ access: AccessController) async throws {
            try await HumanAuthentication.authorize(access) {
                try await AppleDeviceAuthenticator.vaultUnlock(vaultID: ownerID).authenticate()
            }
        }
        switch command {
        case "wifi":
            switch try args.command() {
            case "add":
                let label = try args.require("--label"), ssid = try args.require("--ssid"), authentication = try args.require("--authentication")
                let hidden = args.flag("--hidden")
                guard args.flag("--stdin") else { throw ChainError.invalidInput }
                try args.finish()
                guard let password = String(data: try boundedStdin(limit: 1024), encoding: .utf8) else { throw ChainError.invalidInput }
                var fields = ["ssid": ssid, "authentication": authentication, "hidden": hidden ? "true" : "false"]
                if !password.isEmpty { fields["password"] = password }
                let record = try CredentialFieldDiagnosis.attributing(record: .object(["version": .integer(1), "label": .string(label), "category": .string(Category.wifi.rawValue),
                                                                                        "fields": .object(fields.mapValues(JSONValue.string))])) {
                    try CredentialRecord(label: label, category: .wifi, fields: fields)
                }
                try await authenticate(controller); try output(controller.createRecord(record, caller: .human))
            case "list":
                try args.finish(); try await authenticate(controller)
                try console.write(controller.list(.human).filter { $0.category == .wifi }, human: human, format: console.items)
            case "qr":
                let id = try uuid(args.positional()), path = try args.require("--output")
                guard args.flag("--reveal"), !path.isEmpty, !path.contains("\0") else { throw ChainError.invalidInput }
                try args.finish(); try await authenticate(controller)
                try controller.perform(.human, .read, item: id) {
                    try AttachmentExport.write(WiFiQRCode(controller.wifi(id, caller: .human)).png, to: URL(fileURLWithPath: path))
                }
                try output(["exported": true])
            default: throw ChainError.invalidInput
            }
        case "recovery-code":
            switch try args.command() {
            case "add":
                let label = try args.require("--label"), service = try args.option("--service"), account = try args.option("--account")
                guard args.flag("--stdin") else { throw ChainError.invalidInput }
                try args.finish()
                guard let code = String(data: try boundedStdin(limit: 1024), encoding: .utf8) else { throw ChainError.invalidInput }
                var fields = ["value": code, "state": "available"]
                fields["service"] = service; fields["account"] = account
                let record = try CredentialRecord(label: label, category: .recoveryCode, fields: fields)
                try await authenticate(controller); try output(controller.createRecord(record, caller: .human))
            case "list":
                try args.finish(); try await authenticate(controller)
                try console.write(controller.list(.human).filter { $0.category == .recoveryCode }, human: human, format: console.items)
            case "use":
                let id = try uuid(args.positional()), expected = try args.option("--expected-revision")
                guard args.flag("--yes"), args.flag("--reveal") else { throw ChainError.invalidInput }
                try args.finish(); try await authenticate(controller)
                let revision = try expected ?? RecordRevision.token(controller.inspectRecord(id, caller: .human).item)
                try output(["code": controller.consumeRecoveryCode(id, expectedRevision: revision, caller: .human), "state": "used"])
            default: throw ChainError.invalidInput
            }
        case "trash":
            let command = try TrashCommand(&args)
            try await authenticate(controller)
            try FileHandle.standardOutput.write(contentsOf: command.execute(controller) + Data([10]))
        case "search":
            let query = try args.positional(), rawCategory = try args.option("--category")
            let category = rawCategory.flatMap(Category.init(rawValue:))
            guard !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, query.utf8.count <= 256,
                  !query.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
                  rawCategory == nil || category != nil else { throw ChainError.invalidInput }
            try args.finish(); try await authenticate(controller)
            try console.write(controller.searchMetadata(query, category: category, caller: .human), human: human, format: console.items)
        case "favorite":
            let command = try FavoriteCommand(&args)
            try await authenticate(controller)
            try FileHandle.standardOutput.write(contentsOf: command.execute(controller) + Data([10]))
        case "project", "folder":
            let assignmentFlag = command == "project" ? "--project" : "--folder"
            let command = try FolderCommand(&args, assignmentFlag: assignmentFlag)
            try await authenticate(controller)
            try FileHandle.standardOutput.write(contentsOf: command.execute(controller) + Data([10]))
        case "serve":
            guard args.flag("--stdio") else { throw ChainError.invalidInput }
            let exitOnLock = args.flag("--exit-on-lock")
            let usePassword = args.flag("--mac-password")
            try args.finish()
            let reference = OwnerSessionReference()
            let configuration = try storageConfiguration
            let idle = exitOnLock ? Vaults.terminalIdleTimeout() : 300
            let session = try OwnerSession(vault: ownedVault, idleTimeout: idle, catalog: { try configuration.store().vaults() }, qrDecoder: { path in
                // Same private-file rules as `chain totp import --qr-file`.
                let image = try RegularInputFile.read(URL(fileURLWithPath: path), limit: TOTPQRCode.maximumBytes, privateOnly: true)
                return try TOTPQRCode.decode(image).uri
            }, qrEncoder: { payload in
                let code = try WiFiQRCode(payload: payload)
                return OwnerQRSymbol(lines: code.lines, width: code.width, png: code.png)
            }, fileOperation: OwnerFiles().perform) {
                try await AppleDeviceAuthenticator.vaultUnlock(usePassword: usePassword, vaultID: vaultID)
                    .authenticate(cancelled: { reference.value?.authenticationAllowed != true })
            }
            reference.value = session
            let monitor = OwnerSessionMonitor(session: session)
            defer { monitor.stop(); session.close() }
            try await OwnerStdio.serve(session, exitOnLock: exitOnLock)
        case "attachment":
            let action = try args.command()
            if action == "import" {
                let source = try args.positional(), label = try args.require("--label")
                let local = args.flag("--local-only")
                try args.finish(); try await authenticate(controller)
                let file = URL(fileURLWithPath: source)
                let data = try RegularInputFile.read(file, limit: CredentialAttachment.maximumBytes)
                let record = try OwnerFiles.fileRecord(file, data: data, label: label, localOnly: local)
                try output(controller.createRecord(record, caller: .human))
                return
            }
            let id = try uuid(args.positional()), field = try args.require("--field")
            guard args.flag("--reveal"), !field.isEmpty else { throw ChainError.invalidInput }
            if action == "read" {
                try args.finish(); try await authenticate(controller)
                try output(AttachmentExport.read(id, field: field, access: controller))
                return
            }
            guard action == "export" else { throw ChainError.invalidInput }
            let path = try args.require("--output")
            guard !path.isEmpty, !path.contains("\0") else { throw ChainError.invalidInput }
            try args.finish(); try await authenticate(controller)
            try AttachmentExport.save(id, field: field, to: URL(fileURLWithPath: path), access: controller)
            try output(["exported": true])
        case "export":
            let command = try RecordExportCommand(&args)
            try await authenticate(controller)
            try output(command.execute(controller))
        case "import":
            let command = try RecordImportCommand(&args)
            let input = try controller.perform(.human, .importPreview) {
                try command.load()
            }
            try await authenticate(controller)
            try output(input.execute(controller, apply: command.apply))
        case "backup":
            let file = URL(fileURLWithPath: try args.require("--output")).standardizedFileURL
            let passwordStdin = args.flag("--password-stdin")
            try args.finish()
            let password: String
            if passwordStdin { password = try recoveryPasswordStdin() }
            else {
                password = try LoginInput.hidden("Recovery password (16+ bytes, hidden): ", limit: 512)
                let confirmation = try LoginInput.hidden("Confirm recovery password (hidden): ", limit: 512)
                guard password.utf8.elementsEqual(confirmation.utf8) else { throw ChainError.confirmationMismatch }
            }
            guard (16...512).contains(password.utf8.count) else { throw ChainError.invalidInput }
            try await authenticate(controller)
            try output(controller.backup(to: file, password: password, caller: .human))
        case "restore":
            let file = URL(fileURLWithPath: try args.require("--file")).standardizedFileURL
            let apply = args.flag("--apply"), passwordStdin = args.flag("--password-stdin")
            try args.finish()
            let password = try passwordStdin ? recoveryPasswordStdin() : LoginInput.hidden("Recovery password (hidden): ", limit: 512)
            guard (16...512).contains(password.utf8.count) else { throw ChainError.invalidInput }
            try await authenticate(controller)
            try output(controller.restoreArchive(from: file, password: password, apply: apply, caller: .human))
        case "setup":
            let name = try args.option("--name") ?? "Personal"
            let label = try args.option("--login"), website = try args.option("--url")
            try args.finish()
            guard label != nil || website == nil else { throw ChainError.invalidInput }
            try LoginCredential.validateWebsite(website)
            if let label { try validateLoginLabel(label) }
            let login = try label.map { _ in try LoginInput.read(website: website, json: false) }
            try await authenticate(controller)
            let descriptor = try Vaults.initialized(ownedVault.initialize(name: name, caller: .human))
            if let label, let login {
                try output(controller.createLogin(login, label: label, caller: .human))
            } else { try output(descriptor) }
        case "login":
            switch try args.command() {
            case "add":
                let label = try args.require("--label"), website = try args.option("--url")
                let json = args.flag("--stdin-json")
                try args.finish(); try validateLoginLabel(label)
                let login = try LoginInput.read(website: website, json: json)
                try await authenticate(controller)
                try output(controller.createLogin(login, label: label, caller: .human))
            case "list":
                try args.finish(); try console.write(controller.list(.human).filter { $0.category == .password }, human: human, format: console.items)
            case "verify":
                let id = try uuid(args.positional()); try args.finish(); try await authenticate(controller)
                try output(controller.verifyLogin(id, caller: .human))
            default: throw ChainError.invalidInput
            }
        case "vault":
            switch try args.command() {
            case "init":
                let name = try args.option("--name") ?? "Personal"
                try args.finish(); try await authenticate(controller)
                try output(Vaults.initialized(ownedVault.initialize(name: name, caller: .human)))
            case "list":
                try args.finish()
                let apple = try controller.perform(.human, .vaultStatus) { try keychainStore().vaults() }
                try console.write(Vaults.forDisplay(apple.map(ListedVault.init) + Vaults.registeredFiles()), human: human, format: console.vaults)
            case "create":
                let name = try args.require("--name"); try args.finish()
                try await authenticate(controller)
                try output(Vaults.initialized(ownedVault.initialize(name: name, caller: .human)))
            case "rename":
                let name = try args.require("--name"); try args.finish(); try await authenticate(controller)
                _ = try Vaults.named([ListedVault(try keychainStore(vaultID: vaultID).vaultDescriptor())])
                try output(ownedVault.rename(name, caller: .human))
            case "delete":
                guard args.flag("--yes") else { throw ChainError.invalidInput }
                try args.finish(); try await authenticate(controller); try ownedVault.deleteEmpty(caller: .human)
                try output(["deleted": vaultID.uuidString])
            case "status":
                try args.finish(); try await authenticate(controller)
                try console.write(ownedVault.status(caller: .human), human: human, format: console.status)
            default: throw ChainError.invalidInput
            }
        case "secret":
            switch try args.command() {
            case "list":
                let codes = args.flag("--codes")
                let query = try args.option("--search"), rawCategory = try args.option("--category")
                let category = rawCategory.flatMap(Category.init(rawValue:))
                guard rawCategory == nil || category != nil, (query?.utf8.count ?? 0) <= 256 else { throw ChainError.invalidInput }
                try args.finish()
                guard !codes || category == nil else { throw ChainError.invalidInput }
                if codes { try await authenticate(controller) }
                let summaries = try codes ? controller.codeItems(caller: .human) : controller.list(.human)
                try console.write(summaries.filter {
                    (category == nil || $0.category == category) && (query == nil || $0.label.localizedCaseInsensitiveContains(query!))
                }.sorted { $0.id.uuidString < $1.id.uuidString }, human: human, format: console.items)
            case "add":
                let label = try args.require("--label")
                guard let category = Category(rawValue: try args.require("--category")), args.flag("--stdin") else { throw ChainError.invalidInput }
                let field = try args.option("--field") ?? (category == .password ? "password" : "value")
                try args.finish()
                let secret = try stdinSecret()
                let item = try CredentialFieldDiagnosis.attributing(record: .object(["version": .integer(1), "label": .string(label), "category": .string(category.rawValue),
                                                                                      "fields": .object([field: .string(secret)])])) {
                    let item = try SecretItem(label: label, category: category, fields: [field: secret])
                    try CredentialRecord.validate(item)
                    return item
                }
                try await authenticate(controller)
                try output(controller.create(item, caller: .human))
            case "get":
                let id = try uuid(args.positional()), field = try args.require("--field")
                guard args.flag("--reveal") else { throw ChainError.invalidInput }
                try args.finish(); try await authenticate(controller)
                guard let value = try controller.copyableValue(id, field: field, caller: .human).value else {
                    throw ChainError.unsupported
                }
                try output(["value": value])
            case "update":
                let id = try uuid(args.positional()), field = try args.require("--field")
                let label = try args.option("--label")
                let expected = try args.option("--expected-revision")
                guard args.flag("--stdin") else { throw ChainError.invalidInput }
                try args.finish()
                let value = try stdinSecret()
                try await authenticate(controller)
                try output(controller.update(id, fields: [field: value], label: label, expectedRevision: expected, caller: .human))
            case "totp":
                let id = try uuid(args.positional()); try args.finish(); try await authenticate(controller)
                let receipt = try controller.totp(id, caller: .human)
                if plan.shortcut == "secret totp" { try output(["value": receipt.code]) }
                else { try output(receipt) }
            case "delete":
                let id = try uuid(args.positional())
                guard args.flag("--yes") else { throw ChainError.invalidInput }
                let permanent = args.flag("--permanent")
                try args.finish(); try await authenticate(controller)
                let revision = try RecordRevision.token(controller.inspectRecord(id, caller: .human).item)
                if permanent { try controller.delete(id, expectedRevision: revision, caller: .human); try output(["permanentlyDeleted": id.uuidString]) }
                else { try output(controller.moveToTrash(id, expectedRevision: revision, caller: .human)) }
            default: throw ChainError.invalidInput
            }
        case "grant":
            let operation = try args.command()
            switch operation {
            case "add", "preview":
                let anyAgent = args.flag("--any-agent"), agent = try args.option("--agent")
                guard anyAgent ? agent == nil : agent != nil else { throw ChainError.invalidInput }
                let ids = try Set(args.require("--items").split(separator: ",").map { try uuid(String($0)) })
                let fields = try Set(args.require("--fields").split(separator: ",").map(String.init))
                let standing = args.flag("--until-revoked"), extended = args.flag("--long-lived"), onUse = args.flag("--approve-on-use")
                let ttl = try args.option("--ttl")
                guard !(standing && extended) else { throw ChainError.invalidInput }
                let expires: Date?
                if standing { guard ttl == nil else { throw ChainError.invalidInput }; expires = nil }
                else {
                    guard let ttl, let seconds = Double(ttl), seconds.isFinite else { throw ChainError.invalidInput }
                    expires = Date().addingTimeInterval(seconds)
                }
                let grant = try Grant(agent: agent, audience: anyAgent ? .anyAgent : .exact,
                    lifetime: standing ? .untilRevoked : extended ? .extended : .temporary,
                    approval: onUse ? .onUse : .automatic, itemIDs: ids, fields: fields, expiresAt: expires)
                try args.finish(); try await authenticate(controller)
                if operation == "preview" { try output(controller.grantPreview(grant, caller: .human)) }
                else { try controller.grant(grant, caller: .human); try output(grant) }
            case "list":
                let agent = try args.option("--agent")
                guard agent == nil || Grant.validAgent(agent!) else { throw ChainError.invalidInput }
                try args.finish(); try await authenticate(controller)
                try console.write(controller.grants(caller: .human).filter { agent == nil || $0.includes(agent: agent!) },
                                  human: human, format: console.grants)
            case "revoke-agent":
                let agent = try args.require("--agent"), revision = try args.option("--expected-revision")
                let apply = args.flag("--yes"), shared = args.flag("--include-any-agent")
                guard Grant.validAgent(agent), apply == (revision != nil), apply || !shared,
                      revision == nil || (revision!.count == 64 && revision!.allSatisfy({ $0.isASCII && $0.isHexDigit })) else { throw ChainError.invalidInput }
                try args.finish(); try await authenticate(controller)
                if let revision {
                    let receipt = try controller.revokeAgentGrants(agent: agent, expectedRevision: revision, includeAnyAgent: shared, caller: .human)
                    try output(receipt)
                    if !receipt.complete { exit(1) }
                } else { try output(controller.grantRevocationPlan(agent: agent, caller: .human)) }
            case "revoke":
                let id = try uuid(args.positional()); try args.finish(); try await authenticate(controller)
                try controller.revoke(id, caller: .human); try output(["revoked": id.uuidString])
            default: throw ChainError.invalidInput
            }
        case "record":
            let operation = try args.command()
            switch operation {
            case "add", "replace":
                let id = operation == "replace" ? try uuid(args.positional()) : try args.option("--id").map(uuid)
                let expected = try args.option("--expected-revision")
                let categoryChange = args.flag("--allow-category-change"), storageChange = args.flag("--allow-storage-policy-change")
                guard operation == "replace" || (expected == nil && !categoryChange && !storageChange) else { throw ChainError.invalidInput }
                let allowDuplicate = args.flag("--allow-duplicate")
                guard args.flag("--stdin-json"), operation == "add" || !allowDuplicate else { throw ChainError.invalidInput }
                try args.finish()
                let input = try boundedStdin(limit: 600_000)
                let record = try CredentialFieldDiagnosis.attributing(record: try? Codec.decode(JSONValue.self, input)) {
                    let record = try Codec.decode(CredentialRecord.self, input)
                    _ = try record.item()
                    return record
                }
                try await authenticate(controller)
                if operation == "replace", let id {
                    try output(controller.replaceRecord(id, record: record, expectedRevision: expected, allowCategoryChange: categoryChange, allowStoragePolicyChange: storageChange, caller: .human))
                } else { try output(controller.createRecord(record, id: id ?? UUID(), allowDuplicate: allowDuplicate, caller: .human)) }
            case "get":
                let id = try uuid(args.positional()); guard args.flag("--reveal") else { throw ChainError.invalidInput }
                try args.finish(); try await authenticate(controller)
                try output(controller.record(id, caller: .human))
            case "inspect":
                let id = try uuid(args.positional()); try args.finish(); try await authenticate(controller)
                let receipt = try controller.inspectRecord(id, caller: .human)
                if plan.shortcut == "record inspect" { try output(ItemReview(receipt)) }
                else { try console.write(receipt, human: human, format: console.inspection) }
            default: throw ChainError.invalidInput
            }
        case "security":
            guard try args.command() == "check" else { throw ChainError.invalidInput }
            let breaches = args.flag("--breaches")
            try args.finish(); try await authenticate(controller)
            if breaches {
                let client = PwnedPasswordsClient()
                try output(controller.passwordHealth(caller: .human, breachLookup: client.lookup))
            } else { try output(controller.passwordHealth(caller: .human)) }
        case "clip":
            let id = try uuid(args.positional()), field = try args.option("--field")
            guard (field != nil) != args.flag("--totp") else { throw ChainError.invalidInput }
            try args.finish(); try await authenticate(controller)
            if let field {
                let result = try controller.copyableValue(id, field: field, caller: .human)
                guard let value = result.value else { throw ChainError.unsupported }
                try copyOnce(value, expiresAt: result.expiresAt)
            } else {
                let result = try controller.totp(id, caller: .human)
                try copyOnce(result.code, expiresAt: result.expiresAt)
            }
        case "generate":
            guard args.flag("--reveal") else { throw ChainError.invalidInput }
            let kind = try args.option("--kind") ?? "password"
            let rawLength = try args.option("--length"), rawWords = try args.option("--words"), separator = try args.option("--separator")
            let symbols = !args.flag("--no-symbols"), digits = !args.flag("--no-digits")
            try args.finish()
            let value = try controller.perform(.human, .generate) {
                switch kind {
                case "password":
                    guard rawWords == nil, separator == nil, let length = Int(rawLength ?? "24") else { throw ChainError.invalidInput }
                    return try PasswordGenerator.generate(length: length, symbols: symbols, digits: digits)
                case "pin":
                    guard rawWords == nil, separator == nil, symbols, digits, let length = Int(rawLength ?? "6") else { throw ChainError.invalidInput }
                    return try PasswordGenerator.pin(length: length)
                case "passphrase":
                    guard rawLength == nil, symbols, digits, let words = Int(rawWords ?? "6") else { throw ChainError.invalidInput }
                    return try PasswordGenerator.passphrase(words: words, separator: separator ?? "-")
                default: throw ChainError.invalidInput
                }
            }
            try output(["value": value])
        case "totp":
            switch try args.command() {
            case "import":
                let fromStdin = args.flag("--stdin"), imagePath = try args.option("--qr-file")
                guard fromStdin != (imagePath != nil) else { throw ChainError.invalidInput }
                let label = try args.require("--label"), linked = try args.option("--login").map(uuid)
                try args.finish()
                let credential: TOTPCredential
                if let imagePath {
                    let image = try RegularInputFile.read(URL(fileURLWithPath: imagePath), limit: TOTPQRCode.maximumBytes, privateOnly: true)
                    credential = try TOTPQRCode.decode(image)
                } else { credential = try TOTPCredential(uri: stdinSecret()) }
                try await authenticate(controller)
                var item = try credential.item(label: label)
                if let linked {
                    guard try controller.list(.human).contains(where: { $0.id == linked && $0.category == .password })
                    else { throw ChainError.invalidInput }
                    item.summary.linkedLoginID = linked
                }
                try output(controller.create(item, caller: .human))
            case "link":
                let id = try uuid(args.positional()), login = try uuid(args.require("--login"))
                try args.finish(); try await authenticate(controller)
                try output(controller.linkOTP(id, loginID: login, caller: .human))
            case "unlink":
                let id = try uuid(args.positional()); try args.finish(); try await authenticate(controller)
                try output(controller.linkOTP(id, loginID: nil, caller: .human))
            default: throw ChainError.invalidInput
            }
        case "audit":
            if args.only("verify") { try output(controller.auditReport(caller: .human)); return }
            if args.only("rotate") { try output(controller.rotateAudit(caller: .human)); return }
            let actor = try args.option("--actor"), item = try args.option("--item").map(uuid)
            let rawOutcome = try args.option("--outcome"), outcome = rawOutcome.flatMap(AuditOutcome.init(rawValue:))
            let since = try args.option("--since").map(parseDate), until = try args.option("--until").map(parseDate)
            guard let limit = Int(try args.option("--limit") ?? "100"), rawOutcome == nil || outcome != nil else { throw ChainError.invalidInput }
            try args.finish()
            let query = try AuditQuery(actor: actor, itemID: item, outcome: outcome, since: since, until: until, limit: limit)
            try output(controller.events(caller: .human, query: query))
        case "init": try await initialize(&args, controller)
        case "env":
            switch try args.command() {
            case "init": try await initialize(&args, controller)
            case "recover":
                let stage = URL(fileURLWithPath: try args.require("--stage")).standardizedFileURL
                let apply = args.flag("--apply"); try args.finish()
                if apply {
                    throw ChainError.localCustodyUnsupported
                } else { try output(controller.perform(.human, .environmentPlan) { try EnvironmentFiles.recoveryStatus(stage) }) }
            case "migrate":
                let rawFile = try args.option("--file"), recursive = args.flag("--recursive"), apply = args.flag("--apply")
                let files: [URL]
                if let rawFile {
                    guard !recursive else { throw ChainError.invalidInput }
                    files = [URL(fileURLWithPath: rawFile).standardizedFileURL]
                } else {
                    let root = args.values.isEmpty ? FileManager.default.currentDirectoryPath : try args.positional()
                    files = try EnvironmentFiles.candidates(root: URL(fileURLWithPath: root), recursive: recursive)
                        .filter { $0.status == "already-encrypted" }.map { URL(fileURLWithPath: $0.path) }
                }
                try plan.require(at: "afterScan")
                try args.finish()
                if !apply {
                    try output(controller.perform(.human, .environmentPlan) {
                        files.map { EnvironmentMigration(path: $0.path, status: "native-migration-planned") }
                    }); return
                }
                throw ChainError.localCustodyUnsupported
            case "run":
                throw ChainError.localCustodyUnsupported
            default: throw ChainError.invalidInput
            }
        case "files":
            switch try args.command() {
            case "list":
                try args.finish()
                try console.write(controller.list(.human).filter { $0.category == .vaultPassword }, human: human, format: console.items)
            case "add":
                let directory = URL(fileURLWithPath: try args.positional()).standardizedFileURL
                let label = try args.require("--label")
                guard args.flag("--stdin") else { throw ChainError.invalidInput }
                try args.finish()
                guard try controller.perform(.human, .vaultInspect, body: { try Vaults.inspect(directory) })["format"] == "cryptomator"
                else { throw ChainError.unsupported }
                let reference = try CryptomatorVault(directory: directory, password: stdinSecret())
                try await authenticate(controller)
                try output(controller.create(reference.item(label: label), caller: .human))
            case "mounters":
                let engine = try args.require("--engine"); try args.finish()
                guard engine.utf8.count <= 1024, engine.utf8.first == 47 else { throw ChainError.invalidInput }
                try Vaults.listMounters(engine: URL(fileURLWithPath: engine))
            case "inspect":
                let directory = URL(fileURLWithPath: try args.positional()); try args.finish()
                try output(controller.perform(.human, .vaultInspect) { try Vaults.inspect(directory) })
            case "unlock":
                let id = try uuid(args.positional())
                let engine = try args.require("--engine"), mount = try args.option("--mount"), mounter = try args.require("--mounter")
                guard engine.utf8.count <= 1024, engine.utf8.first == 47, mounter.utf8.count <= 256,
                      (mount?.utf8.count ?? 0) <= 1024,
                      (mounter == Vaults.webDAVMounter ? mount == nil : mount?.utf8.first == 47)
                else { throw ChainError.invalidInput }
                try args.finish(); try await authenticate(controller)
                let reference = try controller.cryptomatorVault(id, caller: .human)
                try controller.perform(.human, .vaultUnlock, item: id) {
                    try Vaults.unlock(directory: reference.directory, mount: mount.map { URL(fileURLWithPath: $0) }, engine: URL(fileURLWithPath: engine), mounter: mounter, password: reference.password)
                }
            default: throw ChainError.invalidInput
            }
        default: throw ChainError.invalidInput
        }
    }
    static func privateInputFile(_ file: URL, limit: Int) throws -> Data {
        try RegularInputFile.read(file, limit: limit, privateOnly: true)
    }
    static func validateLoginLabel(_ label: String) throws {
        guard !label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, label.utf8.count <= 256
        else { throw ChainError.invalidInput }
    }
    @MainActor static func initialize(_ args: inout Arguments, _ controller: AccessController) async throws {
        let recursive = args.flag("--recursive"), apply = args.flag("--apply")
        let root = args.values.isEmpty ? FileManager.default.currentDirectoryPath : try args.positional()
        try args.finish()
        let plan = try controller.perform(.human, .environmentPlan) {
            try EnvironmentFiles.candidates(root: URL(fileURLWithPath: root), recursive: recursive)
        }
        if !apply { try output(plan); return }
        throw ChainError.localCustodyUnsupported
    }
    static func serve(_ server: MCPServer) throws { try MCPStdio.serve(server) }
    static func demo(_ console: Console, human: Bool) throws {
        let audit = MemoryAudit(), store = MemoryStore()
        let controller = AccessController(store: store, audit: audit)
        let item = try SecretItem(label: "Synthetic demo", category: .apiKey, fields: ["value": "demo-only-never-a-real-key"])
        try controller.create(item, caller: .human)
        do { _ = try controller.read(item.summary.id, field: "value", caller: .agent("demo")); throw ChainError.conflict }
        catch ChainError.denied {}
        let grant = try Grant(agent: "demo", itemIDs: [item.summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(900))
        try controller.grant(grant, caller: .human)
        _ = try controller.read(item.summary.id, field: "value", caller: .agent("demo"))
        try controller.revoke(grant.id, caller: .human)
        do { _ = try controller.read(item.summary.id, field: "value", caller: .agent("demo")); throw ChainError.conflict }
        catch ChainError.denied {}
        try console.write(["proof": "synthetic-memory-only", "defaultDeny": "passed", "grantRead": "passed", "revocation": "passed", "auditEvents": String(try audit.events().count)], human: human, format: console.demo)
    }
}

@MainActor private final class OwnerSessionReference { weak var value: OwnerSession? }

/// Binding to the shared Rust command grammar and error rendering.
struct RustCLI: Decodable {
    struct UsageError: Error { let hint: String }
    let kind: String
    let command: String?
    let text: String?
    let stage: String?
    let code: String?
    let hint: String?
    let shortcut: String?
    let readable: Bool?

    static func plan(_ argv: [String], console: Console) throws -> RustCLI {
        try Codec.decode(Self.self, RustEngineBridge.request(.cliPlan, .object([
            "argv": .array(argv.map(JSONValue.string)), "interactive": .bool(console.interactive),
            "color": .bool(console.color), "columns": .integer(Int64(console.columns))
        ])))
    }
    /// Raise a Rust grammar rejection at the point the Swift dispatcher would.
    func require(at point: String) throws {
        guard kind == "reject", stage == point else { return }
        throw ChainError(rawValue: code ?? "") ?? .invalidInput
    }
    // Use only fixed instructions and the already validated public field name.
    // Never include subprocess output, paths or supplied argument values.
    private static func guidance(_ problem: MachineError, unconfirmed: Bool) -> String? {
        if unconfirmed { return "Git may have made a commit. Check git log -1 and git status before retrying." }
        if let field = problem.field { return "Check the \(field) field and its format." }
        var args = CommandLine.arguments.dropFirst()
        while JSONInput.matches(args.first, "--json-errors") || JSONInput.matches(args.first, "--vault") {
            args = args.dropFirst(JSONInput.matches(args.first, "--vault") ? 2 : 1)
        }
        // Rejected selectors may be arbitrarily long combining sequences.
        guard args.prefix(2).allSatisfy({ $0.utf8.count <= 32 }) else { return nil }
        switch (args.first, args.dropFirst().first, problem.code) {
        case ("key", "discover"?, "dependencyMissing"), ("key", "link"?, "dependencyMissing"):
            return "Install GnuPG or select an installed provider with --provider homebrew, macgpg or macports."
        case ("key", "discover"?, "notFound"):
            return "No keyring found. Use --home with the absolute path of an existing GnuPG home."
        case ("key", "discover"?, "denied"):
            return "Choose a private GnuPG folder you own. Check permissions and avoid symbolic links."
        case ("key", "link"?, "invalidInput"):
            return "Check the vault UUID or alias, short name and full signing fingerprint from chain key discover."
        case ("key", "link"?, "conflict"):
            return "Check chain key list for an existing name or fingerprint, then confirm the keyring is unchanged."
        case ("key", "link"?, "denied"), ("key", "link"?, "notFound"):
            return "Check the vault and GnuPG home. Choose a signer or token from chain key discover."
        case ("git", "commit"?, "invalidInput"):
            return "Check the key name, vault UUID or alias and single-line subject (1-120 UTF-8 bytes). Run chain help git commit."
        case ("git", "commit"?, "processFailed"), ("git", "commit"?, "conflict"), ("git", "commit"?, "notFound"):
            return "Check git status at the worktree root, staged changes and chain key list. Verify git log -1 before retrying."
        default: return nil
        }
    }

    /// The complete stderr line for an error; nil only if the engine is unavailable.
    static func errorLine(_ error: Error) -> Data? {
        let unconfirmed = error is GitSigningPipe.UnconfirmedCommit
        let problem: MachineError
        let message: String?
        if let alias = error as? Vaults.AliasError {
            switch alias {
            case .unknown:
                problem = MachineError(ChainError.invalidInput)
                message = "Unknown vault UUID or alias. Run chain vault list. Use --vault for Keychain or --db for KeePass."
            case .unavailable:
                problem = MachineError(ChainError.storageFailure)
                message = "Chain couldn’t check local vault aliases. Use the UUID or retry after other saves finish."
            case .conflict:
                problem = MachineError(ChainError.conflict)
                message = "Choose an unused alias with 1 to 64 lowercase letters, digits and single hyphens. UUIDs and other vaults’ previous aliases are reserved."
            }
        } else {
            problem = unconfirmed ? MachineError(ChainError.processFailed, mayHaveCommitted: true) : MachineError(error)
            message = guidance(problem, unconfirmed: unconfirmed)
        }
        if CommandLine.arguments.contains(where: { JSONInput.matches($0, "--json-errors") }) || problem.importProgress != nil || problem.restoreProgress != nil {
            var request: [String: JSONValue] = ["code": .string(problem.code)]
            if let progress = problem.importProgress, let value = try? JSONValue.encoded(progress) { request["importProgress"] = value }
            if let progress = problem.restoreProgress, let value = try? JSONValue.encoded(progress) { request["restoreProgress"] = value }
            if let field = problem.field { request["field"] = .string(field) }
            if let rows = problem.invalidRows { request["invalidRows"] = .array(rows.map { .integer(Int64($0)) }) }
            request["mayHaveCommitted"] = .bool(problem.mayHaveCommitted)
            guard let rendered = try? RustEngineBridge.request(.cliJSONError, .object(request)) else { return nil }
            guard let message, let envelope = try? Codec.decode(JSONValue.self, rendered),
                  var payload = envelope.object?["error"]?.object else { return rendered }
            payload["message"] = .string(message)
            return try? Codec.encode(JSONValue.object(["error": .object(payload)])) + Data([10])
        }
        if let message { return Data("chain: \(problem.code); \(message)\n".utf8) }
        let kind: ChainError? = (error as? FieldInputFailure)?.code ?? (error as? ImportRowsFailure)?.code ?? (error as? AuditUnavailable)?.code ?? (error as? ChainError)
        let rows: [JSONValue] = ((error as? ImportRowsFailure)?.rows ?? []).map { .integer(Int64($0)) }
        return try? RustEngineBridge.request(.cliHumanError, .object(["code": .string(kind?.rawValue ?? "operationFailed"),
                                                    "syncMessage": .string("Signed vault host unavailable · run chain doctor; reinstall Chain"),
                                                    "invalidRows": .array(rows), "mayHaveCommitted": .bool(problem.mayHaveCommitted)]))
    }
}
