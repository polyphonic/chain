import AppKit
import CryptoKit
import Foundation
import LocalAuthentication
import Observation
import Security

enum SignedChain {
    static let fullApp = "io.polyphonic.chain"

    enum Handoff: Equatable {
        case standalone, running, launch(URL)
    }

    static func handoff(running: [URL], folders: [URL]) -> Handoff {
        if running.contains(where: { verify($0, identifier: fullApp) }) { return .running }
        for folder in folders {
            let app = folder.appending(path: "Chain.app")
            if FileManager.default.fileExists(atPath: app.path), verify(app, identifier: fullApp) {
                return .launch(app)
            }
        }
        return .standalone
    }

    static func verify(_ url: URL, identifier: String, developerID: Bool = false) -> Bool {
        var code: SecStaticCode?
        var rule: SecRequirement?
        let requirement = "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"492532F47M\""
            + (developerID ? " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists" : "")
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess,
              SecRequirementCreateWithString(requirement as CFString, [], &rule) == errSecSuccess,
              let code, let rule else { return false }
        return SecStaticCodeCheckValidity(code, [], rule) == errSecSuccess
    }

    static func executable() throws -> URL {
        let app = Bundle.main.bundleURL.resolvingSymlinksInPath().appending(path: "Contents/Helpers/Chain.app")
        let binary = app.appending(path: "Contents/MacOS/chain")
        let terminal = app.appending(path: "Contents/MacOS/chain-terminal")
        guard binary.resolvingSymlinksInPath().path == binary.path,
              terminal.resolvingSymlinksInPath().path == terminal.path,
              verify(app, identifier: "io.polyphonic.chain.cli", developerID: true),
              verify(binary, identifier: "io.polyphonic.chain.cli", developerID: true),
              verify(terminal, identifier: "io.polyphonic.chain.cli.terminal", developerID: true)
        else { throw CodesError.missingCLI }
        return binary
    }
}

enum CodesError: Error { case missingCLI, unavailable }
struct Vault: Decodable, Identifiable, Equatable {
    let id: UUID
    let name: String
    var backend: String?
    var path: String?
    var url: URL? { path.map { URL(filePath: $0) } }
    var valid: Bool {
        if backend == "keepass" { return path?.hasPrefix("/") == true && url?.pathExtension.lowercased() == "kdbx" }
        return path == nil && (backend == nil || backend == "keychain")
    }
}
struct Entry: Decodable, Identifiable {
    let id: UUID
    let label: String
    enum Category: String, Decodable { case totp, password }
    let category: Category
}

protocol CodesOwner: Sendable {
    func run(_ arguments: [String], factors: Data?) async throws -> Data
}

struct DisplayCode: Sendable, Decodable {
    let value: String
    let expiresAt: Date

    init(_ value: String, expiresAt: Date) throws {
        guard (6...8).contains(value.utf8.count), value.utf8.allSatisfy({ (48...57).contains($0) }),
              (-2...300).contains(expiresAt.timeIntervalSinceNow) else { throw CodesError.unavailable }
        self.value = value
        self.expiresAt = expiresAt
    }

    private enum Keys: String, CodingKey { case value, expiresAt }
    init(from decoder: Decoder) throws {
        let row = try decoder.container(keyedBy: Keys.self)
        try self.init(row.decode(String.self, forKey: .value),
                      expiresAt: Date(timeIntervalSince1970: row.decode(Double.self, forKey: .expiresAt)))
    }
}

/// One authenticated pipe for a single Keychain reveal. A row refresh may
/// request another current code, but can never restart the system prompt.
private actor KeychainReveal {
    private let child = Process()
    private let input = Pipe(), output = Pipe()
    private var started = false

    init(vault: UUID) throws {
        child.executableURL = try SignedChain.executable()
        child.arguments = ["--vault", vault.uuidString, "serve", "--stdio"]
        child.environment = ["HOME": NSHomeDirectory(), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        child.standardInput = input
        child.standardOutput = output
        child.standardError = FileHandle.nullDevice
        try child.run()
    }

    nonisolated func close() { if child.isRunning { child.terminate() } }
    deinit { if child.isRunning { child.terminate() } }

    private func request(_ method: String, _ params: [String: String]) throws -> [String: Any] {
        guard child.isRunning else { throw CodesError.unavailable }
        let id = UUID().uuidString
        let row: [String: Any] = ["jsonrpc": "2.0", "id": id, "method": method, "params": params]
        try input.fileHandleForWriting.write(contentsOf: JSONSerialization.data(withJSONObject: row) + Data([10]))
        var data = Data()
        while data.last != 10 {
            guard let chunk = try output.fileHandleForReading.read(upToCount: 4096), !chunk.isEmpty,
                  data.count + chunk.count <= 8192 else { throw CodesError.unavailable }
            data.append(chunk)
        }
        guard let reply = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              reply["jsonrpc"] as? String == "2.0", reply["id"] as? String == id, reply["error"] == nil,
              let result = reply["result"] as? [String: Any] else { throw CodesError.unavailable }
        return result
    }

    func read(_ id: UUID) throws -> DisplayCode {
        try Task.checkCancellation()
        if !started {
            started = true
            guard try request("session.unlock", [:])["locked"] as? Bool == false else { throw CodesError.unavailable }
        }
        try Task.checkCancellation()
        let receipt = try request("totp.get", ["id": id.uuidString])
        guard let code = receipt["code"] as? String, let timestamp = receipt["expiresAt"] as? String,
              let end = ISO8601DateFormatter().date(from: timestamp) else { throw CodesError.unavailable }
        return try DisplayCode(code, expiresAt: end)
    }
}

@MainActor @Observable
final class CodesSession {
    private let owner: any CodesOwner
    private let board: NSPasteboard
    let copied: CodesCopy
    private var timeout: Duration?
    private var deadline: ContinuousClock.Instant?
    private var activePassword: SessionPassword?
    private var quickPassword: SessionPassword?
    private var enrolledFile: URL?
    private var needsKey = false
    private var expiry: Task<Void, Never>?
    private var revealExpiry: Task<Void, Never>?
    private var keychainReveal: KeychainReveal?
    private(set) var revealEnd: ContinuousClock.Instant?
    private(set) var epoch = UUID()
    private(set) var operation: Task<Void, Never>?
    private(set) var vaults: [Vault] = []
    private(set) var vault: Vault?
    private(set) var file: URL?
    private(set) var entries: [Entry]?
    var keyFile: URL?
    var password = ""
    var search = ""
    var status: String?

    init(owner: any CodesOwner, timeout: Duration? = .seconds(60), board: NSPasteboard = .general) {
        self.owner = owner
        self.timeout = timeout
        self.board = board
        copied = CodesCopy(board: board)
    }

    func open(_ url: URL) {
        lock(forget: true)
        file = url
        startTimer()
    }

    func select(_ location: Vault, unlock: Bool = true) {
        guard location.valid else { return }
        lock(forget: true)
        vault = location
        file = location.url
        if unlock && file == nil { perform() }
    }

    func lock(forget: Bool = false) {
        epoch = UUID()
        hideCodes()
        copied.reset()
        operation?.cancel(); operation = nil
        expiry?.cancel(); expiry = nil
        password = ""; keyFile = nil; entries = nil; activePassword = nil
        deadline = nil; search = ""; status = nil
        if forget {
            file = nil; vault = nil; enrolledFile = nil; quickPassword = nil; needsKey = false
        }
    }

    func hideCodes() {
        revealEnd = nil
        revealExpiry?.cancel()
        revealExpiry = nil
        keychainReveal?.close()
        keychainReveal = nil
    }

    func showCodes() {
        activity()
        guard entries?.isEmpty == false, revealEnd == nil else { return }
        if file == nil {
            guard let vault else { return }
            do { keychainReveal = try KeychainReveal(vault: vault.id) }
            catch { status = "Couldn’t start the signed helper."; return }
        }
        status = nil
        let end = ContinuousClock.now + .seconds(CodesIdle.revealMinutes * 60)
        revealEnd = end
        revealExpiry = Task { [weak self] in
            do { try await Task.sleep(until: end, tolerance: .zero, clock: .continuous) } catch { return }
            if self?.revealEnd == end { self?.hideCodes() }
        }
    }

    func displayCode(_ id: UUID, until end: ContinuousClock.Instant) async -> DisplayCode? {
        guard !Task.isCancelled, !expired, end == revealEnd, .now < end,
              entries?.contains(where: { $0.id == id }) == true else { return nil }
        let token = epoch
        do {
            let code: DisplayCode
            if let file, let activePassword {
                var factors = ["masterPassword": try await activePassword.open()]
                guard epoch == token, !expired, end == revealEnd, .now < end else { return nil }
                factors["keyFile"] = keyFile?.path
                let data = try await owner.run(["--vault", file.path, "show", id.uuidString, "--totp", "--reveal", "--stdin-json"],
                                               factors: JSONEncoder().encode(factors))
                code = try JSONDecoder().decode(DisplayCode.self, from: data)
            } else if let keychainReveal {
                code = try await keychainReveal.read(id)
            } else { throw CodesError.unavailable }
            guard !Task.isCancelled, epoch == token, !expired, end == revealEnd, .now < end else { return nil }
            return code
        } catch {
            guard !Task.isCancelled, epoch == token, end == revealEnd else { return nil }
            hideCodes()
            status = "Couldn’t show codes. Check the vault and try again."
            return nil
        }
    }

    var canQuickUnlock: Bool {
        file != nil && file == enrolledFile && quickPassword?.current == true &&
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }
    var requiresKey: Bool { needsKey && file != nil }

    func configure(timeout: Duration?) {
        guard self.timeout != timeout else { return }
        self.timeout = timeout
        guard !expired else { lock(); return }
        startTimer()
    }

    func activity() {
        guard !expired else { lock(); return }
        if entries != nil || operation != nil || !password.isEmpty || keyFile != nil { startTimer() }
    }

    private var expired: Bool { deadline.map { .now >= $0 } ?? false }
    private func startTimer() {
        expiry?.cancel()
        guard let timeout else { deadline = nil; return }
        let until = ContinuousClock.now + timeout
        deadline = until
        let token = epoch
        expiry = Task { [weak self] in
            do { try await Task.sleep(until: until, tolerance: .zero, clock: .continuous) } catch { return }
            if self?.epoch == token, self?.deadline == until { self?.lock() }
        }
    }

    func perform(copy id: UUID? = nil, enroll: Bool = false, quick: Bool = false, discover: Bool = false) {
        guard !expired else { lock(); return }
        guard operation == nil else { return }
        if quick && !canQuickUnlock { return }
        if !discover && requiresKey && keyFile == nil { return }
        if let id, entries?.contains(where: { $0.id == id }) != true { return }
        guard !discover || (entries == nil && id == nil) else { return }
        let token = epoch
        status = nil
        let previousChange = id == nil ? nil : board.changeCount
        startTimer()
        operation = Task {
            guard epoch == token, !Task.isCancelled else { return }
            defer { if epoch == token { operation = nil } }
            do {
                let data: Data
                let command = id.map { ["clip", $0.uuidString, "--totp"] } ?? ["ls", "--codes", "--json"]
                if discover || (file == nil && vault == nil) {
                    data = try await owner.run(["vault", "list", "--json"], factors: nil)
                    guard epoch == token, !Task.isCancelled else { return }
                    let found = try JSONDecoder().decode([Vault].self, from: data).filter(\.valid)
                    guard Set(found.map(\.id)).count == found.count else { throw CodesError.unavailable }
                    vaults = found
                    if let vault, !found.contains(vault) { lock(forget: true) }
                    if vault == nil && file == nil, let first = found.first {
                        vault = first; file = first.url
                    }
                    if vaults.isEmpty && file == nil { status = "Open a KeePass vault to get started." }
                    return
                } else if let file {
                    let secret: String
                    if id != nil {
                        guard let activePassword else { throw CodesError.unavailable }
                        secret = try await activePassword.open()
                    } else if quick {
                        guard let quickPassword else { throw CodesError.unavailable }
                        secret = try await quickPassword.open()
                    } else { secret = password }
                    password = ""
                    guard epoch == token, !Task.isCancelled, !secret.isEmpty, secret.utf8.count <= 4096 else {
                        throw CodesError.unavailable
                    }
                    var factors = ["masterPassword": secret]
                    factors["keyFile"] = keyFile?.path
                    data = try await owner.run(["--vault", file.path] + command + ["--stdin-json"],
                                               factors: JSONEncoder().encode(factors))
                    guard epoch == token, !Task.isCancelled else { return }
                    if id == nil {
                        activePassword = try SessionPassword(secret, file: file, biometric: false)
                        if !quick {
                            quickPassword = enroll ? try? SessionPassword(secret, file: file, biometric: true) : nil
                            enrolledFile = quickPassword == nil ? nil : file
                            needsKey = keyFile != nil
                            if enroll && quickPassword == nil { status = "Touch ID couldn’t be enabled. Use the vault password next time." }
                        }
                    }
                } else if let vault {
                    data = try await owner.run(["--vault", vault.id.uuidString] + command, factors: nil)
                } else { throw CodesError.unavailable }
                guard epoch == token, !Task.isCancelled else { return }
                guard !expired else { lock(); return }
                startTimer()
                if let id {
                    guard try JSONDecoder().decode([String: Bool].self, from: data) == ["copied": true] else {
                        throw CodesError.unavailable
                    }
                    // A different app may have taken ownership while the signed
                    // helper was returning. Check only its public type markers.
                    let change = board.changeCount
                    if change != previousChange, let types = board.types,
                       types.contains(.init("org.nspasteboard.ConcealedType")),
                       types.contains(.init("org.nspasteboard.TransientType")), board.changeCount == change {
                        copied.record(id)
                    }
                } else {
                    let rows = try JSONDecoder().decode([Entry].self, from: data)
                    guard Set(rows.map(\.id)).count == rows.count else { throw CodesError.unavailable }
                    entries = rows.sorted { $0.label.localizedStandardCompare($1.label) == .orderedAscending }
                }
            } catch {
                guard epoch == token else { return }
                lock(forget: discover)
                if discover { vaults = [] }
                status = error as? CodesError == .missingCLI ? "Chain Codes couldn’t verify its helper. Reinstall Chain Codes." : "Couldn’t complete the request. Unlock the vault to try again."
            }
        }
    }
}

/// CryptoKit holds the active session key in memory. The optional Secure
/// Enclave key gets a new authentication context for every biometric unlock.
private actor SessionPassword {
    private actor Prompt {
        let context = LAContext()
        func deviceKey(_ wrapped: Data) throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
            try Task.checkCancellation()
            context.localizedReason = "Unlock Chain Codes"
            context.touchIDAuthenticationAllowableReuseDuration = 0
            return try .init(dataRepresentation: wrapped, authenticationContext: context)
        }
        func invalidate() { context.invalidate() }
    }
    private enum Key {
        case active(P256.KeyAgreement.PrivateKey)
        case biometric(Data)
    }
    private let key: Key
    private let info: Data
    private let encapsulatedKey: Data
    private let encrypted: Data
    private let created = Date()
    private let started = ContinuousClock.now
    nonisolated var current: Bool {
        (0 ..< 604800).contains(Date().timeIntervalSince(created)) && started.duration(to: .now) < .seconds(604800)
    }
    private static let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256

    init(_ password: String, file: URL, biometric: Bool) throws {
        let recipient: P256.KeyAgreement.PublicKey
        if biometric {
            guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                           [.privateKeyUsage, .biometryCurrentSet], nil) else { throw CodesError.unavailable }
            let device = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: acl)
            key = .biometric(device.dataRepresentation)
            recipient = device.publicKey
        } else {
            let active = P256.KeyAgreement.PrivateKey()
            key = .active(active)
            recipient = active.publicKey
        }
        info = Data("io.polyphonic.chain.codes:\(file.standardizedFileURL.path)".utf8)
        var sender = try HPKE.Sender(recipientKey: recipient, ciphersuite: Self.suite, info: info)
        encapsulatedKey = sender.encapsulatedKey
        encrypted = try sender.seal(Data(password.utf8))
    }

    func open() async throws -> String {
        try Task.checkCancellation()
        guard current else { throw CodesError.unavailable }
        var data: Data
        switch key {
        case .active(let active):
            var recipient = try HPKE.Recipient(privateKey: active, ciphersuite: Self.suite,
                                               info: info, encapsulatedKey: encapsulatedKey)
            data = try recipient.open(encrypted)
        case .biometric(let wrapped):
            let prompt = Prompt()
            defer { Task { await prompt.invalidate() } }
            data = try await withTaskCancellationHandler {
                let device = try await prompt.deviceKey(wrapped)
                try Task.checkCancellation()
                var recipient = try HPKE.Recipient(privateKey: device, ciphersuite: Self.suite,
                                                   info: info, encapsulatedKey: encapsulatedKey)
                return try recipient.open(encrypted)
            } onCancel: { Task { await prompt.invalidate() } }
        }
        defer { data.resetBytes(in: data.indices) }
        try Task.checkCancellation()
        guard current, let value = String(data: data, encoding: .utf8) else { throw CodesError.unavailable }
        return value
    }
}
