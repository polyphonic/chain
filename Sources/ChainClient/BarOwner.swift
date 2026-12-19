#if os(macOS)
import Foundation
import Security

enum CodesError: Error { case missingCLI, unavailable }

enum SignedChain {
    static let fullApp = "chain.gui"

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
        let terminal = app.appending(path: "Contents/MacOS/chain-tui")
        guard binary.resolvingSymlinksInPath().path == binary.path,
              terminal.resolvingSymlinksInPath().path == terminal.path,
              verify(app, identifier: "chain.cli", developerID: true),
              verify(binary, identifier: "chain.cli", developerID: true),
              verify(terminal, identifier: "chain.tui", developerID: true)
        else { throw CodesError.missingCLI }
        return binary
    }
}

protocol CodesOwner: Sendable {
    func run(_ arguments: [String], factors: Data?) async throws -> Data
}

// The signed owner performs authentication, audit and clipboard expiry. The
// companion receives current codes only during an explicit reveal, never seeds.
@available(macOSApplicationExtension, unavailable)
actor BarOwner: CodesOwner {
    static func checkEngine() throws {
        let probe = Process()
        probe.executableURL = try SignedChain.executable()
        probe.arguments = ["engine", "self-test", "--require-rust"]
        probe.standardInput = FileHandle.nullDevice
        probe.standardOutput = FileHandle.nullDevice
        try probe.run()
        probe.waitUntilExit()
        guard probe.terminationStatus == 0 else { throw CodesError.unavailable }
    }

    func run(_ arguments: [String], factors: Data? = nil) async throws -> Data {
        let child = Process()
        child.executableURL = try SignedChain.executable()
        child.environment = ["HOME": NSHomeDirectory(), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        child.arguments = arguments
        let input = Pipe(), output = Pipe()
        child.standardInput = input
        child.standardOutput = output
        child.standardError = FileHandle.nullDevice
        try Task.checkCancellation()
        try child.run()
        return try await withTaskCancellationHandler {
            defer { if child.isRunning { child.terminate() } }
            try Task.checkCancellation()
            if let factors { try input.fileHandleForWriting.write(contentsOf: factors) }
            try input.fileHandleForWriting.close()
            var data = Data()
            while let chunk = try output.fileHandleForReading.read(upToCount: 65536), !chunk.isEmpty {
                try Task.checkCancellation()
                data.append(chunk)
                guard data.count <= 8_388_608 else { throw CodesError.unavailable }
            }
            child.waitUntilExit()
            try Task.checkCancellation()
            guard child.terminationStatus == 0 else { throw CodesError.unavailable }
            return data
        } onCancel: {
            if child.isRunning { child.terminate() }
        }
    }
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
@available(macOSApplicationExtension, unavailable)
actor KeychainReveal {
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
#endif
