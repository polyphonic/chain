import Foundation
import ChainCore
import ChainApple
import Darwin

/// Test-only entry point for isolated Apple Encrypted Archive parser mutations.
/// No Keychain, owner session, authentication, grants or production CLI setup.
@main struct ArchiveFixture {
    static let password = "synthetic-archive-mutation-password"
    static let payload = Data(String(repeating: "synthetic-archive-only-e\u{301}\n", count: 1024).utf8)

    static func emit(_ value: [String: Any]) throws {
        try FileHandle.standardOutput.write(contentsOf: JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) + Data([10]))
    }

    static func main() {
        do {
            let args = Array(CommandLine.arguments.dropFirst())
            if args == ["identity"] {
                try emit(["fixture": "ChainArchiveFixture", "version": 1]); return
            }
            guard args.count == 2, args[1].utf8.count <= 1024, args[1].utf8.first == 47,
                  !args[1].utf8.contains(0) else { throw ChainError.invalidInput }
            let path = URL(fileURLWithPath: args[1])
            switch args[0] {
            case "encrypt":
                try RecoveryArchive.encrypt(payload, to: path, password: password)
                try emit(["status": "created"])
            case "decrypt", "wrong-password":
                let bytes = try RecoveryArchive.decrypt(path, password: args[0] == "decrypt" ? password : "synthetic-wrong-archive-password")
                try emit(["status": "accepted", "matchesSynthetic": bytes == payload, "bytes": bytes.count])
            default: throw ChainError.invalidInput
            }
        } catch {
            // Never return native framework diagnostics, paths or plaintext.
            do { try emit(["status": "rejected", "code": (error as? ChainError ?? .invalidInput).rawValue]) }
            catch { exit(1) }
        }
    }
}
