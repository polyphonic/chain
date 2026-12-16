import ChainCore
import Darwin
import Foundation
import Security

/// Hand the controlling terminal and its signals to the packaged Rust process.
enum RustTerminal {
    static func commandMenu() throws -> Never {
        guard isatty(STDIN_FILENO) != 0, isatty(STDOUT_FILENO) != 0 else { throw ChainError.terminalRequired }
        try execute(["--mac-command-menu"])
    }

    static func run(demo: Bool, vault: UUID?, file: String?, startup: Bool) throws -> Never {
        guard isatty(STDIN_FILENO) != 0, isatty(STDOUT_FILENO) != 0 else { throw ChainError.terminalRequired }
        guard let host = Bundle.main.executableURL?.resolvingSymlinksInPath() else { throw ChainError.dependencyMissing }
        let args: [String]
        if let file { args = ["--kdbx", file] }
        else if demo { args = ["--demo"] }
        else if let vault { args = ["--live", "--helper", host.path, "--vault", vault.uuidString] }
        else { args = [startup ? "--startup" : "--vaults", "--helper", host.path] }
        if !demo { _ = try? Vaults.registeredFiles() }
        try execute(args)
    }

    static func agent(vault: UUID, name: String, noPrompt: Bool) throws -> Never {
        try execute(["mcp", "--kdbx-vault", vault.uuidString, "--agent", name] + (noPrompt ? ["--no-prompt"] : []))
    }

    static func execute(_ args: [String]) throws -> Never {
        guard let host = Bundle.main.executableURL?.resolvingSymlinksInPath() else { throw ChainError.dependencyMissing }
        let terminal = host.deletingLastPathComponent().appendingPathComponent("chain-terminal")
        guard FileManager.default.isExecutableFile(atPath: terminal.path) else { throw ChainError.dependencyMissing }
        var myself: SecCode?, ownCode: SecStaticCode?, signingInfo: CFDictionary?
        guard SecCodeCopySelf([], &myself) == errSecSuccess, let myself,
              SecCodeCopyStaticCode(myself, [], &ownCode) == errSecSuccess, let ownCode,
              SecCodeCopySigningInformation(ownCode, SecCSFlags(rawValue: kSecCSSigningInformation), &signingInfo) == errSecSuccess,
              let info = signingInfo as? [String: Any] else { throw ChainError.denied }
        if let team = info[kSecCodeInfoTeamIdentifier as String] as? String {
            // Bind the terminal to the helper's actual signature, including when
            // somebody has copied that executable out of its original bundle.
            guard team == "492532F47M",
                  let identifier = info[kSecCodeInfoIdentifier as String] as? String,
                  identifier == "io.polyphonic.chain.cli" else { throw ChainError.denied }
            var code: SecStaticCode?, requirement: SecRequirement?
            let rule = "anchor apple generic and identifier \"\(identifier).terminal\" and certificate leaf[subject.OU] = \"\(team)\""
            guard SecStaticCodeCreateWithPath(terminal as CFURL, [], &code) == errSecSuccess, let code,
                  SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess,
                  SecStaticCodeCheckValidity(code, [], requirement) == errSecSuccess else { throw ChainError.denied }
        } else if Bundle.main.bundleURL.pathExtension == "app" {
            throw ChainError.denied
        }
        var argv = ([terminal.path] + args).map { strdup($0) }
        defer { for value in argv { free(value) } }
        guard argv.allSatisfy({ $0 != nil }) else { throw ChainError.processFailed }
        argv.append(nil)
        _ = argv.withUnsafeMutableBufferPointer { execv(terminal.path, $0.baseAddress!) }
        throw ChainError.processFailed
    }
}
