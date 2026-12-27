import ChainApple
import ChainCore
import Darwin
import Foundation

/// Owner-only. Neither command is an agent tool. No shell, plaintext file,
/// PATH lookup or key bytes in arguments.
struct KeyUse {
    let id: UUID
    let vault: UUID?
    let file: String?
    let profile: String?

    init(_ args: inout Arguments, vault: UUID?) throws {
        let action = try args.command()
        id = try ChainCLI.uuid(args.positional())
        self.vault = vault
        file = try args.option("--file")
        guard (file == nil) != (vault == nil) else { throw ChainError.invalidInput }
        switch action {
        case "aws-process":
            var output = stat()
            guard fstat(STDOUT_FILENO, &output) == 0, output.st_mode & S_IFMT == S_IFIFO else {
                throw ChainError.invalidInput
            }
            profile = try args.require("--profile")
        case "ssh-add": profile = nil
        default: throw ChainError.invalidInput
        }
        try args.finish()
    }

    @MainActor func run() async throws {
        let data: Data
        if let vault {
            let owner = try ChainCLI.vault(id: vault)
            try await HumanAuthentication.authorize(owner.access) {
                try await AppleDeviceAuthenticator.vaultUnlock(vaultID: vault).authenticate()
            }
            data = try AttachmentExport.read(id, field: "attachment", access: owner.access).data
        } else if let file {
            // The terminal's interactive mode requires a TTY on stdout. Use its
            // private input channel so only the parent receives the attachment.
            let reader = Process(), pipe = Pipe(), input = Pipe()
            reader.executableURL = try RustTerminal.verifiedExecutable()
            reader.arguments = ["db", "attachment", "read", file, id.uuidString,
                                "--field", "attachment", "--reveal", "--stdin-json"]
            reader.standardOutput = pipe
            reader.standardInput = input
            var factors = try Self.readFactors()
            defer { factors.resetBytes(in: 0..<factors.count) }
            try input.fileHandleForWriting.write(contentsOf: factors)
            try input.fileHandleForWriting.close()
            try reader.run()
            let bytes = try pipe.fileHandleForReading.readToEnd() ?? Data()
            reader.waitUntilExit()
            struct KeePassFile: Decodable { let name: String; let data: Data }
            guard reader.terminationStatus == 0, bytes.count <= 23 * 1024 * 1024,
                  let file = try? JSONDecoder().decode(KeePassFile.self, from: bytes),
                  !file.name.isEmpty, file.data.count <= CredentialAttachment.keePassImportBytes else {
                throw ChainError.processFailed
            }
            data = file.data
        } else { throw ChainError.invalidInput }
        if let profile {
            let json = try DeveloperKey.awsResponse(data, profile: profile)
            try FileHandle.standardOutput.write(contentsOf: json + Data([10]))
        } else {
            guard DeveloperKey.isSSH(data) else { throw ChainError.invalidInput }
            let add = Process(), pipe = Pipe()
            add.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
            add.arguments = ["-t", "900", "-"]
            add.standardInput = pipe
            // Restrict passphrase entry to the owner's controlling terminal.
            guard let socket = ProcessInfo.processInfo.environment["SSH_AUTH_SOCK"], socket.hasPrefix("/") else {
                throw ChainError.dependencyMissing
            }
            add.environment = ["SSH_AUTH_SOCK": socket, "SSH_ASKPASS_REQUIRE": "never"]
            try add.run()
            do {
                defer { try? pipe.fileHandleForWriting.close() }
                try pipe.fileHandleForWriting.write(contentsOf: data)
            }
            add.waitUntilExit()
            guard add.terminationStatus == 0 else { throw ChainError.processFailed }
        }
    }

    private static func readFactors() throws -> Data {
        let password = try LoginInput.hidden("KeePass master password: ", limit: 512, allowEmpty: true)
        let key = try LoginInput.hidden("Key file (absolute path, or Return for none): ", limit: 512, allowEmpty: true)
        guard !password.isEmpty || !key.isEmpty else { throw ChainError.cancelled }
        var factors = ["masterPassword": password]
        if !key.isEmpty {
            guard key.hasPrefix("/") else { throw ChainError.invalidInput }
            factors["keyFile"] = key
        }
        return try JSONEncoder().encode(factors)
    }
}
