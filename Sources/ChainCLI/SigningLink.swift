import ChainApple
import ChainClient
import ChainCore
import Foundation

extension SigningLink {
    @MainActor static func run(_ args: inout Arguments, vault: UUID?, console: Console, human: Bool) async throws {
        let action = try args.command()
        let provider = try args.option("--provider"), path = try args.option("--home")
        if action == "discover" {
            try args.finish()
            guard vault == nil else { throw ChainError.invalidInput }
            let source = try GnuPG.resolve(provider: provider, directory: path)
            try console.write(source.discover(), human: human, format: { $0.text })
            return
        }
        guard let vault else { throw ChainError.invalidInput }
        let access = try ChainCLI.vault(id: vault).access
        if action == "list" {
            try args.finish()
            try await HumanAuthentication.authorize(access, using: AppleDeviceAuthenticator.vaultUnlock(vaultID: vault))
            try console.write(all(access), human: human) { rows in
                if rows.isEmpty { return "No linked signers. Run chain key discover to find one." }
                return rows.map { "\($0.link.name)  \($0.link.fingerprint)\n  \($0.link.source.program)  ·  \($0.link.source.home)\n  \($0.id)" }
                    .joined(separator: "\n")
            }
            return
        }
        guard action == "link" else { throw ChainError.invalidInput }
        let name = try args.positional(), fp = try args.require("--fingerprint")
        try args.finish()
        let source = try GnuPG.resolve(provider: provider, directory: path)
        let link = try select(name, fingerprint: fp, in: source.discover())
        let review = "Link \(name) in Chain vault \(vault.uuidString.prefix(8)) on this Mac? Save the public fingerprint \(link.fingerprint) and location \(source.home) (\(source.program)). GnuPG keeps the private key. Signing needs separate approval."
        try await HumanAuthentication.authorize(access) {
            try await AppleDeviceAuthenticator().authenticate(reason: review, cancelled: { Task.isCancelled })
        }
        try ChainCLI.output(link.save(access))
    }
}
