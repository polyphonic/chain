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
        if action == "refresh-label" {
            let id = try ChainCLI.uuid(args.positional()), expected = try args.require("--expected-revision")
            try args.finish()
            try await HumanAuthentication.authorize(access) {
                let reason = "Refresh the Keychain label for key item \(id.uuidString.prefix(8)) in vault \(vault.uuidString.prefix(8))"
                try await AppleDeviceAuthenticator().authenticate(reason: reason, cancelled: { Task.isCancelled })
            }
            let item = try access.editableRecord(id, caller: .human)
            guard try RecordRevision.token(item.summary) == expected else { throw ChainError.conflict }
            if try item.noteCollection == "signingLink" { _ = try decode(item) }
            let store = try ChainCLI.keychainStore(vaultID: vault)
            try access.perform(.human, .update, item: id) {
                try store.refreshKeyLabel(matching: item)
            }
            try ChainCLI.output(["refreshed": id.uuidString])
            return
        }
        if action == "list" {
            let files = args.flag("--files")
            try args.finish()
            try await HumanAuthentication.authorize(access, using: AppleDeviceAuthenticator.vaultUnlock(vaultID: vault))
            if files {
                try console.write(access.keyFiles(caller: .human), human: human, format: console.keyFiles)
                return
            }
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
