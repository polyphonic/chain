import ChainApple
import ChainCore
import Foundation

/// A public reference only. The normal vault read grant for `value` can
/// disclose a fingerprint, but never authorizes the signing operation.
struct SigningLink: Codable, Equatable {
    let name: String
    let source: GnuPG
    let primary: String
    let fingerprint: String

    static let prefix = "OpenPGP: "
    private static let metadataKey = "openPGPSignerV1"

    static func checkName(_ name: String) throws {
        guard name.wholeMatch(of: /[A-Za-z0-9][A-Za-z0-9._-]{0,47}/) != nil else { throw ChainError.invalidInput }
    }

    static func select(_ name: String, fingerprint: String, in inventory: GnuPG.Inventory) throws -> Self {
        try checkName(name)
        let fp = try GnuPG.fingerprint(fingerprint)
        guard let key = inventory.keys.first(where: { $0.fingerprint == fp }) else { throw ChainError.notFound }
        guard key.canSign else { throw ChainError.denied }
        return Self(name: name, source: inventory.source, primary: key.primary, fingerprint: fp)
    }

    func validate(checkpoint: () throws -> Void = {}) throws {
        guard try Self.select(name, fingerprint: fingerprint, in: source.discover(checkpoint: checkpoint)) == self else { throw ChainError.conflict }
    }

    struct Saved: Codable, Equatable {
        let id: UUID
        let revision: String
        let link: SigningLink
    }

    func save(_ access: AccessController) throws -> Saved {
        try validate()
        let existing = try Self.all(access)
        guard !existing.contains(where: { $0.link.name.lowercased() == name.lowercased() || $0.link.fingerprint == fingerprint })
        else { throw ChainError.conflict }
        let record = try CredentialRecord(label: Self.prefix + name, category: .secureNote,
            fields: ["value": fingerprint], metadata: [Self.metadataKey: try .encoded(self)], storagePolicy: .localOnly)
        let saved = try access.createRecord(record, caller: .human)
        let verified = try Self.read(saved.item.id, access)
        guard verified.link == self, verified.revision == (try RecordRevision.token(saved.item)) else { throw ChainError.conflict }
        return verified
    }

    static func read(_ id: UUID, _ access: AccessController) throws -> Saved {
        let item = try access.editableRecord(id, caller: .human)
        guard item.storagePolicy == .localOnly, item.summary.category == .secureNote,
              let metadata = item.metadata[metadataKey],
              let link = try? metadata.decoded(Self.self), try .encoded(link) == metadata,
              item.summary.label == prefix + link.name, item.fields == ["value": link.fingerprint],
              try GnuPG.fingerprint(link.primary) == link.primary,
              try GnuPG.fingerprint(link.fingerprint) == link.fingerprint,
              link.source.home.hasPrefix("/"), link.source.program.hasPrefix("/"),
              GnuPG.safe(link.source.home), GnuPG.safe(link.source.program) else { throw ChainError.conflict }
        try checkName(link.name)
        return Saved(id: id, revision: try RecordRevision.token(item.summary), link: link)
    }

    static func all(_ access: AccessController) throws -> [Saved] {
        try access.list(.human).compactMap { summary in
            guard summary.category == .secureNote, summary.storagePolicy == .localOnly,
                  summary.label.hasPrefix(prefix) else { return nil }
            return try read(summary.id, access)
        }.sorted { $0.link.name < $1.link.name }
    }

    static func named(_ name: String, _ access: AccessController) throws -> Saved {
        try checkName(name)
        let ids = try access.list(.human).filter {
            $0.category == .secureNote && $0.storagePolicy == .localOnly && $0.label.lowercased() == (prefix + name).lowercased()
        }
        guard let row = ids.first else { throw ChainError.notFound }
        guard ids.count == 1 else { throw ChainError.conflict }
        let saved = try read(row.id, access)
        guard saved.link.name == name else { throw ChainError.conflict }
        return saved
    }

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
