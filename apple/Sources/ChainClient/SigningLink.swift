#if os(macOS)
import ChainCore
import Foundation

/// A public reference only. The normal vault read grant for `value` can
/// disclose a fingerprint, but never authorizes the signing operation.
public struct SigningLink: Codable, Hashable, Sendable {
    public let name: String
    public let source: GnuPG
    public let primary: String
    public let fingerprint: String

    public static let prefix = "OpenPGP: "
    public static let metadataKey = "openPGPSignerV1"

    public static func checkName(_ name: String) throws {
        guard name.wholeMatch(of: /[A-Za-z0-9][A-Za-z0-9._-]{0,47}/) != nil else { throw ChainError.invalidInput }
    }

    public static func select(_ name: String, fingerprint: String, in inventory: GnuPG.Inventory) throws -> Self {
        try checkName(name)
        let fp = try GnuPG.fingerprint(fingerprint)
        guard let key = inventory.keys.first(where: { $0.fingerprint == fp }) else { throw ChainError.notFound }
        guard key.canSign else { throw ChainError.denied }
        return Self(name: name, source: inventory.source, primary: key.primary, fingerprint: fp)
    }

    @available(macOSApplicationExtension, unavailable)
    public func validate(checkpoint: () throws -> Void = {}) throws {
        guard try Self.select(name, fingerprint: fingerprint, in: source.discover(checkpoint: checkpoint)) == self else { throw ChainError.conflict }
    }

    public struct Saved: Codable, Equatable, Sendable {
        public let id: UUID
        public let revision: String
        public let link: SigningLink
    }

    @available(macOSApplicationExtension, unavailable)
    public func save(_ access: AccessController) throws -> Saved {
        try validate()
        let existing = try Self.all(access)
        guard !existing.contains(where: { $0.link.name.lowercased() == name.lowercased() || $0.link.fingerprint == fingerprint })
        else { throw ChainError.conflict }
        let saved = try access.createRecord(record(), caller: .human)
        let verified = try Self.read(saved.item.id, access)
        guard verified.link == self, verified.revision == (try RecordRevision.token(saved.item)) else { throw ChainError.conflict }
        return verified
    }

    public func record() throws -> CredentialRecord {
        try CredentialRecord(label: Self.prefix + name, category: .secureNote,
            fields: ["value": fingerprint], metadata: [Self.metadataKey: try .encoded(self)], storagePolicy: .localOnly)
    }

    /// Decode without accessing any program or path. Opening a vault never
    /// starts GnuPG or grants filesystem access to a stored location.
    public static func decode(_ item: SecretItem) throws -> Self {
        guard item.storagePolicy == .localOnly, item.summary.category == .secureNote,
              let metadata = item.metadata[metadataKey],
              let link = try? metadata.decoded(Self.self), try .encoded(link) == metadata,
              item.summary.label == prefix + link.name, item.fields == ["value": link.fingerprint],
              try GnuPG.fingerprint(link.primary) == link.primary,
              try GnuPG.fingerprint(link.fingerprint) == link.fingerprint,
              ["homebrew", "macgpg", "macports"].contains(link.source.provider),
              link.source.home.hasPrefix("/"), link.source.program.hasPrefix("/"),
              GnuPG.safe(link.source.home), GnuPG.safe(link.source.program) else { throw ChainError.conflict }
        try checkName(link.name)
        return link
    }

    public static func read(_ id: UUID, _ access: AccessController) throws -> Saved {
        let item = try access.editableRecord(id, caller: .human)
        return Saved(id: id, revision: try RecordRevision.token(item.summary), link: try decode(item))
    }

    public static func all(_ access: AccessController) throws -> [Saved] {
        try access.list(.human).compactMap { summary in
            guard summary.category == .secureNote, summary.storagePolicy == .localOnly,
                  summary.label.hasPrefix(prefix) else { return nil }
            return try read(summary.id, access)
        }.sorted { $0.link.name < $1.link.name }
    }

    public static func named(_ name: String, _ access: AccessController) throws -> Saved {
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

}
#endif
