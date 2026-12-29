import Foundation

extension AccessController {
    func requireNoOrphanGrants(_ id: UUID) throws {
        guard try !store.grants().contains(where: { $0.itemIDs.contains(id) }) else { throw ChainError.conflict }
        // A deleted login identity must not acquire an old OTP on reuse.
        guard try !store.summaries().contains(where: { $0.linkedLoginID == id }) else { throw ChainError.conflict }
    }
    func unlinkOTPsReferencing(_ id: UUID, caller: Caller) throws {
        for summary in try store.summaries() where summary.category == .totp && summary.linkedLoginID == id {
            _ = try linkOTP(summary.id, loginID: nil, expectedRevision: RecordRevision.token(summary), caller: caller)
        }
    }
    func revokeGrantsReferencing(_ id: UUID, caller: Caller) throws {
        // A multi-item grant is revoked in full: deleting one authorized identity
        // must not let client-chosen IDs inherit old permissions on recreation.
        for grant in try grants(caller: caller) where grant.itemIDs.contains(id) { try revokeReviewedGrant(grant, caller: caller) }
    }
}

public extension AccessController {
    /// An owner-only replacement of grants dedicated to one item. Validate every
    /// desired grant before revoking; never touch grants covering other items.
    /// This is a checked sequence, not a distributed Keychain transaction. A
    /// failure can leave fewer permissions; callers must reload before retrying.
    func replaceItemGrants(_ id: UUID, expected: [Grant], desired: [Grant], caller: Caller) throws -> [Grant] {
        func request(_ all: [Grant]) throws -> [String: JSONValue] {
            try ["id": .string(id.uuidString), "all": .encoded(all), "desired": .encoded(desired)]
        }
        func confirm(_ all: [Grant]) throws {
            _ = try RustRecord.request(RustAuthz.itemConfirmation, .object(request(all)))
        }
        return try perform(caller, .grant, item: id, validateReturn: {
            try confirm(self.grantState())
            try self.checkOperation()
        }) {
            guard case .human = caller else { throw ChainError.denied }
            let all = try grants(caller: caller)
            var snapshot = try request(all)
            snapshot["expected"] = try .encoded(expected)
            let indices = try Codec.decode([Int].self, RustRecord.request(RustAuthz.itemReplacement, .object(snapshot)))
            for grant in desired { _ = try grantPreview(grant, caller: caller) }
            for index in indices {
                guard all.indices.contains(index) else { throw ChainError.invalidInput }
                try revokeReviewedGrant(all[index], caller: caller)
            }
            for grant in desired { try self.grant(grant, caller: caller) }
            let final = try grants(caller: caller).filter { $0.itemIDs.contains(id) }
            try confirm(final)
            return final
        }
    }
}

/// Owner-side presentation of a single-item grant editor.
public struct ItemGrantProjection: Decodable {
    public let enabled, external, approval: Bool
    public let expires: Double?
    public let agents: [String]

    public static func review(_ grants: [Grant], id: UUID, field: String?, now: Date) throws -> Self {
        let related = grants.filter { $0.itemIDs.contains(id) }
        return try Codec.decode(Self.self, RustRecord.request(RustAuthz.itemProjection, .object([
            "id": .string(id.uuidString), "field": field.map(JSONValue.string) ?? .null,
            "time": .number(now.timeIntervalSince1970), "grants": try RustAuthz.grants(related)
        ])))
    }

    public static func desired(id: UUID, field: String?, enabled: Bool, external: Bool, agents: [String],
                               approval: Bool, expiresAt: Date?, now: Date, temporary: Bool = false) throws -> [Grant] {
        let targets = try RustRecord.request(RustAuthz.itemTargets, .object([
            "enabled": .bool(enabled), "external": .bool(external), "agents": try .encoded(agents),
            "field": field.map(JSONValue.string) ?? .null
        ]))
        return try Codec.decode([String?].self, targets).map { agent in
            guard let field else { throw ChainError.unsupported }
            return try Grant(agent: agent, audience: agent == nil ? .anyAgent : .exact,
                lifetime: temporary ? .temporary : (expiresAt == nil ? .untilRevoked : .extended), approval: approval ? .onUse : .automatic,
                itemIDs: [id], fields: [field], expiresAt: expiresAt, now: now)
        }
    }
}
