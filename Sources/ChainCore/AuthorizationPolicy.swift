import Foundation

/// Pure authorization decisions shared by every host. Storage, audit I/O,
/// native authentication and approval prompts stay with the caller. In a
/// Rust-engine build every rule here is evaluated by the shared Rust engine.
enum AuthorizationPolicy {
    /// Grants an agent may currently use.
    static func permitted(_ grants: [Grant], agent: String, at time: Date) throws -> [Grant] {
        let rows = try RustAuthz.indexes(.permitted, ["grants": RustAuthz.grants(grants), "agent": .string(agent), "time": .number(time.timeIntervalSince1970)])
        return rows.map { grants[$0] }
    }
    /// Agent-visible metadata: granted, agent-readable, never the folder catalog.
    static func visible(_ grants: [Grant], agent: String, at time: Date, summaries: [ItemSummary]) throws -> [ItemSummary] {
        let rows: [JSONValue] = summaries.map { .object(["id": .string($0.id.uuidString), "category": .string($0.category.rawValue)]) }
        let ids = try Codec.decode([UUID].self, RustRecord.request(RustAuthz.visible,
            .object(["grants": RustAuthz.grants(grants), "agent": .string(agent), "time": .number(time.timeIntervalSince1970), "summaries": .array(rows)])))
        let allowed = Set(ids)
        return summaries.filter { allowed.contains($0.id) }
    }
    /// The grant that authorizes one field read: automatic first, else the first on-use grant.
    static func readGrant(_ grants: [Grant], agent: String, at time: Date, item: UUID, field: String) throws -> Grant? {
        let rows = try RustAuthz.indexes(.readGrant, ["grants": RustAuthz.grants(grants), "agent": .string(agent),
            "time": .number(time.timeIntervalSince1970), "item": .string(item.uuidString), "field": .string(field)])
        return rows.first.map { grants[$0] }
    }
    /// After storage I/O: the SAME grant is still permitted and the field is disclosable.
    static func disclosureAllowed(_ authorized: Grant, current: [Grant], agent: String, at time: Date, item: SecretItem, field: String) throws -> Bool {
        try disclosureAllowed(authorized, current: current, agent: agent, at: time, category: item.summary.category,
                              fieldType: item.fieldType(field), system: item.metadata["chain.system"] != nil)
    }
    static func disclosureAllowed(_ authorized: Grant, current: [Grant], agent: String, at time: Date,
                                  category: Category, fieldType: CredentialFieldType, system: Bool) throws -> Bool {
        return try RustRecord.request(RustAuthz.disclosure, .object([
            "authorized": RustAuthz.grant(authorized), "current": RustAuthz.grants(current), "agent": .string(agent),
            "time": .number(time.timeIntervalSince1970), "category": .string(category.rawValue),
            "fieldType": .string(fieldType.rawValue), "system": .bool(system)])) == Data("true".utf8)
    }
    /// Grant preview rule for one item.
    static func previewAllows(_ grant: Grant, item: SecretItem) throws -> Bool {
        try previewAllows(fields: grant.fields, category: item.summary.category, system: item.metadata["chain.system"] != nil,
                          itemFields: item.fields.keys.sorted().map { ($0, item.fieldType($0)) })
    }
    static func previewAllows(fields: Set<String>, category: Category, system: Bool, itemFields: [(String, CredentialFieldType)]) throws -> Bool {
        return try RustRecord.request(RustAuthz.preview, .object([
            "fields": .array(fields.sorted().map(JSONValue.string)), "category": .string(category.rawValue), "system": .bool(system),
            "itemFields": .array(itemFields.map { .array([.string($0.0), .string($0.1.rawValue)]) })])) == Data("true".utf8)
    }
    static func revocationPlan(agent: String, grants: [Grant]) throws -> GrantRevocationPlan {
        struct Plan: Decodable { let grantIDs: [UUID]; let sharedGrantIDs: [UUID]; let revision: String }
        let plan = try Codec.decode(Plan.self, RustRecord.request(RustAuthz.revocationPlan,
            .object(["agent": .string(agent), "grants": .array(try grants.map { try JSONValue.encoded($0) })])))
        return GrantRevocationPlan(agent: agent, grantIDs: plan.grantIDs, sharedGrantIDs: plan.sharedGrantIDs, revision: plan.revision)
    }
    /// Never moves backwards; follows monotonic uptime if the wall clock is set back.
    static func authorizationTime(latest: Date, now: Date, startedAt: Date, startedUptime: TimeInterval, uptime: TimeInterval) throws -> Date {
        let data = try RustRecord.request(RustAuthz.authTime, .object([
            "latest": .number(latest.timeIntervalSince1970), "now": .number(now.timeIntervalSince1970),
            "startedAt": .number(startedAt.timeIntervalSince1970), "startedUptime": .number(startedUptime), "uptime": .number(uptime)]))
        guard let seconds = Double(String(decoding: data, as: UTF8.self)) else { throw ChainError.storageFailure }
        return Date(timeIntervalSince1970: seconds)
    }
}

/// On-use approval prompts: at most five per rolling minute of monotonic uptime.
struct ApprovalLimiter: Equatable {
    private(set) var last: TimeInterval = 0
    private(set) var times: [TimeInterval] = []
    mutating func reserve(uptime: TimeInterval) throws {
        struct State: Decodable { let last: Double; let times: [Double] }
        let state = try Codec.decode(State.self, RustRecord.request(RustAuthz.limiter,
            .object(["last": .number(last), "times": .array(times.map(JSONValue.number)), "uptime": .number(uptime)])))
        last = state.last; times = state.times
    }
}

/// Owner session lock policy.
public enum SessionPolicy {
    static func validLimits(idle: TimeInterval, lifetime: TimeInterval) throws -> Bool {
        return try RustRecord.request(RustAuthz.sessionLimits, .object(["idle": .number(idle), "lifetime": .number(lifetime)])) == Data("true".utf8)
    }
    /// "lifetime", "idle" or nil while the session remains unlocked.
    static func expiry(unlockedAt: TimeInterval, lastActivity: TimeInterval, now: TimeInterval, idle: TimeInterval, lifetime: TimeInterval) throws -> String? {
        let reason = String(decoding: try RustRecord.request(RustAuthz.sessionExpiry, .object([
            "unlockedAt": .number(unlockedAt), "lastActivity": .number(lastActivity), "now": .number(now),
            "idle": .number(idle), "lifetime": .number(lifetime)])), as: UTF8.self)
        return reason.isEmpty ? nil : reason
    }
    static func lockReason(_ reason: String) -> String {
        // Fail closed to the generic reason if the engine cannot answer.
        return (try? String(decoding: RustRecord.call(RustAuthz.lockReason, Data(reason.utf8)), as: UTF8.self)) ?? "client"
    }
}

/// Local audit hash links. They detect damage, not an owner rewriting history.
public enum AuditChain {
    public static let genesis = String(repeating: "0", count: 64)
    public static func digest(_ event: AuditEvent, previous: String) throws -> String {
        return String(decoding: try RustRecord.request(RustAuthz.auditDigest,
            .object(["event": JSONValue.encoded(event), "previous": .string(previous)])), as: UTF8.self)
    }
}

/// Authorization operation numbers in the shared engine ABI.
enum RustAuthz {
    static let itemProjection: UInt32 = 92, itemReplacement: UInt32 = 93, itemConfirmation: UInt32 = 94, itemTargets: UInt32 = 95
    static let grantDecode: UInt32 = 20, grantValid: UInt32 = 21, grantNew: UInt32 = 22, permittedOp: UInt32 = 23
    static let visible: UInt32 = 24, readGrantOp: UInt32 = 25, disclosure: UInt32 = 26, preview: UInt32 = 27
    static let revocationPlan: UInt32 = 28, limiter: UInt32 = 29, authTime: UInt32 = 30, sessionExpiry: UInt32 = 31
    static let sessionLimits: UInt32 = 32, lockReason: UInt32 = 33, auditDigest: UInt32 = 34, auditQuery: UInt32 = 35
    enum IndexOperation { case permitted, readGrant }

    /// Wire form plus exact times; the wire format has whole-second precision.
    static func grant(_ grant: Grant) throws -> JSONValue {
        .object(["grant": try JSONValue.encoded(grant),
                 "issuedAt": grant.issuedAt.map { .number($0.timeIntervalSince1970) } ?? .null,
                 "expiresAt": grant.expiresAt.map { .number($0.timeIntervalSince1970) } ?? .null])
    }
    static func grants(_ grants: [Grant]) throws -> JSONValue { .array(try grants.map(grant)) }
    static func indexes(_ operation: IndexOperation, _ request: [String: JSONValue]) throws -> [Int] {
        let data = try RustRecord.request(operation == .permitted ? permittedOp : readGrantOp, .object(request))
        return try Codec.decode([Int].self, data)
    }
}
