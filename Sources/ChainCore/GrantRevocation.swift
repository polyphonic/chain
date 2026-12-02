import Foundation

public struct GrantRevocationPlan: Codable, Sendable {
    public let agent: String
    public let grantIDs: [UUID]
    /// Removing these also removes their permission for every other agent.
    public let sharedGrantIDs: [UUID]
    public let revision: String
}
public struct GrantRevocationFailure: Codable, Sendable {
    public let id: UUID
    public let code: String
}
public struct GrantRevocationReceipt: Codable, Sendable {
    public let agent: String
    public let revokedIDs: [UUID]
    public let remainingGrantIDs: [UUID]?
    public let failures: [GrantRevocationFailure]
    public let reconciliationError: String?
    public var complete: Bool { remainingGrantIDs?.isEmpty == true && failures.isEmpty && reconciliationError == nil }
    enum CodingKeys: String, CodingKey { case agent, revokedIDs, remainingGrantIDs, failures, reconciliationError, complete }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        agent = try c.decode(String.self, forKey: .agent); revokedIDs = try c.decode([UUID].self, forKey: .revokedIDs)
        remainingGrantIDs = try c.decodeIfPresent([UUID].self, forKey: .remainingGrantIDs)
        failures = try c.decode([GrantRevocationFailure].self, forKey: .failures)
        reconciliationError = try c.decodeIfPresent(String.self, forKey: .reconciliationError)
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(agent, forKey: .agent); try c.encode(revokedIDs, forKey: .revokedIDs)
        try c.encodeIfPresent(remainingGrantIDs, forKey: .remainingGrantIDs); try c.encode(failures, forKey: .failures)
        try c.encodeIfPresent(reconciliationError, forKey: .reconciliationError); try c.encode(complete, forKey: .complete)
    }
    init(agent: String, revokedIDs: [UUID], remainingGrantIDs: [UUID]?, failures: [GrantRevocationFailure], reconciliationError: String?) {
        self.agent = agent; self.revokedIDs = revokedIDs; self.remainingGrantIDs = remainingGrantIDs
        self.failures = failures; self.reconciliationError = reconciliationError
    }
}
public extension AccessController {
    /// Revoke the exact policy an owner reviewed. The final check/delete are
    /// separate store calls, not a distributed transaction or client-identity proof.
    func revokeReviewedGrant(_ expected: Grant, caller: Caller) throws {
        try perform(caller, .revoke, item: expected.id, validateReturn: {
            try self.requireGrantAbsent(expected.id)
        }) {
            guard case .human = caller else { throw ChainError.denied }
            let matches = try grantState().filter { $0.id == expected.id }
            guard matches.count == 1, try Codec.encode(matches[0]) == Codec.encode(expected) else { throw ChainError.conflict }
            try store.revokeGrant(expected.id)
            guard try !store.grants().contains(where: { $0.id == expected.id }) else { throw ChainError.conflict }
        }
    }
    func grantRevocationPlan(agent: String, caller: Caller) throws -> GrantRevocationPlan {
        guard case .human = caller else { throw ChainError.denied }
        guard Grant.validAgent(agent) else { throw ChainError.invalidInput }
        var reviewedRevision: String?
        return try perform(caller, .grants, validateReturn: {
            guard try self.revocationPlan(agent: agent, grants: self.store.grants()).revision == reviewedRevision else { throw ChainError.conflict }
            try self.checkOperation()
        }) {
            let plan = try revocationPlan(agent: agent, grants: store.grants())
            reviewedRevision = plan.revision
            return plan
        }
    }
    /// Checked, owner-only sequence. It can revoke shared multi-item grants but
    /// never creates a replacement grant. Inspect the receipt after partial failure.
    func revokeAgentGrants(agent: String, expectedRevision: String, includeAnyAgent: Bool = false, caller: Caller) throws -> GrantRevocationReceipt {
        guard case .human = caller else { throw ChainError.denied }
        guard Grant.validAgent(agent) else { throw ChainError.invalidInput }
        var revoked: [UUID] = [], failures: [GrantRevocationFailure] = []
        var remaining: [UUID]?, reconciliationError: String?
        try perform(caller, .revoke, validateReturn: {
            // Reconcile after the completion receipt: an audit writer or another
            // process may have changed policy while that I/O was in flight.
            do { remaining = try self.revocationPlan(agent: agent, grants: self.store.grants()).grantIDs }
            catch { reconciliationError = (error as? ChainError)?.rawValue ?? ChainError.storageFailure.rawValue }
            try self.checkOperation()
        }) {
            let snapshot = try grants(caller: caller).filter { $0.includes(agent: agent) }.sorted { $0.id.uuidString < $1.id.uuidString }
            let plan = try revocationPlan(agent: agent, grants: snapshot)
            guard RecordRevision.matches(plan.revision, expected: expectedRevision) else { throw ChainError.conflict }
            guard includeAnyAgent || plan.sharedGrantIDs.isEmpty else { throw ChainError.confirmationMismatch }
            for grant in snapshot {
                do {
                    if try store.grants().contains(where: { $0.id == grant.id }) {
                        // Check the reviewed policy AFTER the per-grant audit
                        // starts, so its I/O cannot swap in an unreviewed policy.
                        try revokeReviewedGrant(grant, caller: caller)
                    }
                    revoked.append(grant.id)
                } catch {
                    failures.append(GrantRevocationFailure(id: grant.id, code: (error as? ChainError)?.rawValue ?? ChainError.storageFailure.rawValue))
                    break
                }
            }
        }
        return GrantRevocationReceipt(agent: agent, revokedIDs: revoked, remainingGrantIDs: remaining,
                                       failures: failures, reconciliationError: reconciliationError)
    }
    private func revocationPlan(agent: String, grants: [Grant]) throws -> GrantRevocationPlan {
        try AuthorizationPolicy.revocationPlan(agent: agent, grants: grants)
    }
}
