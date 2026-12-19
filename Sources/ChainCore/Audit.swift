import Foundation

public enum AuditOperation: String, Codable, Sendable {
    case list, read, create, update, delete, grant, revoke, grants, audit, auditRotate
    case environmentPlan, environmentEncrypt, environmentRun, vaultInspect, vaultUnlock
    case vaultInitialize, vaultStatus, vaultRename, vaultDelete, vaultMigration
    case authentication, generate, backup, restore, importPreview, credentialImport
    case historyRepair
}
public enum AuditOutcome: String, Codable, Sendable { case started, succeeded, denied, failed }
public struct AuditEvent: Codable, Equatable, Sendable {
    public let id: UUID
    public let time: Date
    public let actor: String
    public let operation: AuditOperation
    public let itemID: UUID?
    public let outcome: AuditOutcome
    public let requestID: UUID
    enum CodingKeys: String, CodingKey { case id, time, actor, operation, itemID, outcome, requestID }
}
extension AuditEvent {
    public init(from decoder: Decoder) throws {
        try decoder.requireOnlyKeys(["id", "time", "actor", "operation", "itemID", "outcome", "requestID"])
        let row = try decoder.container(keyedBy: CodingKeys.self)
        self.init(id: try row.decode(UUID.self, forKey: .id), time: try row.decode(Date.self, forKey: .time),
            actor: try row.decode(String.self, forKey: .actor), operation: try row.decode(AuditOperation.self, forKey: .operation),
            itemID: try row.decodeIfPresent(UUID.self, forKey: .itemID), outcome: try row.decode(AuditOutcome.self, forKey: .outcome),
            requestID: try row.decode(UUID.self, forKey: .requestID))
    }
}
public struct AuditLine: Codable, Sendable {
    public let event: AuditEvent
    public let previousHash: String
    public let hash: String
    public init(event: AuditEvent, previousHash: String, hash: String) {
        self.event = event; self.previousHash = previousHash; self.hash = hash
    }
    enum CodingKeys: String, CodingKey { case event, previousHash, hash }
    public init(from decoder: Decoder) throws {
        try decoder.requireOnlyKeys(["event", "previousHash", "hash"])
        let row = try decoder.container(keyedBy: CodingKeys.self)
        event = try row.decode(AuditEvent.self, forKey: .event)
        previousHash = try row.decode(String.self, forKey: .previousHash); hash = try row.decode(String.self, forKey: .hash)
    }
}
public protocol AuditSink: AnyObject {
    func append(_ event: AuditEvent) throws
    func events() throws -> [AuditEvent]
    /// Visitors must not reenter the sink. File sinks hold a shared process lock.
    func forEachEvent(_ visit: (AuditEvent) throws -> Void) throws
}
public extension AuditSink {
    func forEachEvent(_ visit: (AuditEvent) throws -> Void) throws {
        for event in try events() { try visit(event) }
    }
}
public final class MemoryAudit: AuditSink {
    private var rows: [AuditEvent] = []
    public init() {}
    public func append(_ event: AuditEvent) throws { rows.append(event) }
    public func events() throws -> [AuditEvent] { rows }
}

public final class AccessController {
    let store: any SecretStore
    private let audit: any AuditSink
    private let recovery: (any RecoveryEngine)?
    private let approveAgentAccess: ((AgentAccessRequest) throws -> Void)?
    let now: () -> Date
    private let uptime: () -> TimeInterval
    private let startedAt: Date
    private let startedUptime: TimeInterval
    private var latestTime: Date
    private var approvalLimiter = ApprovalLimiter()
    private var operationCheckpoint: (@Sendable () throws -> Void)?
    /// Scoped to one synchronous backend-actor operation. Direct CLI/MCP calls
    /// retain their own policy and are never assigned an owner-session token.
    func withOperationCheckpoint<T>(_ checkpoint: @escaping @Sendable () throws -> Void, body: () throws -> T) throws -> T {
        let previous = operationCheckpoint
        operationCheckpoint = checkpoint
        defer { operationCheckpoint = previous }
        try checkOperation()
        return try body()
    }
    func checkOperation() throws { try operationCheckpoint?() }
    public init(store: any SecretStore, audit: any AuditSink, now: @escaping () -> Date = Date.init,
                uptime: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
                recovery: (any RecoveryEngine)? = nil, approveAgentAccess: ((AgentAccessRequest) throws -> Void)? = nil) {
        self.approveAgentAccess = approveAgentAccess
        self.recovery = recovery
        self.store = store; self.audit = audit; self.now = now; self.uptime = uptime
        startedAt = now(); startedUptime = uptime(); latestTime = startedAt
    }
    private func authorizationTime() throws -> Date {
        latestTime = try AuthorizationPolicy.authorizationTime(latest: latestTime, now: now(), startedAt: startedAt,
                                                                startedUptime: startedUptime, uptime: uptime())
        return latestTime
    }
    public func record(_ caller: Caller, _ operation: AuditOperation, _ outcome: AuditOutcome,
                       item: UUID? = nil, request: UUID) throws {
        try audit.append(AuditEvent(id: UUID(), time: now(), actor: caller.auditName,
                                   operation: operation, itemID: item, outcome: outcome, requestID: request))
    }
    /// A durable receipt is required before access AND before returning a value.
    /// A completed mutation cannot be undone if writing its completion receipt fails.
    public func perform<T>(_ caller: Caller, _ operation: AuditOperation, item: UUID? = nil,
                            validateReturn: () throws -> Void = {},
                            body: () throws -> T) throws -> T {
        try performRecorded(caller, operation, item: item, grantedField: { nil }, validateReturn: validateReturn, body: body)
    }
    private func performRecorded<T>(_ caller: Caller, _ operation: AuditOperation, item: UUID?,
                                    grantedField: () -> (String, Grant)?, validateReturn: () throws -> Void,
                                    body: () throws -> T) throws -> T {
        try checkOperation()
        let request = UUID()
        func receipt(_ outcome: AuditOutcome) throws {
            if let native = audit as? RustAuditStore, let (field, grant) = grantedField() {
                let event = AuditEvent(id: UUID(), time: now(), actor: caller.auditName, operation: operation,
                                       itemID: item, outcome: outcome, requestID: request)
                try native.append(event, field: field, grant: grant)
            } else { try record(caller, operation, outcome, item: item, request: request) }
        }
        try receipt(.started)
        let value: T
        do { try checkOperation(); value = try body() }
        catch {
            let outcome: AuditOutcome = (error as? ChainError) == .denied ? .denied : .failed
            try receipt(outcome)
            throw error
        }
        try receipt(.succeeded)
        // Receipts can involve slow I/O. A disclosure must still be authorized
        // after that write. A later denial supersedes the provisional success.
        do { try checkOperation(); try validateReturn() }
        catch {
            try receipt((error as? ChainError) == .denied ? .denied : .failed)
            throw error
        }
        return value
    }
    private func human(_ caller: Caller) throws {
        guard case .human = caller else { throw ChainError.denied }
    }
    private func reserveApproval() throws {
        try approvalLimiter.reserve(uptime: uptime())
    }
    private func permitted(_ agent: String) throws -> [Grant] {
        guard Grant.validAgent(agent) else { throw ChainError.denied }
        let grants = try store.grants()
        return try AuthorizationPolicy.permitted(grants, agent: agent, at: authorizationTime())
    }
    // MCP retains only permission metadata while flushing a response. This is
    // still a cooperative check, not a transaction with another Keychain client.
    func permissionSnapshot(_ caller: Caller) throws -> [Grant] {
        guard case .agent(let agent) = caller else { throw ChainError.denied }
        return try permitted(agent)
    }
    func validatePermissions(_ original: [Grant], caller: Caller) throws {
        let current = try permissionSnapshot(caller)
        guard original.allSatisfy(current.contains) else { throw ChainError.denied }
    }
    public func list(_ caller: Caller, checkpoint: () throws -> Void = {}) throws -> [ItemSummary] {
        var original: [Grant] = []
        func validate() throws {
            try checkpoint()
            if case .agent(let agent) = caller {
                let current = try permitted(agent)
                guard original.allSatisfy(current.contains) else { throw ChainError.denied }
            }
        }
        return try perform(caller, .list, validateReturn: validate) {
            try checkpoint()
            switch caller {
            case .human: return try store.summaries().filter { $0.id != FolderCatalog.recordID && $0.category != .deleted }
            case .agent(let agent):
                guard Grant.validAgent(agent) else { throw ChainError.denied }
                let time = try authorizationTime()
                original = try AuthorizationPolicy.permitted(store.grants(), agent: agent, at: time)
                // Do not query secret values when listing metadata.
                let items = try AuthorizationPolicy.visible(original, agent: agent, at: time, summaries: store.summaries())
                try validate()
                return items
            }
        }
    }
    public func read(_ id: UUID, field: String, caller: Caller, checkpoint: () throws -> Void = {}) throws -> String {
        try observedField(id, field: field, caller: caller, checkpoint: checkpoint).value
    }
    /// Keep the value bound to the metadata observed by its audited read. A
    /// transport must not obtain a new summary afterward and bind old bytes to it.
    struct ObservedField: Sendable, CustomStringConvertible {
        let value: String
        let summary: ItemSummary
        var description: String { "ObservedField(redacted)" }
    }
    func observedField(_ id: UUID, field: String, caller: Caller, checkpoint: () throws -> Void = {}) throws -> ObservedField {
        var authorizedGrant: Grant?
        var approvedSummary: ItemSummary?
        var observedSummary: ItemSummary?
        func validate() throws {
            try checkpoint()
            guard let observedSummary else { throw ChainError.conflict }
            try requireCurrentRecord(observedSummary)
            if case .agent(let agent) = caller {
                guard let authorizedGrant, try permitted(agent).contains(authorizedGrant) else { throw ChainError.denied }
            }
            try checkpoint()
        }
        return try performRecorded(caller, .read, item: id, grantedField: { authorizedGrant.map { (field, $0) } },
                                   validateReturn: validate) {
            try checkpoint()
            guard !field.isEmpty, field.utf8.count <= 64 else { throw ChainError.invalidInput }
            if case .agent(let agent) = caller {
                guard id != FolderCatalog.recordID else { throw ChainError.denied }
                guard Grant.validAgent(agent) else { throw ChainError.denied }
                // An automatic grant is already an explicit owner permission. Otherwise
                // approve exactly one on-use grant and bind the result to that grant.
                guard let grant = try AuthorizationPolicy.readGrant(store.grants(), agent: agent, at: authorizationTime(), item: id, field: field),
                      let summary = try store.summaries().first(where: { $0.id == id && $0.category.agentReadable })
                else { throw ChainError.denied }
                authorizedGrant = grant
                if grant.approval == .onUse {
                    guard let approveAgentAccess else { throw ChainError.authenticationRequired }
                    try reserveApproval()
                    approvedSummary = summary
                    try perform(caller, .authentication, item: id) {
                        try approveAgentAccess(AgentAccessRequest(agent: agent, item: summary, field: field, grantID: grant.id))
                    }
                }
                try checkpoint()
                guard try permitted(agent).contains(grant) else { throw ChainError.denied }
            }
            let item = try store.read(id)
            guard item.summary.category != .deleted else { throw ChainError.notFound }
            try checkpoint()
            // Recheck both field type and the SAME permission after approval/storage I/O.
            // Revocation/replacement must not be rescued by a newly added permission.
            if case .agent(let agent) = caller {
                guard approvedSummary == nil || item.summary == approvedSummary else { throw ChainError.conflict }
                guard Grant.validAgent(agent), let authorizedGrant,
                      try AuthorizationPolicy.disclosureAllowed(authorizedGrant, current: store.grants(), agent: agent,
                                                                at: authorizationTime(), item: item, field: field)
                else { throw ChainError.denied }
            }
            guard let value = item.fields[field] else { throw ChainError.notFound }
            observedSummary = item.summary
            return ObservedField(value: value, summary: item.summary)
        }
    }
    public func cryptomatorVault(_ id: UUID, caller: Caller) throws -> CryptomatorVault {
        try withHumanRecord(id, expectedRevision: nil, caller: caller) { try CryptomatorVault(item: $0) }
    }
    public func createLogin(_ login: LoginCredential, label: String, caller: Caller) throws -> LoginReceipt {
        let item = try login.item(label: label)
        // Store all fields in one Keychain insert. A failed verification never
        // deletes a possibly successful write or invites a blind overwrite.
        try create(item, caller: caller)
        return try perform(caller, .read, item: item.summary.id) {
            try human(caller)
            let stored = try store.read(item.summary.id)
            guard try LoginCredential(item: stored) == login, stored.summary.id == item.summary.id
            else { throw ChainError.storageFailure }
            return LoginReceipt(item: stored)
        }
    }
    public func verifyLogin(_ id: UUID, caller: Caller) throws -> LoginReceipt {
        try perform(caller, .read, item: id) {
            try human(caller)
            let stored = try store.read(id)
            _ = try LoginCredential(item: stored)
            return LoginReceipt(item: stored)
        }
    }
    public func inspectRecord(_ id: UUID, caller: Caller) throws -> RecordReceipt {
        try perform(caller, .read, item: id) { try human(caller); return RecordReceipt(try activeRecord(id)) }
    }
    /// Shared display contract for native and terminal human clients. MCP reads remain field-scoped.
    public func presentation(_ id: UUID, reveal: Bool = false, expectedRevision: String? = nil, caller: Caller) throws -> RecordPresentation {
        try withHumanRecord(id, expectedRevision: expectedRevision, caller: caller) { item in
            try Codec.decode(RecordPresentation.self, RustRecord.request(RustRecord.Operation.presentation.rawValue, .object([
                "item": try .encoded(item), "reveal": .bool(reveal), "time": .number(now().timeIntervalSince1970)
            ])))
        }
    }
    /// A single human-selected text value. Never returns an OTP seed or an
    /// attachment payload, and never expands MCP's existing grant authority.
    public func copyableValue(_ id: UUID, field: String, expectedRevision: String? = nil, caller: Caller) throws -> PresentedField {
        try withHumanRecord(id, expectedRevision: expectedRevision, caller: caller) { item in
            try FolderCatalog.requireUserRecord(item)
            if item.summary.category == .recoveryCode {
                // Only the reviewed owner flow can copy an already consumed code.
                // One-shot get/clip cannot use this path to skip consumption.
                guard expectedRevision != nil, field == "value", item.fields["state"] == "used" else {
                    throw ChainError.unsupported
                }
                try RecoveryCode.validate(item)
            }
            return try Codec.decode(PresentedField.self, RustRecord.request(RustRecord.Operation.presentation.rawValue, .object([
                "item": try .encoded(item), "field": .string(field), "time": .number(now().timeIntervalSince1970)
            ])))
        }
    }
    public func recoveryBundle(caller: Caller) throws -> RecoveryBundle {
        try recoveryBundle(caller: caller, cloudEligibleOnly: false)
    }
    /// Read only sync-eligible Chain payloads. Device-only summaries participate
    /// in the consistency check, but their values never enter the export.
    public func cloudRecoveryBundle(caller: Caller) throws -> RecoveryBundle {
        try recoveryBundle(caller: caller, cloudEligibleOnly: true)
    }
    private func recoveryBundle(caller: Caller, cloudEligibleOnly: Bool) throws -> RecoveryBundle {
        var before: [ItemSummary] = []
        return try perform(caller, .backup, validateReturn: {
            guard try before == self.recoverySummaries(self.store) else { throw ChainError.conflict }
        }) {
            try human(caller)
            let collected = try recoveryItems(store, caller: caller, cloudEligibleOnly: cloudEligibleOnly)
            before = collected.summaries
            return try RecoveryBundle(items: collected.items, now: now())
        }
    }
    private func recoverySummaries(_ source: any SecretStore) throws -> [ItemSummary] {
        try checkOperation()
        let summaries = try source.summaries()
        try checkOperation()
        guard summaries.count <= 10_000, Set(summaries.map(\.id)).count == summaries.count else { throw ChainError.invalidInput }
        return summaries.sorted { $0.id.uuidString < $1.id.uuidString }
    }
    private func requireRecoverySnapshot(_ expected: [ItemSummary]) throws {
        // Match native serialized date precision while retaining exact revisions.
        let current = try recoverySummaries(store)
        guard try Codec.encode(expected.sorted { $0.id.uuidString < $1.id.uuidString }) == Codec.encode(current) else { throw ChainError.conflict }
        try checkOperation()
    }
    /// Bounded owner policy snapshot, also used by restore reconciliation.
    func grantState(adding candidate: Grant? = nil) throws -> [Grant] {
        try checkOperation()
        let grants = try store.grants()
        guard grants.count <= 10_000, Set(grants.map(\.id)).count == grants.count else { throw ChainError.invalidInput }
        if let candidate, grants.contains(where: { $0.id == candidate.id }) { throw ChainError.conflict }
        let checked = candidate.map { grants + [$0] } ?? grants
        guard checked.count <= 10_000 else { throw ChainError.invalidInput }
        var bytes = 2
        for grant in checked {
            try checkOperation()
            bytes += try Codec.encode(grant).count + 1
            guard bytes <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
        }
        try checkOperation()
        return grants.sorted { $0.id.uuidString < $1.id.uuidString }
    }
    private func validateRestoreDestination(_ progress: RecoveryRestoreTracker) throws {
        guard let expected = progress.destination else { throw ChainError.conflict }
        try requireRecoverySnapshot(expected.summaries)
        guard try Codec.encode(expected.grants) == Codec.encode(grantState()) else { throw ChainError.conflict }
        try checkOperation()
    }
    private func recoveryItems(_ source: any SecretStore, caller: Caller, cloudEligibleOnly: Bool = false) throws -> (summaries: [ItemSummary], items: [SecretItem]) {
        let before = try recoverySummaries(source)
        var items: [SecretItem] = [], bytes = 2 // JSON array brackets
        for summary in before where !cloudEligibleOnly || summary.storagePolicy != .localOnly {
            try checkOperation()
            let item = try perform(caller, .read, item: summary.id) { try source.read(summary.id) }
            guard item.summary == summary else { throw ChainError.conflict }
            bytes += try Codec.encode(item).count + (items.isEmpty ? 0 : 1)
            guard bytes <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
            items.append(cloudEligibleOnly ? try item.cloudCopy() : item)
        }
        guard try before == recoverySummaries(source) else { throw ChainError.conflict }
        return (before, items)
    }
    public func backup(to file: URL, password: String, caller: Caller) throws -> BackupReceipt {
        try perform(caller, .backup) {
            try human(caller)
            guard let recovery else { throw ChainError.unsupported }
            let bundle = try recoveryBundle(caller: caller), bytes = try Codec.encode(bundle)
            try recovery.encrypt(bytes, to: file, password: password)
            guard try recovery.decrypt(file, password: password) == bytes else { throw ChainError.storageFailure }
            return BackupReceipt(verified: true, records: bundle.items.count,
                                 scope: "Chain records only; back up external keys and files separately")
        }
    }
    public func restoreArchive(from file: URL, password: String, apply: Bool = false, caller: Caller) throws -> RestorePlan {
        try withRecoveryRestoreProgress { progress in
            try perform(caller, apply ? .restore : .importPreview, validateReturn: { try self.validateRestoreDestination(progress) }) {
                try human(caller)
                guard let recovery else { throw ChainError.unsupported }
                let bundle = try Codec.decode(RecoveryBundle.self, recovery.decrypt(file, password: password))
                return try apply ? restore(bundle, caller: caller, progress: progress) : restorePlan(bundle, caller: caller, progress: progress)
            }
        }
    }
    public func restorePlan(_ bundle: RecoveryBundle, caller: Caller) throws -> RestorePlan {
        try restorePlan(bundle, caller: caller, progress: RecoveryRestoreTracker())
    }
    private func restorePlan(_ bundle: RecoveryBundle, caller: Caller, progress: RecoveryRestoreTracker) throws -> RestorePlan {
        try perform(caller, .importPreview, validateReturn: { try self.validateRestoreDestination(progress) }) {
            try human(caller); try bundle.validate(checkpoint: checkOperation)
            let summaries = try recoverySummaries(store), grants = try grantState()
            progress.destination = RecoveryDestination(summaries: summaries, grants: grants)
            let existing = Dictionary(uniqueKeysWithValues: summaries.map { ($0.id, $0) })
            var insert: [UUID] = [], unchanged: [UUID] = [], conflicts: [UUID] = []
            var comparedBytes = 0
            for item in bundle.items {
                try checkOperation()
                try FolderCatalog.validateRestoredRecord(item)
                let id = item.summary.id
                guard let summary = existing[id] else {
                    guard summaries.count + insert.count < 10_000 else { throw ChainError.invalidInput }
                    insert.append(id); continue
                }
                let stored = try perform(caller, .read, item: id) { try store.read(id) }
                guard try Codec.encode(stored.summary) == Codec.encode(summary) else { throw ChainError.conflict }
                let encoded = try Codec.encode(stored)
                comparedBytes += encoded.count
                guard comparedBytes <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
                if try encoded == Codec.encode(item) { unchanged.append(id) }
                else { conflicts.append(id) }
            }
            return RestorePlan(insert: insert, unchanged: unchanged, conflicts: conflicts, activeOrStoredGrants: grants.count)
        }
    }
    public func restore(_ bundle: RecoveryBundle, caller: Caller, review: (RestorePlan) throws -> Void = { _ in }) throws -> RestorePlan {
        try withRecoveryRestoreProgress { try restore(bundle, caller: caller, progress: $0, review: review) }
    }
    public func restoreCloudCopy(_ bundle: RecoveryBundle, caller: Caller) throws -> RestorePlan {
        try withOperationCheckpoint({ try Task.checkCancellation() }) {
            guard case .human = caller, bundle.items.allSatisfy({ $0.storagePolicy == .iCloud }) else { throw ChainError.denied }
            try bundle.validate(checkpoint: checkOperation)
            let copy = try RecoveryBundle(items: bundle.items.map { try $0.cloudCopy() }, now: bundle.createdAt)
            return try restore(copy, caller: caller)
        }
    }
    private func restore(_ bundle: RecoveryBundle, caller: Caller, progress: RecoveryRestoreTracker, review: (RestorePlan) throws -> Void = { _ in }) throws -> RestorePlan {
        try perform(caller, .restore, validateReturn: { try self.validateRestoreDestination(progress) }) {
            try human(caller)
            let plan = try restorePlan(bundle, caller: caller, progress: progress)
            try review(plan)
            guard plan.canApply else { throw ChainError.conflict }
            let insert = Set(plan.insert)
            progress.plannedCount = insert.count
            for item in bundle.items where insert.contains(item.summary.id) {
                // Capture the identity before any checkpoint, receipt or store call.
                progress.attempts.append(RecoveryRestoreAttempt(id: item.summary.id, completed: false))
                try checkOperation()
                // Recheck grants between writes. There is no cross-process vault transaction.
                guard try store.grants().isEmpty else { throw ChainError.conflict }
                // Recovery preserves historical schemas and valid internal catalogs.
                // It is deliberately separate from new public credential mutations.
                try perform(caller, .create, item: item.summary.id) {
                    // Whole-bundle recovery may restore a login whose OTP was
                    // already inserted by an interrupted restore. No grants survive.
                    guard try store.grants().isEmpty else { throw ChainError.conflict }
                    try store.insert(item)
                    guard try Codec.encode(store.read(item.summary.id)) == Codec.encode(item) else { throw ChainError.storageFailure }
                }
                progress.attempts[progress.attempts.count - 1] = RecoveryRestoreAttempt(id: item.summary.id, completed: true)
                progress.destination?.summaries.append(item.summary)
            }
            return plan
        }
    }
    public func createRecord(_ record: CredentialRecord, id: UUID = UUID(), allowDuplicate: Bool = false, caller: Caller) throws -> RecordReceipt {
        let item = try record.item(id: id)
        return try perform(caller, .create, item: item.summary.id, validateReturn: { try self.requireStoredRecord(item) }) {
            try human(caller)
            try CredentialRecord.validateMutation(item)
            if !allowDuplicate {
                guard try !CredentialImportIndex.hasDuplicate(item.summary, among: store.summaries()) else { throw ChainError.conflict }
            }
            try requireNoOrphanGrants(item.summary.id)
            try store.insert(item)
            guard try Codec.encode(store.read(item.summary.id)) == Codec.encode(item) else { throw ChainError.storageFailure }
            return RecordReceipt(item)
        }
    }
    public func importCredentials(_ input: CredentialImport, apply: Bool = false, caller: Caller, review: ([ImportRow]) throws -> Void = { _ in }) throws -> [ImportRow] {
        var attempts: [CredentialImportAttempt] = [], plannedCount = 0
        var expected: [ItemSummary] = []
        func validateSnapshot() throws {
            try requireRecoverySnapshot(expected)
        }
        do {
            return try perform(caller, apply ? .credentialImport : .importPreview, validateReturn: validateSnapshot) {
                try human(caller)
                guard input.records.count <= 10_000 else { throw ChainError.invalidInput }
                expected = try recoverySummaries(store)
                var index = try CredentialImportIndex(summaries: expected, input: input, checkpoint: checkOperation)
                var pending: [(row: Int, item: SecretItem)] = [], rows = input.invalid
                var cached: [UUID: SecretItem] = [:], inputBytes = 0, existingBytes = 0
                var loginIDs: [Int: UUID] = [:]
                var renamed: [Int: (source: String, label: String)] = [:]
                // Insert, unchanged, or conflict against existing and earlier rows; returns the record it collided with.
                func classify(_ item: SecretItem) throws -> (status: String, id: UUID, title: String?) {
                    let matches = try index.matches(item.summary)
                    // Ambiguity is a conflict regardless of the secret values.
                    guard matches.count <= 1 else { return ("conflict", item.summary.id, nil) }
                    guard let match = matches.first else { return ("insert", item.summary.id, nil) }
                    let previous: SecretItem
                    if let value = cached[match.id] { previous = value }
                    else {
                        previous = try perform(caller, .read, item: match.id) { try store.read(match.id) }
                        guard try Codec.encode(previous.summary) == Codec.encode(match) else { throw ChainError.conflict }
                        existingBytes += try Codec.encode(previous).count
                        guard existingBytes <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
                        cached[match.id] = previous
                    }
                    struct Comparison: Decodable { let identical: Bool; let title: String? }
                    let comparison = try Codec.decode(Comparison.self, RustRecord.request(RustRecord.Operation.compareImport.rawValue, .object([
                        "previous": try .encoded(previous), "candidate": try .encoded(item)
                    ])))
                    return comparison.identical ? ("unchanged", match.id, nil) : ("conflict", item.summary.id, comparison.title)
                }
                for entry in input.records {
                    try checkOperation()
                    var record = entry.record
                    if record.category == .totp {
                        // A renamed login's code follows it; the code's own title was derived from the source title.
                        if let rename = renamed[entry.row], record.label == rename.source + " TOTP" {
                            record = try record.relabeled(rename.label + " TOTP")
                        }
                    }
                    var item = try record.item()
                    if item.summary.category == .totp {
                        guard let loginID = loginIDs[entry.row] else {
                            rows.append(ImportRow(row: entry.row, status: "conflict", category: .totp)); continue
                        }
                        item.summary.linkedLoginID = loginID
                    }
                    inputBytes += try Codec.encode(item).count
                    guard inputBytes <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
                    let classified = try classify(item)
                    var status = classified.status, resolvedID = classified.id
                    var label: String?
                    // A same-site login for another account: browsers title both by site. Import it as
                    // "<title> (<username>)", deterministically, so a rerun recognizes it. Logins without a
                    // username cannot be told apart this way and stay a conflict.
                    if status == "conflict", let title = classified.title {
                        if let candidate = try? record.relabeled(title).item() {
                            let outcome = try classify(candidate)
                            if outcome.status != "conflict" {
                                item = candidate; status = outcome.status; resolvedID = outcome.id; label = title
                                renamed[entry.row] = (record.label, title)
                            }
                        }
                    }
                    if status == "insert" {
                        guard expected.count + pending.count < 10_000 else { throw ChainError.invalidInput }
                        pending.append((entry.row, item)); cached[item.summary.id] = item
                        try index.stage(item.summary)
                    }
                    if item.summary.category == .password && status != "conflict" { loginIDs[entry.row] = resolvedID }
                    rows.append(ImportRow(row: entry.row, status: status, category: item.summary.category, label: label))
                }
                try validateSnapshot()
                if apply {
                    try review(rows.sorted { $0.row < $1.row })
                    // All or nothing: invalid rows are named by number so the source can be fixed first.
                    let invalidRows = rows.filter { $0.status == "invalidInput" }.map(\.row)
                    guard invalidRows.isEmpty else { throw ImportRowsFailure(rows: invalidRows) }
                    guard rows.allSatisfy({ $0.status == "insert" || $0.status == "unchanged" }) else { throw ChainError.conflict }
                    // Record the attempted identity BEFORE any write or audit I/O.
                    // Do not retry, roll back or perform unaudited reconciliation here.
                    plannedCount = pending.count
                    for entry in pending {
                        let item = entry.item
                        attempts.append(CredentialImportAttempt(row: entry.row, category: item.summary.category, id: item.summary.id, completed: false))
                        _ = try create(item, caller: caller)
                        attempts[attempts.count - 1] = CredentialImportAttempt(row: entry.row, category: item.summary.category, id: item.summary.id, completed: true)
                        expected.append(item.summary)
                    }
                }
                return rows.sorted { $0.row < $1.row }
            }
        } catch {
            // Include the outer completion-receipt failure, even when all
            // individual writes completed. Preflight failures keep their code.
            guard !attempts.isEmpty else { throw error }
            throw CredentialImportFailure(code: error is CancellationError ? .cancelled : (error as? ChainError) ?? .storageFailure,
                progress: CredentialImportProgress(attempts: attempts, unattemptedCount: plannedCount - attempts.count))
        }
    }
    public func replaceRecord(_ id: UUID, record: CredentialRecord, expected: SecretItem? = nil, expectedRevision: String? = nil, allowCategoryChange: Bool = false, allowStoragePolicyChange: Bool = false, caller: Caller) throws -> RecordReceipt {
        try editRecord(id, mutation: ["record": try .encoded(record)], expected: expected, expectedRevision: expectedRevision, allowCategoryChange: allowCategoryChange, allowStoragePolicyChange: allowStoragePolicyChange, caller: caller)
    }

    public func editPassword(_ id: UUID, password: String, expectedRevision: String, caller: Caller) throws -> ItemSummary {
        try passwordEdit(id, password: password, expectedRevision: expectedRevision, caller: caller, didPersist: {})
    }

    func passwordEdit(_ id: UUID, password: String, expectedRevision: String, caller: Caller, didPersist: () -> Void) throws -> ItemSummary {
        try editRecord(id, mutation: ["password": .string(password)], expectedRevision: expectedRevision, caller: caller, didPersist: didPersist).item
    }

    private func editRecord(_ id: UUID, mutation: [String: JSONValue], expected: SecretItem? = nil, expectedRevision: String? = nil, allowCategoryChange: Bool = false, allowStoragePolicyChange: Bool = false, caller: Caller, didPersist: () -> Void = {}) throws -> RecordReceipt {
        var saved: SecretItem?
        return try perform(caller, .update, item: id, validateReturn: { try self.requireStoredRecord(saved) }) {
            try human(caller)
            try FolderCatalog.requireUserID(id)
            let previous = try activeRecord(id)
            if let expected {
                guard try Codec.encode(previous) == Codec.encode(expected) else { throw ChainError.conflict }
            }
            var request = mutation
            request["previous"] = try .encoded(previous)
            request["expected"] = expectedRevision.map(JSONValue.string)
            request["revision"] = .string(UUID().uuidString)
            request["now"] = .number(now().timeIntervalSince1970)
            let item = try Codec.decode(SecretItem.self, RustRecord.request(RustRecord.Operation.ownerEdit.rawValue, .object(request)))
            if item.storagePolicy != previous.storagePolicy {
                guard allowStoragePolicyChange, expectedRevision != nil else { throw ChainError.conflict }
            }
            // Category changes are a single conditional write, with no inherited grants or OTP links.
            if item.summary.category != previous.summary.category {
                guard allowCategoryChange, expectedRevision != nil,
                      try !store.grants().contains(where: { $0.itemIDs.contains(id) }),
                      try !store.summaries().contains(where: { $0.linkedLoginID == id }) else { throw ChainError.conflict }
            }
            let changedTypes = Set(previous.fields.keys).union(item.fields.keys).filter { previous.fieldType($0) != item.fieldType($0) }
            if !changedTypes.isEmpty, try store.grants().contains(where: { $0.itemIDs.contains(id) && !$0.fields.isDisjoint(with: changedTypes) }) { throw ChainError.conflict }
            try checkOperation()
            if let conditional = store as? any ConditionalSecretStore, conditional.supportsConditionalWrites {
                try conditional.replace(item, matching: previous)
            } else {
                guard expectedRevision == nil else { throw ChainError.unsupported }
                try store.update(item)
            }
            didPersist()
            guard try Codec.encode(store.read(item.summary.id)) == Codec.encode(item) else { throw ChainError.storageFailure }
            saved = item
            return RecordReceipt(item)
        }
    }
    public func linkOTP(_ otpID: UUID, loginID: UUID?, expectedRevision: String? = nil, caller: Caller) throws -> ItemSummary {
        var saved: SecretItem?
        return try perform(caller, .update, item: otpID, validateReturn: { try self.requireStoredRecord(saved) }) {
            try human(caller)
            try FolderCatalog.requireUserID(otpID)
            if let loginID { try FolderCatalog.requireUserID(loginID) }
            let previous = try store.read(otpID)
            let otp = try RustRecord.transition("linkOtp", previous, expected: expectedRevision ?? RecordRevision.token(previous.summary),
                                                now: now(), arguments: ["login": loginID.map { .string($0.uuidString) } ?? .null])
            if let loginID {
                guard try store.read(loginID).summary.category == .password else { throw ChainError.invalidInput }
            }
            if let conditional = store as? any ConditionalSecretStore, conditional.supportsConditionalWrites {
                try conditional.replace(otp, matching: previous)
            } else {
                guard expectedRevision == nil else { throw ChainError.unsupported }
                try store.update(otp)
            }
            saved = otp
            return otp.summary
        }
    }
    /// Human-only in-memory editor input. Never exposed as an MCP tool.
    public func editableRecord(_ id: UUID, caller: Caller) throws -> SecretItem {
        try withHumanRecord(id, expectedRevision: nil, caller: caller) { $0 }
    }
    /// Recheck a completed write without scanning the whole vault for every
    /// record in a bounded import. Compare the full canonical stored payload.
    func requireStoredRecord(_ expected: SecretItem?) throws {
        try checkOperation()
        guard let expected else { throw ChainError.conflict }
        let current: SecretItem
        do { current = try store.read(expected.summary.id) }
        catch ChainError.notFound { throw ChainError.conflict }
        guard try Codec.encode(current) == Codec.encode(expected) else { throw ChainError.conflict }
        try checkOperation()
    }
    func requireRecordAbsent(_ id: UUID) throws {
        try checkOperation()
        guard try !store.summaries().contains(where: { $0.id == id }) else { throw ChainError.conflict }
        try checkOperation()
    }
    func requireCurrentRecord(_ observed: ItemSummary) throws {
        try requireCurrentRecords([observed])
    }
    func requireCurrentRecords(_ observed: [ItemSummary]) throws {
        try checkOperation()
        let ids = Set(observed.map(\.id))
        guard ids.count == observed.count else { throw ChainError.conflict }
        let matches = try store.summaries().filter { ids.contains($0.id) }
        guard matches.count == observed.count,
              try Codec.encode(matches.sorted { $0.id.uuidString < $1.id.uuidString }) ==
                  Codec.encode(observed.sorted { $0.id.uuidString < $1.id.uuidString }) else { throw ChainError.conflict }
        try checkOperation()
    }
    /// Bind human disclosure to the selected revision and recheck after audit I/O.
    /// The final metadata check detects observed replacement/deletion; it is not
    /// a distributed lock against changes after the value has been returned.
    func withHumanRecord<T>(_ id: UUID, expectedRevision: String?, caller: Caller,
                            body: (SecretItem) throws -> T) throws -> T {
        var observed: ItemSummary?
        return try perform(caller, .read, item: id, validateReturn: {
            guard let observed else { throw ChainError.conflict }
            try self.requireCurrentRecord(observed)
        }) {
            try human(caller)
            let item = try activeRecord(id)
            if let expectedRevision {
                guard try RecordRevision.matches(item.summary, expected: expectedRevision) else { throw ChainError.conflict }
            }
            observed = item.summary
            return try body(item)
        }
    }
    func activeRecord(_ id: UUID) throws -> SecretItem {
        let item = try store.read(id)
        guard item.summary.category != .deleted else { throw ChainError.notFound }
        return item
    }
    /// Copy the explicitly selected legacy Chain store; leave originals and grants untouched.
    public func migrateLegacy(_ source: any SecretStore, apply: Bool, caller: Caller) throws -> RestorePlan {
        try withRecoveryRestoreProgress { progress in
            var before: [ItemSummary] = []
            return try perform(caller, .vaultMigration, validateReturn: {
                guard try before == self.recoverySummaries(source) else { throw ChainError.conflict }
                try self.validateRestoreDestination(progress)
            }) {
                try human(caller)
                let collected = try recoveryItems(source, caller: caller)
                before = collected.summaries
                let bundle = try RecoveryBundle(items: collected.items)
                let plan = try apply ? restore(bundle, caller: caller, progress: progress) : restorePlan(bundle, caller: caller, progress: progress)
                if apply {
                    for item in bundle.items {
                        try checkOperation()
                        guard try Codec.encode(store.read(item.summary.id)) == Codec.encode(item) else { throw ChainError.storageFailure }
                    }
                }
                return plan
            }
        }
    }
    /// The owner-session dispatcher supplies the cancellation and lifetime checkpoint.
    func disclose(id: UUID, revision: String, field: String, purpose: OwnerDisclosurePurpose,
                  login: (UUID, String)?) throws -> JSONValue {
        guard let encrypted = audit as? RustAuditStore else { throw ChainError.unsupported }
        return try encrypted.disclose(id: id, revision: revision, field: field, purpose: purpose, check: {
            try self.checkOperation()
            let summaries = try self.store.summaries()
            guard let target = summaries.first(where: { $0.id == id }), target.category != .deleted,
                  try RecordRevision.matches(target, expected: revision) else { throw ChainError.conflict }
            if let (loginID, expected) = login {
                let linked = summaries.filter { $0.category == .totp && $0.linkedLoginID == loginID }
                guard linked.count == 1, linked[0].id == id,
                      let parent = summaries.first(where: { $0.id == loginID }), parent.category == .password,
                      try RecordRevision.matches(parent, expected: expected) else { throw ChainError.conflict }
            }
            try self.checkOperation()
        }, read: { try self.activeRecord(id) })
    }
    public func totp(_ id: UUID, expectedRevision: String? = nil, caller: Caller) throws -> TOTPReceipt {
        try withHumanRecord(id, expectedRevision: expectedRevision, caller: caller) { item in
            let credential: TOTPCredential
            if item.hasInlineCode, let value = item.fields["otp"] {
                credential = try value.hasPrefix("otpauth://") ? TOTPCredential(uri: value) : TOTPCredential(secret: value)
            } else {
                credential = try TOTPCredential(item: item)
            }
            let time = now()
            return TOTPReceipt(code: try credential.code(time: time), algorithm: credential.algorithm,
                               period: credential.period, digits: credential.digits,
                               expiresAt: Date(timeIntervalSince1970: (floor(time.timeIntervalSince1970 / Double(credential.period)) + 1) * Double(credential.period)))
        }
    }
    @discardableResult public func create(_ item: SecretItem, caller: Caller) throws -> ItemSummary {
        try perform(caller, .create, item: item.summary.id, validateReturn: { try self.requireStoredRecord(item) }) {
            try human(caller)
            try CredentialRecord.validateMutation(item)
            if let loginID = item.summary.linkedLoginID {
                try FolderCatalog.requireUserID(loginID)
                guard try store.read(loginID).summary.category == .password else { throw ChainError.invalidInput }
            }
            try requireNoOrphanGrants(item.summary.id)
            try store.insert(item)
            guard try Codec.encode(store.read(item.summary.id)) == Codec.encode(item) else { throw ChainError.storageFailure }
            return item.summary
        }
    }
    public func delete(_ id: UUID, caller: Caller) throws {
        try perform(caller, .delete, item: id, validateReturn: { try self.requireRecordAbsent(id) }) {
            try human(caller); try FolderCatalog.requireUserID(id); let previous = try store.read(id)
            try revokeGrantsReferencing(id, caller: caller)
            try unlinkOTPsReferencing(id, caller: caller)
            if let conditional = store as? any ConditionalSecretStore, conditional.supportsConditionalWrites {
                try conditional.delete(id, matching: previous)
            } else { try store.delete(id) }
        }
    }
    public func update(_ id: UUID, fields: [String: String], label: String? = nil, expectedRevision: String? = nil, caller: Caller) throws -> ItemSummary {
        let patch: JSONValue = .object(["fields": .object(fields.mapValues(JSONValue.string)), "label": label.map(JSONValue.string) ?? .null])
        return try editRecord(id, mutation: ["patch": patch], expectedRevision: expectedRevision, caller: caller).item
    }
    public func grant(_ grant: Grant, caller: Caller) throws {
        var observed: [ItemSummary] = []
        try perform(caller, .grant, item: grant.id, validateReturn: {
            try self.requireCurrentRecords(observed)
            let matches = try self.grantState().filter { $0.id == grant.id }
            guard matches.count == 1, try Codec.encode(matches[0]) == Codec.encode(grant) else { throw ChainError.conflict }
            guard grant.valid(at: try self.authorizationTime()) else { throw ChainError.expired }
            try self.checkOperation()
        }) {
            observed = try grantPreview(grant, caller: caller).items
            _ = try grantState(adding: grant)
            try store.insertGrant(grant)
        }
    }
    public func grantPreview(_ grant: Grant, caller: Caller) throws -> GrantPreview {
        var observed: [ItemSummary] = []
        return try perform(caller, .grants, validateReturn: {
            try self.requireCurrentRecords(observed)
            guard grant.valid(at: try self.authorizationTime()) else { throw ChainError.expired }
            try self.checkOperation()
        }) {
            try human(caller)
            guard grant.valid(at: try authorizationTime()) else { throw ChainError.expired }
            var items: [ItemSummary] = []
            for id in grant.itemIDs.sorted(by: { $0.uuidString < $1.uuidString }) {
                try FolderCatalog.requireUserID(id)
                let item = try perform(caller, .read, item: id) { try store.read(id) }
                guard try AuthorizationPolicy.previewAllows(grant, item: item) else { throw ChainError.denied }
                items.append(item.summary)
            }
            observed = items
            return GrantPreview(agent: grant.agent, items: items, fields: grant.fields.sorted(), expiresAt: grant.expiresAt,
                                audience: grant.audience, lifetime: grant.lifetime, approval: grant.approval,
                                disclosure: "Granted values are returned to the MCP host and may enter logs or model context. Revocation cannot recall values already disclosed.")
        }
    }
    public func grants(caller: Caller) throws -> [Grant] {
        var observed: [Grant] = []
        return try perform(caller, .grants, validateReturn: {
            guard try Codec.encode(observed) == Codec.encode(self.grantState()) else { throw ChainError.conflict }
            try self.checkOperation()
        }) {
            try human(caller)
            observed = try grantState()
            return observed
        }
    }
    public func revoke(_ id: UUID, caller: Caller) throws {
        try perform(caller, .revoke, item: id, validateReturn: {
            try self.requireGrantAbsent(id)
        }) { try human(caller); try store.revokeGrant(id) }
    }
    func requireGrantAbsent(_ id: UUID) throws {
        guard try !grantState().contains(where: { $0.id == id }) else { throw ChainError.conflict }
        try checkOperation()
    }
    public func events(caller: Caller) throws -> [AuditEvent] {
        try events(caller: caller, query: AuditQuery())
    }
    /// Preserve all receipts while starting a new segment. Never available through MCP.
    public func rotateAudit(caller: Caller) throws -> AuditRotation {
        try human(caller)
        guard let file = audit as? any RotatingAuditSink else { throw ChainError.invalidInput }
        return try perform(caller, .auditRotate) { try file.rotate() }
    }
    public func auditReport(caller: Caller) throws -> AuditReport {
        try human(caller)
        let request = UUID()
        try record(caller, .audit, .started, request: request)
        var count = 0, first: Date?, last: Date?
        var pending: [UUID: AuditEvent] = [:]
        do {
            try audit.forEachEvent { row in
                guard row.requestID != request else { return }
                count += 1; first = first ?? row.time; last = row.time
                if row.outcome == .started { pending[row.requestID] = row }
                else { pending.removeValue(forKey: row.requestID) }
            }
        } catch { try record(caller, .audit, .failed, request: request); throw error }
        let report = AuditReport(eventCount: count, firstEventAt: first, lastEventAt: last,
                                 incomplete: pending.values.sorted { $0.time < $1.time })
        try record(caller, .audit, .succeeded, request: request)
        return report
    }
    func ownerActivityPage(before cursor: RustAuditStore.Cursor?) throws -> RustAuditStore.Page {
        guard let encrypted = audit as? RustAuditStore else { throw ChainError.unsupported }
        return try perform(.human, .audit) { try encrypted.ownerPage(before: cursor) }
    }
    public func events(caller: Caller, query: AuditQuery) throws -> [AuditEvent] {
        try events(caller: caller, query: query, checkpoint: {})
    }
    /// Checkpoints run while the sink visits history and must not reenter it.
    /// Native reads and receipt appends retain the sink's own I/O bounds.
    public func events(caller: Caller, query: AuditQuery, checkpoint: () throws -> Void) throws -> [AuditEvent] {
        try checkpoint()
        return try perform(caller, .audit, validateReturn: checkpoint) {
            try checkpoint()
            if let encrypted = audit as? RustAuditStore {
                let actor: String?
                if case .agent = caller {
                    guard query.actor == nil || query.actor == caller.auditName else { return [] }
                    actor = caller.auditName
                } else { actor = nil }
                return try encrypted.latest(query, actor: actor) { try self.checkOperation(); try checkpoint() }
            }
            // A bounded ring keeps queries independent of the total log size.
            var rows: [AuditEvent] = [], next = 0
            try audit.forEachEvent { row in
                // Check before filtering: another actor's history can dominate
                // a scan even when this caller has no matching receipts.
                try checkOperation()
                try checkpoint()
                if case .agent = caller, row.actor != caller.auditName { return }
                guard query.matches(row) else { return }
                if rows.count < query.limit { rows.append(row) }
                else { rows[next] = row; next = (next + 1) % query.limit }
            }
            try checkOperation()
            try checkpoint()
            return Array(rows[next...]) + Array(rows[..<next])
        }
    }
}

public struct AuditReport: Codable, Sendable {
    public let eventCount: Int
    public let firstEventAt: Date?
    public let lastEventAt: Date?
    public let incomplete: [AuditEvent]
}

public struct AuditQuery: Sendable {
    public let actor: String?
    public let itemID: UUID?
    public let outcome: AuditOutcome?
    public let since: Date?
    public let until: Date?
    public let limit: Int
    public init() { actor = nil; itemID = nil; outcome = nil; since = nil; until = nil; limit = 100 }
    public init(actor: String? = nil, itemID: UUID? = nil, outcome: AuditOutcome? = nil,
                since: Date? = nil, until: Date? = nil, limit: Int = 100) throws {
        self.actor = actor; self.itemID = itemID; self.outcome = outcome
        self.since = since; self.until = until; self.limit = limit
        guard actor.map({ $0.utf8.count <= 70 }) ?? true else { throw ChainError.invalidInput }
        _ = try RustRecord.request(RustAuthz.auditQuery, .object(["query": queryValue, "events": .array([])]))
    }
    func matches(_ row: AuditEvent) -> Bool {
        // Fail closed: an engine failure matches nothing.
        guard let event = try? JSONValue.encoded(row),
              let data = try? RustRecord.request(RustAuthz.auditQuery, .object(["query": queryValue,
                  "events": .array([.object(["event": event, "time": .number(row.time.timeIntervalSince1970)])])])) else { return false }
        return data == Data("[true]".utf8)
    }
    private var queryValue: JSONValue {
        .object(["actor": actor.map(JSONValue.string) ?? .null, "itemID": itemID.map { .string($0.uuidString) } ?? .null,
                 "outcome": outcome.map { .string($0.rawValue) } ?? .null,
                 "since": since.map { .number($0.timeIntervalSince1970) } ?? .null,
                 "until": until.map { .number($0.timeIntervalSince1970) } ?? .null, "limit": .integer(Int64(limit))])
    }
}
