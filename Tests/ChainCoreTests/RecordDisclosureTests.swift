import XCTest
@testable import ChainCore

final class RecordDisclosureTests: XCTestCase {
    private final class Store: ConditionalSecretStore, @unchecked Sendable {
        let base = MemoryStore()
        var summaryReads = 0, dropReplace = false
        var reported: [ItemSummary]?
        var afterRead: (() throws -> Void)?
        var afterSummaries: (() throws -> Void)?
        func summaries() throws -> [ItemSummary] {
            summaryReads += 1
            let rows = try reported ?? base.summaries(), action = afterSummaries
            afterSummaries = nil; try action?(); return rows
        }
        func read(_ id: UUID) throws -> SecretItem {
            let item = try base.read(id), action = afterRead
            afterRead = nil; try action?(); return item
        }
        func insert(_ item: SecretItem) throws { try base.insert(item) }
        func update(_ item: SecretItem) throws { try base.update(item) }
        func delete(_ id: UUID) throws { try base.delete(id) }
        func replace(_ item: SecretItem, matching previous: SecretItem) throws {
            if !dropReplace { try base.replace(item, matching: previous) }
        }
        func delete(_ id: UUID, matching previous: SecretItem) throws { try base.delete(id, matching: previous) }
        func grants() throws -> [Grant] { try base.grants() }
        func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
        func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
    }
    private final class Audit: AuditSink {
        let base = MemoryAudit()
        var onEvent: ((AuditEvent) throws -> Void)?
        func append(_ event: AuditEvent) throws { try base.append(event); try onEvent?(event) }
        func events() throws -> [AuditEvent] { try base.events() }
    }
    private func login(_ number: Int = 0) throws -> SecretItem {
        try SecretItem(label: "Synthetic \(number)", category: .password, fields: ["username": "synthetic-user", "password": "synthetic-secret"])
    }
    private func disclose(_ route: String, id: UUID, access: AccessController, caller: Caller = .human) throws {
        switch route {
        case "record": _ = try access.record(id, caller: caller)
        case "editor": _ = try access.editableRecord(id, caller: caller)
        case "files": _ = try access.cryptomatorVault(id, caller: caller)
        case "autofill": _ = try AutoFillReader(access: access).credential(id)
        default: _ = try access.read(id, field: "password", caller: route == "agent" ? .agent("synthetic") : caller)
        }
    }
    func testWholeRecordEditorFieldAndSelectedAutoFillReadsRejectObservedChanges() throws {
        for route in ["record", "editor", "field", "agent", "files", "autofill"] {
            for phase in ["read", "audit", "delete", "ambiguous"] {
                let store = Store(), audit = Audit()
                let item = try route == "files" ? CryptomatorVault(directory: URL(fileURLWithPath: "/tmp/synthetic-vault"), password: "synthetic-secret").item(label: "Synthetic") : login()
                try store.insert(item)
                if route == "agent" {
                    try store.insertGrant(Grant(agent: "synthetic", itemIDs: [item.summary.id], fields: ["password"], expiresAt: Date().addingTimeInterval(60)))
                }
                var changed = false
                func mutate() throws {
                    guard !changed else { return }; changed = true
                    if phase == "delete" { try store.delete(item.summary.id) }
                    else if phase == "ambiguous" { store.reported = [item.summary, item.summary] }
                    else { var replacement = item; replacement.summary.revision = UUID(); replacement.summary.label = "Changed synthetic"; try store.update(replacement) }
                }
                if phase == "read" { store.afterRead = { try mutate() } }
                else { audit.onEvent = { if $0.operation == .read && $0.outcome == .succeeded { try mutate() } } }
                let access = AccessController(store: store, audit: audit)
                XCTAssertThrowsError(try disclose(route, id: item.summary.id, access: access)) {
                    XCTAssertEqual($0 as? ChainError, .conflict, "\(route) / \(phase)")
                }
                XCTAssertEqual(try audit.events().last?.outcome, .failed)
            }
        }
    }
    func testWholeRecordSurfacesRemainHumanOnlyAndCancellationDropsResults() throws {
        for route in ["record", "editor", "field", "files"] {
            let store = Store(), audit = Audit()
            let item = try route == "files" ? CryptomatorVault(directory: URL(fileURLWithPath: "/tmp/synthetic-vault"), password: "synthetic-secret").item(label: "Synthetic") : login()
            try store.insert(item)
            let access = AccessController(store: store, audit: audit)
            XCTAssertThrowsError(try disclose(route, id: item.summary.id, access: access, caller: .agent("synthetic"))) {
                XCTAssertEqual($0 as? ChainError, .denied)
            }
            let cancellation = OwnerOperationGate(timeout: 60)
            audit.onEvent = { if $0.operation == .read && $0.outcome == .succeeded { cancellation.invalidate() } }
            XCTAssertThrowsError(try access.withOperationCheckpoint({ try cancellation.check() }) {
                try disclose(route, id: item.summary.id, access: access)
            }) { XCTAssertEqual($0 as? ChainError, .authenticationRequired) }
        }
    }
    func testAgentGrantIsRecheckedAfterFinalMetadataLookup() throws {
        let store = Store(), audit = Audit(), item = try login()
        let grant = try Grant(agent: "synthetic", itemIDs: [item.summary.id], fields: ["password"], expiresAt: Date().addingTimeInterval(60))
        try store.insert(item); try store.insertGrant(grant)
        audit.onEvent = { event in
            if event.operation == .read && event.outcome == .succeeded { store.afterSummaries = { try store.revokeGrant(grant.id) } }
        }
        XCTAssertThrowsError(try AccessController(store: store, audit: audit).read(item.summary.id, field: "password", caller: .agent("synthetic"))) {
            XCTAssertEqual($0 as? ChainError, .denied)
        }
    }
    func testCollectionMetadataScansStayConstantWithRecordCount() throws {
        for count in [1, 100] {
            for autoFill in [false, true] {
                let store = Store()
                for number in 0..<count { try store.insert(login(number)) }
                let access = AccessController(store: store, audit: MemoryAudit())
                let resultCount = try autoFill ? AutoFillReader(access: access).identities().count : access.snapshot(caller: .human).records.count
                XCTAssertEqual(resultCount, count)
                XCTAssertLessThanOrEqual(store.summaryReads, 6)
            }
        }
    }
    func testCollectionChecksIncludeTheirOutermostCompletionReceipt() throws {
        for autoFill in [false, true] {
            let store = Store(), audit = Audit(), item = try login()
            try store.insert(item)
            var listCompletions = 0
            audit.onEvent = { event in
                guard event.outcome == .succeeded else { return }
                if event.operation == .list { listCompletions += 1 }
                if autoFill ? listCompletions == 3 : event.operation == .read && event.itemID == nil {
                    let replacement = try SecretItem(id: item.summary.id, label: item.summary.label, category: .password,
                        fields: item.fields, now: item.summary.createdAt, fieldTypes: ["username": .password])
                    try store.update(replacement)
                }
            }
            let access = AccessController(store: store, audit: audit)
            XCTAssertThrowsError(try {
                if autoFill { _ = try AutoFillReader(access: access).identities() }
                else { _ = try access.snapshot(caller: .human) }
            }()) { XCTAssertEqual($0 as? ChainError, .conflict) }
        }
    }
    func testRecoveryCodeNeedsVerifiedConsumptionAndUnchangedCompletion() throws {
        for phase in ["readback", "audit", "delete"] {
            let store = Store(), audit = Audit()
            let item = try SecretItem(label: "Synthetic code", category: .recoveryCode, fields: ["value": "synthetic-code", "state": "available"])
            try store.insert(item); store.dropReplace = phase == "readback"
            audit.onEvent = { event in
                if event.operation == .update && event.outcome == .succeeded {
                    if phase == "delete" { try store.delete(item.summary.id) }
                    else { var changed = try store.base.read(item.summary.id); changed.summary.revision = UUID(); try store.update(changed) }
                }
            }
            XCTAssertThrowsError(try AccessController(store: store, audit: audit).consumeRecoveryCode(item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human)) {
                XCTAssertEqual($0 as? ChainError, phase == "readback" ? .storageFailure : .conflict)
            }
            if phase != "delete" { XCTAssertEqual(try store.base.read(item.summary.id).fields["state"], phase == "readback" ? "available" : "used") }
        }
    }
}
