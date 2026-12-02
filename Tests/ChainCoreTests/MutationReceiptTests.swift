import XCTest
@testable import ChainCore

final class MutationReceiptTests: XCTestCase {
    private final class Audit: AuditSink {
        let base = MemoryAudit()
        var onCompletion: ((AuditEvent) throws -> Void)?
        var onEvent: ((AuditEvent) throws -> Void)?
        func append(_ event: AuditEvent) throws {
            try base.append(event)
            try onEvent?(event)
            if event.outcome == .succeeded { try onCompletion?(event) }
        }
        func events() throws -> [AuditEvent] { try base.events() }
    }
    private func record() throws -> CredentialRecord {
        try CredentialRecord(label: "Synthetic mutation", category: .password, fields: ["password": "synthetic-only"])
    }
    func testCreateRoutesRejectChangedRecordDuringTheirCompletion() throws {
        for route in ["record", "generic", "otp"] {
            let store = MemoryStore(), audit = Audit(), id = UUID()
            let access = AccessController(store: store, audit: audit)
            audit.onCompletion = { event in
                guard event.operation == .create && event.itemID == id else { return }
                var item = try store.read(id); item.summary.revision = UUID(); try store.update(item)
            }
            XCTAssertThrowsError(try {
                switch route {
                case "record": _ = try access.createRecord(record(), id: id, caller: .human)
                case "otp": _ = try access.importOTP(uri: "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP", label: "Synthetic OTP", id: id, caller: .human)
                default: _ = try access.create(record().item(id: id), caller: .human)
                }
            }(), route) { XCTAssertEqual($0 as? ChainError, .conflict) }
            XCTAssertEqual(try audit.events().last?.outcome, .failed)
            XCTAssertEqual(try store.summaries().count, 1, "The uncertain write must remain for reconciliation")
        }
    }
    func testUpdateRoutesRejectChangedRecordDuringTheirCompletion() throws {
        for route in ["replace", "password", "update", "link"] {
            let store = MemoryStore(), audit = Audit()
            let item = try route == "link" ? TOTPCredential(secret: "JBSWY3DPEHPK3PXP").item(label: "Synthetic OTP") : record().item()
            try store.insert(item)
            let access = AccessController(store: store, audit: audit)
            audit.onCompletion = { event in
                guard event.operation == .update && event.itemID == item.summary.id else { return }
                var changed = try store.read(item.summary.id); changed.summary.revision = UUID(); try store.update(changed)
            }
            XCTAssertThrowsError(try {
                switch route {
                case "password": _ = try access.editPassword(item.summary.id, password: "synthetic-edit", expectedRevision: RecordRevision.token(item.summary), caller: .human)
                case "replace": _ = try access.replaceRecord(item.summary.id, record: record(), caller: .human)
                case "link": _ = try access.linkOTP(item.summary.id, loginID: nil, caller: .human)
                default: _ = try access.update(item.summary.id, fields: ["password": "synthetic-new"], caller: .human)
                }
            }(), route) { XCTAssertEqual($0 as? ChainError, .conflict) }
            XCTAssertEqual(try audit.events().last?.outcome, .failed)
        }
    }
    func testTrashAndRestoreRejectChangesDuringTheirCompletion() throws {
        for restore in [false, true] {
            let store = MemoryStore(), audit = Audit(), item = try record().item()
            try store.insert(item)
            let access = AccessController(store: store, audit: audit)
            if restore { _ = try access.moveToTrash(item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human) }
            let revision = try RecordRevision.token(store.read(item.summary.id).summary)
            audit.onCompletion = { event in
                guard event.operation == (restore ? .update : .delete), event.itemID == item.summary.id else { return }
                try store.delete(item.summary.id)
            }
            XCTAssertThrowsError(try {
                if restore { _ = try access.restoreDeleted(item.summary.id, expectedRevision: revision, caller: .human) }
                else { _ = try access.moveToTrash(item.summary.id, expectedRevision: revision, caller: .human) }
            }()) { XCTAssertEqual($0 as? ChainError, .conflict) }
            XCTAssertEqual(try audit.events().last?.outcome, .failed)
        }
    }
    func testDeleteRoutesRejectRecreatedRecordDuringTheirCompletion() throws {
        for route in ["generic", "revision", "purge"] {
            let store = MemoryStore(), audit = Audit(), item = try record().item()
            try store.insert(item)
            let access = AccessController(store: store, audit: audit)
            if route == "purge" { _ = try access.moveToTrash(item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human) }
            let previous = try store.read(item.summary.id), revision = try RecordRevision.token(previous.summary)
            audit.onCompletion = { event in
                guard event.operation == .delete, event.itemID == item.summary.id else { return }
                try store.insert(item)
            }
            XCTAssertThrowsError(try {
                switch route {
                case "revision": try access.delete(item.summary.id, expectedRevision: revision, caller: .human)
                case "purge": try access.purgeDeleted(item.summary.id, expectedRevision: revision, caller: .human)
                default: try access.delete(item.summary.id, caller: .human)
                }
            }(), route) { XCTAssertEqual($0 as? ChainError, .conflict) }
            XCTAssertEqual(try store.read(item.summary.id), item, "Never remove the replacement to hide the conflict")
        }
    }
    @MainActor func testBatchReportsUncertainWriteWhenOnlyItsPayloadChanged() async throws {
        let store = MemoryStore(), audit = Audit(), id = UUID()
        let vault = OwnedVault(store: store, audit: audit)
        try vault.initialize(caller: .human)
        let session = try OwnerSession(vault: vault, authenticate: {})
        defer { session.close() }
        try await session.unlock()
        audit.onCompletion = { event in
            guard event.operation == .create && event.itemID == id else { return }
            var changed = try store.read(id)
            changed.fields["password"] = "synthetic-late-change"
            try store.update(changed)
        }
        let response = try await session.request("record.batchCreate", params: ["records": .array([
            .object(["id": .string(id.uuidString), "record": try .encoded(record())])
        ])])
        let row = response.object?["results"]?.array?.first?.object
        XCTAssertNil(row?["result"])
        XCTAssertEqual(row?["error"]?.object?["code"]?.string, "conflict")
        XCTAssertEqual(row?["error"]?.object?["mayHaveCommitted"]?.bool, true)
        XCTAssertEqual(try store.read(id).fields["password"], "synthetic-late-change")
    }

    @MainActor func testPasswordEditReportsConflictAfterPersistenceAsUncertain() async throws {
        let store = MemoryStore(), audit = Audit(), item = try record().item()
        let vault = OwnedVault(store: store, audit: audit)
        try vault.initialize(caller: .human)
        try store.insert(item)
        let session = try OwnerSession(vault: vault, authenticate: {})
        defer { session.close() }
        try await session.unlock()
        audit.onCompletion = { event in
            guard event.operation == .update else { return }
            var newer = try store.read(item.summary.id)
            newer.summary.revision = UUID()
            try store.update(newer)
        }
        do {
            _ = try await session.editPassword(item.summary.id, password: "synthetic-edited", expectedRevision: RecordRevision.token(item.summary))
            XCTFail("Returned success for a superseded edit")
        } catch let failure as OwnerOperationFailure {
            XCTAssertEqual(failure.problem.code, "conflict")
            XCTAssertTrue(failure.problem.mayHaveCommitted)
        }
        XCTAssertEqual(try store.read(item.summary.id).fields["password"], "synthetic-edited")
    }

    @MainActor func testOwnerMutationReadbackCannotReturnAReplacementRevision() async throws {
        for method in ["record.create", "record.replace", "record.batchCreate"] {
            let store = MemoryStore(), audit = Audit(), item = try record().item()
            let vault = OwnedVault(store: store, audit: audit)
            try vault.initialize(caller: .human)
            if method == "record.replace" { try store.insert(item) }
            let session = try OwnerSession(vault: vault, authenticate: {})
            defer { session.close() }
            try await session.unlock()
            var replaced = false
            audit.onEvent = { event in
                guard !replaced, event.operation == .read, event.outcome == .started, event.itemID == item.summary.id else { return }
                replaced = true
                var changed = try store.read(item.summary.id)
                changed.summary.revision = UUID(); changed.fields["password"] = "synthetic-newer-owner-write"
                try store.update(changed)
            }
            var params: [String: JSONValue] = ["id": .string(item.summary.id.uuidString), "record": try .encoded(record())]
            if method == "record.replace" { params["expectedRevision"] = .string(try RecordRevision.token(item.summary)) }
            if method == "record.batchCreate" { params = ["records": .array([.object(params)])] }
            if method == "record.batchCreate" {
                let response = try await session.request(method, params: params)
                let row = response.object?["results"]?.array?.first?.object
                XCTAssertNil(row?["result"])
                XCTAssertEqual(row?["error"]?.object?["code"]?.string, "conflict")
                XCTAssertEqual(row?["error"]?.object?["mayHaveCommitted"]?.bool, true)
            } else {
                do { _ = try await session.request(method, params: params); XCTFail("Returned a newer unreviewed record") }
                catch let error as OwnerOperationFailure {
                    XCTAssertEqual(error.problem.code, "conflict"); XCTAssertTrue(error.problem.mayHaveCommitted)
                }
            }
            XCTAssertTrue(replaced)
        }
    }

}
