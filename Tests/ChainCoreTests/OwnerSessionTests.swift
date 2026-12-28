import XCTest
@testable import ChainCore

@MainActor final class OwnerSessionTests: XCTestCase {
    func testTypedOwnerRequestBoundsMethodBeforeSessionPrefixComparison() async throws {
        let session = try make(); defer { session.close() }
        let long = "session.status" + String(repeating: "\u{0315}", count: 100_000) + String(repeating: "\u{0300}", count: 100_000)
        do { _ = try await session.request(long); XCTFail("Oversized method accepted") }
        catch { XCTAssertEqual(error as? ChainError, .invalidInput) }
        XCTAssertTrue(session.isLocked)
    }

    func testTypedOTPDisclosureCanBindToSelectedRevision() async throws {
        let session = try make(); defer { session.close() }
        let connection: any OwnerConnection = session
        try await session.unlock()
        let otp = try await connection.importOTP(uri: "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP", label: "Synthetic", id: UUID())
        let record = try await connection.record(otp.item.summary.id)
        let code = try await connection.totp(record.item.summary.id, expectedRevision: record.revision)
        XCTAssertEqual(code.code.count, 6)
        do {
            _ = try await connection.totp(record.item.summary.id, expectedRevision: "stale-selection")
            XCTFail("Stale OTP selection was disclosed")
        } catch let failure as OwnerOperationFailure { XCTAssertEqual(failure.problem.code, "conflict") }
        let compatible = try await connection.totp(record.item.summary.id)
        XCTAssertEqual(compatible.code.count, 6)
    }
    func testTypedEverydayWorkflowsShareTheOwnerSessionAndLockBoundary() async throws {
        let session = try make(); defer { session.close() }
        let connection: any OwnerConnection = session
        do { _ = try await connection.recentlyDeleted(); XCTFail("Locked trash was readable") } catch { }
        try await session.unlock()
        let wifi = try await connection.create(CredentialRecord(label: "Synthetic network", category: .wifi,
            fields: ["ssid": "Example", "authentication": "WPA", "password": "synthetic-password"]), id: UUID())
        let deleted = try await connection.moveToTrash(wifi.item.summary.id, expectedRevision: wifi.revision)
        let listed = try await connection.records(); XCTAssertTrue(listed.isEmpty)
        let trash = try await connection.recentlyDeleted(); XCTAssertEqual(trash.map(\.item.id), [wifi.item.summary.id])
        let summaries = try await connection.recentlyDeletedSummaries(); XCTAssertEqual(summaries.map(\.id), [wifi.item.summary.id])
        let inspected = try await connection.inspectDeleted(wifi.item.summary.id, expectedRevision: deleted.revision)
        XCTAssertEqual(inspected.revision, deleted.revision)
        _ = try await connection.restoreDeleted(wifi.item.summary.id, expectedRevision: deleted.revision)
        let restored = try await connection.record(wifi.item.summary.id)
        XCTAssertEqual(restored.item.fields, wifi.item.fields)
        let again = try await connection.moveToTrash(wifi.item.summary.id, expectedRevision: restored.revision)
        try await connection.purgeDeleted(wifi.item.summary.id, expectedRevision: again.revision)
        let empty = try await connection.recentlyDeleted(); XCTAssertTrue(empty.isEmpty)
        let code = try await connection.create(CredentialRecord(label: "Synthetic code", category: .recoveryCode,
            fields: ["value": "synthetic-one-use"]), id: UUID())
        let value = try await connection.consumeRecoveryCode(code.item.summary.id, expectedRevision: code.revision)
        XCTAssertEqual(value, "synthetic-one-use")
        do { _ = try await connection.consumeRecoveryCode(code.item.summary.id, expectedRevision: code.revision); XCTFail("Reused code") } catch { }
    }
    func testTypedImportFailurePreservesProgressInProcess() async throws {
        final class FailImportCompletion: AuditSink {
            let base = MemoryAudit()
            func append(_ event: AuditEvent) throws {
                if event.operation == .credentialImport && event.outcome == .succeeded { throw ChainError.auditFailure }
                try base.append(event)
            }
            func events() throws -> [AuditEvent] { try base.events() }
        }
        let session = try make(audit: FailImportCompletion()); defer { session.close() }
        try await session.unlock()
        let connection: any OwnerConnection = session
        let csv = "title,password\nSynthetic first,synthetic-one\n"
        do { _ = try await connection.importCredentials(csv: csv, format: .genericCSV, apply: true); XCTFail("Failed completion reported success") }
        catch let error as OwnerOperationFailure {
            XCTAssertEqual(error.problem.code, "auditFailure")
            let progress = try XCTUnwrap(error.problem.importProgress)
            XCTAssertEqual(progress.attempts.map(\.completed), [true])
            XCTAssertEqual(progress.unattemptedCount, 0)
            let record = try await connection.record(XCTUnwrap(progress.attempts.first?.id))
            XCTAssertEqual(record.item.fields["password"], "synthetic-one")
        }
        let preview = try await connection.importCredentials(csv: csv, format: .genericCSV)
        XCTAssertEqual(preview.map(\.status), ["unchanged"])
    }
    @MainActor final class Clock { var value: TimeInterval = 0 }
    @MainActor final class Authentication {
        var count = 0
        var denied = false
        var continuation: CheckedContinuation<Void, any Error>?
        var suspend = false
        func evaluate() async throws {
            count += 1
            if denied { throw ChainError.authenticationRequired }
            if suspend { try await withCheckedThrowingContinuation { continuation = $0 } }
        }
    }
    private func make(clock: Clock = Clock(), auth: Authentication = Authentication(), lifetime: TimeInterval = 3600,
                      audit: sending any AuditSink = MemoryAudit()) throws -> OwnerSession {
        let vault = OwnedVault(store: MemoryStore(), audit: audit)
        try vault.initialize(caller: .human)
        return try OwnerSession(vault: vault, maximumLifetime: lifetime, clock: { clock.value }, authenticate: { try await auth.evaluate() })
    }
    private func rpc(_ session: OwnerSession, _ method: String, _ params: [String: JSONValue] = [:]) async throws -> [String: JSONValue] {
        let input = try Codec.encode(JSONValue.object(["jsonrpc": .string("2.0"), "id": .integer(1), "method": .string(method), "params": .object(params)]))
        let response = await session.handle(input)
        return try XCTUnwrap(try Codec.decode(JSONValue.self, response).object)
    }
    private func code(_ response: [String: JSONValue]) -> String? { response["error"]?.object?["data"]?.object?["code"]?.string }
    func testManualBackupStaysInsideTheUnlockedOwner() async throws {
        let store = MemoryStore(), vault = OwnedVault(store: store, audit: MemoryAudit())
        try vault.initialize(caller: .human)
        let record = try SecretItem(label: "Synthetic", category: .password,
                                    fields: ["password": "synthetic-value"], storagePolicy: .localOnly)
        try store.insert(record)
        let session = try OwnerSession(vault: vault, authenticate: {})
        defer { session.close() }
        try await session.unlock()
        let backup = try await session.manualBackup()
        XCTAssertTrue(backup.items.contains { $0.summary.id == record.summary.id })
        let wire = try await rpc(session, "vault.manualBackup")
        XCTAssertNil(wire["result"])
        session.lock()
        do {
            _ = try await session.manualBackup()
            XCTFail("Locked owner exported records")
        } catch ChainError.authenticationRequired {}
    }

    func testCatalogRepairRequiresUnlockAndPreservesCollisionThroughOwnerProtocol() async throws {
        let store = MemoryStore(), vault = OwnedVault(store: store, audit: MemoryAudit())
        try vault.initialize(caller: .human)
        let collision = try SecretItem(id: FolderCatalog.recordID, label: "Synthetic collision", category: .secureNote, fields: ["value": "synthetic-preserved"])
        try store.insert(collision)
        let session = try OwnerSession(vault: vault, authenticate: {})
        let preservedID = UUID()
        let params: [String: JSONValue] = ["expectedRevision": .string(try RecordRevision.token(collision.summary)), "preserveAs": .string(preservedID.uuidString)]
        let locked = try await rpc(session, "folder.repair", params)
        XCTAssertEqual(code(locked), "authenticationRequired")
        _ = try await rpc(session, "session.unlock")
        let repaired = try await rpc(session, "folder.repair", params)
        XCTAssertNotNil(repaired["result"])
        let snapshot = try await rpc(session, "vault.snapshot")
        let item = snapshot["result"]?.object?["records"]?.array?.first?.object?["item"]?.object
        XCTAssertEqual(item?["summary"]?.object?["id"]?.string?.lowercased(), preservedID.uuidString.lowercased())
        XCTAssertEqual(item?["fields"]?.object?["value"]?.string, "synthetic-preserved")
        session.close()
    }
    func testOneAuthenticationSupportsSnapshotCreateEditAndStaleWriteConflict() async throws {
        let auth = Authentication(), session = try make(auth: auth)
        for method in ["vault.snapshot", "library.list"] {
            let locked = try await rpc(session, method)
            XCTAssertEqual(code(locked), "authenticationRequired")
        }
        _ = try await rpc(session, "session.unlock")
        _ = try await rpc(session, "session.unlock")
        let id = UUID().uuidString
        let record = try JSONValue.encoded(CredentialRecord(label: "PIN", category: .password, fields: ["password": "synthetic-secret"], metadata: ["favorite": .bool(true)]))
        let created = try await rpc(session, "record.create", ["id": .string(id), "record": record])
        let revision = try XCTUnwrap(created["result"]?.object?["revision"]?.string)
        let snapshot = try await rpc(session, "vault.snapshot")
        XCTAssertEqual(snapshot["result"]?.object?["records"]?.array?.count, 1)
        XCTAssertEqual(snapshot["result"]?.object?["records"]?.array?.first?.object?["item"]?.object?["fields"]?.object?["password"]?.string, "synthetic-secret")
        let edited = try await rpc(session, "record.replace", ["id": .string(id), "record": record, "expectedRevision": .string(revision)])
        XCTAssertNotNil(edited["result"])
        let stale = try await rpc(session, "record.replace", ["id": .string(id), "record": record, "expectedRevision": .string(revision)])
        XCTAssertEqual(code(stale), "conflict"); XCTAssertEqual(auth.count, 1)
        let errorText = String(decoding: try Codec.encode(stale), as: UTF8.self)
        XCTAssertFalse(errorText.contains("synthetic-secret"))
    }
    func testPollingDoesNotResetIdleButRealActivityDoesAndHardLimitAlwaysWins() async throws {
        let clock = Clock(), session = try make(clock: clock, lifetime: 600)
        _ = try await rpc(session, "session.unlock")
        clock.value = 299; _ = try await rpc(session, "vault.changeToken")
        clock.value = 300; XCTAssertTrue(session.isLocked)
        _ = try await rpc(session, "session.unlock")
        clock.value = 599; _ = try await rpc(session, "session.activity")
        clock.value = 601; XCTAssertFalse(session.isLocked)
        clock.value = 898; _ = try await rpc(session, "session.activity")
        clock.value = 900; XCTAssertTrue(session.isLocked); XCTAssertEqual(session.lockReason, "lifetime")
        let result = try await rpc(session, "session.activity")
        XCTAssertEqual(code(result), "authenticationRequired")
    }
    func testOwnerIdleChoiceRespectsActivityExpiryAndTheOriginalHardDeadline() async throws {
        let clock = Clock(), session = try make(clock: clock)
        for bad in [0.0, 301, 1801, 3601] {
            XCTAssertThrowsError(try session.setIdleTimeout(bad))
        }
        try await session.unlock()
        clock.value = 300
        try session.setIdleTimeout(1800)
        XCTAssertTrue(session.isLocked)
        XCTAssertThrowsError(try session.activity())

        try await session.unlock()
        clock.value = 2099
        try session.activity()
        clock.value = 2100
        XCTAssertFalse(session.isLocked)
        clock.value = 2699
        try session.setIdleTimeout(600)
        XCTAssertTrue(session.isLocked)
        XCTAssertEqual(session.lockReason, "idle")

        try session.setIdleTimeout(900)
        try await session.unlock()
        clock.value = 3500
        try session.setIdleTimeout(3600)
        let status = try await session.request("session.status")
        XCTAssertEqual(status.object?["idleTimeoutSeconds"]?.integer, 3600)
        clock.value = 6298
        try session.activity()
        clock.value = 6299
        XCTAssertTrue(session.isLocked)
        XCTAssertEqual(session.lockReason, "lifetime")
    }
    func testLockWhileAuthenticatingCannotReopenAndDisconnectCancels() async throws {
        let auth = Authentication(); auth.suspend = true
        let session = try make(auth: auth)
        let pending = Task { try await rpc(session, "session.unlock") }
        while auth.continuation == nil { await Task.yield() }
        session.lock(reason: "sleep")
        XCTAssertFalse(session.authenticationAllowed)
        auth.continuation?.resume(); auth.continuation = nil
        let result = try await pending.value
        XCTAssertEqual(code(result), "cancelled"); XCTAssertTrue(session.isLocked)
        auth.suspend = false
        _ = try await rpc(session, "session.unlock")
        XCTAssertFalse(session.isLocked)
        session.close()
        let closed = try await rpc(session, "session.unlock")
        XCTAssertEqual(code(closed), "cancelled"); XCTAssertTrue(session.isLocked)
    }
    func testLockCanRunWhileBackendBlocksAndSuppressesTheReadResponse() async throws {
        final class BlockingAudit: AuditSink {
            let entered: DispatchSemaphore, release: DispatchSemaphore
            var blocked = false
            init(entered: DispatchSemaphore, release: DispatchSemaphore) { self.entered = entered; self.release = release }
            func append(_ event: AuditEvent) throws {
                if !blocked && event.operation == .read && event.outcome == .started {
                    blocked = true
                    entered.signal()
                    guard release.wait(timeout: .now() + 5) == .success else { throw ChainError.auditFailure }
                }
            }
            func events() throws -> [AuditEvent] { [] }
        }
        let entered = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
        let session = try make(audit: BlockingAudit(entered: entered, release: release))
        _ = try await rpc(session, "session.unlock")
        let pending = Task { try await rpc(session, "vault.snapshot") }
        let started = await withCheckedContinuation { continuation in
            DispatchQueue.global().async { continuation.resume(returning: entered.wait(timeout: .now() + 5) == .success) }
        }
        XCTAssertTrue(started)
        session.lock(reason: "displaySleep")
        XCTAssertTrue(session.isLocked)
        release.signal()
        let response = try await pending.value
        XCTAssertEqual(code(response), "authenticationRequired"); XCTAssertNil(response["result"])
    }
    func testAuthenticationAndAuditFailuresStayLocked() async throws {
        let auth = Authentication(); auth.denied = true
        let session = try make(auth: auth)
        let response = try await rpc(session, "session.unlock")
        XCTAssertEqual(code(response), "authenticationRequired"); XCTAssertTrue(session.isLocked)
        final class FailCompletion: AuditSink {
            func append(_ event: AuditEvent) throws {
                if event.operation == .authentication && event.outcome == .succeeded { throw ChainError.auditFailure }
            }
            func events() throws -> [AuditEvent] { [] }
        }
        let failing = try make(audit: FailCompletion())
        let denied = try await rpc(failing, "session.unlock")
        XCTAssertEqual(code(denied), "auditFailure"); XCTAssertTrue(failing.isLocked)
    }
    func testProtocolIsBoundedAndCannotInjectAgentOrStorageConfiguration() async throws {
        let session = try make()
        let malformed = await session.handle(Data("not-json-synthetic-secret".utf8))
        XCTAssertFalse(String(decoding: malformed, as: UTF8.self).contains("synthetic-secret"))
        let parse = try Codec.decode(JSONValue.self, malformed)
        XCTAssertEqual(parse.object?["error"]?.object?["code"]?.integer, -32700)
        let utf16 = #"{"jsonrpc":"2.0","id":1,"method":"capabilities"}"#.data(using: .utf16LittleEndian)!
        let encodingFailure = try Codec.decode(JSONValue.self, await session.handle(utf16))
        XCTAssertEqual(encodingFailure.object?["error"]?.object?["code"]?.integer, -32700)
        let oversized = await session.handle(Data(repeating: 120, count: OwnerSession.maximumRequestBytes + 1))
        XCTAssertLessThan(oversized.count, 1024)
        _ = try await rpc(session, "session.unlock")
        let config = try await rpc(session, "record.list", ["namespace": .string("other")])
        XCTAssertEqual(code(config), "invalidInput")
        let agent = try await rpc(session, "record.get", ["id": .string(UUID().uuidString), "agent": .string("a")])
        XCTAssertEqual(code(agent), "invalidInput")
        let unknown = try await rpc(session, "tools/call")
        XCTAssertEqual(code(unknown), "unsupported")
    }
    func testBatchValidatesAllRowsBeforeWritesAndReturnsPerIDConflicts() async throws {
        let session = try make(); _ = try await rpc(session, "session.unlock")
        let record = try JSONValue.encoded(CredentialRecord(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"]))
        let id = UUID().uuidString
        let good = JSONValue.object(["id": .string(id), "record": record, "allowDuplicate": .bool(true)])
        let bad = JSONValue.object(["id": .string("bad"), "record": record])
        let invalid = try await rpc(session, "record.batchCreate", ["records": .array([good, bad])])
        XCTAssertEqual(code(invalid), "invalidInput")
        let empty = try await rpc(session, "record.list")
        XCTAssertEqual(empty["result"]?.array?.count, 0)
        let saved = try await rpc(session, "record.batchCreate", ["records": .array([good])])
        XCTAssertNotNil(saved["result"]?.object?["results"]?.array?.first?.object?["result"])
        let duplicate = try await rpc(session, "record.batchCreate", ["records": .array([good])])
        XCTAssertEqual(duplicate["result"]?.object?["results"]?.array?.first?.object?["error"]?.object?["code"]?.string, "conflict")
    }
    func testCancelledInProcessAuthenticationCannotUnlock() async throws {
        let auth = Authentication(); auth.suspend = true
        let session = try make(auth: auth)
        let pending = Task { try await rpc(session, "session.unlock") }
        while auth.continuation == nil { await Task.yield() }
        pending.cancel(); auth.continuation?.resume(); auth.continuation = nil
        let response = try await pending.value
        XCTAssertEqual(code(response), "cancelled"); XCTAssertTrue(session.isLocked)
    }
    func testCancelledInProcessMutationDoesNotStart() async throws {
        let session = try make(); _ = try await rpc(session, "session.unlock")
        let record = try JSONValue.encoded(CredentialRecord(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-only"]))
        let pending = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await rpc(session, "record.create", ["record": record])
        }
        let response = try await pending.value
        XCTAssertEqual(code(response), "cancelled")
        XCTAssertEqual(response["error"]?.object?["data"]?.object?["mayHaveCommitted"]?.bool, false)
        let records = try await rpc(session, "record.list"); XCTAssertEqual(records["result"]?.array?.count, 0)
    }
    func testCancelledInProcessReadSuppressesLateResult() async throws {
        final class BlockingAudit: AuditSink {
            let entered: DispatchSemaphore, release: DispatchSemaphore
            init(_ entered: DispatchSemaphore, _ release: DispatchSemaphore) { self.entered = entered; self.release = release }
            var blocked = false
            func append(_ event: AuditEvent) throws {
                if !blocked && event.operation == .read && event.outcome == .started {
                    blocked = true
                    entered.signal()
                    guard release.wait(timeout: .now() + 5) == .success else { throw ChainError.auditFailure }
                }
            }
            func events() throws -> [AuditEvent] { [] }
        }
        let entered = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
        let session = try make(audit: BlockingAudit(entered, release)); _ = try await rpc(session, "session.unlock")
        let pending = Task { try await rpc(session, "vault.snapshot") }
        let started = await withCheckedContinuation { continuation in
            DispatchQueue.global().async { continuation.resume(returning: entered.wait(timeout: .now() + 5) == .success) }
        }
        XCTAssertTrue(started); pending.cancel(); release.signal()
        let response = try await pending.value
        XCTAssertEqual(code(response), "cancelled"); XCTAssertNil(response["result"])
    }
}
