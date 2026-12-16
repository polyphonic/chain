import XCTest
import ChainCore
@testable import ChainClient

@MainActor final class OwnerClientTests: XCTestCase {
    func testOversizedHelperIdentifiersCloseWithoutUnlocking() async throws {
        for mode in ["version", "methods", "error"] {
            let client = try client(["--oversized-wire-" + mode]); defer { client.disconnect() }
            do { try await client.unlock(); XCTFail("Oversized helper identifier accepted") }
            catch let failure as OwnerClientFailure { XCTAssertEqual(failure.problem.code, "invalidInput") }
            catch { XCTAssertEqual(error as? ChainError, .invalidInput) }
            XCTAssertEqual(client.state, .disconnected)
            XCTAssertTrue(client.supportedMethods.isEmpty)
        }
    }
    func testTypedClientBoundsMethodBeforeSessionPrefixComparison() async throws {
        let client = try client(); defer { client.disconnect() }
        let long = "session.status" + String(repeating: "\u{0315}", count: 100_000) + String(repeating: "\u{0300}", count: 100_000)
        do { _ = try await client.request(long); XCTFail("Oversized method accepted") }
        catch { XCTAssertEqual(error as? ChainError, .invalidInput) }
        XCTAssertEqual(client.state, .disconnected)
    }

    func testTypedReviewedGrantRevocationAcrossHelperBoundary() async throws {
        let client = try client(); defer { client.disconnect() }
        try await client.unlock()
        XCTAssertTrue(client.supportedMethods.contains("grant.revokeReviewed"))
        let connection: any OwnerConnection = client, id = UUID()
        _ = try await connection.create(CredentialRecord(label: "Synthetic", category: .password, fields: ["password": "synthetic"]), id: id)
        let grant = try Grant(agent: "synthetic", itemIDs: [id], fields: ["password"], expiresAt: Date().addingTimeInterval(60))
        _ = try await connection.replaceItemGrants(id, expected: [], desired: [grant])
        let policies = try await connection.grants()
        let reviewed = try XCTUnwrap(policies.first)
        try await connection.revokeGrant(reviewed)
        let remaining = try await connection.grants(); XCTAssertTrue(remaining.isEmpty)
        do { try await connection.revokeGrant(reviewed); XCTFail("Stale policy accepted") }
        catch let error as OwnerOperationFailure { XCTAssertEqual(error.problem.code, "conflict") }
    }
    func testRecoveryCopyRequiresConsumedValueAndCurrentRevisionAcrossHelperBoundary() async throws {
        let client = try client(); defer { client.disconnect() }
        try await client.unlock()
        let id = UUID()
        let code = try await client.create(CredentialRecord(label: "Synthetic code", category: .recoveryCode,
            fields: ["value": "synthetic-once"]), id: id)
        func copy(_ revision: String, field: String = "value") async throws -> JSONValue {
            try await client.request("field.copy", params: ["id": .string(id.uuidString),
                "expectedRevision": .string(revision), "field": .string(field)])
        }
        do { _ = try await copy(code.revision); XCTFail("Unused code returned") }
        catch let error as OwnerClientFailure { XCTAssertEqual(error.problem.code, "unsupported") }
        _ = try await client.consumeRecoveryCode(id, expectedRevision: code.revision)
        let used = try await client.request("record.inspect", params: ["id": .string(id.uuidString)])
        let revision = try XCTUnwrap(used.object?["revision"]?.string)
        do { _ = try await copy(code.revision); XCTFail("Stale copy succeeded") }
        catch let error as OwnerClientFailure { XCTAssertEqual(error.problem.code, "conflict") }
        do { _ = try await copy(revision, field: "state"); XCTFail("Wrong field returned") }
        catch let error as OwnerClientFailure { XCTAssertEqual(error.problem.code, "unsupported") }
        let copied = try await copy(revision)
        XCTAssertEqual(copied.object?["value"]?.string, "synthetic-once")
    }

    func testLibraryClassifiesFilesAndSecretsWithoutSendingPrivateFields() async throws {
        let client = try client(); defer { client.disconnect() }
        try await client.unlock()
        XCTAssertTrue(client.supportedMethods.contains("library.list"))
        let data = Data("synthetic-private-file".utf8)
        for (label, name) in [("Environment", ".env.test"), ("Document", "synthetic-private.txt")] {
            let file = try CredentialAttachment(name: name, data: data)
            _ = try await client.create(CredentialRecord(label: label, category: .secureNote,
                fields: ["value": name, "attachment": file.value()], fieldTypes: ["attachment": .attachment],
                metadata: ["chain.app": .object(["kind": .string("file")])]), id: UUID())
        }
        _ = try await client.create(CredentialRecord(label: "Token", category: .apiKey,
            fields: ["value": "synthetic-private-key"],
            metadata: ["chain.app": .object(["kind": .string("secret"), "favorite": .bool(true)])]), id: UUID())
        let response = try await client.request("library.list")
        let rows = try XCTUnwrap(response.array)
        XCTAssertEqual(rows.count, 3)
        var collections: [String: String] = [:]
        for row in rows {
            let label = try XCTUnwrap(row.object?["item"]?.object?["label"]?.string)
            collections[label] = row.object?["collection"]?.string
            XCTAssertEqual(row.object?["favorite"]?.bool, label == "Token")
        }
        XCTAssertEqual(collections, ["Document": "file", "Environment": "environment", "Token": "secret"])
        let wire = String(decoding: try JSONEncoder().encode(response), as: UTF8.self)
        for marker in [data.base64EncodedString(), ".env.test", "synthetic-private"] {
            XCTAssertFalse(wire.contains(marker))
        }
    }
    func testTypedAutoFillMetadataUsesOnlyPublicFieldsAndSiteOrigins() async throws {
        let client = try client(); defer { client.disconnect() }
        try await client.unlock()
        let connection: any OwnerConnection = client
        let id = UUID(), url = "https://example.test/private?token=synthetic#fragment"
        _ = try await connection.create(CredentialRecord(label: "Synthetic", category: .password,
            fields: ["password": "synthetic-password", "username": "synthetic-hidden-user", "url": url],
            fieldTypes: ["username": .password]), id: id)
        let identities = try await connection.autoFillIdentities()
        XCTAssertEqual(identities.first?.id, id); XCTAssertEqual(identities.first?.username, "")
        XCTAssertEqual(identities.first?.website, "https://example.test")
        let selected = try await connection.record(id)
        XCTAssertEqual(selected.item.fields["url"], url)
    }
    func testTypedImportFailurePreservesProgressAcrossHelperBoundary() async throws {
        let client = try client(["--import-failure"]); defer { client.disconnect() }
        try await client.unlock()
        let connection: any OwnerConnection = client
        let csv = "title,password\nSynthetic first,synthetic-one\nSynthetic second,synthetic-two\nSynthetic third,synthetic-three\n"
        do { _ = try await connection.importCredentials(csv: csv, format: .genericCSV, apply: true); XCTFail("Interrupted import succeeded") }
        catch let error as OwnerOperationFailure {
            XCTAssertEqual(error.problem.code, "auditFailure")
            XCTAssertTrue(error.problem.mayHaveCommitted)
            let progress = try XCTUnwrap(error.problem.importProgress)
            XCTAssertEqual(progress.attempts.map(\.completed), [true, false])
            XCTAssertEqual(progress.unattemptedCount, 1)
            for attempt in progress.attempts {
                let record = try await connection.record(attempt.id)
                XCTAssertEqual(record.item.summary.category, attempt.category)
            }
        }
        let preview = try await connection.importCredentials(csv: csv, format: .genericCSV)
        XCTAssertEqual(preview.map(\.status), ["unchanged", "unchanged", "insert"])
        _ = try await connection.importCredentials(csv: csv, format: .genericCSV, apply: true)
        let records = try await connection.records(); XCTAssertEqual(records.count, 3)
    }
    private func client(_ args: [String] = [], timeout: Double = 5) throws -> OwnerClient {
        let path = ProcessInfo.processInfo.environment["CHAIN_OWNER_FIXTURE_BINARY"] ?? FileManager.default.currentDirectoryPath + "/.build/debug/ChainOwnerFixture"
        guard FileManager.default.isExecutableFile(atPath: path) else { throw XCTSkip("Build ChainOwnerFixture and set CHAIN_OWNER_FIXTURE_BINARY for the real client-process proof") }
        return try OwnerClient(executable: URL(fileURLWithPath: path), arguments: args, requestTimeout: timeout)
    }
    func testPrivateClientWholeVaultCRUDAndConflict() async throws {
        let client = try client(); defer { client.disconnect() }
        try await client.unlock()
        let id = UUID(), record = try CredentialRecord(label: "Synthetic", category: .password, fields: ["password": "synthetic"], storagePolicy: .localOnly)
        let created = try await client.create(record, id: id)
        XCTAssertEqual(created.item.summary.id, id)
        let snapshot = try await client.snapshot()
        XCTAssertEqual(snapshot.records.count, 1); XCTAssertEqual(snapshot.records.first?.item.storagePolicy, .localOnly)
        let replaced = try await client.replace(record, id: id, expectedRevision: created.revision)
        do { try await client.delete(id, expectedRevision: created.revision); XCTFail("Stale deletion") }
        catch let error as OwnerClientFailure { XCTAssertEqual(error.problem.code, "conflict") }
        try await client.delete(id, expectedRevision: replaced.revision)
        let empty = try await client.snapshot(); XCTAssertTrue(empty.records.isEmpty)
        client.lock(); XCTAssertEqual(client.state, .disconnected)
        do { _ = try await client.snapshot(); XCTFail("Locked client returned secrets") } catch { }
    }
    func testLockDuringAuthenticationCannotReopenClient() async throws {
        let client = try client(["--slow-auth"]); defer { client.disconnect() }
        let unlock = Task { try await client.unlock() }
        try await Task.sleep(for: .milliseconds(50))
        client.lock()
        do { try await unlock.value; XCTFail("Stale unlock succeeded") } catch { }
        XCTAssertEqual(client.state, .disconnected)
    }
    func testCancellationClosesConnectionAndDropsPendingRequests() async throws {
        let client = try client(["--slow-auth"]); defer { client.disconnect() }
        let unlock = Task { try await client.unlock() }
        try await Task.sleep(for: .milliseconds(50)); unlock.cancel()
        do { try await unlock.value; XCTFail("Cancelled unlock succeeded") } catch { }
        XCTAssertEqual(client.state, .disconnected)
    }
    func testIdleExpiryNotifiesHostWithoutRequestOrKeepalive() async throws {
        let client = try client(["--short-idle"]); defer { client.disconnect() }
        var locks = 0; client.onLock = { locks += 1 }
        try await client.unlock()
        try await Task.sleep(for: .milliseconds(450))
        XCTAssertEqual(client.state, .disconnected); XCTAssertEqual(locks, 1)
    }
    func testUnresponsiveAuthenticationTimesOutAndRawUnlockIsRejected() async throws {
        let client = try client(["--slow-auth"], timeout: 0.05); defer { client.disconnect() }
        do { try await client.unlock(); XCTFail("Timed-out helper unlocked") } catch { }
        XCTAssertEqual(client.state, .disconnected)
        do { _ = try await client.request("session.unlock"); XCTFail("Raw unlock bypassed client lifecycle") } catch { }
    }
    func testTypedIntegrationSearchFoldersHealthOTPAndRevocation() async throws {
        let client = try client(); defer { client.disconnect() }
        try await client.unlock()
        XCTAssertTrue(client.supportedMethods.contains("record.search"))
        XCTAssertTrue(client.supportedMethods.contains("grant.revokeAgent"))
        let id = UUID(), record = try CredentialRecord(label: "Synthetic account", category: .password,
            fields: ["username": "synthetic-user", "password": "synthetic-password", "url": "https://example.test/private-path"],
            tags: ["integration"], metadata: ["chain.app": .object(["favorite": .bool(true)])])
        let created = try await client.create(record, id: id)
        let found = try await client.search("example.test", category: .password)
        XCTAssertEqual(found.map(\.id), [id])
        let hidden = try await client.search("synthetic-password"); XCTAssertTrue(hidden.isEmpty)
        let health = try await client.passwordHealth(); XCTAssertEqual(health.checked, 1); XCTAssertFalse(health.breachChecked)
        let folder = try VaultFolder(name: "Synthetic folder")
        let initial = try await client.folders(); XCTAssertNil(initial.revision)
        let catalog = try await client.replaceFolders([folder], expectedRevision: initial.revision)
        let assigned = try await client.assignFolder(folder.id, to: id, expectedRevision: created.revision)
        XCTAssertEqual(assigned.item.metadata[FolderCatalog.itemMetadataKey]?.string, folder.id.uuidString.lowercased())
        XCTAssertEqual(assigned.item.metadata["chain.app"], record.metadata["chain.app"])
        do { _ = try await client.replaceFolders([], expectedRevision: nil); XCTFail("Stale catalog changed") }
        catch let failure as OwnerClientFailure { XCTAssertEqual(failure.problem.code, "conflict") }
        _ = try await client.replaceFolders([], expectedRevision: catalog.revision)
        let otp = try await client.importOTP(uri: "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP", label: "Synthetic OTP", id: UUID(), loginID: id)
        let code = try await client.totp(otp.item.summary.id); XCTAssertEqual(code.code.count, 6)
        let unlinked = try await client.linkOTP(otp.item.summary.id, loginID: nil, expectedRevision: otp.revision)
        XCTAssertNil(unlinked.item.summary.linkedLoginID)
        let grant = try Grant(agent: "synthetic-app", itemIDs: [id], fields: ["username"], expiresAt: Date().addingTimeInterval(60))
        _ = try await client.replaceItemGrants(id, expected: [], desired: [grant])
        let grants = try await client.grants(agent: "synthetic-app"); XCTAssertEqual(grants.count, 1)
        let plan = try await client.grantRevocationPlan(agent: "synthetic-app")
        let receipt = try await client.revokeAgentGrants(agent: "synthetic-app", expectedRevision: plan.revision)
        XCTAssertTrue(receipt.complete); XCTAssertEqual(receipt.revokedIDs, [grant.id])
        let remaining = try await client.grants(); XCTAssertTrue(remaining.isEmpty)
        client.lock(); XCTAssertTrue(client.supportedMethods.isEmpty)
        do { _ = try await client.search("example.test"); XCTFail("Locked search succeeded") } catch { }
    }
}
