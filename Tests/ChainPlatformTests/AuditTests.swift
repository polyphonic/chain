import XCTest
import Darwin
@testable import ChainCore
@testable import ChainApple

final class AuditTests: XCTestCase {
    func testRepairPublishesOnlyCommittedVaultGenerationAndKeepsPriorEnrollment() throws {
        let root = try directory(), vault = UUID(), other = UUID()
        let recovery = AppleHistoryRecovery(root: root, scope: "fixture")
        XCTAssertNil(try recovery.generation(for: vault))
        let first = try recovery.repair(vault: vault, replacing: nil, cancelled: { false }) { $0 }
        XCTAssertEqual(try recovery.generation(for: vault), first)
        let second = try recovery.repair(vault: other, replacing: nil, cancelled: { false }) { $0 }
        XCTAssertEqual(first.pool, second.pool)
        XCTAssertNotEqual(first.log, second.log)
        var cancelled = false
        XCTAssertThrowsError(try recovery.repair(vault: vault, replacing: first, cancelled: { cancelled }) { _ in cancelled = true })
        XCTAssertEqual(try recovery.generation(for: vault), first)
        let replacement = try recovery.repair(vault: vault, replacing: first, cancelled: { false }) { generation in
            if generation.pool == first.pool { throw ChainError.auditFailure }
            return generation
        }
        XCTAssertNotEqual(replacement.pool, first.pool)
        XCTAssertEqual(try recovery.generation(for: other), second)
        XCTAssertThrowsError(try recovery.repair(vault: vault, replacing: first, cancelled: { false }) { _ in XCTFail("stale repair") })
        XCTAssertEqual(try recovery.generation(for: vault), replacement)
    }
    private func addAccess(to file: URL, directory: Bool = false) throws {
        let process = Process(); process.executableURL = URL(fileURLWithPath: "/bin/chmod")
        process.arguments = ["+a", directory ? "everyone allow read,search" : "everyone allow read,write", file.path]
        try process.run(); process.waitUntilExit(); XCTAssertEqual(process.terminationStatus, 0)
    }
    func testACLAccessOnDirectoryLockActiveOrArchiveRefusesWithoutChangingHistory() throws {
        for name in ["directory", "audit.lock", "audit.jsonl", "audit-00000000000000000001.jsonl"] {
            let root = try directory(), audit = try FileAudit(directory: root)
            try audit.append(event(0))
            if name.hasPrefix("audit-") { _ = try audit.rotate() }
            let names = try FileManager.default.contentsOfDirectory(atPath: root.path)
            let before = try names.map { try Data(contentsOf: root.appendingPathComponent($0)) }
            let file = name == "directory" ? root : root.appendingPathComponent(name)
            try addAccess(to: file, directory: name == "directory")
            XCTAssertThrowsError(try audit.events()) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
            XCTAssertThrowsError(try audit.append(event(1))) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
            XCTAssertEqual(Set(try FileManager.default.contentsOfDirectory(atPath: root.path)), Set(names))
            XCTAssertEqual(try names.map { try Data(contentsOf: root.appendingPathComponent($0)) }, before)
        }
    }
    func testBroadenedAccessDuringReceiptWriteBlocksSecretReturnAndPreservesReceipt() throws {
        for point in [FileAudit.Checkpoint.beforeWrite, .afterWrite] {
            for target in ["directory", "audit.lock", "audit.jsonl", "mode"] {
                let root = try directory(), store = MemoryStore()
                let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-private"])
                try store.insert(item)
                let audit = try FileAudit(directory: root, rotationBytes: 4096) { current in
                    guard current == point else { return }
                    if target == "mode" { XCTAssertEqual(chmod(root.appendingPathComponent("audit.jsonl").path, 0o644), 0) }
                    else { try self.addAccess(to: target == "directory" ? root : root.appendingPathComponent(target), directory: target == "directory") }
                }
                XCTAssertThrowsError(try AccessController(store: store, audit: audit).read(item.summary.id, field: "value", caller: .human)) {
                    XCTAssertEqual($0 as? ChainError, .auditFailure)
                }
                let data = try Data(contentsOf: root.appendingPathComponent("audit.jsonl"))
                // A lock ACL changed just before writing is detected when the
                // operation exits; that completed receipt remains for review.
                if point == .beforeWrite && target != "audit.lock" { XCTAssertTrue(data.isEmpty) }
                else { XCTAssertFalse(data.isEmpty) }
                XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("synthetic-private"))
            }
        }
    }
    func testACLChangeDuringHistoryScanRejectsTheQuery() throws {
        let root = try directory(), audit = try FileAudit(directory: root)
        try audit.append(event(0)); _ = try audit.rotate()
        let archive = root.appendingPathComponent("audit-00000000000000000001.jsonl")
        let original = try Data(contentsOf: archive)
        XCTAssertThrowsError(try audit.forEachEvent { _ in try self.addAccess(to: archive) }) {
            XCTAssertEqual($0 as? ChainError, .auditFailure)
        }
        XCTAssertEqual(try Data(contentsOf: archive), original)
    }
    func testDiskFullBeforeReceiptPreservesHistoryAndBlocksDisclosure() throws {
        let root = try directory(), original = try FileAudit(directory: root)
        try original.append(event(0))
        let file = root.appendingPathComponent("audit.jsonl"), before = try Data(contentsOf: file)
        let store = MemoryStore(), item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-private"])
        try store.insert(item)
        let full = try FileAudit(directory: root, rotationBytes: 4096, writeBytes: { _, _, _ in
            errno = ENOSPC; return -1
        }, fault: nil)
        XCTAssertThrowsError(try AccessController(store: store, audit: full).read(item.summary.id, field: "value", caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .auditFailure)
        }
        XCTAssertEqual(try Data(contentsOf: file), before)
        XCTAssertEqual(try original.events().count, 1)
    }
    func testDiskFullAfterPartialReceiptPreservesDamageAndRefusesNextOperation() throws {
        let root = try directory(), original = try FileAudit(directory: root)
        try original.append(event(0))
        let file = root.appendingPathComponent("audit.jsonl"), before = try Data(contentsOf: file)
        var calls = 0
        let full = try FileAudit(directory: root, rotationBytes: 4096, writeBytes: { fd, bytes, count in
            calls += 1
            if calls == 1 { return Darwin.write(fd, bytes, min(12, count)) }
            errno = ENOSPC; return -1
        }, fault: nil)
        XCTAssertThrowsError(try full.append(event(1))) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
        XCTAssertEqual(calls, 2)
        let damaged = try Data(contentsOf: file)
        XCTAssertTrue(damaged.starts(with: before)); XCTAssertEqual(damaged.count, before.count + 12)
        XCTAssertThrowsError(try original.events()) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
        XCTAssertThrowsError(try original.append(event(2))) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
        XCTAssertEqual(try Data(contentsOf: file), damaged)
    }
    func testAuditWriteDeadlineStopsInterruptedRetriesWithoutChangingHistory() throws {
        let root = try directory(), original = try FileAudit(directory: root)
        try original.append(event(0))
        let file = root.appendingPathComponent("audit.jsonl"), bytes = try Data(contentsOf: file)
        var clock = 0.0, calls = 0
        let bounded = try FileAudit(directory: root, rotationBytes: 4096, limits: .init(scanSeconds: 1),
                                    uptime: { clock }, writeBytes: { fd, buffer, count in
            calls += 1
            if calls == 1 { clock = 2; errno = EINTR; return -1 }
            // Keep the regression bounded even before the fix.
            return Darwin.write(fd, buffer, count)
        }, fault: nil)
        XCTAssertThrowsError(try bounded.append(event(1))) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
        XCTAssertEqual(calls, 1)
        XCTAssertEqual(try Data(contentsOf: file), bytes)
        XCTAssertEqual(try original.events().count, 1)
    }
    func testAuditDeadlinePreservesPartialReceiptAndRefusesAutomaticRepair() throws {
        let root = try directory(), original = try FileAudit(directory: root)
        try original.append(event(0))
        let file = root.appendingPathComponent("audit.jsonl"), bytes = try Data(contentsOf: file)
        var clock = 0.0, calls = 0
        let bounded = try FileAudit(directory: root, rotationBytes: 4096, limits: .init(scanSeconds: 1),
                                    uptime: { clock }, writeBytes: { fd, buffer, count in
            calls += 1; clock = 2
            return Darwin.write(fd, buffer, calls == 1 ? 8 : count)
        }, fault: nil)
        XCTAssertThrowsError(try bounded.append(event(1))) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
        XCTAssertEqual(calls, 1)
        let damaged = try Data(contentsOf: file)
        XCTAssertTrue(damaged.starts(with: bytes)); XCTAssertEqual(damaged.count, bytes.count + 8)
        XCTAssertThrowsError(try original.events()) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
        XCTAssertThrowsError(try original.append(event(2))) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
        XCTAssertEqual(try Data(contentsOf: file), damaged)
    }
    func testCompletedWriteAfterDeadlineCannotAuthorizeCredentialDisclosure() throws {
        let root = try directory(), store = MemoryStore()
        let item = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic"])
        try store.insert(item)
        var clock = 0.0, calls = 0
        let bounded = try FileAudit(directory: root, rotationBytes: 4096, limits: .init(scanSeconds: 1),
                                    uptime: { clock }, writeBytes: { fd, buffer, count in
            calls += 1
            let written = Darwin.write(fd, buffer, count)
            // The start receipt completes on time; the completion receipt does not.
            if calls == 2 { clock = 2 }
            return written
        }, fault: nil)
        XCTAssertThrowsError(try AccessController(store: store, audit: bounded).read(item.summary.id, field: "password", caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .auditFailure)
        }
        // A complete receipt can survive a reported failure. Preserve it for
        // reconciliation; do not imply a timed-out mutation was rolled back.
        let events = try FileAudit(directory: root).events()
        XCTAssertEqual(events.map(\.outcome), [.started, .succeeded])
        XCTAssertEqual(calls, 2) // No automatic receipt retry after uncertain I/O.
    }
    func testInterruptedAndShortAuditWritesWithinDeadlineRemainValid() throws {
        let root = try directory()
        var calls = 0
        let audit = try FileAudit(directory: root, rotationBytes: 4096, uptime: { 0 }, writeBytes: { fd, buffer, count in
            calls += 1
            if calls == 1 { errno = EINTR; return -1 }
            return Darwin.write(fd, buffer, min(count, 17))
        }, fault: nil)
        let expected = event(0)
        try audit.append(expected)
        XCTAssertGreaterThan(calls, 2)
        XCTAssertEqual(try FileAudit(directory: root).events().map(\.id), [expected.id])
    }
    func testExistingCanonicalReceiptStillVerifiesAndCanBeExtended() throws {
        // Fixed legacy wire shape with an independently computed SHA-256 link.
        let root = try directory(), file = root.appendingPathComponent("audit.jsonl")
        let original = Data(#"{"event":{"actor":"human","id":"00000000-0000-0000-0000-000000000001","operation":"list","outcome":"succeeded","requestID":"00000000-0000-0000-0000-000000000002","time":"1970-01-01T00:00:00Z"},"hash":"64d693468f69f257c8febe5003f3199cc780680da4838c0fc1ba6e5061db8e81","previousHash":"0000000000000000000000000000000000000000000000000000000000000000"}"#.utf8) + Data([10])
        try original.write(to: file); XCTAssertEqual(chmod(file.path, 0o600), 0)
        let audit = try FileAudit(directory: root)
        XCTAssertEqual(try audit.events().first?.id, UUID(uuidString: "00000000-0000-0000-0000-000000000001"))
        try audit.append(event(1))
        XCTAssertEqual(try audit.events().count, 2)
        XCTAssertTrue(try Data(contentsOf: file).starts(with: original))
    }
    func testUnknownReceiptFieldsCannotBeInsertedOutsideTheHash() throws {
        for nested in [false, true] {
            let root = try directory(), audit = try FileAudit(directory: root)
            try audit.append(event(0))
            let file = root.appendingPathComponent("audit.jsonl")
            var row = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
            if nested {
                var body = try XCTUnwrap(row["event"] as? [String: Any])
                body["authorizationContext"] = "synthetic-unhashed-data"; row["event"] = body
            } else { row["unexpected"] = "synthetic-unhashed-data" }
            let tampered = try JSONSerialization.data(withJSONObject: row, options: [.sortedKeys]) + Data([10])
            try tampered.write(to: file)
            XCTAssertThrowsError(try audit.events()) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
            XCTAssertThrowsError(try audit.append(event(1))) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
            XCTAssertEqual(try Data(contentsOf: file), tampered)
            let store = MemoryStore(), item = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic"])
            try store.insert(item)
            XCTAssertThrowsError(try AccessController(store: store, audit: audit).read(item.summary.id, field: "password", caller: .human))
        }
    }
    func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("chain-test-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }
    #if os(macOS)
    func testPrivateVarAuditRootKeepsItsOriginalEnrollment() throws {
        let path = "/private/var/tmp/chain-synthetic-\(UUID().uuidString)/audit"
        let url = URL(fileURLWithPath: path)
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let short = String(path.dropFirst("/private".count))
        XCTAssertEqual(try AppleAuditLocation.macLocation(url, enrolled: { _ in false }), short)
        try AppleAuditLocation.prepare(url)
        for enrolled in [short, path] {
            XCTAssertEqual(try AppleAuditLocation.macLocation(url, enrolled: { $0 == enrolled }), enrolled)
        }
        XCTAssertThrowsError(try AppleAuditLocation.macLocation(url, enrolled: { _ in true }))
        XCTAssertThrowsError(try AppleAuditLocation.macLocation(url, enrolled: { _ in throw ChainError.auditFailure }))
    }
    #endif

    func testSharedRootSeparatesAccountsNamespacesAndVaults() throws {
        let container = try directory()
        func root(_ group: String, _ namespace: String) throws -> URL {
            try AppleAuditLocation.scopedRoot(container: container, configuration:
                KeychainConfiguration(namespace: namespace, accessGroup: group))
        }
        final class Keys: AuditKeyCustody {
            var data: Data?
            var interrupt = false
            func read() throws -> Data? { data }
            func add(_ state: Data) throws { data = state }
            func activate(_ state: Data) throws {
                if interrupt { interrupt = false; throw ChainError.auditFailure }
                data = state
            }
        }
        let first = try root("team.one", "fixture"), named = UUID()
        // Preserve existing enrollments, including the uppercase UUID spelling.
        XCTAssertEqual(first.lastPathComponent, "177c09018b279cdbb68bfc9cd353458b4ecc0ac32a2b3611d7c7b774c4c27f47")
        let enrolledVault = try XCTUnwrap(UUID(uuidString: "79d1da3f-018e-4ae1-9b2d-496fe9db3d06"))
        XCTAssertEqual(try AppleAuditLocation.keyAccount("group/" + first.lastPathComponent, enrolledVault),
                       "79c3fa10738c58973c2951ea620a767db1a4fb96335a81a8410011e8fd121f75")
        XCTAssertEqual(try AppleAuditLocation.keyAccount("/temporary/Synthetic receipts", enrolledVault),
                       "6bc66ce86ac0433afc27d135d015037ee559c00f61fab378566b48081561204a")
        var keys: [String: Keys] = [:]
        func open(_ url: URL, _ id: UUID) throws -> RustAuditStore {
            let name = url.path + id.uuidString
            let custody = keys[name] ?? Keys(); keys[name] = custody
            return try AppleAuditLocation.open(root: url, vaultID: id, scope: "synthetic", custody: custody)
        }
        let receipt = event(0)
        let legacy = first.appendingPathComponent("vault-" + named.uuidString.lowercased())
        try FileAudit(directory: legacy).append(receipt)
        let keyName = first.path + named.uuidString
        let custody = Keys()
        keys[keyName] = custody
        custody.interrupt = true
        XCTAssertThrowsError(try open(first, named))
        XCTAssertEqual(custody.data?.first, 0)
        let store = try open(first, named)
        XCTAssertEqual(custody.data?.first, 1)
        let enrolled = custody.data
        custody.data = nil
        XCTAssertThrowsError(try open(first, named))
        XCTAssertNil(custody.data)
        custody.data = enrolled
        XCTAssertEqual(try store.events(), [receipt])
        try store.append(event(1))
        XCTAssertEqual(try open(first, named).events().count, 2)
        for isolated in [try root("team.two", "fixture"), try root("team.one", "other")] {
            XCTAssertTrue(try open(isolated, named).events().isEmpty)
        }
        XCTAssertTrue(try open(first, VaultDefaults.defaultID).events().isEmpty)
        let alias = container.appendingPathComponent("alias")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: first)
        XCTAssertThrowsError(try open(alias, named))
        let db = legacy.appendingPathComponent("receipts-synthetic/audit-" + named.uuidString.lowercased() + ".db")
        try FileManager.default.moveItem(at: db, to: db.appendingPathExtension("moved"))
        XCTAssertThrowsError(try open(first, named))
        XCTAssertFalse(FileManager.default.fileExists(atPath: db.path))
        // A pending key can resume initial creation, but never over a displaced database's sidecar.
        custody.data?[0] = 0
        let sidecar = URL(fileURLWithPath: db.path + "-journal")
        try Data([0]).write(to: sidecar, options: .withoutOverwriting)
        XCTAssertThrowsError(try open(first, named))
        XCTAssertEqual(custody.data?.first, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: db.path))
    }
    func testCatalogSharesOneRootKeyAndPreservesOldEnrollment() throws {
        final class Keys: AuditKeyCustody {
            var data: Data?, adds = 0, unavailable = false, interrupt = false
            func read() throws -> Data? {
                guard !unavailable else { throw ChainError.auditFailure }
                return data
            }
            func add(_ state: Data) throws {
                guard data == nil else { throw ChainError.auditFailure }
                data = state; adds += 1
            }
            func activate(_ state: Data) throws {
                guard !interrupt else { throw ChainError.auditFailure }
                data = state
            }
        }
        let root = try directory(), scope = String(repeating: "a", count: 64)
        let rootKey = Keys(), missingLegacy = Keys(), existing = Keys()
        func open(_ id: UUID, legacy: Keys) throws -> RustAuditStore {
            let custody = CatalogAuditKey(root: root, scope: scope, account: try AppleAuditLocation.keyAccount(root.path, id),
                                         legacy: legacy, catalogKey: rootKey)
            return try AppleAuditLocation.open(root: root, vaultID: id, scope: scope, custody: custody)
        }

        let old = UUID(), oldReceipt = event(0)
        try AppleAuditLocation.open(root: root, vaultID: old, scope: scope, custody: existing).append(oldReceipt)
        let original = existing.data
        XCTAssertEqual(try open(old, legacy: existing).events(), [oldReceipt])
        XCTAssertEqual(existing.data, original)
        XCTAssertNil(rootKey.data)
        existing.unavailable = true
        XCTAssertThrowsError(try open(old, legacy: existing))
        XCTAssertNil(rootKey.data)
        existing.unavailable = false
        XCTAssertThrowsError(try open(old, legacy: missingLegacy))
        XCTAssertNil(rootKey.data, "an orphaned legacy log must not create a Keychain item")

        let first = UUID(), second = UUID(), receipt = event(1)
        rootKey.interrupt = true
        XCTAssertThrowsError(try open(first, legacy: missingLegacy))
        XCTAssertEqual(rootKey.data?.first, 0)
        rootKey.interrupt = false
        try open(first, legacy: missingLegacy).append(receipt)
        XCTAssertTrue(try open(second, legacy: missingLegacy).events().isEmpty)
        XCTAssertEqual(try open(first, legacy: missingLegacy).events(), [receipt])
        XCTAssertEqual(rootKey.adds, 1)
        XCTAssertEqual(missingLegacy.adds, 0)
        XCTAssertEqual(rootKey.data?.first, 1)

        let file = root.appendingPathComponent("key-catalog-v1-\(scope)/catalog.db")
        let ciphertext = try Data(contentsOf: file)
        XCTAssertFalse(ciphertext.starts(with: Data("SQLite format 3".utf8)))
        let goodKey = rootKey.data
        rootKey.data = nil
        XCTAssertThrowsError(try open(first, legacy: missingLegacy))
        rootKey.data = Data(repeating: 1, count: 33)
        XCTAssertThrowsError(try open(first, legacy: missingLegacy))
        XCTAssertEqual(try Data(contentsOf: file), ciphertext)
        rootKey.data = goodKey
        XCTAssertEqual(try open(first, legacy: missingLegacy).events(), [receipt])
        try FileManager.default.moveItem(at: file, to: file.appendingPathExtension("moved"))
        XCTAssertThrowsError(try open(second, legacy: missingLegacy))
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        XCTAssertEqual(try open(old, legacy: existing).events(), [oldReceipt])
    }
    func testUnsignedDevelopmentAuditKeyIsPrivateAndRefusedToEntitledHosts() throws {
        let root = try directory(), id = UUID(), configuration = try KeychainConfiguration(namespace: "fixture")
        func open(entitled: Bool = false) throws -> RustAuditStore {
            try AppleAuditLocation.openDevelopment(root: root, vaultID: id, configuration: configuration, entitled: entitled)
        }
        XCTAssertThrowsError(try open(entitled: true))
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: root.path).isEmpty, "an entitled host writes nothing")
        let receipt = event(0)
        try open().append(receipt)
        XCTAssertEqual(try open().events(), [receipt], "reopening reads the same receipts")
        let key = root.appendingPathComponent("development-audit-key-" + id.uuidString.lowercased())
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: key.path)[.posixPermissions] as? Int, 0o600)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: key.path)
        XCTAssertThrowsError(try open(), "a key readable by others is refused")
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: key.path)
        let moved = key.appendingPathExtension("moved")
        try FileManager.default.moveItem(at: key, to: moved)
        try FileManager.default.createSymbolicLink(at: key, withDestinationURL: moved)
        XCTAssertThrowsError(try open(), "a symbolic link is never followed")
        try FileManager.default.removeItem(at: key)
        XCTAssertThrowsError(try open(), "a lost key never re-enrolls over existing receipts")
        XCTAssertFalse(FileManager.default.fileExists(atPath: key.path))
    }
    func testAuditPersistsAndDetectsEditsAndTruncation() throws {
        let root = try directory(), audit = try FileAudit(directory: root)
        let access = AccessController(store: MemoryStore(), audit: audit)
        _ = try access.list(.human)
        XCTAssertEqual(try FileAudit(directory: root).events().count, 2)
        let file = root.appendingPathComponent("audit.jsonl")
        let data = try Data(contentsOf: file)
        let corrupted = String(decoding: data, as: UTF8.self).replacingOccurrences(of: "human", with: "agent")
        try Data(corrupted.utf8).write(to: file)
        XCTAssertThrowsError(try audit.events())
        try Data(data.dropLast()).write(to: file)
        XCTAssertThrowsError(try audit.events())
    }
    func testSymlinkAuditFailsClosed() throws {
        let root = try directory(), outside = root.appendingPathComponent("target")
        try Data("untouched".utf8).write(to: outside)
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("audit.jsonl"), withDestinationURL: outside)
        let audit = try FileAudit(directory: root)
        XCTAssertThrowsError(try audit.events())
        XCTAssertEqual(try String(contentsOf: outside, encoding: .utf8), "untouched")
    }

    func event(_ index: Int) -> AuditEvent {
        AuditEvent(id: UUID(), time: Date(timeIntervalSince1970: Double(index)), actor: "human",
                   operation: .list, itemID: nil, outcome: .succeeded, requestID: UUID())
    }
    func testAutomaticRotationPreservesLegacyHistoryAndLinksAcrossSegments() throws {
        let root = try directory(), legacy = try FileAudit(directory: root)
        let first = event(0); try legacy.append(first)
        let audit = try FileAudit(directory: root, rotationBytes: 1024)
        var expected = [first]
        for index in 1...20 { let row = event(index); expected.append(row); try audit.append(row) }
        XCTAssertEqual(try FileAudit(directory: root).events(), expected)
        let files = try FileManager.default.contentsOfDirectory(atPath: root.path)
        XCTAssertGreaterThan(files.filter { $0.hasPrefix("audit-") }.count, 1)
        for name in files {
            let mode = try FileManager.default.attributesOfItem(atPath: root.appendingPathComponent(name).path)[.posixPermissions] as? NSNumber
            XCTAssertEqual(mode?.intValue, 0o600)
        }
        let archive = root.appendingPathComponent(files.filter { $0.hasPrefix("audit-") }.sorted()[0])
        let bytes = try Data(contentsOf: archive)
        try Data(bytes.dropLast()).write(to: archive)
        XCTAssertThrowsError(try audit.append(event(21)))
        XCTAssertThrowsError(try audit.events())
        try bytes.write(to: archive)
        try FileManager.default.removeItem(at: archive)
        XCTAssertThrowsError(try audit.events())
    }
    func testRotationInterruptionRecoversWithoutLosingOrDuplicatingReceipts() throws {
        let root = try directory(), audit = try FileAudit(directory: root)
        let first = event(0), second = event(1)
        try audit.append(first)
        let interrupted = try FileAudit(directory: root, rotationBytes: 1024) { point in
            if point == .afterRotate { throw ChainError.auditFailure }
        }
        XCTAssertThrowsError(try interrupted.rotate())
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("audit.jsonl").path))
        let reopened = try FileAudit(directory: root)
        XCTAssertEqual(try reopened.events(), [first])
        try reopened.append(second)
        XCTAssertEqual(try reopened.events(), [first, second])
        _ = try reopened.rotate()
        XCTAssertFalse(try reopened.rotate().rotated)
        XCTAssertEqual(try reopened.events(), [first, second])
    }
    func testWriteFailureBlocksCredentialDisclosureAndDurableWriteSurvivesReportedFailure() throws {
        let root = try directory(), store = MemoryStore()
        let row = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-only"])
        try store.insert(row)
        let unwritable = try FileAudit(directory: root, rotationBytes: 1024) { point in
            if point == .beforeWrite { throw ChainError.auditFailure }
        }
        let access = AccessController(store: store, audit: unwritable)
        XCTAssertThrowsError(try access.read(row.summary.id, field: "value", caller: .human))
        XCTAssertTrue(try FileAudit(directory: root).events().isEmpty)
        let persisted = event(0)
        let interrupted = try FileAudit(directory: root, rotationBytes: 1024) { point in
            if point == .afterWrite { throw ChainError.auditFailure }
        }
        XCTAssertThrowsError(try interrupted.append(persisted))
        XCTAssertEqual(try FileAudit(directory: root).events(), [persisted])
    }
    func testUnsafeLockArchivesAndSpecialFilesFailClosed() throws {
        for name in ["audit.lock", "audit.jsonl", "audit-00000000000000000001.jsonl"] {
            let root = try directory(), target = root.appendingPathComponent("target")
            try Data("untouched".utf8).write(to: target)
            try FileManager.default.createSymbolicLink(at: root.appendingPathComponent(name), withDestinationURL: target)
            let audit = try FileAudit(directory: root)
            XCTAssertThrowsError(try audit.events())
            XCTAssertThrowsError(try audit.append(event(0)))
            XCTAssertEqual(try String(contentsOf: target, encoding: .utf8), "untouched")
        }
        let root = try directory(), fifo = root.appendingPathComponent("audit.jsonl")
        XCTAssertEqual(mkfifo(fifo.path, 0o600), 0)
        XCTAssertThrowsError(try FileAudit(directory: root).events())
    }
    func testStreamingQueryRetainsOnlyRequestedTailAndAgentCannotRotate() throws {
        let root = try directory(), audit = try FileAudit(directory: root, rotationBytes: 1024)
        let expected = (0..<25).map(event)
        for row in expected { try audit.append(row) }
        let access = AccessController(store: MemoryStore(), audit: audit)
        let query = try AuditQuery(outcome: .succeeded, limit: 3)
        XCTAssertEqual(try access.events(caller: .human, query: query), Array(expected.suffix(3)))
        XCTAssertThrowsError(try access.rotateAudit(caller: .agent("synthetic")))
        let report = try access.auditReport(caller: .human)
        XCTAssertEqual(report.eventCount, 27)
        XCTAssertTrue(report.incomplete.isEmpty)
    }
    func testLockHeldByAnotherProcessTimesOutWithoutDisclosureThenRecovers() throws {
        let root = try directory(), audit = try FileAudit(directory: root)
        try audit.append(event(0))
        let before = try Data(contentsOf: root.appendingPathComponent("audit.jsonl"))
        let child = Process(), ready = Pipe(), release = Pipe()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        child.arguments = ["-c", "import fcntl,sys\nf=open(sys.argv[1],'r+b')\nfcntl.flock(f,fcntl.LOCK_EX)\nprint('ready',flush=True)\nsys.stdin.read(1)", root.appendingPathComponent("audit.lock").path]
        child.standardInput = release; child.standardOutput = ready; child.standardError = FileHandle.nullDevice
        try child.run()
        defer { try? release.fileHandleForWriting.close(); if child.isRunning { child.terminate() }; child.waitUntilExit() }
        var descriptor = pollfd(fd: ready.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
        XCTAssertGreaterThan(poll(&descriptor, 1, 5000), 0)
        guard descriptor.revents & Int16(POLLIN) != 0 else { throw ChainError.processFailed }
        XCTAssertEqual(try ready.fileHandleForReading.read(upToCount: 6), Data("ready\n".utf8))
        let store = MemoryStore(), item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-only"])
        try store.insert(item)
        let started = ProcessInfo.processInfo.systemUptime
        XCTAssertThrowsError(try AccessController(store: store, audit: audit).read(item.summary.id, field: "value", caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .auditFailure)
        }
        XCTAssertLessThan(ProcessInfo.processInfo.systemUptime - started, 4)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("audit.jsonl")), before)
        try release.fileHandleForWriting.write(contentsOf: Data([10])); child.waitUntilExit()
        XCTAssertEqual(try audit.events().count, 1)
        try audit.append(event(1)); XCTAssertEqual(try audit.events().count, 2)
    }
    func testHistoryBudgetIncludesAllSegmentsAndRefusesAppendBeforeWriting() throws {
        let root = try directory(), audit = try FileAudit(directory: root, rotationBytes: 1024)
        for index in 0..<6 { try audit.append(event(index)) }
        func files() throws -> [String: Data] {
            try Dictionary(uniqueKeysWithValues: FileManager.default.contentsOfDirectory(atPath: root.path).map {
                ($0, try Data(contentsOf: root.appendingPathComponent($0)))
            })
        }
        let before = try files(), total = before.values.reduce(0) { $0 + $1.count }
        let small = try FileAudit(directory: root, rotationBytes: 1024, limits: .init(historyBytes: total - 1), fault: nil)
        XCTAssertThrowsError(try small.events())
        XCTAssertThrowsError(try small.append(event(7)))
        XCTAssertThrowsError(try small.rotate())
        let full = try FileAudit(directory: root, rotationBytes: 1024, limits: .init(historyBytes: total), fault: nil)
        XCTAssertEqual(try full.events().count, 6)
        XCTAssertThrowsError(try full.append(event(7)))
        XCTAssertEqual(try files(), before)
    }
    func testVerificationDeadlineAndDirectoryBudgetFailClosedWithoutChangingHistory() throws {
        let root = try directory(), audit = try FileAudit(directory: root)
        try audit.append(event(0))
        var clock = 0.0
        let bounded = try FileAudit(directory: root, rotationBytes: 1024, limits: .init(scanSeconds: 1), uptime: { clock }, fault: nil)
        XCTAssertThrowsError(try bounded.forEachEvent { _ in clock = 2 })
        for index in 0..<8 { FileManager.default.createFile(atPath: root.appendingPathComponent("unrelated-\(index)").path, contents: Data()) }
        let crowded = try FileAudit(directory: root, rotationBytes: 1024, limits: .init(directoryEntries: 8), fault: nil)
        XCTAssertThrowsError(try crowded.append(event(1)))
        XCTAssertEqual(try audit.events().count, 1)
    }
}
