import XCTest
@testable import ChainCore

final class PasswordHealthTests: XCTestCase {
    func testLocalWarningsUseExactBytesAndNeverReturnCredentialMaterial() throws {
        let shared = "synthetic-shared-secret"
        let first = try SecretItem(label: "First synthetic", category: .password, fields: ["password": shared])
        let second = try SecretItem(label: "Second synthetic", category: .password, fields: ["value": shared])
        let weak = try SecretItem(label: "Weak synthetic", category: .password, fields: ["password": "password123"])
        let repeated = try SecretItem(label: "Repeated synthetic", category: .password, fields: ["password": String(repeating: "a", count: 100)])
        let composed = try SecretItem(label: "Unicode A", category: .password, fields: ["password": "synthetic-\u{e9}"])
        let decomposed = try SecretItem(label: "Unicode B", category: .password, fields: ["password": "synthetic-e\u{301}"])
        let wallet = try SecretItem(label: "Excluded synthetic", category: .walletRecovery, fields: ["value": shared])
        let report = try PasswordHealth.inspect([first, second, weak, repeated, composed, decomposed, wallet])
        XCTAssertEqual(report.checked, 6)
        XCTAssertEqual(report.reuseGroups.count, 1)
        XCTAssertEqual(Set(report.reuseGroups[0]), [first.summary.id, second.summary.id])
        XCTAssertEqual(report.findings.first { $0.itemID == weak.summary.id }?.concerns, [.shortLength, .commonPattern])
        XCTAssertEqual(report.findings.first { $0.itemID == repeated.summary.id }?.concerns, [.lowVariety])
        let encoded = String(decoding: try Codec.encode(report), as: UTF8.self)
        for value in [shared, "password123", "First synthetic", "synthetic-\u{e9}"] { XCTAssertFalse(encoded.contains(value)) }
        XCTAssertFalse(report.breachChecked)
    }
    func testHealthChecksAreOwnerOnlyAndDoNotCrossVaults() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let item = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "short"])
        try access.create(item, caller: .human)
        try access.grant(Grant(agent: "synthetic", itemIDs: [item.summary.id], fields: ["password"], expiresAt: Date().addingTimeInterval(60)), caller: .human)
        XCTAssertThrowsError(try access.passwordHealth(caller: .agent("synthetic")))
        XCTAssertEqual(try access.passwordHealth(caller: .human).checked, 1)
        XCTAssertEqual(try AccessController(store: MemoryStore(), audit: MemoryAudit()).passwordHealth(caller: .human).checked, 0)
    }
}

extension PasswordHealthTests {
    func testBreachChecksSendOnlyPrefixesDeduplicateAndIgnorePadding() throws {
        let password = "synthetic-breached-password"
        let first = try SecretItem(label: "Synthetic label", category: .password, fields: ["password": password])
        let second = try SecretItem(label: "Synthetic second", category: .password, fields: ["value": password])
        let unseen = try SecretItem(label: "Synthetic unseen", category: .password, fields: ["password": "synthetic-unseen-password"])
        let wallet = try SecretItem(label: "Synthetic wallet", category: .walletRecovery, fields: ["value": "never-send-wallet"])
        let otp = try SecretItem(label: "Synthetic OTP", category: .totp, fields: ["value": "JBSWY3DPEHPK3PXP"])
        let legacyOTP = try SecretItem(label: "Synthetic legacy", category: .password,
                                       fields: ["value": "JBSWY3DPEHPK3PXP"], fieldTypes: ["value": .mfa])
        var prefixes: [String] = []
        let report = try PasswordHealth.inspect([first, second, unseen, wallet, otp, legacyOTP], breachLookup: { prefix, _ in
            prefixes.append(prefix)
            return Data((prefix == "707D6" ? "5F06A22C0AA4C0651F17CA006B6E496577F:23\r\n" : "26442DF96039367E45D848958CF75CFDF91:0\r\n").utf8)
        })
        XCTAssertEqual(prefixes, ["707D6", "A093E"])
        XCTAssertTrue(report.breachChecked); XCTAssertEqual(report.checked, 3)
        XCTAssertEqual(Set(report.findings.filter { $0.concerns.contains(.knownBreach) }.map(\.itemID)), [first.summary.id, second.summary.id])
        XCTAssertTrue(report.findings.allSatisfy { $0.guidance?.isEmpty == false })
        let encoded = String(decoding: try Codec.encode(report), as: UTF8.self)
        for secret in [password, "Synthetic label", "707D6", "5F06A22C0AA4C0651F17CA006B6E496577F", "never-send-wallet", "JBSWY3DPEHPK3PXP"] {
            XCTAssertFalse(encoded.contains(secret))
        }
    }
    func testUnicodeHashesUseOriginalUTF8() throws {
        let items = try ["synthetic-\u{e9}", "synthetic-e\u{301}"].map { try SecretItem(label: "Synthetic", category: .password, fields: ["password": $0]) }
        var prefixes: [String] = []
        _ = try PasswordHealth.inspect(items, breachLookup: { prefix, _ in
            prefixes.append(prefix); return Data((String(repeating: "A", count: 35) + ":0").utf8)
        })
        XCTAssertEqual(prefixes, ["4C499", "E3AA3"])
    }
    func testMalformedRangesCannotBeReportedAsSafe() throws {
        let suffix = String(repeating: "A", count: 35)
        for text in ["", "\n", "html-error", suffix + ":-1", suffix + ":1:2", suffix + ":", suffix + ":18446744073709551616",
                     suffix.lowercased() + ":1", suffix + ":1\n\n", suffix + ":1\n" + suffix + ":0", suffix + ":1\r\r\n"] {
            XCTAssertThrowsError(try PwnedPasswordRange.parse(Data(text.utf8))) { XCTAssertEqual($0 as? ChainError, .processFailed) }
        }
        XCTAssertThrowsError(try PwnedPasswordRange.parse(Data(repeating: 65, count: PwnedPasswordRange.maximumBytes + 1)))
        XCTAssertThrowsError(try PwnedPasswordRange.parse(Data([0xFF])))
        XCTAssertEqual(try PwnedPasswordRange.parse(Data((suffix + ":0\r\n").utf8)), [])
        XCTAssertEqual(try PwnedPasswordRange.parse(Data((suffix + ":123\n").utf8)), [suffix])
    }
    func testOversizedBreachScanFailsBeforeSendingAnything() throws {
        let items = try (0..<300).map { try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic-limit-\($0)"]) }
        var calls = 0
        XCTAssertThrowsError(try PasswordHealth.inspect(items, breachLookup: { _, _ in calls += 1; return Data() })) {
            XCTAssertEqual($0 as? ChainError, .rateLimited)
        }
        XCTAssertEqual(calls, 0)
    }
    func testOwnerDenialAndFailedLookupNeverProducePartialReports() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        try store.insert(SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic-breached-password"]))
        var calls = 0
        XCTAssertThrowsError(try access.passwordHealth(caller: .agent("synthetic"), breachLookup: { _, _ in calls += 1; return Data() }))
        XCTAssertEqual(calls, 0)
        XCTAssertThrowsError(try access.passwordHealth(caller: .human, breachLookup: { _, _ in throw ChainError.processFailed }))
        XCTAssertFalse(try access.passwordHealth(caller: .human).breachChecked)
    }
    func testMutationDuringLookupOrCompletionAuditCannotReturnStaleReport() throws {
        final class ChangingAudit: AuditSink {
            let base = MemoryAudit()
            var change: (() throws -> Void)?
            func append(_ event: AuditEvent) throws {
                try base.append(event)
                if event.operation == .read && event.itemID == nil && event.outcome == .succeeded { try change?() }
            }
            func events() throws -> [AuditEvent] { try base.events() }
        }
        for duringLookup in [false, true] {
            let store = MemoryStore(), audit = ChangingAudit()
            let item = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic-breached-password"])
            try store.insert(item)
            let change = { var changed = item; changed.summary.revision = UUID(); try store.update(changed) }
            let access = AccessController(store: store, audit: audit)
            if duringLookup {
                XCTAssertThrowsError(try access.passwordHealth(caller: .human, breachLookup: { _, _ in
                    try change(); return Data("5F06A22C0AA4C0651F17CA006B6E496577F:1".utf8)
                })) { XCTAssertEqual($0 as? ChainError, .conflict) }
            } else {
                audit.change = change
                XCTAssertThrowsError(try access.passwordHealth(caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
            }
            XCTAssertEqual(try audit.events().last?.outcome, .failed)
        }
    }
    func testCancellationStopsBeforeAnotherRange() throws {
        final class CancelFlag: @unchecked Sendable {
            let lock = NSLock(); var cancelled = false
            func cancel() { lock.lock(); cancelled = true; lock.unlock() }
            func check() throws { lock.lock(); defer { lock.unlock() }; if cancelled { throw ChainError.cancelled } }
        }
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit()), flag = CancelFlag()
        for value in ["synthetic-breached-password", "synthetic-unseen-password"] {
            try store.insert(SecretItem(label: "Synthetic", category: .password, fields: ["password": value]))
        }
        var calls = 0
        XCTAssertThrowsError(try access.withOperationCheckpoint({ try flag.check() }) {
            try access.passwordHealth(caller: .human, breachLookup: { _, checkpoint in
                calls += 1; flag.cancel(); try checkpoint(); return Data()
            })
        }) { XCTAssertEqual($0 as? ChainError, .cancelled) }
        XCTAssertEqual(calls, 1)
    }
}
