import XCTest
@testable import ChainCore

final class PlatformTests: XCTestCase {
    final class RecoverySpy: RecoveryEngine {
        var bytes = Data()
        var encryptions = 0
        var decryptions = 0
        var corruptReadback = false
        func encrypt(_ data: Data, to destination: URL, password: String) throws {
            encryptions += 1; bytes = data
        }
        func decrypt(_ source: URL, password: String) throws -> Data {
            decryptions += 1
            return corruptReadback ? Data("corrupt".utf8) : bytes
        }
    }
    func testRecoveryUsesInjectedEngineAndVerifiesReadbackBeforeSuccess() throws {
        let engine = RecoverySpy(), audit = MemoryAudit()
        let vault = OwnedVault(store: MemoryStore(), audit: audit, recovery: engine)
        _ = try vault.initialize(caller: .human)
        _ = try vault.access.create(SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"]), caller: .human)
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("unused-spy-archive")
        XCTAssertTrue(try vault.access.backup(to: path, password: "synthetic", caller: .human).verified)
        XCTAssertEqual(engine.encryptions, 1); XCTAssertEqual(engine.decryptions, 1)
        let destination = OwnedVault(store: MemoryStore(), audit: MemoryAudit(), recovery: engine)
        _ = try destination.initialize(caller: .human)
        XCTAssertEqual(try destination.access.restoreArchive(from: path, password: "synthetic", caller: .human).insert.count, 1)
        XCTAssertTrue(try destination.access.list(.human).isEmpty)
        _ = try destination.access.restoreArchive(from: path, password: "synthetic", apply: true, caller: .human)
        XCTAssertEqual(try destination.access.list(.human).count, 1)
        engine.corruptReadback = true
        XCTAssertThrowsError(try vault.access.backup(to: path, password: "synthetic", caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .storageFailure)
        }
        XCTAssertEqual(try audit.events().last?.outcome, .failed)
        let count = engine.encryptions
        XCTAssertThrowsError(try vault.access.backup(to: path, password: "synthetic", caller: .agent("a")))
        XCTAssertEqual(engine.encryptions, count)
    }
    func testAbsentNativeCapabilitiesFailClosed() throws {
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("unused-unsupported-archive")
        XCTAssertThrowsError(try access.backup(to: path, password: "synthetic", caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .unsupported)
        }
        XCTAssertThrowsError(try access.restoreArchive(from: path, password: "synthetic", caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .unsupported)
        }
    }
    func testRotationUsesCapabilityWithoutDependingOnFileAudit() throws {
        final class Rotating: RotatingAuditSink {
            let base = MemoryAudit()
            var rotations = 0
            func append(_ event: AuditEvent) throws { try base.append(event) }
            func events() throws -> [AuditEvent] { try base.events() }
            func rotate() throws -> AuditRotation { rotations += 1; return AuditRotation(rotated: true, archivedSegments: rotations) }
        }
        let audit = Rotating()
        let controller = AccessController(store: MemoryStore(), audit: audit)
        XCTAssertThrowsError(try controller.rotateAudit(caller: .agent("a")))
        XCTAssertEqual(audit.rotations, 0)
        XCTAssertEqual(try controller.rotateAudit(caller: .human).archivedSegments, 1)
        XCTAssertEqual(try audit.events().map(\.outcome), [.started, .succeeded])
    }
    @MainActor func testAuthenticatorProtocolFailureCannotProceedToMetadataRead() async throws {
        struct Denied: HumanAuthenticator {
            func authenticate() async throws { throw ChainError.authenticationRequired }
        }
        let audit = MemoryAudit(), access = AccessController(store: MemoryStore(), audit: audit)
        do {
            try await HumanAuthentication.authorize(access, using: Denied())
            _ = try access.list(.human)
            XCTFail("Denied authentication reached vault metadata")
        } catch { XCTAssertEqual(error as? ChainError, .authenticationRequired) }
        XCTAssertEqual(try audit.events().map(\.operation), [.authentication, .authentication])
        XCTAssertEqual(try audit.events().map(\.outcome), [.started, .denied])
    }
}
