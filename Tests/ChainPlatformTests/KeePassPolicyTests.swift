import Foundation
import XCTest
@testable import ChainApple
@testable import ChainCLI
import ChainCore

final class KeePassPolicyTests: XCTestCase {
    private func frame(_ vault: UUID) -> Data {
        withUnsafeBytes(of: vault.uuid) { Data($0) }
    }

    private func replies(_ frames: Data, rejected: Bool, check: (UUID) throws -> Void) throws -> Data {
        let input = Pipe(), output = Pipe()
        try input.fileHandleForWriting.write(contentsOf: frames)
        try input.fileHandleForWriting.close()
        func run() throws {
            try KeePassPolicy.serve(input: input.fileHandleForReading, output: output.fileHandleForWriting, check: check)
        }
        if rejected { XCTAssertThrowsError(try run()) }
        else { try run() }
        try output.fileHandleForWriting.close()
        return try output.fileHandleForReading.readToEnd() ?? Data()
    }

    func testEveryDecisionChecksTheSameVaultAndRevocationEndsTheChannel() throws {
        let vault = UUID(), request = frame(vault)
        var checks = 0
        let result = try replies(request + request + request + request, rejected: true) { id in
            XCTAssertEqual(id, vault)
            checks += 1
            if checks == 3 { throw ChainError.denied }
        }
        XCTAssertEqual(checks, 3)
        XCTAssertEqual(result, Data("YY".utf8))
    }

    func testChangedRegistrationAndMalformedFramesCannotRequestPermission() throws {
        let vault = UUID(), request = frame(vault)
        for bad in [Data(repeating: 0, count: 16), Data(request.prefix(15)), frame(UUID())] {
            var checks = 0
            let result = try replies(request + bad, rejected: true) { id in
                checks += 1
                XCTAssertEqual(id, vault)
            }
            XCTAssertEqual(checks, 1)
            XCTAssertEqual(result, Data("Y".utf8))
        }
        XCTAssertEqual(try replies(Data(), rejected: false) { _ in XCTFail() }, Data())
    }

    func testOrdinaryTestProcessCannotProvideOrRequestDevicePolicy() {
        XCTAssertThrowsError(try MacAgentAccess())
        XCTAssertThrowsError(try KeePassPolicy.serveTerminal())
        XCTAssertThrowsError(try KeePassPolicy.serveHistory())
    }

    @MainActor func testOwnerCommandsKeepDeviceAndRegistrationPermissionsIndependent() async throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let policy = MacAgentAccess(directory: root), id = UUID()
        var approvals = 0, registered = true
        @discardableResult func run(_ command: String, device: Bool = false) async throws -> JSONValue {
            try await ChainCLI.agentAccess(command, device: device, vault: nil, db: device ? nil : id,
                policy: policy, registered: { registered && $0 == id }, authorize: { _ in approvals += 1 })
        }
        let initial = try await run("status")
        XCTAssertEqual(initial.object?["active"], .bool(false))
        XCTAssertEqual(approvals, 0)
        XCTAssertThrowsError(try policy.requireEnabled(for: id, in: .keepass))
        try await run("pause", device: true)
        let paused = try await run("enable")
        XCTAssertEqual(paused.object?["vaultEnabled"], .bool(true))
        XCTAssertEqual(paused.object?["active"], .bool(false))
        XCTAssertThrowsError(try policy.requireEnabled(for: id, in: .keepass))
        try await run("resume", device: true)
        try policy.requireEnabled(for: id, in: .keepass)
        XCTAssertThrowsError(try policy.requireEnabled(for: id, in: .keychain))
        XCTAssertThrowsError(try policy.requireEnabled(for: UUID(), in: .keepass))
        registered = false
        try await run("disable")
        XCTAssertThrowsError(try policy.requireEnabled(for: id, in: .keepass))
        XCTAssertEqual(approvals, 4)
    }

    @MainActor func testFailedApprovalAndRegistrationRemovalDuringPromptDenyAccess() async throws {
        let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let policy = MacAgentAccess(directory: root), id = UUID()
        for cancelled in [true, false] {
            var present = true
            do {
                _ = try await ChainCLI.agentAccess("enable", device: false, vault: id, db: nil,
                    policy: policy, registered: { _ in present }, authorize: { reason in
                        XCTAssertTrue(reason.contains(id.uuidString))
                        if cancelled { throw ChainError.cancelled }
                        present = false
                    })
                XCTFail("Permission changed without a valid approval")
            } catch let error as ChainError {
                XCTAssertEqual(error, cancelled ? .cancelled : .notFound)
            }
            XCTAssertFalse(policy.vaultEnabled(id, in: .keychain))
        }
    }
}
