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
        XCTAssertThrowsError(try MacAgentAccess.keepassPolicy())
        XCTAssertThrowsError(try KeePassPolicy.serveTerminal())
        XCTAssertThrowsError(try KeePassPolicy.serveHistory())
    }
}
