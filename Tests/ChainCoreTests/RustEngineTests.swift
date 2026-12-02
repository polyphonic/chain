import XCTest
import Foundation
import Crypto
@testable import ChainCore

final class RustEngineTests: XCTestCase {
    func testBuildSelectionIsExplicit() {
        XCTAssertEqual(TOTP.implementation, "rust")
    }

    func testSyntheticDiagnosticRequiresSelectedEngine() throws {
        let report = try EngineDiagnostics.selfTest()
        XCTAssertEqual(report.implementation, TOTP.implementation)
        XCTAssertEqual(report.vectors, 18)
        XCTAssertEqual(report.policyChecks, 57)
        XCTAssertEqual(report.recordChecks, 14)
        XCTAssertTrue(report.passed && report.synthetic)
        XCTAssertFalse(report.storageAccessed)
        XCTAssertNoThrow(try EngineDiagnostics.selfTest(requireRust: true))
    }

    func testEngineMatchesIndependentSwiftHMACAcrossProfiles() throws {
        // Synthetic keys only. Keep the reference in tests, not a runtime fallback.
        let seeds = [("JBSWY3DPEHPK3PXP", Data([0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef])),
                     ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Data("12345678901234567890".utf8)),
                     (String(repeating: "A", count: 1024), Data(repeating: 0, count: 640))]
        for (seed, bytes) in seeds {
            let key = SymmetricKey(data: bytes)
            for algorithm in [TOTP.Algorithm.sha1, .sha256, .sha512] {
                for period in [1, 30, 60, 300] {
                    for digits in [6, 8] {
                        for seconds in [0.0, 29.999, 30, 59.999, 60, 1_234_567_890, 20_000_000_000] {
                            var counter = UInt64(seconds / Double(period)).bigEndian
                            let message = withUnsafeBytes(of: &counter) { Data($0) }
                            let digest: [UInt8]
                            switch algorithm {
                            case .sha1: digest = Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
                            case .sha256: digest = Array(HMAC<SHA256>.authenticationCode(for: message, using: key))
                            case .sha512: digest = Array(HMAC<SHA512>.authenticationCode(for: message, using: key))
                            }
                            let offset = Int(digest.last! & 15)
                            let value = digest[offset..<(offset + 4)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) } & 0x7fff_ffff
                            let expected = String(format: "%0*u", digits, value % (digits == 6 ? 1_000_000 : 100_000_000))
                            XCTAssertEqual(try TOTP.code(base32: seed, time: Date(timeIntervalSince1970: seconds), period: period, digits: digits, algorithm: algorithm), expected)
                        }
                    }
                }
            }
        }
    }

    func testInvalidProfileNeverProducesCode() {
        for time in [-1.0, .nan, .infinity, -.infinity, Double(UInt64.max / 2)] {
            XCTAssertThrowsError(try TOTP.code(base32: "JBSWY3DPEHPK3PXP", time: Date(timeIntervalSince1970: time)))
        }
        for seed in ["", "A", "JBSWY3DPEHPK3PXP!", String(repeating: "A", count: 1025)] {
            XCTAssertThrowsError(try TOTP.code(base32: seed))
        }
    }
}
