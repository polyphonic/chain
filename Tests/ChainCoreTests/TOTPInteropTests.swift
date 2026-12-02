import XCTest
@testable import ChainCore

final class TOTPInteropTests: XCTestCase {
    private struct Vectors: Decodable {
        let generator: String
        let synthetic: Bool
        let profiles: [Profile]
        struct Profile: Decodable {
            let algorithm: TOTP.Algorithm
            let digits: Int
            let period: Int
            let secret: String
            let issuer: String
            let account: String
            let uri: String
            let codes: [Code]
        }
        struct Code: Decodable { let time: TimeInterval; let code: String }
    }
    func testIndependentAuthenticatorManualAndURIProfilesAtTimeBoundaries() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Fixtures/totp-pyotp.json")
        let vectors = try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
        XCTAssertTrue(vectors.synthetic); XCTAssertEqual(vectors.generator, "PyOTP 2.10.0")
        XCTAssertEqual(vectors.profiles.count, 12)
        for profile in vectors.profiles {
            let manual = try TOTPCredential(secret: profile.secret, algorithm: profile.algorithm, digits: profile.digits, period: profile.period, issuer: profile.issuer, account: profile.account)
            let imported = try TOTPCredential(uri: profile.uri)
            XCTAssertEqual(imported.algorithm, profile.algorithm); XCTAssertEqual(imported.digits, profile.digits)
            XCTAssertEqual(imported.period, profile.period); XCTAssertEqual(imported.issuer, profile.issuer)
            XCTAssertEqual(imported.account, profile.account)
            let stored = try TOTPCredential(item: imported.item(label: "Synthetic OTP"))
            for expected in profile.codes {
                for credential in [manual, imported, stored] {
                    XCTAssertEqual(try credential.code(time: Date(timeIntervalSince1970: expected.time)), expected.code)
                }
            }
        }
    }
}
