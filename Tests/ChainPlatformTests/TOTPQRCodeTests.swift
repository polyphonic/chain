import XCTest
import CoreImage
import ImageIO
import ChainCore
@testable import ChainApple

final class TOTPQRCodeTests: XCTestCase {
    private let uri = "otpauth://totp/Example:synthetic?secret=JBSWY3DPEHPK3PXP&issuer=Example"

    func testIndependentAuthenticatorQRProfilesMatchReferenceCodes() throws {
        struct Vectors: Decodable {
            struct Code: Decodable { let time: TimeInterval; let code: String }
            struct Profile: Decodable { let uri: String; let codes: [Code] }
            let profiles: [Profile]
        }
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Fixtures/totp-pyotp.json")
        let vectors = try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
        XCTAssertEqual(vectors.profiles.count, 12)
        for profile in vectors.profiles {
            let decoded = try TOTPQRCode.decode(image([profile.uri]))
            for expected in profile.codes {
                XCTAssertEqual(try decoded.code(time: Date(timeIntervalSince1970: expected.time)), expected.code)
            }
        }
    }

    private func image(_ messages: [String], type: String = "public.png", size: CGSize? = nil) throws -> Data {
        var codes: [CIImage] = []
        for message in messages {
            let filter = try XCTUnwrap(CIFilter(name: "CIQRCodeGenerator"))
            filter.setValue(Data(message.utf8), forKey: "inputMessage")
            filter.setValue("M", forKey: "inputCorrectionLevel")
            codes.append(try XCTUnwrap(filter.outputImage).transformed(by: CGAffineTransform(scaleX: 6, y: 6)))
        }
        let dimensions = size ?? CGSize(width: codes.reduce(32) { $0 + $1.extent.width + 32 },
                                        height: (codes.map(\.extent.height).max() ?? 32) + 64)
        let rect = CGRect(origin: .zero, size: dimensions)
        var canvas = CIImage(color: CIColor(red: 1, green: 1, blue: 1)).cropped(to: rect)
        var x = 32.0
        for code in codes {
            canvas = code.transformed(by: CGAffineTransform(translationX: x, y: 32)).composited(over: canvas)
            x += code.extent.width + 32
        }
        let context = CIContext(options: [.useSoftwareRenderer: true])
        let cgImage = try XCTUnwrap(context.createCGImage(canvas, from: rect))
        let output = NSMutableData()
        let destination = try XCTUnwrap(CGImageDestinationCreateWithData(output, type as CFString, 1, nil))
        CGImageDestinationAddImage(destination, cgImage, nil)
        XCTAssertTrue(CGImageDestinationFinalize(destination))
        return output as Data
    }

    func testPNGAndJPEGDecodeLocallyAndPreserveTheProfile() throws {
        for type in ["public.png", "public.jpeg"] {
            let profile = try TOTPQRCode.decode(image([uri], type: type))
            XCTAssertEqual(profile.secret, "JBSWY3DPEHPK3PXP")
            XCTAssertEqual(profile.issuer, "Example"); XCTAssertEqual(profile.account, "synthetic")
            XCTAssertEqual(profile.algorithm, .sha1); XCTAssertEqual(profile.digits, 6); XCTAssertEqual(profile.period, 30)
            XCTAssertEqual(profile.description, "TOTPCredential(redacted)")
        }
        let input = uri + "&algorithm=SHA512&digits=8&period=60"
        let profile = try TOTPQRCode.decode(image([input]))
        XCTAssertEqual(profile.algorithm, .sha512); XCTAssertEqual(profile.digits, 8); XCTAssertEqual(profile.period, 60)
        XCTAssertEqual(try profile.code(time: Date(timeIntervalSince1970: 59)), try TOTPCredential(uri: input).code(time: Date(timeIntervalSince1970: 59)))
    }

    func testMissingAmbiguousAndUnsupportedPayloadsFailClosed() throws {
        for bytes in try [image([]), image([uri, uri]), image(["https://example.com/synthetic"]),
                          image([uri.replacingOccurrences(of: "totp", with: "hotp")]),
                          image([uri + "&secret=JBSWY3DPEHPK3PXP"])] {
            XCTAssertThrowsError(try TOTPQRCode.decode(bytes)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
        }
    }

    func testUntrustedImageInputHasByteFormatAndPixelBounds() throws {
        let valid = try image([uri])
        let wide = try image([], size: CGSize(width: TOTPQRCode.maximumDimension + 1, height: 8))
        for bytes in [Data(), Data("synthetic-not-an-image".utf8), Data(repeating: 0, count: TOTPQRCode.maximumBytes + 1),
                      Data(valid.prefix(32)), Data(valid.dropLast(20)), wide] {
            XCTAssertThrowsError(try TOTPQRCode.decode(bytes)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
        }
    }

    func testCancellationAndOwnerOnlyStorageRemainSeparate() throws {
        let bytes = try image([uri])
        var checks = 0
        XCTAssertThrowsError(try TOTPQRCode.decode(bytes, checkpoint: {
            checks += 1
            if checks == 4 { throw ChainError.cancelled }
        })) { XCTAssertEqual($0 as? ChainError, .cancelled) }
        XCTAssertEqual(checks, 4) // After Vision returns, before releasing its result.
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let profile = try TOTPQRCode.decode(bytes)
        XCTAssertTrue(try store.summaries().isEmpty)
        let item = try profile.item(label: "Synthetic QR enrollment")
        try access.create(item, caller: .human)
        XCTAssertEqual(try store.read(item.summary.id).fields["value"], profile.secret)
        let grant = try Grant(agent: "synthetic-qr-agent", itemIDs: [item.summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
        XCTAssertThrowsError(try access.grant(grant, caller: .human))
        XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("synthetic-qr-agent")))
    }
}
