import XCTest
import Vision
import ImageIO
import CoreImage
import ChainCore
import ChainApple
@testable import ChainCLI

final class WiFiQRTests: XCTestCase {
    private func decode(_ data: Data) throws -> String? {
        let request = VNDetectBarcodesRequest(); request.symbologies = [.qr]
        try VNImageRequestHandler(data: data).perform([request])
        XCTAssertEqual(request.results?.count, 1)
        return request.results?.first?.payloadStringValue
    }
    func testAppleQRRoundTripsPNGAndTerminalCellsWithoutLeakingOtherFields() throws {
        let fields = ["ssid": "Café;\\\"", "authentication": "WPA", "password": "synthetic-secret", "hidden": "true", "notes": "not-in-qr"]
        let item = try CredentialRecord(label: "Synthetic Wi-Fi", category: .wifi, fields: fields).item()
        let credential = try WiFiCredential(item: item), qr = try WiFiQRCode(credential)
        XCTAssertEqual(try decode(qr.png), credential.qrPayload)
        XCTAssertFalse(credential.qrPayload.contains("not-in-qr"))
        // Independently reconstruct the terminal's half-block raster and decode it.
        let width = qr.width, height = qr.lines.count * 2
        var pixels = [UInt8](repeating: 255, count: width * height)
        for (row, line) in qr.lines.enumerated() {
            XCTAssertEqual(line.count, width)
            for (x, cell) in line.enumerated() {
                if cell == "█" || cell == "▀" { pixels[row * 2 * width + x] = 0 }
                if cell == "█" || cell == "▄" { pixels[(row * 2 + 1) * width + x] = 0 }
            }
        }
        let provider = try XCTUnwrap(CGDataProvider(data: Data(pixels) as CFData))
        let image = try XCTUnwrap(CGImage(width: width, height: height, bitsPerComponent: 8, bitsPerPixel: 8,
            bytesPerRow: width, space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGBitmapInfo(rawValue: 0), provider: provider, decode: nil, shouldInterpolate: false, intent: .defaultIntent))
        let canvas = CIImage(cgImage: image).transformed(by: .init(scaleX: 8, y: 8))
        let scaled = try XCTUnwrap(CIContext(options: [.useSoftwareRenderer: true]).createCGImage(canvas, from: canvas.extent))
        let data = NSMutableData()
        let output = try XCTUnwrap(CGImageDestinationCreateWithData(data, "public.png" as CFString, 1, nil))
        CGImageDestinationAddImage(output, scaled, nil); XCTAssertTrue(CGImageDestinationFinalize(output))
        XCTAssertEqual(try decode(data as Data), credential.qrPayload)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("network.png")
        try AttachmentExport.write(qr.png, to: file)
        XCTAssertEqual(try decode(Data(contentsOf: file)), credential.qrPayload)
        XCTAssertThrowsError(try AttachmentExport.write(qr.png, to: file))
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue, 0o600)
    }
}
