import Foundation
import CoreImage
import ImageIO
#if !CHAIN_QR_STANDALONE
import ChainCore
#endif

/// Apple generates the QR symbol; Chain only adds its quiet zone and renders pixels.
public struct WiFiQRCode {
    public let png: Data
    public let lines: [String]
    public let width: Int
    #if !CHAIN_QR_STANDALONE
    public init(_ credential: WiFiCredential) throws { try self.init(payload: credential.qrPayload) }
    #endif
    /// Renders an already validated `WiFiCredential.qrPayload`.
    public init(payload: String) throws {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { throw ChainError.unsupported }
        filter.setValue(Data(payload.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let symbol = filter.outputImage else { throw ChainError.invalidInput }
        let size = Int(symbol.extent.width) + 8
        let rect = CGRect(x: 0, y: 0, width: size, height: size)
        let white = CIImage(color: CIColor(red: 1, green: 1, blue: 1)).cropped(to: rect)
        let canvas = symbol.transformed(by: .init(translationX: 4, y: 4)).composited(over: white)
        let context = CIContext(options: [.useSoftwareRenderer: true])
        guard let small = context.createCGImage(canvas, from: rect),
              let large = context.createCGImage(canvas.transformed(by: .init(scaleX: 8, y: 8)), from: CGRect(x: 0, y: 0, width: size * 8, height: size * 8)) else { throw ChainError.processFailed }
        let data = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(data, "public.png" as CFString, 1, nil) else { throw ChainError.processFailed }
        CGImageDestinationAddImage(destination, large, nil)
        guard CGImageDestinationFinalize(destination) else { throw ChainError.processFailed }
        png = data as Data; width = size
        var pixels = [UInt8](repeating: 255, count: size * size)
        let drawn = pixels.withUnsafeMutableBytes { bytes -> Bool in
            guard let drawing = CGContext(data: bytes.baseAddress, width: size, height: size, bitsPerComponent: 8,
                bytesPerRow: size, space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue) else { return false }
            drawing.interpolationQuality = .none; drawing.draw(small, in: rect); return true
        }
        guard drawn else { throw ChainError.processFailed }
        var lines: [String] = []
        for y in stride(from: 0, to: size, by: 2) {
            var line = ""
            for x in 0..<size {
                let top = pixels[y * size + x] < 128
                let bottom = y + 1 < size && pixels[(y + 1) * size + x] < 128
                line += top ? (bottom ? "█" : "▀") : (bottom ? "▄" : " ")
            }
            lines.append(line)
        }
        self.lines = lines
    }
}
