import Foundation
import CoreGraphics
import ImageIO
import Vision
#if !CHAIN_QR_STANDALONE
import ChainCore
#endif

/// Local image decoding only. The caller owns authentication, consent and saving.
/// No camera, network, clipboard, temporary image or credential storage is used.
public enum TOTPQRCode {
    public static let maximumBytes = 2 * 1024 * 1024
    public static let maximumDimension = 2048

    /// Accept one PNG/JPEG image containing one standard otpauth TOTP QR code.
    /// Call off the UI actor. Cancellation/deadlines are checked between native
    /// calls; a synchronous ImageIO/Vision call cannot be forcibly interrupted.
    #if !CHAIN_QR_STANDALONE
    public static func decode(_ data: Data, checkpoint: () throws -> Void = {}) throws -> TOTPCredential {
        try withPayload(data, checkpoint: checkpoint) { try TOTPCredential(uri: $0) }
    }
    #endif

    // The terminal supplies the same image and file checks to its Rust TOTP parser.
    static func withPayload<T>(_ data: Data, checkpoint: () throws -> Void,
                               parse: (String) throws -> T) throws -> T {
        let deadline = ContinuousClock.now + .seconds(10)
        func check() throws {
            guard !Task.isCancelled else { throw ChainError.cancelled }
            guard ContinuousClock.now < deadline else { throw ChainError.expired }
            try checkpoint()
        }
        do {
            try check()
            let png = data.starts(with: [137, 80, 78, 71, 13, 10, 26, 10])
            let jpeg = data.starts(with: [255, 216, 255])
            guard !data.isEmpty, data.count <= maximumBytes, png || jpeg,
                  let source = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary),
                  CGImageSourceGetStatus(source) == .statusComplete,
                  CGImageSourceGetCount(source) == 1,
                  let type = CGImageSourceGetType(source) as String?,
                  type == (png ? "public.png" : "public.jpeg"),
                  let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
                  let width = properties[kCGImagePropertyPixelWidth] as? Int,
                  let height = properties[kCGImagePropertyPixelHeight] as? Int,
                  (1...maximumDimension).contains(width), (1...maximumDimension).contains(height)
            else { throw ChainError.invalidInput }
            try check()
            guard let image = CGImageSourceCreateImageAtIndex(source, 0, [kCGImageSourceShouldCacheImmediately: true] as CFDictionary),
                  image.width == width, image.height == height,
                  CGImageSourceGetStatusAtIndex(source, 0) == .statusComplete else { throw ChainError.invalidInput }
            let rawOrientation = (properties[kCGImagePropertyOrientation] as? UInt32) ?? 1
            guard let orientation = CGImagePropertyOrientation(rawValue: rawOrientation) else { throw ChainError.invalidInput }
            try check()
            let request = VNDetectBarcodesRequest()
            request.revision = VNDetectBarcodesRequestRevision3
            request.symbologies = [.qr]
            try VNImageRequestHandler(cgImage: image, orientation: orientation, options: [:]).perform([request])
            try check()
            guard let results = request.results, results.count == 1,
                  let uri = results.first?.payloadStringValue else { throw ChainError.invalidInput }
            let credential = try parse(uri)
            try check()
            return credential
        } catch let error as ChainError { throw error }
        catch { throw ChainError.invalidInput }
    }
}
