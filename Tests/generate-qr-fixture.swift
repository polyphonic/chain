// Regenerate only the explicitly synthetic PTY test image. Run from repo root.
import Foundation
import CoreImage
import ImageIO

let uri = "otpauth://totp/Example:synthetic?secret=JBSWY3DPEHPK3PXP&issuer=Example"
let filter = CIFilter(name: "CIQRCodeGenerator")!
filter.setValue(Data(uri.utf8), forKey: "inputMessage")
filter.setValue("M", forKey: "inputCorrectionLevel")
let code = filter.outputImage!.transformed(by: CGAffineTransform(scaleX: 6, y: 6))
let rect = CGRect(x: 0, y: 0, width: code.extent.width + 64, height: code.extent.height + 64)
let background = CIImage(color: CIColor(red: 1, green: 1, blue: 1)).cropped(to: rect)
let image = code.transformed(by: CGAffineTransform(translationX: 32, y: 32)).composited(over: background)
let cgImage = CIContext(options: [.useSoftwareRenderer: true]).createCGImage(image, from: rect)!
let output = URL(fileURLWithPath: "Tests/Fixtures/totp-synthetic.png")
try FileManager.default.createDirectory(at: output.deletingLastPathComponent(), withIntermediateDirectories: true)
let destination = CGImageDestinationCreateWithURL(output as CFURL, "public.png" as CFString, 1, nil)!
CGImageDestinationAddImage(destination, cgImage, nil)
guard CGImageDestinationFinalize(destination) else { fatalError("Synthetic fixture generation failed") }
print("Wrote synthetic QR test fixture")
