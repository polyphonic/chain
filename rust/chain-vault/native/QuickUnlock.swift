import CryptoKit
import Foundation
import LocalAuthentication
import Security

// SecureEnclave.dataRepresentation carries an opaque, hardware-bound handle.
// A fresh LAContext gates every key agreement against the current enrollment.
private final class VaultUnlockHandle {
    let wrappedKey: Data
    let peer: P256.KeyAgreement.PublicKey
    init() throws {
        guard SecureEnclave.isAvailable,
              let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                       [.privateKeyUsage, .biometryCurrentSet], nil)
        else { throw LAError(.biometryNotAvailable) }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: acl)
        wrappedKey = key.dataRepresentation
        peer = P256.KeyAgreement.PrivateKey().publicKey
    }
    func derive(_ target: UnsafeMutablePointer<UInt8>) throws {
        let context = LAContext()
        defer { context.invalidate() }
        context.localizedReason = "Unlock your Chain vault"
        context.touchIDAuthenticationAllowableReuseDuration = 0
        // No prompt has been presented yet. A closed lid can report systemCancel
        // here; only cancellations during the actual key operation are user-facing.
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
            throw LAError(.biometryNotAvailable)
        }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: wrappedKey, authenticationContext: context)
        let shared = try key.sharedSecretFromKeyAgreement(with: peer)
        let wrapping = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(),
            sharedInfo: Data("io.polyphonic.chain.kdbx.quick-unlock".utf8), outputByteCount: 32)
        wrapping.withUnsafeBytes { bytes in
            target.update(from: bytes.bindMemory(to: UInt8.self).baseAddress!, count: 32)
        }
    }
}

@_cdecl("chain_quick_create")
public func chainQuickCreate() -> UnsafeMutableRawPointer? {
    guard let handle = try? VaultUnlockHandle() else { return nil }
    return Unmanaged.passRetained(handle).toOpaque()
}

@_cdecl("chain_quick_key")
public func chainQuickKey(_ handle: UnsafeMutableRawPointer, _ target: UnsafeMutablePointer<UInt8>) -> Int32 {
    do {
        try Unmanaged<VaultUnlockHandle>.fromOpaque(handle).takeUnretainedValue().derive(target)
        return 0
    } catch {
        let code = (error as NSError).code
        return [Int(errSecUserCanceled), LAError.userCancel.rawValue, LAError.systemCancel.rawValue, LAError.appCancel.rawValue].contains(code) ? 1 : 2
    }
}

@_cdecl("chain_quick_release")
public func chainQuickRelease(_ handle: UnsafeMutableRawPointer) {
    Unmanaged<VaultUnlockHandle>.fromOpaque(handle).release()
}
