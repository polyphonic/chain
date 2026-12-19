import Foundation
import LocalAuthentication
import Security
import ChainCore

public struct AppleDeviceAuthenticator: HumanAuthenticator {
    private let policy: LAPolicy
    private var vaultPasswordRequested: Bool?
    private var vaultID: UUID?
    public init(policy: LAPolicy = .deviceOwnerAuthentication) { self.policy = policy }

    /// Interactive vault unlocks have a password-only choice and a weekly reminder.
    /// The date selects an OS prompt; it never authorizes access.
    public static func vaultUnlock(policy: LAPolicy = .deviceOwnerAuthentication, usePassword: Bool = false, vaultID: UUID? = nil) -> Self {
        var authenticator = Self(policy: policy)
        authenticator.vaultPasswordRequested = usePassword
        authenticator.vaultID = vaultID
        return authenticator
    }

    static func verifiedKey(for vaultID: UUID?) -> String {
        let prefix = "chain.lastDevicePasswordVerification"
        return vaultID.map { prefix + "." + $0.uuidString.lowercased() } ?? prefix
    }
    static func passwordDue(lastVerified: Date?, now: Date) -> Bool {
        guard let lastVerified else { return true }
        return !(0 ..< 7 * 24 * 3600).contains(now.timeIntervalSince(lastVerified))
    }
    public static var vaultPasswordDue: Bool {
        vaultPasswordDue(for: nil)
    }
    public static func vaultPasswordDue(for vaultID: UUID?) -> Bool {
        passwordDue(lastVerified: UserDefaults.standard.object(forKey: verifiedKey(for: vaultID)) as? Date, now: Date())
    }
    @MainActor public func authenticate() async throws {
        try await authenticate(cancelled: { Task.isCancelled })
    }
    @MainActor public func authenticate(reason: String = "Authorize Chain to access or manage your secrets",
                                        cancelled: @escaping @MainActor () -> Bool) async throws {
        guard !cancelled() else { throw ChainError.cancelled }
        let context = LAContext()
        // Apple evaluates available biometry first and owns the password fallback.
        // Cancellation stays cancellation; never collect the macOS password ourselves.
        #if os(macOS)
        context.localizedFallbackTitle = "Use Mac Password"
        #else
        context.localizedFallbackTitle = "Use Device Passcode"
        #endif
        context.localizedCancelTitle = vaultPasswordRequested == nil ? "Cancel" : "Keep Locked"
        context.touchIDAuthenticationAllowableReuseDuration = 0
        let cancellation = Task { @MainActor in
            while !Task.isCancelled {
                do { try await Task.sleep(nanoseconds: 100_000_000) } catch { return }
                if cancelled() { context.invalidate(); return }
            }
        }
        defer { cancellation.cancel(); context.invalidate() }
        let requiresPassword = vaultPasswordRequested.map { $0 || Self.vaultPasswordDue(for: vaultID) } ?? false
        do {
            if requiresPassword {
                guard let control = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .devicePasscode, nil) else {
                    throw ChainError.authenticationRequired
                }
                guard try await context.evaluateAccessControl(control, operation: .useItem, localizedReason: "Enter your Mac login password to unlock Chain") else {
                    throw ChainError.authenticationRequired
                }
            } else {
                guard context.canEvaluatePolicy(policy, error: nil),
                      try await context.evaluatePolicy(policy, localizedReason: reason) else { throw ChainError.authenticationRequired }
            }
        } catch { throw cancelled() ? ChainError.cancelled : ChainError.authenticationRequired }
        guard !cancelled() else { throw ChainError.cancelled }
        if requiresPassword { UserDefaults.standard.set(Date(), forKey: Self.verifiedKey(for: vaultID)) }
    }
}
