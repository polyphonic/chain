import Foundation
import LocalAuthentication
import ChainCore

public struct AppleDeviceAuthenticator: HumanAuthenticator {
    private let policy: LAPolicy
    public init(policy: LAPolicy = .deviceOwnerAuthentication) { self.policy = policy }
    @MainActor public func authenticate() async throws {
        try await authenticate(cancelled: { Task.isCancelled })
    }
    @MainActor public func authenticate(cancelled: @escaping @MainActor () -> Bool) async throws {
        guard !cancelled() else { throw ChainError.cancelled }
        let context = LAContext()
        // Apple evaluates available biometry first and owns the password fallback.
        // Cancellation stays cancellation; never collect the macOS password ourselves.
        #if os(macOS)
        context.localizedFallbackTitle = "Use Mac Password"
        #else
        context.localizedFallbackTitle = "Use Device Passcode"
        #endif
        context.localizedCancelTitle = "Keep Locked"
        context.touchIDAuthenticationAllowableReuseDuration = 0
        let cancellation = Task { @MainActor in
            while !Task.isCancelled {
                do { try await Task.sleep(nanoseconds: 100_000_000) } catch { return }
                if cancelled() { context.invalidate(); return }
            }
        }
        defer { cancellation.cancel(); context.invalidate() }
        var error: NSError?
        guard context.canEvaluatePolicy(policy, error: &error) else { throw ChainError.authenticationRequired }
        do {
            guard try await context.evaluatePolicy(policy, localizedReason: "Authorize Chain to access or manage your secrets") else { throw ChainError.authenticationRequired }
        } catch { throw cancelled() ? ChainError.cancelled : ChainError.authenticationRequired }
        guard !cancelled() else { throw ChainError.cancelled }
    }
}
