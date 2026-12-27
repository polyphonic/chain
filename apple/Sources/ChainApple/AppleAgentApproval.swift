#if os(macOS)
import Foundation
import LocalAuthentication
import Synchronization
import ChainCore

/// Synchronous adapter for the CLI's serial MCP worker, never a GUI main thread.
/// An MCP host cannot return an approval: only LocalAuthentication can do so.
public enum AppleAgentApproval {
    public static func authorize(_ request: AgentAccessRequest, cancelled: () -> Bool = { false }) throws {
        // No values/URLs enter this prompt. Control/bidi characters cannot spoof its structure.
        let label = String(request.item.label.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) && !CharacterSet.illegalCharacters.contains($0) && !((0x202A...0x202E).contains($0.value) || (0x2066...0x2069).contains($0.value)) }.prefix(80).map(Character.init))
        let reason = "Chain: \(request.agent) wants to read ‘\(request.field)’ from ‘\(label)’ (\(request.item.id.uuidString.prefix(8))). Allow once? The agent may keep the value."
        try approve(reason, cancelled: cancelled)
    }

    public static func authorizeGit(_ review: String, cancelled: () -> Bool) throws {
        try authorizeChainpass(review, cancelled: cancelled)
    }

    public static func authorizeChainpass(_ review: String, cancelled: () -> Bool) throws {
        try approve("Chainpass: " + review, cancelled: cancelled)
    }

    private static func approve(_ reason: String, cancelled: () -> Bool) throws {
        guard !cancelled() else { throw ChainError.cancelled }
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedCancelTitle = "Deny Access"
        context.localizedFallbackTitle = "Use Mac Password"
        defer { context.invalidate() }
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else { throw ChainError.authenticationRequired }
        let done = DispatchSemaphore(value: 0), approved = Mutex(false)
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, _ in
            approved.withLock { $0 = success }; done.signal()
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(60))
        while done.wait(timeout: .now() + 0.1) == .timedOut {
            guard !cancelled() else { throw ChainError.cancelled }
            guard ContinuousClock.now < deadline else { throw ChainError.authenticationRequired }
        }
        guard !cancelled(), approved.withLock({ $0 }) else { throw ChainError.authenticationRequired }
    }
}
#endif
