import Foundation

/// The main actor invalidates this token while the backend actor is in native
/// I/O. Only the boolean is mutable, and every access to it holds the lock.
/// No store, credential, callback or actor-isolated state crosses this boundary.
final class OwnerOperationGate: @unchecked Sendable {
    private let lock = NSLock()
    private var invalidated = false
    private let deadline: ContinuousClock.Instant

    init(timeout: TimeInterval) {
        deadline = ContinuousClock.now.advanced(by: .seconds(max(0, timeout)))
    }
    func invalidate() {
        lock.lock(); defer { lock.unlock() }
        invalidated = true
    }
    func check() throws {
        if Task.isCancelled { throw ChainError.cancelled }
        lock.lock(); defer { lock.unlock() }
        guard !invalidated, ContinuousClock.now < deadline else { throw ChainError.authenticationRequired }
    }
}
