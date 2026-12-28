import Foundation

public enum VaultDefaults {
    public static let defaultID = UUID(uuidString: "00000000-0000-0000-0000-000000000002")!
}

public protocol VaultCatalog {
    func vaults() throws -> [VaultDescriptor]
}

/// Hosts authenticate before asserting Caller.human. This does not grant agent access.
public protocol HumanAuthenticator {
    @MainActor func authenticate() async throws
}

/// Authentication receipts use the same ordering on every platform. A failed
/// completion receipt prevents a host from proceeding even after OS approval.
public enum HumanAuthentication {
    @MainActor public static func authorize(_ controller: AccessController,
                                            using authenticator: any HumanAuthenticator) async throws {
        try await authorize(controller, evaluate: { try await authenticator.authenticate() })
    }

    @MainActor public static func authorize(_ controller: AccessController,
                                            evaluate: @MainActor () async throws -> Void) async throws {
        try await authorize(record: { outcome, request in try controller.record(.human, .authentication, outcome, request: request) }, evaluate: evaluate)
    }

    @MainActor public static func authorize(record: @MainActor (AuditOutcome, UUID) async throws -> Void,
                                            evaluate: @MainActor () async throws -> Void) async throws {
        let request = UUID()
        try await record(.started, request)
        do { try await evaluate(); try Task.checkCancellation() }
        catch {
            try await record(.denied, request)
            throw error is CancellationError ? ChainError.cancelled : (error as? ChainError) ?? .authenticationRequired
        }
        try await record(.succeeded, request)
    }
}

/// Native formats are backend capabilities, independent of the portable record format.
/// Implementations must authenticate the complete archive before returning plaintext.
public protocol RecoveryEngine {
    func encrypt(_ data: Data, to destination: URL, password: String) throws
    func decrypt(_ source: URL, password: String) throws -> Data
}

public struct AuditRotation: Codable, Sendable {
    public let rotated: Bool
    public let archivedSegments: Int
    public init(rotated: Bool, archivedSegments: Int) {
        self.rotated = rotated; self.archivedSegments = archivedSegments
    }
}

public protocol RotatingAuditSink: AuditSink {
    func rotate() throws -> AuditRotation
}
