import Foundation

/// Bounded JSON metadata is encrypted with the record; it is not an authorization policy.
public indirect enum JSONValue: Codable, Equatable, Sendable {
    case null, bool(Bool), integer(Int64), number(Double), string(String)
    case array([JSONValue]), object([String: JSONValue])
    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let v = try? c.decode(Bool.self) { self = .bool(v) }
        else if let v = try? c.decode(Int64.self) { self = .integer(v) }
        else if let v = try? c.decode(Double.self), v.isFinite { self = .number(v) }
        else if let v = try? c.decode(String.self) { self = .string(v) }
        else if let v = try? c.decode([JSONValue].self) { self = .array(v) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let v): try c.encode(v)
        case .integer(let v): try c.encode(v)
        case .number(let v): guard v.isFinite else { throw ChainError.invalidInput }; try c.encode(v)
        case .string(let v): try c.encode(v)
        case .array(let v): try c.encode(v)
        case .object(let v): try c.encode(v)
        }
    }
    public var string: String? { if case .string(let v) = self { return v }; return nil }
    public var object: [String: JSONValue]? { if case .object(let v) = self { return v }; return nil }
    public var bool: Bool? { if case .bool(let v) = self { return v }; return nil }
    public var integer: Int64? { if case .integer(let v) = self { return v }; return nil }
    public var array: [JSONValue]? { if case .array(let v) = self { return v }; return nil }
    public static func encoded<T: Encodable>(_ value: T) throws -> Self { try Codec.decode(Self.self, Codec.encode(value)) }
    public func decoded<T: Decodable>(_ type: T.Type) throws -> T { try Codec.decode(type, Codec.encode(self)) }
}

public enum RecordMetadata {
    public static let maximumBytes = 16_384
    public static func validate(_ metadata: [String: JSONValue]) throws {
        func visit(_ value: JSONValue, depth: Int) throws {
            guard depth <= 8 else { throw ChainError.invalidInput }
            switch value {
            case .object(let rows):
                guard rows.count <= 128, rows.keys.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 128 && !$0.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) }) else { throw ChainError.invalidInput }
                for v in rows.values { try visit(v, depth: depth + 1) }
            case .array(let rows): guard rows.count <= 128 else { throw ChainError.invalidInput }; for v in rows { try visit(v, depth: depth + 1) }
            case .number(let value): guard value.isFinite else { throw ChainError.invalidInput }
            default: break
            }
        }
        try visit(.object(metadata), depth: 0)
        guard try Codec.encode(metadata).count <= maximumBytes else { throw ChainError.invalidInput }
    }
}

public enum RecordRevision {
    /// Tokens are opaque wire bytes, not human text requiring normalization.
    static func matches(_ token: String, expected: String) -> Bool {
        token.utf8.elementsEqual(expected.utf8)
    }
    static func matches(_ summary: ItemSummary, expected: String) throws -> Bool {
        matches(try token(summary), expected: expected)
    }
    /// Revision tokens never hash secret values. Legacy tokens cover only existing summary metadata.
    public static func token(_ summary: ItemSummary) throws -> String {
        return String(decoding: try RustRecord.call(.revisionToken, RustRecord.encoded(summary)), as: UTF8.self)
    }
}

public struct RecordEnvelope: Codable, Sendable, CustomStringConvertible {
    public let item: SecretItem
    public let revision: String
    public var description: String { "RecordEnvelope(redacted)" }
    public init(_ item: SecretItem) throws { self.item = item; revision = try RecordRevision.token(item.summary) }
}
public struct VaultSnapshot: Codable, Sendable, CustomStringConvertible {
    public let records: [RecordEnvelope]
    public let changeToken: String
    public let folders: [VaultFolder]
    public let folderRevision: String?
    public var description: String { "VaultSnapshot(redacted)" }
    public init(records: [RecordEnvelope], changeToken: String, folders: [VaultFolder] = [], folderRevision: String? = nil) { self.records = records; self.changeToken = changeToken; self.folders = folders; self.folderRevision = folderRevision }
}

/// The audit store could not be opened, so the requested operation never started.
public struct AuditUnavailable: Error, Sendable {
    public var code: ChainError { .auditFailure }
    public init() {}
}

public struct MachineError: Codable, Sendable {
    public let code: String
    public let message: String
    public let mayHaveCommitted: Bool
    public let importProgress: CredentialImportProgress?
    public let restoreProgress: RecoveryRestoreProgress?
    /// The name of the rejected input field, when one field explains an `invalidInput`. Never a value.
    public let field: String?
    /// Row numbers of an import refused for invalid rows, before anything was written. Never values.
    public let invalidRows: [Int]?
    public init(_ error: Error, mayHaveCommitted: Bool? = nil) {
        let interruptedImport = error as? CredentialImportFailure
        let interruptedRestore = error as? RecoveryRestoreFailure
        let rejectedField = error as? FieldInputFailure
        importProgress = interruptedImport?.progress
        restoreProgress = interruptedRestore?.progress
        field = rejectedField?.field
        let refusedRows = error as? ImportRowsFailure
        invalidRows = refusedRows?.rows
        let kind: ChainError = interruptedImport?.code ?? interruptedRestore?.code ?? rejectedField?.code ?? refusedRows?.code ?? (error as? AuditUnavailable)?.code ?? (error is DecodingError || error is EncodingError ? .invalidInput : (error as? ChainError) ?? .processFailed)
        code = kind.rawValue
        switch kind {
        case .authenticationRequired: message = "Unlock the owner session using native authentication."
        case .conflict: message = "The record changed or conflicts with existing data. Refresh before retrying."
        case .rateLimited: message = "Too many requests or approval prompts. Wait before retrying."
        case .syncUnavailable: message = "The configured Keychain group requires an entitled signed host."
        case .auditFailure, .storageFailure: message = "The operation could not be verified. Inspect its ID before retrying a write."
        case .localCustodyUnsupported: message = "Local-only credential custody is not supported by this backend."
        case .vaultNotInitialized: message = "Initialize the selected vault first."
        case .invalidInput: message = "Check the arguments and input format with chain help COMMAND."
        case .notFound: message = "Check the selected vault, item ID and source location."
        case .denied: message = "Access denied. Ask the owner to check permissions and approval."
        case .expired: message = "The request expired. Ask the owner to review access again."
        case .unsupported: message = "Check chain capabilities and the selected vault type."
        case .dependencyMissing: message = "Check that the required program is installed and accessible."
        case .terminalRequired: message = "Run this command in an interactive terminal."
        case .cancelled: message = "Cancelled. Check the current state before starting again."
        case .confirmationMismatch: message = "Review the action and confirm it exactly as requested."
        case .processFailed: message = "Run chain doctor and check whether the operation finished before retrying."
        }
        // An import refused for invalid rows, or an audit that never opened, is decided before any write.
        self.mayHaveCommitted = refusedRows == nil && !(error is AuditUnavailable) && (importProgress != nil || restoreProgress != nil ||
            (mayHaveCommitted ?? [.auditFailure, .storageFailure, .processFailed].contains(kind)))
    }
}
