import Foundation

public enum CredentialFieldType: String, Codable, CaseIterable, Sendable {
    case plaintext, password, mfa, number, attachment
    public var concealed: Bool {
        RustPolicy.flags(self) & 1 != 0
    }
    public var agentReadable: Bool {
        RustPolicy.flags(self) & 2 != 0
    }
    public var title: String {
        switch self {
        case .plaintext: "Text"
        case .password: "Password"
        case .mfa: "MFA"
        case .number: "Number"
        case .attachment: "Attachment"
        }
    }
}

/// Small attachments travel inside the encrypted native record, including recovery.
/// No plaintext sidecar or arbitrary path is opened when a record is decoded.
public struct CredentialAttachment: Codable, Equatable, Sendable {
    public static let maximumBytes = 16 * 1024
    public static let keePassImportBytes = 16 * 1024 * 1024
    public static let keePassDatabaseBytes = 128 * 1024 * 1024
    public let name: String
    public let data: Data
    public init(name: String, data: Data) throws {
        guard !name.isEmpty, name.utf8.count <= 128, !name.contains("/"), !name.contains("\\"),
              !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
              data.count <= Self.maximumBytes else { throw ChainError.invalidInput }
        self.name = name; self.data = data
    }
    /// The same portable name the owner disclosure returns when releasing file bytes.
    public static func suggestedFilename(_ storedName: String) throws -> String {
        String(decoding: try RustRecord.call(.shareFilename, Data(storedName.utf8)), as: UTF8.self)
    }

    public init(value: String) throws {
        let decoded = try Codec.decode(Self.self, Data(value.utf8))
        try self.init(name: decoded.name, data: decoded.data)
    }
    public func value() throws -> String { String(decoding: try Codec.encode(self), as: UTF8.self) }
}

public extension SecretItem {
    func fieldType(_ key: String) -> CredentialFieldType {
        return RustPolicy.fieldType(key, category: summary.category, explicit: fieldTypes[key])
    }
    static func defaultFieldType(_ key: String, category: Category) -> CredentialFieldType {
        return RustPolicy.fieldType(key, category: category, explicit: nil)
    }
}

/// A human display projection. Concealed values are omitted, not sent to a view.
public struct PresentedField: Codable, Sendable {
    public let key: String
    public let type: CredentialFieldType
    public let value: String?
    public let concealed: Bool
    public let expiresAt: Date?
}
public struct RecordPresentation: Codable, Sendable {
    public let item: ItemSummary
    public let fields: [PresentedField]
    public let tags: [String]
}
