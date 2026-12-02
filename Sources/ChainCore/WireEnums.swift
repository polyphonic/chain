import Foundation

/// These wire enums have short literal values. Bound their decoded bytes before
/// synthesized RawRepresentable lookup can normalize an oversized Unicode string.
/// Credential values and human text deliberately do not use this decoder.
private func wireEnum<Value: RawRepresentable>(_ type: Value.Type, from decoder: Decoder) throws -> Value where Value.RawValue == String {
    let value = try decoder.singleValueContainer().decode(String.self)
    guard value.utf8.count <= 128, let result = Value(rawValue: value) else { throw ChainError.invalidInput }
    return result
}

extension ChainError {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension Category {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension RecordStoragePolicy {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension GrantAudience {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension GrantLifetime {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension GrantApproval {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension CredentialFieldType {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension CredentialImportFormat {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension WalletKeyFormat {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension WalletPhraseFormat {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension WalletPhraseAssessment.Status {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension AuditOperation {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension AuditOutcome {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension TOTP.Algorithm {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension WiFiCredential.Authentication {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
extension PasswordConcern {
    public init(from decoder: Decoder) throws { self = try wireEnum(Self.self, from: decoder) }
}
