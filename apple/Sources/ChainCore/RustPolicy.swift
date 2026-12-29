import ChainRustEngine

// Stable ABI identifiers are explicit: never derive them from CaseIterable order.
extension Category {
    var rustID: UInt32 {
        switch self {
        case .login: 1
        case .apiKey: 2
        case .secureNote: 3
        case .card: 4
        case .walletRecovery: 5
        case .totp: 6
        case .environmentKey: 7
        case .vaultPassword: 8
        case .wifi: 9
        case .recoveryCode: 10
        case .deleted: 11
        case .archived: 22
        case .passkey: 12

        case .loyaltyCard: 14
        case .driversLicense: 15
        case .identityDocument: 16
        case .passport: 17
        case .bankAccount: 18
        case .serverConnection: 19
        case .databaseConnection: 20
        case .softwareLicense: 21
        case .secret: 23
        }
    }
}
extension CredentialFieldType {
    var rustID: UInt32 {
        switch self {
        case .plaintext: 1
        case .password: 2
        case .mfa: 3
        case .number: 4
        case .attachment: 5
        }
    }
}
enum RustPolicy {
    static func fieldType(_ key: String, category: Category, explicit: CredentialFieldType?) -> CredentialFieldType {
        // Only bounded valid field names enter stored records. Arbitrary lookup
        // keys outside that domain cannot match any reserved name; use a neutral
        // name so this public lookup retains its existing behavior as well.
        let bytes = Array((key.isEmpty || key.utf8.count > 64 ? "custom" : key).utf8)
        let result = bytes.withUnsafeBufferPointer {
            chain_engine_field_type(category.rustID, $0.baseAddress, $0.count, explicit?.rustID ?? 0)
        }
        switch result {
        case 1: return .plaintext
        case 2: return .password
        case 3: return .mfa
        case 4: return .number
        case 5: return .attachment
        default: preconditionFailure("Incompatible Rust field policy")
        }
    }
    static func validAgent(_ value: String) -> Bool {
        guard (1...64).contains(value.utf8.count) else { return false }
        return Array(value.utf8).withUnsafeBufferPointer {
            chain_engine_valid_agent($0.baseAddress, $0.count) == 1
        }
    }
    static func categoryReadable(_ value: Category) -> Bool {
        chain_engine_category_readable(value.rustID) == 1
    }
    static func flags(_ value: CredentialFieldType) -> UInt32 {
        chain_engine_field_flags(value.rustID)
    }
}
