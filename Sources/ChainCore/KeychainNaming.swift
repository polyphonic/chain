import Foundation

/// Display metadata only. Stable UUID accounts and versioned services identify records.
public enum KeychainNaming {
    public static let namespace = "chain.v1"
    public static func vault(_ name: String) -> String { "Chain • " + name }
    public static func item(vault: String, category: Category, title: String) -> String {
        item(vault: vault, displayCategory: category.keychainCategory, title: title)
    }
    package static func item(vault: String, displayCategory: String, title: String) -> String {
        "Chain • \(vault) • \(displayCategory) • \(title)"
    }
}

public extension Category {
    var keychainCategory: String {
        switch self {
        case .password: "Login"
        case .apiKey: "API Key"
        case .secureNote: "Secure Note"
        case .creditCard: "Payment Card"
        case .walletRecovery: "Wallet Recovery"
        case .totp: "Code"
        case .passkey: "Passkey"
        case .environmentKey: "Environment Key"
        case .vaultPassword: "File Vault"
        case .wifi: "Wi-Fi"
        case .recoveryCode: "Recovery Code"
        case .deleted: "Trash"
        case .debitCard: "Debit Card"
        case .loyaltyCard: "Loyalty Card"
        case .driversLicense: "Driver’s License"
        case .identityDocument: "Identity Document"
        case .passport: "Passport"
        case .bankAccount: "Bank Account"
        case .serverConnection: "Server Connection"
        case .databaseConnection: "Database Connection"
        case .softwareLicense: "Software License"
        }
    }
    var keychainKind: String { "Chain " + (self == .wifi ? "Wi-Fi Password" : keychainCategory) }
}
