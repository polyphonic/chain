import Foundation

/// Storage-only wallet material. No derivation, signing, network lookup or account use.
public enum WalletKeyFormat: String, Codable, Sendable, CaseIterable {
    case opaque, hex, base58, jsonBytes = "json-bytes"
}

public enum WalletCredential {
    public static let protectedFields: Set<String> = ["recoveryPhrase", "mnemonicPassphrase", "privateKey"]
    public static let fields: Set<String> = protectedFields.union(["value", "phraseFormat", "keyFormat", "network", "address", "ens", "sns", "wallet", "notes"])

    public static func validate(_ item: SecretItem) throws {
        guard item.summary.category == .walletRecovery else { throw ChainError.invalidInput }
        try CredentialRecord.validate(item)
    }
}
