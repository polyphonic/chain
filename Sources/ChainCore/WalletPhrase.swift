import Foundation

public enum WalletPhraseFormat: String, Codable, Sendable { case opaque, bip39English = "bip39-english" }

/// Format evidence only. Contains no words, entropy, derived key or input copy.
public struct WalletPhraseAssessment: Codable, Equatable, Sendable {
    public enum Status: String, Codable, Sendable {
        case unverified, valid, tooLarge, nonCanonical, invalidCount, invalidWord, invalidChecksum
    }
    public let status: Status
    public let wordCount: Int
}

public enum WalletPhrase {
    /// Checks an explicitly selected format without trimming, normalizing,
    /// generating or deriving anything. Opaque material remains unverified.
    public static func assess(_ phrase: String, format: WalletPhraseFormat) throws -> WalletPhraseAssessment {
        guard phrase.utf8.count <= 16_384 else { return WalletPhraseAssessment(status: .tooLarge, wordCount: 0) }
        return try Codec.decode(WalletPhraseAssessment.self, RustRecord.request(RustRecord.Operation.walletPhrase.rawValue,
            .object(["phrase": .string(phrase), "format": .string(format.rawValue)])))
    }
}
