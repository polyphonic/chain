import Foundation

extension SecretItem {
    var hasInlineCode: Bool {
        summary.category == .password && fields["otp"] != nil && fieldType("otp") == .mfa
    }
    func codeProfile() throws -> TOTPCredential {
        if hasInlineCode, let value = fields["otp"] {
            return try value.hasPrefix("otpauth://") ? TOTPCredential(uri: value) : TOTPCredential(secret: value)
        }
        return try TOTPCredential(item: self)
    }
}

public struct TOTPReceipt: Codable, Sendable {
    public let code: String
    public let algorithm: TOTP.Algorithm
    public let period: Int
    public let digits: Int
    public let expiresAt: Date
}

/// RFC 6238 profiles using upstream HMAC primitives; no encryption format.
public enum TOTP {
    /// Compile-time selection for migration diagnostics; not a runtime storage switch.
    public static var implementation: String {
        return "rust"
    }
    public enum Algorithm: String, Codable, Sendable { case sha1 = "SHA1", sha256 = "SHA256", sha512 = "SHA512" }
    public static func code(base32: String, time: Date = Date(), period: Int = 30, digits: Int = 6,
                            algorithm: Algorithm = .sha1) throws -> String {
        let result = try RustRecord.request(RustRecord.Operation.otpCode.rawValue, .object([
            "secret": .string(base32), "algorithm": .string(algorithm.rawValue), "digits": .integer(Int64(digits)),
            "period": .integer(Int64(period)), "time": .number(time.timeIntervalSince1970)
        ]))
        return String(decoding: result, as: UTF8.self)
    }
}

public struct TOTPCredential: Sendable, CustomStringConvertible {
    public let secret: String
    public let algorithm: TOTP.Algorithm
    public let digits: Int
    public let period: Int
    public let issuer: String
    public let account: String
    public var description: String { "TOTPCredential(redacted)" }
    /// Owner-only interchange for native editors. Never publish this URI as suggestion metadata.
    public let uri: String

    public init(uri: String) throws {
        struct Profile: Decodable { let secret, algorithm, issuer, account: String; let digits, period: Int }
        let profile = try Codec.decode(Profile.self, RustRecord.call(.otpURI, Data(uri.utf8)))
        guard let algorithm = TOTP.Algorithm(rawValue: profile.algorithm) else { throw ChainError.invalidInput }
        try self.init(secret: profile.secret, algorithm: algorithm, digits: profile.digits, period: profile.period,
                      issuer: profile.issuer, account: profile.account)
    }
    public init(secret: String, algorithm: TOTP.Algorithm = .sha1, digits: Int = 6, period: Int = 30,
                issuer: String = "", account: String = "") throws {
        let result = try RustRecord.request(RustRecord.Operation.otpProfile.rawValue, .object([
            "secret": .string(secret), "algorithm": .string(algorithm.rawValue), "digits": .integer(Int64(digits)),
            "period": .integer(Int64(period)), "issuer": .string(issuer), "account": .string(account)
        ]))
        self.uri = String(decoding: result, as: UTF8.self)
        self.secret = secret; self.algorithm = algorithm; self.digits = digits; self.period = period
        self.issuer = issuer; self.account = account
    }
    public init(item: SecretItem) throws {
        guard item.summary.category == .totp, let secret = item.fields["value"],
              let algorithm = TOTP.Algorithm(rawValue: item.fields["algorithm"] ?? "SHA1"),
              let digits = Int(item.fields["digits"] ?? "6"), let period = Int(item.fields["period"] ?? "30")
        else { throw ChainError.invalidInput }
        try self.init(secret: secret, algorithm: algorithm, digits: digits, period: period,
                      issuer: item.fields["issuer"] ?? "", account: item.fields["account"] ?? "")
    }
    public func item(label: String, id: UUID = UUID()) throws -> SecretItem {
        try SecretItem(id: id, label: label, category: .totp, fields: ["value": secret, "algorithm": algorithm.rawValue,
            "digits": String(digits), "period": String(period), "issuer": issuer, "account": account])
    }
    public func code(time: Date = Date()) throws -> String {
        try TOTP.code(base32: secret, time: time, period: period, digits: digits, algorithm: algorithm)
    }
}
