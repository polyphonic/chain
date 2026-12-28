import Foundation

/// Synthetic integration proof. Never opens a store, authenticates, or reads a credential.
public enum EngineDiagnostics {
    public struct Receipt: Codable, Sendable {
        public let implementation: String
        public let operation: String
        public let vectors: Int
        public let policyChecks: Int
        /// Synthetic record-rule checks (schema, validation, revision, recovery).
        public let recordChecks: Int
        public let passed: Bool
        public let synthetic: Bool
        public let storageAccessed: Bool
    }

    public static func selfTest(requireRust: Bool = false) throws -> Receipt {
        guard !requireRust || TOTP.implementation == "rust" else { throw ChainError.unsupported }
        let times = [59.0, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000]
        let profiles: [(TOTP.Algorithm, String, [String])] = [
            (.sha1, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"]),
            (.sha256, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA", ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"]),
            (.sha512, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA", ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"]),
        ]
        for (algorithm, seed, expected) in profiles {
            for (seconds, code) in zip(times, expected) {
                guard try TOTP.code(base32: seed, time: Date(timeIntervalSince1970: seconds), digits: 8, algorithm: algorithm) == code else { throw ChainError.conflict }
            }
        }
        var policyChecks = 0
        for category in Category.allCases {
            guard category.agentReadable == [.password, .apiKey, .secureNote, .wifi].contains(category),
                  SecretItem.defaultFieldType("password", category: category) == .password else { throw ChainError.conflict }
            policyChecks += 2
        }
        for type in CredentialFieldType.allCases {
            guard type.concealed == [.password, .mfa].contains(type),
                  type.agentReadable == ![.mfa, .attachment].contains(type) else { throw ChainError.conflict }
            policyChecks += 2
        }
        guard Grant.validAgent("synthetic-agent"), !Grant.validAgent("*"), !Grant.validAgent("agent\n") else { throw ChainError.conflict }
        policyChecks += 3
        for category in [Category.walletRecovery, .passkey] {
            guard SecretItem.defaultFieldType("privateKey", category: category) == .password else { throw ChainError.conflict }
            policyChecks += 1
        }
        let recordChecks = try recordSelfTest()
        return Receipt(implementation: TOTP.implementation, operation: "totp", vectors: 18,
                       policyChecks: policyChecks, recordChecks: recordChecks, passed: true, synthetic: true, storageAccessed: false)
    }

    /// Exercises the selected record engine with synthetic values only.
    static func recordSelfTest() throws -> Int {
        func outcome(_ body: () throws -> Void) -> ChainError? {
            do { try body(); return nil } catch let error as ChainError { return error } catch { return .invalidInput }
        }
        let id = UUID(uuidString: "6F9619FF-8B86-D011-B42D-00C04FC964FF")!
        let now = Date(timeIntervalSince1970: 1_767_323_045)
        var checks = 0
        func expect(_ expected: ChainError?, _ body: () throws -> Void) throws {
            guard outcome(body) == expected else { throw ChainError.conflict }
            checks += 1
        }
        let login = try SecretItem(id: id, label: "Synthetic", category: .password,
                                   fields: ["username": "synthetic", "password": "synthetic-pass", "url": "https://example.com"], now: now)
        try expect(nil) { try CredentialRecord.validate(login) }
        try expect(nil) { try CredentialRecord.validateMutation(login) }
        try expect(.invalidInput) { _ = try SecretItem(label: "", category: .password, fields: ["password": "p"]) }
        try expect(.invalidInput) { _ = try SecretItem(label: "L", category: .password, fields: ["password": "p"], tags: Array(repeating: "t", count: 33)) }
        try expect(.invalidInput) {
            try CredentialRecord.validate(SecretItem(label: "L", category: .password, fields: ["password": "a\nb"]))
        }
        try expect(nil) { try CredentialRecord.validate(SecretItem(label: "L", category: .password, fields: ["password": "a\r\nb"])) }
        try expect(.unsupported) { try CredentialRecord.validate(SecretItem(label: "L", category: .environmentKey, fields: ["value": "v"])) }
        try expect(.invalidInput) { try LoginCredential.validateWebsite("ftp://example.com") }
        try expect(nil) { _ = try TOTPCredential(uri: "otpauth://totp/Example:person?secret=JBSWY3DPEHPK3PXP&issuer=Example") }
        try expect(.invalidInput) { _ = try TOTPCredential(uri: "otpauth://totp/A:person?secret=JBSWY3DPEHPK3PXP&issuer=B") }
        let stored = Data(#"{"schemaVersion":5,"summary":{},"fields":{},"tags":[]}"#.utf8)
        try expect(.unsupported) { _ = try Codec.decode(SecretItem.self, stored) }
        var legacy = login
        legacy.summary.revision = nil
        try expect(nil) { guard try RecordRevision.token(legacy.summary).hasPrefix("legacy-") else { throw ChainError.conflict } }
        try expect(nil) { guard try !FavoriteMetadata.isFavorite(login) else { throw ChainError.conflict } }
        try expect(.conflict) { _ = try FolderCatalog.decode(login) }
        return checks
    }
}
