import Foundation

public struct ImportRow: Codable, Sendable {
    public let row: Int
    public let status: String
    public let category: Category?
    /// Present only when the import gives this row a different title than the
    /// source (a same-site login for another account), so the preview shows it.
    public let label: String?
    public init(row: Int, status: String, category: Category?, label: String? = nil) {
        self.row = row; self.status = status; self.category = category; self.label = label
    }
}
/// Metadata only. An incomplete attempt may have written its record before
/// verification or the audit failed. Reload by ID; never assume rollback.
public struct CredentialImportAttempt: Codable, Sendable {
    public let row: Int
    public let category: Category
    public let id: UUID
    public let completed: Bool
}
public struct CredentialImportProgress: Codable, Sendable {
    public let attempts: [CredentialImportAttempt]
    public let unattemptedCount: Int
}
public struct CredentialImportFailure: Error, Sendable, CustomStringConvertible {
    public let code: ChainError
    public let progress: CredentialImportProgress
    public var description: String { "Credential import interrupted; inspect attempted IDs and preview again before retrying." }
}
/// An import refused because some rows are invalid. Carries only the row numbers
/// (2 is the first row after the header), never their contents. Nothing was written.
public struct ImportRowsFailure: Error, Sendable, CustomStringConvertible {
    public let rows: [Int]
    public var code: ChainError { .invalidInput }
    public var description: String { "ImportRowsFailure(rows: \(rows.count))" }
    public init(rows: [Int]) { self.rows = rows.sorted() }
    /// Terminal guidance; the Rust CLI renders the same text.
    public var guidance: String {
        let shown = rows.prefix(20).map(String.init).joined(separator: ", ")
        let more = rows.count > 20 ? " and \(rows.count - 20) more" : ""
        return "fix or remove \(rows.count == 1 ? "row" : "rows") \(shown)\(more) in the export, then import again. Nothing was imported."
    }
}
public enum CredentialImportFormat: String, Codable, Sendable { case appleCSV = "apple-csv", chromeCSV = "chrome-csv", firefoxCSV = "firefox-csv", genericCSV = "generic-csv" }
public struct CredentialImport: Sendable, CustomStringConvertible {
    /// Transient, secret-bearing bytes for comparing logins during an owner import.
    public static func exchangeLoginKey(website: String, username: String, password: String) throws -> Data? {
        let key = try RustRecord.request(RustRecord.Operation.exchangeLogin.rawValue, .object([
            "website": .string(website), "username": .string(username), "password": .string(password)
        ]))
        return key.isEmpty ? nil : key
    }

    public let records: [(row: Int, record: CredentialRecord)]
    public let invalid: [ImportRow]
    public var description: String { "CredentialImport(redacted)" }

    public init(appleCSV data: Data) throws { try self.init(data: data, format: .appleCSV) }

    /// Explicit, bounded exports only. Browser custody and live extraction are not involved.
    public init(data: Data, format: CredentialImportFormat) throws {
        struct Row: Decodable { let row: Int; let record: CredentialRecord }
        struct Result: Decodable { let records: [Row]; let invalid: [Int] }
        let result = try Codec.decode(Result.self, RustRecord.call(.csvImport, Data((format.rawValue + "\n").utf8) + data))
        records = result.records.map { (row: $0.row, record: $0.record) }
        invalid = result.invalid.map { ImportRow(row: $0, status: "invalidInput", category: nil) }
    }
}

/// Password columns retained for the native import review before any vault writes.
public struct PasswordImportDraft: Decodable, Sendable {
    public let title, website, username, password, notes, otp: String
    public let favorite: Bool?
    public let tags: String?
    public let secureNote: Bool?
    public let group, custom: String?

    public struct Review: Decodable, Sendable {
        public let drafts: [PasswordImportDraft]
        public let format: String
        public let skipped, ignored: Int
    }

    public static func reviewCSV(_ data: Data) throws -> Review {
        try Codec.decode(Review.self, RustRecord.call(.passwordReview, data))
    }

    public static func readCSV(_ text: String) throws -> [Self] {
        try Codec.decode([Self].self, RustRecord.call(.passwordDrafts, Data(text.utf8)))
    }
}
