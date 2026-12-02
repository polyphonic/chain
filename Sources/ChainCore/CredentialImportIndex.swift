import Foundation

/// The native host indexes summaries so import planning reads only matching
/// Keychain items. Both storage adapters use the Rust title comparison.
struct CredentialImportIndex {
    private struct Key: Hashable {
        let category: Category
        let label: String
        init(_ category: Category, _ title: String) throws {
            self.category = category
            label = String(decoding: try RustRecord.call(.importTitle, Data(title.utf8)), as: UTF8.self)
        }
    }
    private var matchesByKey: [Key: [ItemSummary]] = [:]

    init(summaries: [ItemSummary], input: CredentialImport, checkpoint: () throws -> Void) throws {
        for entry in input.records {
            try checkpoint()
            guard !entry.record.label.isEmpty, entry.record.label.utf8.count <= 256 else { throw ChainError.invalidInput }
        }
        for summary in summaries { try checkpoint(); try stage(summary) }
    }

    static func hasDuplicate(_ summary: ItemSummary, among existing: [ItemSummary]) throws -> Bool {
        let candidate = try Key(summary.category, summary.label)
        for other in existing where other.category == summary.category {
            if try Key(other.category, other.label) == candidate { return true }
        }
        return false
    }

    func matches(_ summary: ItemSummary) throws -> [ItemSummary] {
        try matchesByKey[Key(summary.category, summary.label)] ?? []
    }

    mutating func stage(_ summary: ItemSummary) throws {
        try matchesByKey[Key(summary.category, summary.label), default: []].append(summary)
    }
}
