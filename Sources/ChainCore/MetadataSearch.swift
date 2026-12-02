import Foundation

/// Owner-only metadata matching: label, tags and selected nonsecret fields.
/// Never secret values, URL paths/query strings or note bodies.
public enum MetadataSearch {
    public static func validate(_ query: String) throws {
        try RustRecord.call(.searchQuery, Data(query.utf8))
    }
    public static func matches(_ item: SecretItem, query: String) throws -> Bool {
        return try RustRecord.call(.searchMatch, Data((query + "\n").utf8) + RustRecord.encoded(item)) == Data("true".utf8)
    }
}

public extension AccessController {
    /// Owner-only search over selected nonsecret fields. No persistent index and
    /// no secret values, URL paths/query strings or note bodies in the result.
    func searchMetadata(_ query: String, category: Category? = nil, caller: Caller, checkpoint: () throws -> Void = {}) throws -> [ItemSummary] {
        guard case .human = caller else { throw ChainError.denied }
        try MetadataSearch.validate(query)
        func check() throws { try checkOperation(); try checkpoint() }
        func snapshot() throws -> [ItemSummary] {
            try check()
            let rows = try store.summaries().filter { $0.id != FolderCatalog.recordID && $0.category != .deleted }
            guard rows.count <= 10_000, Set(rows.map(\.id)).count == rows.count else { throw ChainError.invalidInput }
            try check()
            return rows.sorted { $0.id.uuidString < $1.id.uuidString }
        }
        var before: [ItemSummary] = []
        return try perform(caller, .list, validateReturn: {
            guard try Codec.encode(before) == Codec.encode(snapshot()) else { throw ChainError.conflict }
            try check()
        }) {
            before = try snapshot()
            var matches: [ItemSummary] = [], bytes = 0
            for summary in before where category == nil || summary.category == category {
                try check()
                let item = try store.read(summary.id)
                try check()
                guard try Codec.encode(item.summary) == Codec.encode(summary) else { throw ChainError.conflict }
                bytes += try Codec.encode(item).count
                guard bytes <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
                if try MetadataSearch.matches(item, query: query) {
                    guard matches.count < 1000 else { throw ChainError.invalidInput }
                    matches.append(item.summary)
                }
            }
            return matches.sorted {
                let order = $0.label.localizedStandardCompare($1.label)
                return order == .orderedSame ? $0.id.uuidString < $1.id.uuidString : order == .orderedAscending
            }
        }
    }
}
