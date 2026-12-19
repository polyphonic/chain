import Foundation

public enum PasswordConcern: String, Codable, Sendable {
    case shortLength, lowVariety, commonPattern, reused, knownBreach

    public var guidance: String {
        switch self {
        case .shortLength: "Shorter than 12 characters. Generate a longer, unique password and change it at the account provider."
        case .lowVariety: "Only one or two distinct characters. Generate a random, unique password and change it at the account provider."
        case .commonPattern: "Contains a common password pattern. Replace it with a random, unique password at the account provider."
        case .reused: "Reused by logins in this vault. Give each account a different password, changing it at each provider before saving."
        case .knownBreach: "Found in the Pwned Passwords dataset. Change this password and any reused copies at their providers, then save the replacements."
        }
    }
}
public struct PasswordHealthFinding: Codable, Sendable {
    public let itemID: UUID
    public let concerns: [PasswordConcern]
    public let guidance: [String]?
}
public struct PasswordHealthReport: Codable, Sendable {
    public let checked: Int
    public let findings: [PasswordHealthFinding]
    public let reuseGroups: [[UUID]]
    public let breachChecked: Bool
}

/// Conservative local warnings, not an entropy score or proof of safety.
/// No values, derived hashes or account metadata are included in the result.
public enum PasswordHealth {
    private static func passwords(_ items: [SecretItem]) -> [[String]] {
        items.compactMap { item -> [String]? in
            let key = item.fields["password"] == nil ? "value" : "password"
            guard item.summary.category == .password, item.fieldType(key) == .password,
                  let value = item.fields[key] else { return nil }
            return [item.summary.id.uuidString, value]
        }
    }
    public static func inspect(_ items: [SecretItem]) throws -> PasswordHealthReport {
        try inspect(rows: passwords(items))
    }
    private static func inspect(rows: [[String]]) throws -> PasswordHealthReport {
        let report = try Codec.decode(PasswordHealthReport.self, RustRecord.call(.passwordHealth, RustRecord.encoded(rows)))
        let findings = report.findings.map {
            PasswordHealthFinding(itemID: $0.itemID, concerns: $0.concerns, guidance: $0.concerns.map(\.guidance))
        }
        return PasswordHealthReport(checked: report.checked, findings: findings, reuseGroups: report.reuseGroups, breachChecked: false)
    }

    /// Native vault projections supply only the ID and exact password bytes.
    public static func inspect(passwords: [(UUID, String)]) throws -> PasswordHealthReport {
        try inspect(rows: passwords.map { [$0.0.uuidString, $0.1] })
    }

    public struct Strength: Decodable, Sendable {
        public let grade: Int
        public let bits: Double
    }
    public static func strength(of password: String) throws -> Strength {
        try Codec.decode(Strength.self, RustRecord.call(.strength, Data(password.utf8)))
    }

    /// The host must obtain explicit consent before supplying a lookup. Only a
    /// five-character SHA-1 prefix crosses this boundary; matching stays local.
    /// SHA-1 is required by the range protocol, never used for vault encryption.
    public static func inspect(_ items: [SecretItem],
                               breachLookup: (String, () throws -> Void) throws -> Data,
                               checkpoint: @escaping () throws -> Void = {}) throws -> PasswordHealthReport {
        let local = try inspect(items)
        try checkpoint()
        let ranges = try Codec.decode([String: [String: [UUID]]].self,
                                      RustRecord.call(.breachPlan, RustRecord.encoded(passwords(items))))
        var breached: Set<UUID> = []
        for prefix in ranges.keys.sorted() {
            try checkpoint()
            let data = try breachLookup(prefix, checkpoint)
            try checkpoint()
            let suffixes = try PwnedPasswordRange.parse(data)
            for (suffix, ids) in ranges[prefix]! where suffixes.contains(suffix) { breached.formUnion(ids) }
        }
        var reasons = Dictionary(uniqueKeysWithValues: local.findings.map { ($0.itemID, $0.concerns) })
        for id in breached { reasons[id, default: []].append(.knownBreach) }
        let findings = reasons.keys.sorted { $0.uuidString < $1.uuidString }.map {
            PasswordHealthFinding(itemID: $0, concerns: reasons[$0]!, guidance: reasons[$0]!.map(\.guidance))
        }
        try checkpoint()
        return PasswordHealthReport(checked: local.checked, findings: findings, reuseGroups: local.reuseGroups, breachChecked: true)
    }
}

/// Strict, bounded range parsing. Zero-count privacy padding is never a match.
public enum PwnedPasswordRange {
    public static let maximumBytes = 256 * 1024
    public static func parse(_ data: Data) throws -> Set<String> {
        guard !data.isEmpty, data.count <= maximumBytes else { throw ChainError.processFailed }
        do { return try Codec.decode(Set<String>.self, RustRecord.call(.breachRange, data)) }
        catch { throw ChainError.processFailed }
    }
}

public extension AccessController {
    func passwordHealth(caller: Caller,
                        breachLookup: ((String, () throws -> Void) throws -> Data)? = nil) throws -> PasswordHealthReport {
        guard case .human = caller else { throw ChainError.denied }
        func summaries() throws -> [ItemSummary] {
            try checkOperation()
            let rows = try store.summaries().filter { $0.category == .password }
            try checkOperation()
            guard rows.count <= 10_000, Set(rows.map(\.id)).count == rows.count else { throw ChainError.invalidInput }
            return rows.sorted { $0.id.uuidString < $1.id.uuidString }
        }
        var before: [ItemSummary] = []
        func validate() throws {
            guard try before == summaries() else { throw ChainError.conflict }
        }
        return try perform(caller, .read, validateReturn: validate) {
            before = try summaries()
            var items: [SecretItem] = [], bytes = 0
            for summary in before {
                try checkOperation()
                let item = try perform(caller, .read, item: summary.id) { try store.read(summary.id) }
                guard item.summary == summary else { throw ChainError.conflict }
                bytes += try Codec.encode(item).count
                guard bytes <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
                items.append(item)
            }
            try validate()
            if let breachLookup {
                return try PasswordHealth.inspect(items, breachLookup: breachLookup, checkpoint: checkOperation)
            }
            return try PasswordHealth.inspect(items)
        }
    }
}
