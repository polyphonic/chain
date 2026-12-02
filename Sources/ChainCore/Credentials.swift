import Foundation

/// Versioned interchange for human-managed records. Values are never a receipt.
public struct CredentialRecord: Codable, Sendable, CustomStringConvertible {
    public let version: Int
    public let label: String
    public let category: Category
    public let fields: [String: String]
    public let tags: [String]
    public let fieldTypes: [String: CredentialFieldType]
    public let metadata: [String: JSONValue]
    public let storagePolicy: RecordStoragePolicy
    public var description: String { "CredentialRecord(redacted)" }
    /// The same record under another title, validated like any new record.
    public func relabeled(_ label: String) throws -> CredentialRecord {
        try CredentialRecord(label: label, category: category, fields: fields, tags: tags, fieldTypes: fieldTypes,
                             metadata: metadata, storagePolicy: storagePolicy)
    }
    public init(label: String, category: Category, fields: [String: String], tags: [String] = [], fieldTypes: [String: CredentialFieldType] = [:], metadata: [String: JSONValue] = [:], storagePolicy: RecordStoragePolicy = .iCloud) throws {
        let draft = JSONValue.object(["version": .integer(1), "label": .string(label), "category": .string(category.rawValue),
                                      "fields": .object(fields.mapValues(JSONValue.string)), "tags": .array(tags.map(JSONValue.string)),
                                      "fieldTypes": .object(fieldTypes.mapValues { .string($0.rawValue) }),
                                      "metadata": .object(metadata), "storagePolicy": .string(storagePolicy.rawValue)])
        self = try Codec.decode(Self.self, RustRecord.call(.normalizeDraft, RustRecord.encoded(draft)))
    }
    enum CodingKeys: String, CodingKey { case version, label, category, fields, tags, fieldTypes, metadata, storagePolicy }
    public init(from decoder: Decoder) throws {
        try decoder.requireOnlyKeys(["version", "label", "category", "fields", "tags", "fieldTypes", "metadata", "storagePolicy"])
        let row = try decoder.container(keyedBy: CodingKeys.self)
        version = try row.decode(Int.self, forKey: .version)
        label = try row.decode(String.self, forKey: .label)
        category = try row.decode(Category.self, forKey: .category)
        fields = try row.decode([String: String].self, forKey: .fields)
        tags = try row.decodeIfPresent([String].self, forKey: .tags) ?? []
        fieldTypes = try row.decodeIfPresent([String: CredentialFieldType].self, forKey: .fieldTypes) ?? [:]
        metadata = try row.decodeIfPresent([String: JSONValue].self, forKey: .metadata) ?? [:]
        storagePolicy = try row.decodeIfPresent(RecordStoragePolicy.self, forKey: .storagePolicy) ?? .iCloud
        _ = try item()
    }
    public func item(id: UUID = UUID(), now: Date = Date()) throws -> SecretItem {
        let request = JSONValue.object(["draft": try .encoded(self), "id": .string(id.uuidString),
                                        "revision": .string(UUID().uuidString), "time": .number(now.timeIntervalSince1970)])
        var item = try Codec.decode(SecretItem.self, RustRecord.call(.makeRecord, RustRecord.encoded(request)))
        // The portable wire format stores whole seconds. Keep the native caller's
        // clock precision until the item is serialized for custody.
        item.summary = ItemSummary(id: id, label: item.summary.label, category: item.summary.category, createdAt: now,
                                   updatedAt: now, revision: item.summary.revision, storagePolicy: item.summary.storagePolicy)
        return item
    }
    public static func validate(_ item: SecretItem) throws {
        try RustRecord.check(.validate, item)
    }
    /// New writes share one schema. Historical records remain recoverable through
    /// the explicit recovery API and can be converted with revision-checked replace.
    static func validateMutation(_ item: SecretItem) throws {
        try RustRecord.check(.validateMutation, item)
    }

}

public struct RecordReceipt: Codable, Sendable {
    public let item: ItemSummary
    public let fields: [String]
    public let tags: [String]
    public let fieldTypes: [String: CredentialFieldType]
    public init(_ item: SecretItem) { self.item = item.summary; fields = item.fields.keys.sorted(); tags = item.tags; fieldTypes = Dictionary(uniqueKeysWithValues: item.fields.keys.map { ($0, item.fieldType($0)) }) }
}
