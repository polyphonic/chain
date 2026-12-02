import Foundation

/// Explicitly entered network credentials. This never discovers or joins networks.
public struct WiFiCredential: Sendable, CustomStringConvertible {
    public enum Authentication: String, Codable, CaseIterable, Sendable { case wpa = "WPA", wep = "WEP", open = "nopass" }
    public let ssid: String
    public let authentication: Authentication
    public let password: String
    public let hidden: Bool
    public var description: String { "WiFiCredential(redacted)" }
    public let qrPayload: String
    public init(item: SecretItem) throws {
        let bytes = try RustRecord.call(.wifiPayload, RustRecord.encoded(item))
        guard let ssid = item.fields["ssid"], let authentication = item.fields["authentication"].flatMap(Authentication.init(rawValue:)) else { throw ChainError.invalidInput }
        self.ssid = ssid
        self.authentication = authentication
        self.password = item.fields["password"] ?? ""
        self.hidden = item.fields["hidden"] == "true"
        self.qrPayload = String(decoding: bytes, as: UTF8.self)
    }
}

public enum RecoveryCode {
    public static func validate(_ item: SecretItem) throws {
        guard item.summary.category == .recoveryCode else { throw ChainError.invalidInput }
        try CredentialRecord.validate(item)
    }
}

public extension AccessController {
    func wifi(_ id: UUID, expectedRevision: String? = nil, caller: Caller) throws -> WiFiCredential {
        try withHumanRecord(id, expectedRevision: expectedRevision, caller: caller) { item in
            return try WiFiCredential(item: item)
        }
    }
    /// Record consumption before returning the code. A local conflicting consumer
    /// fails the compare-and-swap; this is not a distributed iCloud transaction.
    func consumeRecoveryCode(_ id: UUID, expectedRevision: String, caller: Caller) throws -> String {
        var consumed: ItemSummary?
        return try perform(caller, .update, item: id, validateReturn: {
            guard let consumed else { throw ChainError.conflict }
            try self.requireCurrentRecord(consumed)
        }) {
            guard case .human = caller else { throw ChainError.denied }
            let previous = try store.read(id)
            let item = try RustRecord.transition("consume", previous, expected: expectedRevision, now: now())
            guard let conditional = store as? any ConditionalSecretStore, conditional.supportsConditionalWrites else { throw ChainError.unsupported }
            try conditional.replace(item, matching: previous)
            guard try Codec.encode(store.read(id)) == Codec.encode(item) else { throw ChainError.storageFailure }
            consumed = item.summary
            return previous.fields["value"]!
        }
    }
}
