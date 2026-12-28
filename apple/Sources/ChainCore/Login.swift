import Foundation

/// Structured website login. Values stay inside the encrypted item payload.
/// The canonical field names are username, password and (optionally) url.
public struct LoginCredential: Equatable, Sendable, CustomStringConvertible {
    public let username: String
    public let password: String
    public let website: String?
    public var description: String { "LoginCredential(redacted)" }

    // Swift String equality treats canonically equivalent Unicode as equal.
    // Credential readback must verify the exact bytes a user supplied.
    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.username.utf8.elementsEqual(rhs.username.utf8) &&
        lhs.password.utf8.elementsEqual(rhs.password.utf8) &&
        lhs.website.map { Array($0.utf8) } == rhs.website.map { Array($0.utf8) }
    }

    public init(username: String = "", password: String, website: String? = nil) throws {
        try RustRecord.request(RustRecord.Operation.loginFields.rawValue, .object([
            "username": .string(username), "password": .string(password), "website": website.map(JSONValue.string) ?? .null
        ]))
        self.username = username; self.password = password; self.website = website
    }

    public static func validateWebsite(_ website: String?) throws {
        guard let website else { return }
        try RustRecord.call(.website, Data(website.utf8))
    }

    public func item(label: String, id: UUID = UUID()) throws -> SecretItem {
        var fields = ["username": username, "password": password]
        if let website { fields["url"] = website }
        return try SecretItem(id: id, label: label, category: .password, fields: fields)
    }

    public init(item: SecretItem) throws {
        guard item.summary.category == .password,
              let password = item.fields["password"]
        else { throw ChainError.invalidInput }
        try self.init(username: item.fields["username"] ?? "", password: password, website: item.fields["url"])
    }
}

/// Safe to print. Never contains usernames, passwords or website values.
public struct LoginReceipt: Codable, Sendable {
    public let item: ItemSummary
    public let fields: [String]
    public let verified: Bool
    init(item: SecretItem) {
        self.item = item.summary; fields = item.fields.keys.sorted(); verified = true
    }
}
