import Foundation

/// A rejected record input whose failing field could be named. The error carries
/// only the field's name, never its value or any fragment of it, and reports the
/// stable `invalidInput` code everywhere a `ChainError` would.
public struct FieldInputFailure: Error, Sendable, CustomStringConvertible {
    public let field: String
    public var code: ChainError { .invalidInput }
    public var description: String { "FieldInputFailure(field: \(field))" }
    public init(field: String) { self.field = CredentialFieldDiagnosis.publicName(field) }
}

/// Names the first record input field that fails validation on its own.
///
/// Each supplied value is checked in isolation against a synthetic, known-valid
/// record of the same category, through the same validation the write path uses
/// (so the engine answers). The result is a field *name*: a fixed top-level key
/// or a field key that is a plain identifier; any other key is reported as
/// `fields`. No value is returned, logged or retained. Inputs that are only
/// invalid in combination, or categories without a synthetic template, are not
/// attributed and keep the plain `invalidInput` error.
public enum CredentialFieldDiagnosis {
    /// Rethrows `error` as a `FieldInputFailure` when it is `invalidInput` and one field explains it.
    public static func attribute(_ error: Error, record payload: JSONValue?) -> Error {
        guard isInvalidInput(error), let payload, let field = invalidField(in: payload) else { return error }
        return FieldInputFailure(field: field)
    }

    /// Runs `body`, attributing an `invalidInput` failure to a single record field when possible.
    public static func attributing<T>(record payload: JSONValue?, _ body: () throws -> T) throws -> T {
        do { return try body() } catch { throw attribute(error, record: payload) }
    }

    public static func invalidField(in payload: JSONValue) -> String? {
        guard let data = try? RustRecord.call(.diagnoseField, RustRecord.encoded(payload)), !data.isEmpty else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    static func publicName(_ key: String) -> String {
        guard key.utf8.count <= 64, let data = try? RustRecord.call(.publicField, Data(key.utf8)) else { return "fields" }
        return String(decoding: data, as: UTF8.self)
    }

    private static func isInvalidInput(_ error: Error) -> Bool {
        if let error = error as? ChainError { return error == .invalidInput }
        return error is DecodingError
    }
}
