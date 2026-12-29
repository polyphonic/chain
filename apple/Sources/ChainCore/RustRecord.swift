import Foundation
import ChainRustEngine

/// Binding to the shared Rust record engine. Rust owns the record rules in a
/// Rust-engine build; Swift keeps native custody, I/O and value types. There is
/// no runtime fallback: a Rust error or failure fails the operation.
enum RustRecord {
    enum Operation: UInt32 {
        case decodeItem = 1, validate, validateMutation, validateRestored, revisionToken
        case favorite, folders, trashMarker, otpURI, website, csvImport, interchange, searchQuery, searchMatch, walletPhrase, ownerEdit, generate, otpProfile, otpCode
        case lifecycle = 70, wifiPayload, passwordHealth, diagnoseField, publicField, normalizeDraft, makeRecord, breachPlan, breachRange, presentation, ownerRequest, compareImport, importTitle, shareFilename, strength, passwordDrafts, loginFields, autoFillIdentity, autoFillHost, autoFillSelection, passkeyRegistration, passkeyAssertion
        case recoveryManifest = 96, exchangeLogin, noteKind
        case keyBackup = 100, passwordReview
    }

    @discardableResult
    static func call(_ operation: Operation, _ input: Data) throws -> Data {
        try call(operation.rawValue, input)
    }
    @discardableResult
    static func call(_ operation: UInt32, _ input: Data) throws -> Data {
        guard chain_engine_abi_version() == 1, input.count <= 20 * 1024 * 1024 else { throw ChainError.unsupported }
        var capacity = max(256, input.count * 2 + 1024)
        for _ in 0..<2 {
            var output = [UInt8](repeating: 0, count: capacity)
            var length = 0
            let status = input.withUnsafeBytes { source in
                output.withUnsafeMutableBufferPointer { target in
                    // A non-null pointer is required even for empty input.
                    withUnsafePointer(to: UInt8(0)) { empty in
                        chain_engine_record(operation,
                                            source.count == 0 ? empty : source.bindMemory(to: UInt8.self).baseAddress,
                                            source.count, target.baseAddress, target.count, &length)
                    }
                }
            }
            switch status {
            case 0: return Data(output[..<length])
            case 1: throw ChainError.unsupported // Unknown operation: host/engine mismatch.
            case 3 where length > capacity: capacity = length
            case 16: throw ChainError.invalidInput
            case 17: throw ChainError.unsupported
            case 18: throw ChainError.conflict
            case 19: throw ChainError.notFound
            case 20: throw ChainError.expired
            case 21: throw ChainError.denied
            case 22: throw ChainError.rateLimited
            default: throw ChainError.storageFailure
            }
        }
        throw ChainError.storageFailure
    }

    /// Canonical stored bytes for record rules. Unencodable values are invalid input.
    static func encoded<T: Encodable>(_ value: T) throws -> Data {
        do { return try Codec.encode(value) } catch let error as ChainError { throw error } catch { throw ChainError.invalidInput }
    }
    /// A JSON request built from host values.
    @discardableResult
    static func request(_ operation: UInt32, _ value: JSONValue) throws -> Data {
        try call(operation, encoded(value))
    }
    static func transition(_ action: String, _ previous: SecretItem, expected: String, now: Date, arguments: [String: JSONValue] = [:]) throws -> SecretItem {
        var params = arguments
        params["action"] = .string(action)
        params["previous"] = try .encoded(previous)
        params["expected"] = .string(expected)
        params["now"] = .number(now.timeIntervalSince1970)
        params["revision"] = .string(UUID().uuidString)
        return try Codec.decode(SecretItem.self, request(Operation.lifecycle.rawValue, .object(params)))
    }

    static func check(_ operation: Operation, _ item: SecretItem) throws {
        try call(operation, encoded(item))
    }
}
/// Host adapters (CLI dispatcher, stdio transport) reach the engine's command
/// grammar, error rendering and frame rules through this narrow bridge.
public enum RustEngineBridge {
    public enum Operation: UInt32 {
        case mcpClassify = 47, mcpRefill = 48, cliPlan = 60, cliJSONError = 61, cliHumanError = 62
    }
    public static func request(_ operation: Operation, _ value: JSONValue) throws -> Data {
        try RustRecord.request(operation.rawValue, value)
    }
    public static func call(_ operation: Operation, _ input: Data) throws -> Data {
        try RustRecord.call(operation.rawValue, input)
    }
}
