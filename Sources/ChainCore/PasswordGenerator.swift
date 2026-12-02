import Foundation

public enum PasswordGenerator {
    private static func generate(_ request: [String: JSONValue]) throws -> String {
        String(decoding: try RustRecord.request(RustRecord.Operation.generate.rawValue, .object(request)), as: UTF8.self)
    }

    public static func generate(length: Int = 24, symbols: Bool = true, digits: Bool = true) throws -> String {
        try generate(["kind": .string("password"), "length": .integer(Int64(length)), "symbols": .bool(symbols), "digits": .bool(digits)])
    }

    public static func readablePassword(length: Int, symbols: Bool, digits: Bool) throws -> String {
        try generate(["kind": .string("readablePassword"), "length": .integer(Int64(length)), "symbols": .bool(symbols), "digits": .bool(digits)])
    }

    public static func memorable(words: Int, digits: Bool) throws -> String {
        try generate(["kind": .string("memorable"), "words": .integer(Int64(words)), "digits": .bool(digits)])
    }

    public static func pin(length: Int = 6) throws -> String {
        try generate(["kind": .string("pin"), "length": .integer(Int64(length))])
    }

    public static func passphrase(words: Int = 6, separator: String = "-") throws -> String {
        try generate(["kind": .string("passphrase"), "words": .integer(Int64(words)), "separator": .string(separator)])
    }
}
