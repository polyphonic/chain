import Foundation

/// Linear, iterative checks before Foundation decoding. Foundation remains the
/// JSON grammar/Unicode decoder; this rejects ambiguous keys and excessive work.
public enum JSONInput {
    /// Bound canonical Unicode hashing before inserting an untrusted key.
    /// Supported record field/metadata keys have stricter 64/128-byte limits.
    public static let maximumKeyBytes = 1024
    /// Wire identifiers are exact ASCII literals, not canonically equivalent
    /// human text. Avoid normalizing an untrusted, potentially huge value.
    public static func matches(_ value: String?, _ literal: StaticString) -> Bool {
        guard let value else { return false }
        return literal.withUTF8Buffer { value.utf8.elementsEqual($0) }
    }
    public static func preflight(_ data: Data, maximumBytes: Int = 20 * 1024 * 1024) throws {
        guard data.count <= maximumBytes, !data.contains(0), String(data: data, encoding: .utf8) != nil else { throw ChainError.invalidInput }
        let bytes = Array(data)
        // Objects have key sets; arrays have nil. No credential values are retained.
        var scopes: [Set<String>?] = [], index = 0, keys = 0
        let decoder = JSONDecoder()
        while index < bytes.count {
            let byte = bytes[index]
            if byte == 34 {
                let start = index
                index += 1
                while index < bytes.count && bytes[index] != 34 {
                    if bytes[index] == 92 { index += 1 }
                    index += 1
                }
                guard index < bytes.count else { throw ChainError.invalidInput }
                index += 1
                var next = index
                while next < bytes.count && [9, 10, 13, 32].contains(bytes[next]) { next += 1 }
                if next < bytes.count && bytes[next] == 58 {
                    guard !scopes.isEmpty, scopes[scopes.count - 1] != nil else { throw ChainError.invalidInput }
                    let key = try decoder.decode(String.self, from: Data(bytes[start..<index]))
                    guard key.utf8.count <= maximumKeyBytes else { throw ChainError.invalidInput }
                    keys += 1
                    guard keys <= 1_000_000, scopes[scopes.count - 1]!.insert(key).inserted else { throw ChainError.invalidInput }
                }
                continue
            }
            switch byte {
            case 123, 91:
                guard scopes.count < 64 else { throw ChainError.invalidInput }
                scopes.append(byte == 123 ? Set<String>() : nil)
            case 125, 93:
                guard let scope = scopes.popLast(), (byte == 125) == (scope != nil) else { throw ChainError.invalidInput }
            default: break
            }
            index += 1
        }
        guard scopes.isEmpty else { throw ChainError.invalidInput }
    }
}

private struct InputKey: CodingKey {
    let stringValue: String
    let intValue: Int? = nil
    init?(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { return nil }
}
extension Decoder {
    func requireOnlyKeys(_ allowed: Set<String>) throws {
        let container = try container(keyedBy: InputKey.self)
        guard Set(container.allKeys.map(\.stringValue)).isSubset(of: allowed) else { throw ChainError.invalidInput }
    }
}
