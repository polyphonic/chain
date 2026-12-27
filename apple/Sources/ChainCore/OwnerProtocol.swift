import Foundation
import ChainRustEngine

/// Shared by the in-process iOS session and macOS helper client. This is an
/// owner contract, never an MCP capability or permission to skip authentication.
public enum OwnerProtocol {
    public static let version = Int(chain_engine_owner_protocol_version())
    public static let mutations = names(mutating: true)
    public static let methods = names(mutating: false).union(mutations)

    private static func names(mutating: Bool) -> Set<String> {
        var index = 0, length = 0
        var names = Set<String>()
        while let bytes = chain_engine_owner_method(mutating ? 1 : 0, index, &length) {
            names.insert(String(decoding: UnsafeBufferPointer(start: bytes, count: length), as: UTF8.self))
            index += 1
        }
        return names
    }
}
