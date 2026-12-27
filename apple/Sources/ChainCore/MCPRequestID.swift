import Foundation
import CoreFoundation

/// Typed IDs prevent a cancellation for the string "1" from cancelling number 1.
/// Numeric IDs stay in the exact interoperable JSON integer range.
public enum MCPRequestID: Hashable {
    case text(String)
    case number(Int64)

    // JSON-RPC string IDs are opaque code-point sequences. Swift's normal
    // String equality folds canonically equivalent spellings together.
    public static func == (lhs: Self, rhs: Self) -> Bool {
        switch (lhs, rhs) {
        case let (.text(a), .text(b)): a.utf8.elementsEqual(b.utf8)
        case let (.number(a), .number(b)): a == b
        default: false
        }
    }

    public func hash(into hasher: inout Hasher) {
        switch self {
        case .text(let value):
            hasher.combine(0)
            hasher.combine(value.utf8.count)
            for byte in value.utf8 { hasher.combine(byte) }
        case .number(let value):
            hasher.combine(1)
            hasher.combine(value)
        }
    }

    public init?(json: Any) {
        if let text = json as? String {
            guard text.utf8.count <= 256 else { return nil }
            self = .text(text)
        } else if let number = json as? NSNumber {
            let value = number.doubleValue
            guard CFGetTypeID(number) != CFBooleanGetTypeID(), value.isFinite,
                  abs(value) <= 9_007_199_254_740_991, value.rounded(.towardZero) == value else { return nil }
            self = .number(Int64(value))
        } else { return nil }
    }
}
