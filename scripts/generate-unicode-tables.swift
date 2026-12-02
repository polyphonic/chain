import Foundation
func ranges(_ set: CharacterSet) -> [(UInt32, UInt32)] {
    var out: [(UInt32, UInt32)] = []; var start: UInt32? = nil; var prev: UInt32 = 0
    for v in UInt32(0)...0x10FFFF {
        guard let s = Unicode.Scalar(v) else { continue }
        if set.contains(s) { if start == nil { start = v }; prev = v }
        else if let st = start, v > prev { out.append((st, prev)); start = nil }
    }
    if let st = start { out.append((st, prev)) }
    return out
}
for (name, set) in [("CONTROL", CharacterSet.controlCharacters), ("WHITESPACE_NEWLINE", CharacterSet.whitespacesAndNewlines)] {
    let r = ranges(set)
    print("pub const \(name): [(u32, u32); \(r.count)] = [")
    for (a, b) in r { print(String(format: "    (0x%04X, 0x%04X),", a, b)) }
    print("];")
}
