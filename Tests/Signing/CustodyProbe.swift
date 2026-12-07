// Manual signed acceptance only. Queries attributes for one exact synthetic vault;
// never returns credential bytes, labels or arbitrary Keychain search results.
import Foundation
import Security
import LocalAuthentication

let args = CommandLine.arguments
// The isolation probe deliberately has a different group from the shared-group probe.
let group = Bundle.main.object(forInfoDictionaryKey: "ChainKeychainAccessGroup") as? String ?? "492532F47M.io.polyphonic.chain"
guard args.count == 2, let vault = UUID(uuidString: args[1]) else { exit(2) }
let context = LAContext()
context.interactionNotAllowed = true
guard context.interactionNotAllowed else { exit(3) }
var result: [[String: Any]] = []
for kind in ["vault", "item", "grant"] {
    let service = kind == "vault" ? "io.polyphonic.chain.v1.vault" : "io.polyphonic.chain.v1.vault.\(vault.uuidString.lowercased()).\(kind)"
    var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
        kSecUseDataProtectionKeychain as String: true, kSecUseAuthenticationContext as String: context,
        kSecAttrAccessGroup as String: group, kSecAttrService as String: service,
        kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
        kSecReturnAttributes as String: true, kSecMatchLimit as String: kSecMatchLimitAll]
    if kind == "vault" { query[kSecAttrAccount as String] = vault.uuidString.lowercased() }
    var output: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &output)
    let rows = (output as? [[String: Any]] ?? []).map { row in
        ["id": row[kSecAttrAccount as String] as? String ?? "",
         "synchronizable": row[kSecAttrSynchronizable as String] as? Bool ?? false,
         "accessible": row[kSecAttrAccessible as String] as? String ?? ""] as [String: Any]
    }
    result.append(["kind": kind, "status": status, "rows": rows])
}
let encoded = try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys])
FileHandle.standardOutput.write(encoded + Data([10]))
