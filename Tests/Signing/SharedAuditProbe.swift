import ChainApple
import ChainCore
import Foundation

// Sign copies for the two host identities. Enrolled audit keys are scoped to a synthetic namespace.
guard CommandLine.arguments.count == 3,
      let run = UUID(uuidString: CommandLine.arguments[2]),
      let group = Bundle.main.object(forInfoDictionaryKey: "ChainAuditAppGroup") as? String,
      let account = Bundle.main.object(forInfoDictionaryKey: "ChainKeychainAccessGroup") as? String
else { exit(2) }
let config = try KeychainConfiguration(namespace: "synthetic.audit." + run.uuidString, accessGroup: account)
let root = try AppleAuditLocation.sharedRoot(group: group, configuration: config)
guard try root.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true else { exit(3) }
let audit = try AppleAuditLocation.open(root: root, vaultID: run, configuration: config)
switch CommandLine.arguments[1] {
case "write":
    guard try audit.events().isEmpty else { exit(4) }
    _ = try AccessController(store: MemoryStore(), audit: audit).list(.human)
case "read":
    let receipts = try audit.events()
    guard receipts.map(\.outcome) == [.started, .succeeded],
          receipts.allSatisfy({ $0.actor == "human" && $0.operation == .list }),
          receipts[0].requestID == receipts[1].requestID else { exit(5) }
    print("Verified both synthetic receipts from the other process.")
default: exit(2)
}
