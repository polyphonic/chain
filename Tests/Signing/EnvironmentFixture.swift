// Test-only adapter for two independent processes, each reopening a synthetic
// namespace. Build and sign separately. No production services are addressable.
import ChainApple
import ChainCore
import Foundation

func run() throws {
    let args = Array(CommandLine.arguments.dropFirst())
    guard args.count >= 3, args[0] == "--vault", let id = UUID(uuidString: args[1]),
          let group = Bundle.main.object(forInfoDictionaryKey: "ChainKeychainAccessGroup") as? String
    else { throw ChainError.invalidInput }
    let store = KeychainStore(namespace: "io.polyphonic.chain.synthetic.env." + id.uuidString.lowercased(),
                              accessGroup: group, vaultID: id)
    let vault = OwnedVault(store: store, audit: MemoryAudit())
    let action = Array(args.dropFirst(2))
    if action == ["fixture-init"] {
        _ = try vault.initialize(name: "Synthetic plugin fixture", caller: .human)
        return
    }
    guard try store.vaultDescriptor().name == "Synthetic plugin fixture" else { throw ChainError.denied }
    if action == ["fixture-cleanup"] {
        for item in try store.summaries() { try store.delete(item.id) }
        try vault.deleteEmpty(caller: .human)
        return
    }
    if action == ["item", "create", "--stdin-json"] {
        let data = FileHandle.standardInput.readData(ofLength: 600_001)
        guard data.count <= 600_000 else { throw ChainError.invalidInput }
        let record = try Codec.decode(CredentialRecord.self, data)
        let localKey = record.fields["value"] == ".env.keys" &&
            ProcessInfo.processInfo.environment["CHAIN_TEST_SYNC_KEYS"] != "1"
        guard record.category == .secureNote, record.label.hasPrefix("Synthetic "),
              record.fieldTypes["attachment"] == .attachment,
              localKey == (record.storagePolicy == .localOnly)
        else { throw ChainError.invalidInput }
        try FileHandle.standardOutput.write(contentsOf: Codec.encode(vault.access.createRecord(record, caller: .human)))
        return
    }
    guard action.count == 6, let item = UUID(uuidString: action[2]),
          action == ["attachment", "read", action[2], "--field", "attachment", "--reveal"] else {
        throw ChainError.invalidInput
    }
    let record = try vault.access.editableRecord(item, caller: .human)
    guard record.fieldType("attachment") == .attachment, let raw = record.fields["attachment"] else {
        throw ChainError.invalidInput
    }
    try FileHandle.standardOutput.write(contentsOf: Codec.encode(CredentialAttachment(value: raw)))
}

do { try run() } catch { exit(1) }
