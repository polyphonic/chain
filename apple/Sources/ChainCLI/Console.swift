import ChainCore
import Darwin
import Foundation

/// `show` exposes the edit token at the top level on both backends, even
/// for older items whose summary has no revision UUID.
struct ItemReview: Encodable {
    let id: UUID
    let label: String
    let category: ChainCore.Category
    let revision: String
    let fields: [String]
    let fieldTypes: [String: CredentialFieldType]
    let tags: [String]

    init(_ receipt: RecordReceipt) throws {
        id = receipt.item.id
        label = receipt.item.label
        category = receipt.item.category
        revision = try RecordRevision.token(receipt.item)
        fields = receipt.fields
        fieldTypes = receipt.fieldTypes
        tags = receipt.tags
    }
}

/// Human formatting is opt-in per result type. In particular, a record or
/// revealed field never goes through the metadata display.
struct Console {
    let interactive: Bool
    let columns: Int
    let color: Bool
    var selectedVault: UUID?

    static var current: Self {
        let env = ProcessInfo.processInfo.environment
        let tty = isatty(STDOUT_FILENO) != 0 && env["TERM"]?.lowercased() != "dumb"
        var size = winsize()
        if tty { _ = ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) }
        return Self(interactive: tty && isatty(STDIN_FILENO) != 0,
                    columns: size.ws_col == 0 ? 80 : Int(size.ws_col),
                    color: tty && env["NO_COLOR"]?.isEmpty != false && env["CLICOLOR"] != "0")
    }

    func write<T: Encodable>(_ value: T, human: Bool, format: (T) -> String) throws {
        guard human else { try ChainCLI.output(value); return }
        try FileHandle.standardOutput.write(contentsOf: Data((format(value) + "\n").utf8))
    }

    private func heading(_ text: String) -> String {
        color ? "\u{1b}[1m\(text)\u{1b}[0m" : text
    }

    // Synced titles, field names and tags are untrusted terminal input.
    private func safe(_ value: String) -> String {
        let blocked = CharacterSet.controlCharacters.union(.newlines)
        return String(value.unicodeScalars.map { blocked.contains($0) ? "�" : Character($0) })
    }

    private func details(_ title: String, _ pairs: [(String, String)]) -> String {
        let width = pairs.map(\.0.count).max() ?? 0
        return (["  " + heading(title)] + pairs.map { key, value in
            "    " + key.padding(toLength: width, withPad: " ", startingAt: 0) + "  " + safe(value)
        }).joined(separator: "\n")
    }

    // Only fixed syntax and parsed UUIDs belong in a copyable command. In
    // particular, never substitute synced titles or field names into the hint.
    private func hint(_ action: String) -> String {
        let prefix = selectedVault.map { "chain --vault \($0.uuidString)" } ?? "chain"
        if selectedVault != nil && prefix.count + action.count + 5 > columns {
            return "    \(prefix) \\\n      \(action)"
        }
        return "    \(prefix) \(action)"
    }

    func keyFiles(_ rows: [KeyFileSummary]) -> String {
        guard !rows.isEmpty else { return "  No recognized key files in this vault." }
        return details("Key files", rows.map {
            ($0.storagePolicy == .localOnly ? "This Mac only" : "iCloud Keychain", "\($0.label)  \($0.id.uuidString)")
        })
    }

    func items(_ rows: [ItemSummary]) -> String {
        guard !rows.isEmpty else { return "  No matching items." }
        let width = rows.map(\.category.rawValue.count).max() ?? 0
        let title = heading(rows.count == 1 ? "1 item" : "\(rows.count) items")
        let entries = rows.map { item in
            let category = item.category.rawValue.padding(toLength: width, withPad: " ", startingAt: 0)
            let name = safe(item.label)
            let titleWidth = min(44, columns - width - 44)
            if titleWidth < 16 || name.utf8.count > titleWidth || !name.utf8.allSatisfy({ $0 < 128 }) {
                return "    \(category)  \(name)\n    \(item.id.uuidString)"
            }
            return "    \(category)  \(name.padding(toLength: titleWidth, withPad: " ", startingAt: 0))  \(item.id.uuidString)"
        }
        let id = rows.count == 1 ? rows[0].id.uuidString : "ID"
        return (["  " + title] + entries + ["", "  Inspect fields:", hint("inspect \(id)")]).joined(separator: "\n")
    }

    func inspection(_ receipt: RecordReceipt) -> String {
        var rows = [("Title", receipt.item.label), ("ID", receipt.item.id.uuidString),
                    ("Category", receipt.item.category.rawValue), ("Fields", receipt.fields.joined(separator: ", "))]
        if !receipt.tags.isEmpty { rows.append(("Tags", receipt.tags.joined(separator: ", "))) }
        if let revision = try? RecordRevision.token(receipt.item) { rows.append(("Revision", revision)) }
        return details("Item details", rows) + "\n\n  Reveal one field (prints the value):\n"
            + hint("get \(receipt.item.id.uuidString) --field FIELD --reveal")
    }

    func vaults(_ rows: [ListedVault]) -> String {
        guard !rows.isEmpty else { return "  No vaults yet. Run chain tui to create or open one." }
        func title(_ row: ListedVault) -> (String, String) {
            var text = row.name
            if row.macDefault == true { text += " (Mac default)" }
            if row.path == nil && row.id == VaultDefaults.defaultID { text += " (CLI without --vault)" }
            text += "  " + row.id.uuidString
            if row.nativeOnly == true { text += " (Mac app only)" }
            return (row.alias ?? "-", text)
        }
        let apple = rows.filter { $0.path == nil }.map(title)
        let files = rows.filter { $0.path != nil }.map(title)
        var sections: [String] = []
        if !apple.isEmpty { sections.append(details("Apple Keychain · alias, name and UUID", apple) + "\n    Use --vault with a Keychain UUID or alias.") }
        if !files.isEmpty { sections.append(details("KeePass · alias, name and UUID", files) + "\n    Use --db with a registered UUID or alias for agent access. File commands take an absolute path.") }
        return sections.joined(separator: "\n\n")
    }

    func status(_ vault: VaultStatus) -> String {
        guard let descriptor = vault.descriptor else { return "  Vault not initialized. To set it up:\n" + hint("setup") }
        return details("Vault status", [("Name", descriptor.name), ("ID", descriptor.id.uuidString),
                                         ("Items", String(vault.itemCount)), ("Grants", String(vault.grantCount))])
    }

    func grants(_ rows: [Grant]) -> String {
        guard !rows.isEmpty else { return "  No matching grants." }
        return rows.map { grant in
            var scope = [
                ("Agent", grant.audience == .anyAgent ? "All agents" : grant.agent),
                ("Items", grant.itemIDs.map(\.uuidString).sorted().joined(separator: ", ")),
                ("Fields", grant.fields.sorted().joined(separator: ", ")),
                ("Approval", grant.approval == .onUse ? "Each read" : "Automatic"),
                ("Expires", grant.expiresAt?.ISO8601Format() ?? "Until revoked"),
            ]
            if grant.issuedAt == nil { scope.append(("Status", "Requires reauthorization")) }
            return details("Grant \(grant.id.uuidString)", scope)
        }.joined(separator: "\n\n")
    }

    func doctor(_ report: [String: String]) -> String {
        details("Chain on macOS", [("Host", report["signedFor"] ?? ""), ("Keychain", report["iCloudKeychainAccess"] ?? ""),
                                   ("MCP", report["mcp"] ?? ""), ("Local state", report["localState"] ?? "")]) + "\n\n  Full report: chain doctor --json"
    }

    func demo(_ proof: [String: String]) -> String {
        details("Agent access demo (in memory)", [("Denied by default", proof["defaultDeny"] ?? ""),
                                                  ("Read granted field", proof["grantRead"] ?? ""),
                                                  ("Revoked access", proof["revocation"] ?? ""),
                                                  ("Audit events", proof["auditEvents"] ?? "")])
    }
}
