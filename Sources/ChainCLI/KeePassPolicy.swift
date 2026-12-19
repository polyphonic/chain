import ChainApple
import ChainCore
import ChainDocument
import Darwin
import Foundation
import Security

/// Private companion for a single sharing window. No command parsing,
/// user-selected paths, grants or vault contents travel over this channel.
enum KeePassPolicy {
    static func serveTerminal() throws {
        try requireTerminal()
        let policy = try MacAgentAccess()
        try serve(input: .standardInput, output: .standardOutput) { try policy.requireEnabled(for: $0, in: .keepass) }
    }

    static func serveHistory() throws {
        try requireTerminal()
        let configuration = try KeychainConfiguration(accessGroup: KeychainConfiguration.sharedAccessGroup)
        let root = try AppleAuditLocation.sharedRoot(group: "group.chain.hub", configuration: configuration)
        guard chain_document_serve_history(root.path) else { throw ChainError.auditFailure }
    }

    private static func requireTerminal() throws {
        let parent = getppid()
        let attributes = [kSecGuestAttributePid as String: parent] as CFDictionary
        var guest: SecCode?, rule: SecRequirement?
        let requirement = #"anchor apple generic and identifier "chain.tui" and certificate leaf[subject.OU] = "492532F47M""#
        guard parent > 1, isatty(STDIN_FILENO) == 0, isatty(STDOUT_FILENO) == 0,
              SecCodeCopyGuestWithAttributes(nil, attributes, [], &guest) == errSecSuccess, let guest,
              SecRequirementCreateWithString(requirement as CFString, [], &rule) == errSecSuccess, let rule,
              SecCodeCheckValidity(guest, [], rule) == errSecSuccess, getppid() == parent
        else { throw ChainError.denied }
    }

    static func serve(input: FileHandle, output: FileHandle, check: (UUID) throws -> Void) throws {
        var registration: UUID?
        while let frame = try input.read(upToCount: 16), !frame.isEmpty {
            // The child has one writer. Each request fits in a single atomic
            // pipe write. A short frame or a different registration ends it.
            guard frame.count == 16, frame.contains(where: { $0 != 0 }) else { throw ChainError.denied }
            let vault = UUID(uuid: frame.withUnsafeBytes { $0.loadUnaligned(as: uuid_t.self) })
            guard registration == nil || registration == vault else { throw ChainError.denied }
            registration = vault
            try check(vault)
            try output.write(contentsOf: Data([0x59])) // Y
        }
    }
}
