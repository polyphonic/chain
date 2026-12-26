import Foundation
import ChainCore
import ChainApple

extension ChainCLI {
    @MainActor static func keyBackup(_ args: inout Arguments, vaultID: UUID) async throws {
        let action = try args.command()
        guard try keychainStore(vaultID: vaultID).vaultDescriptor().id == vaultID else { throw ChainError.denied }
        let access = try vault(id: vaultID).access
        if action == "import" {
            let source = URL(fileURLWithPath: try args.positional())
            let label = try args.require("--label")
            try args.finish()
            try await HumanAuthentication.authorize(access, using: AppleDeviceAuthenticator.vaultUnlock(vaultID: vaultID))
            let data = try RegularInputFile.read(source, limit: CredentialAttachment.maximumBytes, privateOnly: true)
            let record = try DeveloperKey.backup(label: label, source: source, data: data)
            let receipt = try access.createRecord(record, caller: .human)
            try output(["id": receipt.item.id.uuidString])
            return
        }
        guard action == "export", args.flag("--reveal") else { throw ChainError.invalidInput }
        let id = try uuid(args.positional())
        let expected = try args.require("--expected-revision")
        let destination = URL(fileURLWithPath: try args.require("--output"))
        try args.finish()
        try await HumanAuthentication.authorize(access, using: AppleDeviceAuthenticator.vaultUnlock(vaultID: vaultID))
        let file = try access.keyBackup(id, expectedRevision: expected, caller: .human)
        try AttachmentExport.write(file, to: destination)
        try output(["exported": true])
    }
}

/// A deliberate human export of one small attachment, never an entire record.
enum AttachmentExport {
    static func read(_ id: UUID, field: String, access: AccessController) throws -> CredentialAttachment {
        let item = try access.editableRecord(id, caller: .human)
        guard item.fieldType(field) == .attachment, let value = item.fields[field] else { throw ChainError.invalidInput }
        return try CredentialAttachment(value: value)
    }

    static func save(_ id: UUID, field: String, to destination: URL, access: AccessController) throws {
        try access.perform(.human, .read, item: id) {
            try write(read(id, field: field, access: access), to: destination)
        }
    }

    static func write(_ attachment: CredentialAttachment, to destination: URL) throws {
        try write(attachment.data, to: destination)
    }
    static func write(_ data: Data, to destination: URL) throws {
        try PrivateFileExport.write(data, to: destination)
    }
}
