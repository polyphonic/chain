import Foundation
import ChainCore
import ChainApple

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
