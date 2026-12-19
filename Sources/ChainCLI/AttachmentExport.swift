import Foundation
import Darwin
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
        guard data.count <= 1_048_576 else { throw ChainError.invalidInput }
        guard destination.isFileURL, !destination.path(percentEncoded: false).contains("\0"),
              !destination.lastPathComponent.isEmpty else { throw ChainError.invalidInput }
        let directory = open(destination.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard directory >= 0 else { throw ChainError.storageFailure }
        defer { close(directory) }
        let stage = ".chain-attachment-" + UUID().uuidString
        let fd = openat(directory, stage, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw ChainError.storageFailure }
        defer { close(fd); unlinkat(directory, stage, 0) }
        guard fchmod(fd, 0o600) == 0 else { throw ChainError.storageFailure }
        try PrivateFilePermissions.requireNoACL(fd)
        try data.withUnsafeBytes { bytes in
            var offset = 0, interruptions = 0
            while offset < bytes.count {
                let count = Darwin.write(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                if count < 0, errno == EINTR, interruptions < 16 { interruptions += 1; continue }
                guard count > 0 else { throw ChainError.storageFailure }
                offset += count
            }
        }
        guard fsync(fd) == 0 else { throw ChainError.storageFailure }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == getuid(),
              info.st_mode & 0o777 == 0o600, info.st_nlink == 1 else { throw ChainError.conflict }
        try PrivateFilePermissions.requireNoACL(fd)
        // Publish complete bytes only, without replacing any existing entry.
        guard linkat(directory, stage, directory, destination.lastPathComponent, 0) == 0 else {
            throw errno == EEXIST ? ChainError.conflict : ChainError.storageFailure
        }
        guard fsync(directory) == 0 else { throw ChainError.storageFailure }
    }
}
