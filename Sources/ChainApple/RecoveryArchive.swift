import Foundation
import ChainCore
import AppleArchive
import System
import Darwin

/// Apple Encrypted Archive's password profile; no bespoke cipher or KDF.
/// Only ciphertext reaches disk. No process arguments contain recovery secrets.
public enum RecoveryArchive {
    static let limit = 16 * 1024 * 1024
    public static func encrypt(_ data: Data, to destination: URL, password: String) throws {
        guard destination.isFileURL, data.count <= limit, (16...512).contains(password.utf8.count) else { throw ChainError.invalidInput }
        let parent = destination.deletingLastPathComponent()
        let staged = parent.appendingPathComponent(".chain-backup-" + UUID().uuidString)
        let fd = open(staged.path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw ChainError.storageFailure }
        defer { close(fd); unlink(staged.path) }
        guard let file = ArchiveByteStream.fileStream(fd: FileDescriptor(rawValue: fd), automaticClose: false) else { throw ChainError.storageFailure }
        defer { try? file.close() }
        let context = ArchiveEncryptionContext(profile: .hkdf_sha256_aesctr_hmac__scrypt__none, compressionAlgorithm: .none)
        try context.setPassword(password)
        guard let stream = ArchiveByteStream.encryptionStream(writingTo: file, encryptionContext: context) else { throw ChainError.storageFailure }
        defer { try? stream.close() }
        try data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let written = try stream.write(from: UnsafeRawBufferPointer(rebasing: bytes[offset...]))
                guard written > 0 else { throw ChainError.storageFailure }; offset += written
            }
        }
        try stream.close(); try file.close()
        guard fsync(fd) == 0 else { throw ChainError.storageFailure }
        // Atomic no-overwrite publication; an existing backup is never replaced.
        guard link(staged.path, destination.path) == 0 else {
            throw errno == EEXIST ? ChainError.conflict : ChainError.storageFailure
        }
        let dir = open(parent.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard dir >= 0 else { throw ChainError.storageFailure }
        defer { close(dir) }
        guard fsync(dir) == 0 else { throw ChainError.storageFailure }
    }
    public static func decrypt(_ source: URL, password: String) throws -> Data {
        guard source.isFileURL, (16...512).contains(password.utf8.count) else { throw ChainError.invalidInput }
        return try RegularInputFile.withDescriptor(source, limit: limit + 1_048_576) { fd in
            guard let file = ArchiveByteStream.fileStream(fd: FileDescriptor(rawValue: fd), automaticClose: false)
            else { throw ChainError.invalidInput }
            defer { try? file.close() }
            guard let context = ArchiveEncryptionContext(from: file), context.profile == .hkdf_sha256_aesctr_hmac__scrypt__none
            else { throw ChainError.unsupported }
            try context.setPassword(password)
            guard let stream = ArchiveByteStream.decryptionStream(readingFrom: file, encryptionContext: context) else { throw ChainError.invalidInput }
            defer { try? stream.close() }
            // Opening the stream authenticates the prologue and populates these
            // attributes. The decoder can otherwise ignore bytes after a valid
            // container. Match the opened file, including Apple's own padding.
            var info = stat()
            guard fstat(fd, &info) == 0, context.containerSize == info.st_size,
                  context.rawSize >= 0, context.rawSize <= limit else { throw ChainError.invalidInput }
            var result = Data(), buffer = [UInt8](repeating: 0, count: 8192)
            while true {
                let count = try buffer.withUnsafeMutableBytes { try stream.read(into: $0) }
                guard count >= 0, result.count + count <= limit else { throw ChainError.invalidInput }
                if count == 0 { break }
                result.append(contentsOf: buffer.prefix(count))
            }
            // Full stream verification must finish before callers can use any bytes.
            try stream.close(); try file.close()
            guard result.count == context.rawSize else { throw ChainError.invalidInput }
            return result
        }
    }
}
