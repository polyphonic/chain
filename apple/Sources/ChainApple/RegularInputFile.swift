import Foundation
import Darwin
#if !CHAIN_QR_STANDALONE
import ChainCore
#endif

/// Validate the opened object, never a path followed by a separate blocking open.
public enum RegularInputFile {
    #if !CHAIN_QR_STANDALONE
    public struct AttachmentTooLarge: Error, Sendable {}

    public static func keychainAttachment(_ url: URL, privateOnly: Bool = false) throws -> Data {
        let limit = CredentialAttachment.maximumBytes
        return try read(url, limit: limit, privateOnly: privateOnly, deadline: .now + .seconds(30),
                        oversize: AttachmentTooLarge())
    }
    #endif
    public static func withDescriptor<T>(_ url: URL, limit: Int, privateOnly: Bool = false,
                                         oversize: any Error = ChainError.invalidInput,
                                         body: (Int32) throws -> T) throws -> T {
        guard url.isFileURL, !url.path(percentEncoded: false).contains("\0"), limit >= 0 else { throw ChainError.invalidInput }
        let fd = open(url.path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw ChainError.invalidInput }
        defer { close(fd) }
        var before = stat()
        guard fstat(fd, &before) == 0, before.st_mode & S_IFMT == S_IFREG,
              before.st_nlink == 1, before.st_size >= 0,
              !privateOnly || (before.st_uid == getuid() && before.st_mode & 0o077 == 0)
        else { throw ChainError.invalidInput }
        if privateOnly { try PrivateFilePermissions.requireNoACL(fd) }
        guard before.st_size <= limit else { throw oversize }
        let result = try body(fd)
        var after = stat()
        guard fstat(fd, &after) == 0, before.st_size == after.st_size,
              after.st_nlink == 1, before.st_mode == after.st_mode, before.st_uid == after.st_uid,
              before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
              before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec,
              before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec,
              before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec
        else { throw ChainError.conflict }
        if privateOnly {
            do { try PrivateFilePermissions.requireNoACL(fd) }
            catch { throw ChainError.conflict }
        }
        return result
    }

    public static func read(_ url: URL, limit: Int, privateOnly: Bool = false) throws -> Data {
        try read(url, limit: limit, privateOnly: privateOnly, deadline: .now + .seconds(30))
    }

    // The deadline is cooperative: a filesystem call already in the kernel cannot
    // be interrupted here. Check again before returning any bytes to the caller.
    // The syscall seam lets tests force EINTR and mutate real files mid-read.
    static func read(_ url: URL, limit: Int, privateOnly: Bool = false,
                     deadline: ContinuousClock.Instant,
                     oversize: any Error = ChainError.invalidInput,
                     readBytes: (Int32, UnsafeMutableRawPointer, Int) -> Int = { Darwin.read($0, $1, $2) },
                     checkpoint: () throws -> Void = {}) throws -> Data {
        func check() throws {
            try checkpoint()
            guard !Task.isCancelled else { throw ChainError.cancelled }
            guard ContinuousClock.now < deadline else { throw ChainError.expired }
        }
        try check()
        let result = try withDescriptor(url, limit: limit, privateOnly: privateOnly, oversize: oversize) { fd in
            var data = Data(), buffer = [UInt8](repeating: 0, count: 8192)
            while true {
                try check()
                let count = readBytes(fd, &buffer, min(buffer.count - 1, limit - data.count) + 1)
                let interrupted = count < 0 && errno == EINTR
                try check()
                if interrupted { continue }
                guard count >= 0, count <= limit - data.count else { throw ChainError.invalidInput }
                if count == 0 { return data }
                data.append(contentsOf: buffer.prefix(count))
            }
        }
        try check()
        return result
    }
}
