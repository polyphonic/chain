import Foundation
import Darwin
import ChainCore
import ChainApple

struct RecordExportCommand {
    enum Format: String { case snapshot = "snapshot-json", records = "chain-json" }
    let destination: URL
    let format: Format
    init(_ args: inout Arguments) throws {
        guard args.flag("--json"), args.flag("--reveal") else { throw ChainError.invalidInput }
        let path = try args.require("--output")
        guard !path.isEmpty, path.utf8.count <= 1024, !path.utf8.contains(0), path.utf8.last != 47 else { throw ChainError.invalidInput }
        guard let format = Format(rawValue: try args.option("--format") ?? "snapshot-json") else { throw ChainError.invalidInput }
        self.format = format
        destination = URL(fileURLWithPath: path)
        try args.finish()
    }
    func execute(_ access: AccessController) throws -> RecordExportReceipt {
        let file = try PrivateRecordExport(destination: destination)
        var token: String?
        return try access.perform(.human, .read, validateReturn: {
            guard let token, try access.changeToken(caller: .human) == token else { throw ChainError.conflict }
            try file.publish()
        }) {
            switch format {
            case .snapshot:
                let value = try access.snapshot(caller: .human)
                try file.stage(Codec.encode(value))
                token = value.changeToken
                return RecordExportReceipt(exported: true, records: value.records.count)
            case .records:
                token = try access.changeToken(caller: .human)
                let value = try access.recoveryBundle(caller: .human)
                try file.stage(Codec.encode(value))
                return RecordExportReceipt(exported: true, records: value.items.count)
            }
        }
    }
}

struct RecordExportReceipt: Codable {
    let exported: Bool
    let records: Int
}

/// Whole-vault plaintext needs a private directory as well as a private file.
/// Pin the directory descriptor, stage complete bytes, then link without overwrite.
private final class PrivateRecordExport {
    private var directory: Int32 = -1
    private let name: String
    private let temporary = ".chain-record-export-" + UUID().uuidString
    private var file: Int32 = -1
    private var staged = false
    init(destination: URL) throws {
        guard destination.isFileURL, !["", ".", ".."].contains(destination.lastPathComponent) else { throw ChainError.invalidInput }
        name = destination.lastPathComponent
        directory = open(destination.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard directory >= 0 else { throw ChainError.invalidInput }
        do { try checkDirectory() }
        catch { close(directory); directory = -1; throw error }
    }
    deinit {
        if file >= 0 { close(file); unlinkat(directory, temporary, 0) }
        if directory >= 0 { close(directory) }
    }
    private func checkDirectory() throws {
        var info = stat()
        guard fstat(directory, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == getuid(), info.st_mode & 0o077 == 0, info.st_nlink > 0 else { throw ChainError.invalidInput }
        try PrivateFilePermissions.requireNoACL(directory)
    }
    func stage(_ data: Data) throws {
        guard data.count <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
        try checkDirectory()
        file = openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard file >= 0 else { throw ChainError.storageFailure }
        guard fchmod(file, 0o600) == 0 else { throw ChainError.storageFailure }
        try PrivateFilePermissions.requireNoACL(file)
        try data.withUnsafeBytes { bytes in
            var offset = 0, interruptions = 0
            while offset < bytes.count {
                if Task.isCancelled { throw ChainError.cancelled }
                let count = Darwin.write(file, bytes.baseAddress!.advanced(by: offset), min(64 * 1024, bytes.count - offset))
                if count < 0, errno == EINTR, interruptions < 16 { interruptions += 1; continue }
                guard count > 0 else { throw ChainError.storageFailure }
                offset += count
            }
        }
        guard fsync(file) == 0 else { throw ChainError.storageFailure }
        staged = true
    }
    func publish() throws {
        guard staged else { throw ChainError.storageFailure }
        if Task.isCancelled { throw ChainError.cancelled }
        try checkDirectory()
        var info = stat()
        guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_uid == getuid(), info.st_mode & 0o777 == 0o600, info.st_nlink == 1 else { throw ChainError.conflict }
        try PrivateFilePermissions.requireNoACL(file)
        guard linkat(directory, temporary, directory, name, 0) == 0 else {
            throw errno == EEXIST ? ChainError.conflict : ChainError.storageFailure
        }
        // A directory-flush failure can leave a complete destination. Report the
        // failure; never overwrite or remove that result on an uncertain retry.
        guard fsync(directory) == 0 else { throw ChainError.storageFailure }
    }
}
