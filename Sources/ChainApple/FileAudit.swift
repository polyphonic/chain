import Foundation
import ChainCore
import CryptoKit
import Darwin

/// Local hash links detect damage, not an owner rewriting or rolling back history.
/// Segments are retained indefinitely. Stop older Chain processes before upgrading.
public final class FileAudit: RotatingAuditSink {
    private let directory: URL
    private let rotationBytes: Int
    private let fault: ((Checkpoint) throws -> Void)?
    private let limits: Limits
    private let uptime: () -> TimeInterval
    private let writeBytes: (Int32, UnsafeRawPointer, Int) -> Int
    // Per-operation bounds. No archive is deleted or silently skipped to meet them.
    struct Limits {
        var lockSeconds: TimeInterval = 2
        var scanSeconds: TimeInterval = 30
        var historyBytes = 64 * 1024 * 1024
        var directoryEntries = 4096
    }
    private final class Budget {
        let deadline: TimeInterval
        var remaining: Int
        init(deadline: TimeInterval, bytes: Int) { self.deadline = deadline; remaining = bytes }
    }
    enum Checkpoint { case beforeWrite, afterWrite, afterRotate }
    private static let maximumBytes = 32 * 1024 * 1024
    private static let maximumLineBytes = 65_536
    private static let zero = String(repeating: "0", count: 64)
    private struct ArchiveProof: Equatable {
        let firstLink: String
        let lastLink: String
        let bytes: Int
        let contentHash: Data
    }
    private struct ScanResult {
        let bytes: Int
        let contentHash: Data
    }
    // Memory-only evidence from full decoding. Every reuse still rereads and
    // hashes every byte under the filesystem lock; metadata is never a cache key.
    private var archiveProofs: [String: ArchiveProof] = [:]

    public convenience init(directory: URL, rotationBytes: Int = 4 * 1024 * 1024) throws {
        try self.init(directory: directory, rotationBytes: rotationBytes, fault: nil)
    }
    // Clock/syscall fault injection is internal to tests; no runtime switches
    // can bypass durability. Every production write uses Darwin.write.
    init(directory: URL, rotationBytes: Int, limits: Limits = Limits(),
         uptime: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
         writeBytes: @escaping (Int32, UnsafeRawPointer, Int) -> Int = { Darwin.write($0, $1, $2) },
         fault: ((Checkpoint) throws -> Void)?) throws {
        guard directory.isFileURL, !directory.path(percentEncoded: false).contains("\0"),
              (1024...Self.maximumBytes).contains(rotationBytes) else { throw ChainError.invalidInput }
        self.directory = directory; self.rotationBytes = rotationBytes; self.fault = fault
        self.limits = limits; self.uptime = uptime
        self.writeBytes = writeBytes
        var info = stat()
        if lstat(directory.path, &info) != 0 {
            guard errno == ENOENT else { throw ChainError.auditFailure }
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                   attributes: [.posixPermissions: 0o700])
        }
        let fd = try openDirectory(); close(fd)
    }
    private func openDirectory() throws -> Int32 {
        let fd = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw ChainError.auditFailure }
        do { try validateAccess(fd, isDirectory: true) }
        catch { close(fd); throw error }
        return fd
    }
    private func openFile(_ root: Int32, _ name: String, flags: Int32) throws -> Int32 {
        let fd = openat(root, name, flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
        guard fd >= 0 else { throw ChainError.auditFailure }
        do { try validateAccess(fd) }
        catch { close(fd); throw error }
        return fd
    }
    private func validateAccess(_ fd: Int32, isDirectory: Bool = false) throws {
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == getuid(), info.st_mode & 0o077 == 0,
              info.st_mode & S_IFMT == (isDirectory ? S_IFDIR : S_IFREG),
              (isDirectory ? info.st_nlink > 0 : info.st_nlink == 1 && info.st_size >= 0 && info.st_size <= Self.maximumBytes)
        else { throw ChainError.auditFailure }
        do { try PrivateFilePermissions.requireNoACL(fd) }
        catch { throw ChainError.auditFailure }
    }
    private func locked<T>(_ body: (Int32, Budget) throws -> T) throws -> T {
        let root = try openDirectory(); defer { close(root) }
        let lock: Int32
        do { lock = try openFile(root, "audit.lock", flags: O_RDWR | O_CREAT | O_EXCL) }
        catch {
            guard errno == EEXIST else { throw error }
            lock = try openFile(root, "audit.lock", flags: O_RDWR)
        }
        defer { close(lock) }
        // Never unlink this file: every process must lock the same inode across rotation.
        let deadline = uptime() + limits.lockSeconds
        while flock(lock, LOCK_EX | LOCK_NB) != 0 {
            guard [EINTR, EWOULDBLOCK, EAGAIN].contains(errno), uptime() < deadline else { throw ChainError.auditFailure }
            usleep(10_000)
        }
        defer { flock(lock, LOCK_UN) }
        let budget = Budget(deadline: uptime() + limits.scanSeconds, bytes: limits.historyBytes)
        // Permissions may have changed while another process held the lock.
        try validateAccess(root, isDirectory: true); try validateAccess(lock)
        try check(budget)
        let result = try body(root, budget)
        try validateAccess(root, isDirectory: true); try validateAccess(lock)
        try check(budget)
        return result
    }
    private func check(_ budget: Budget) throws {
        guard uptime() < budget.deadline else { throw ChainError.auditFailure }
    }
    private func segmentName(_ index: Int) -> String { String(format: "audit-%020d.jsonl", index) }
    private func archives(_ root: Int32, budget: Budget) throws -> [String] {
        let copy = dup(root)
        guard copy >= 0 else { throw ChainError.auditFailure }
        guard let stream = fdopendir(copy) else { close(copy); throw ChainError.auditFailure }
        defer { closedir(stream) }
        var names: [String] = [], entries = 0
        while true {
            try check(budget)
            errno = 0
            guard let entry = readdir(stream) else {
                guard errno == 0 else { throw ChainError.auditFailure }; break
            }
            entries += 1
            guard entries <= limits.directoryEntries else { throw ChainError.auditFailure }
            let name = withUnsafePointer(to: &entry.pointee.d_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(entry.pointee.d_namlen) + 1) { String(cString: $0) }
            }
            if name.hasPrefix("audit-") {
                names.append(name)
            }
        }
        names.sort()
        for (index, name) in names.enumerated() {
            guard name == segmentName(index + 1) else { throw ChainError.auditFailure }
        }
        return names
    }
    private func digest(_ event: AuditEvent, _ previous: String) throws -> String {
        try AuditChain.digest(event, previous: previous)
    }
    private func scan(_ fd: Int32, previous: inout String, budget: Budget,
                      verified: ArchiveProof? = nil, visit: (AuditEvent) throws -> Void) throws -> ScanResult {
        if let verified { guard verified.firstLink == previous else { throw ChainError.auditFailure } }
        guard lseek(fd, 0, SEEK_SET) >= 0 else { throw ChainError.auditFailure }
        var pending = Data(), buffer = [UInt8](repeating: 0, count: 8192), total = 0, hasher = SHA256()
        while true {
            try check(budget)
            let count = Darwin.read(fd, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { throw ChainError.auditFailure }
            if count == 0 { break }
            total += count
            budget.remaining -= count
            guard total <= Self.maximumBytes, budget.remaining >= 0 else { throw ChainError.auditFailure }
            hasher.update(data: Data(buffer.prefix(count)))
            if verified != nil { continue }
            for byte in buffer.prefix(count) {
                if byte == 10 {
                    guard !pending.isEmpty, let line = try? Codec.decode(AuditLine.self, pending),
                          line.previousHash == previous, line.hash == (try digest(line.event, previous))
                    else { throw ChainError.auditFailure }
                    try check(budget)
                    previous = line.hash; try visit(line.event); pending.removeAll(keepingCapacity: true)
                } else {
                    guard pending.count < Self.maximumLineBytes else { throw ChainError.auditFailure }
                    pending.append(byte)
                }
            }
        }
        guard pending.isEmpty else { throw ChainError.auditFailure }
        try validateAccess(fd)
        let contentHash = Data(hasher.finalize())
        if let verified {
            guard total == verified.bytes, contentHash == verified.contentHash else { throw ChainError.auditFailure }
            previous = verified.lastLink
        }
        try check(budget)
        return ScanResult(bytes: total, contentHash: contentHash)
    }
    private func history(_ root: Int32, names: [String], budget: Budget,
                         verifyOnly: Bool = false, visit: (AuditEvent) throws -> Void) throws -> String {
        var previous = Self.zero
        for name in names {
            let fd = try openFile(root, name, flags: O_RDONLY); defer { close(fd) }
            let firstLink = previous
            let result = try scan(fd, previous: &previous, budget: budget,
                                  verified: verifyOnly ? archiveProofs[name] : nil, visit: visit)
            guard result.bytes > 0 else { throw ChainError.auditFailure }
            let proof = ArchiveProof(firstLink: firstLink, lastLink: previous, bytes: result.bytes, contentHash: result.contentHash)
            if let verified = archiveProofs[name], proof != verified { throw ChainError.auditFailure }
            archiveProofs[name] = proof
        }
        return previous
    }
    private func rotate(_ root: Int32, count: Int) throws {
        // Rename is atomic; a crash before creating the next active file is recoverable.
        // EXCL refuses to replace a pre-existing archive, including a symlink.
        guard count < 100_000, renameatx_np(root, "audit.jsonl", root, segmentName(count + 1), UInt32(RENAME_EXCL)) == 0,
              fsync(root) == 0 else { throw ChainError.auditFailure }
        try fault?(.afterRotate)
    }
    public func append(_ event: AuditEvent) throws {
        try locked { root, budget in
            let names = try archives(root, budget: budget)
            var previous = try history(root, names: names, budget: budget, verifyOnly: true) { _ in }
            var fd = try openFile(root, "audit.jsonl", flags: O_RDWR | O_CREAT | O_APPEND)
            defer { close(fd) }
            let size = try scan(fd, previous: &previous, budget: budget, visit: { _ in }).bytes
            let row = AuditLine(event: event, previousHash: previous, hash: try digest(event, previous))
            let bytes = try Codec.encode(row) + Data([10])
            guard bytes.count <= Self.maximumLineBytes, bytes.count <= budget.remaining else { throw ChainError.auditFailure }
            try check(budget)
            if size > 0 && size + bytes.count > rotationBytes {
                try rotate(root, count: names.count)
                try validateAccess(fd)
                close(fd); fd = -1
                fd = try openFile(root, "audit.jsonl", flags: O_RDWR | O_CREAT | O_EXCL | O_APPEND)
            }
            try fault?(.beforeWrite)
            try validateAccess(root, isDirectory: true); try validateAccess(fd)
            try bytes.withUnsafeBytes { raw in
                var offset = 0
                while offset < raw.count {
                    try check(budget)
                    let count = writeBytes(fd, raw.baseAddress!.advanced(by: offset), raw.count - offset)
                    let interrupted = count < 0 && errno == EINTR
                    // Native calls cannot be preempted. Check their elapsed time
                    // before retrying or accepting even a fully written receipt.
                    try check(budget)
                    if interrupted { continue }
                    guard count > 0 else { throw ChainError.auditFailure }
                    offset += count
                }
            }
            try check(budget)
            guard fsync(fd) == 0 else { throw ChainError.auditFailure }
            try check(budget)
            guard fsync(root) == 0 else { throw ChainError.auditFailure }
            try check(budget)
            try fault?(.afterWrite)
            try validateAccess(fd)
        }
    }
    public func rotate() throws -> AuditRotation {
        try locked { root, budget in
            let names = try archives(root, budget: budget)
            var previous = try history(root, names: names, budget: budget, verifyOnly: true) { _ in }
            let fd = try openFile(root, "audit.jsonl", flags: O_RDWR | O_CREAT)
            defer { close(fd) }
            let size = try scan(fd, previous: &previous, budget: budget, visit: { _ in }).bytes
            try check(budget)
            if size > 0 { try rotate(root, count: names.count) }
            try validateAccess(fd)
            return AuditRotation(rotated: size > 0, archivedSegments: names.count + (size > 0 ? 1 : 0))
        }
    }
    public func forEachEvent(_ visit: (AuditEvent) throws -> Void) throws {
        try locked { root, budget in
            var previous = try history(root, names: archives(root, budget: budget), budget: budget, visit: visit)
            let fd = try openFile(root, "audit.jsonl", flags: O_RDONLY | O_CREAT); defer { close(fd) }
            _ = try scan(fd, previous: &previous, budget: budget, visit: visit)
            try check(budget)
        }
    }
    public func events() throws -> [AuditEvent] {
        var rows: [AuditEvent] = []; try forEachEvent { rows.append($0) }; return rows
    }
}
