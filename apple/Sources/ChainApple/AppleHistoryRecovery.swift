import ChainCore
import Darwin
import Foundation

/// These pointers contain addresses, never keys. Keep the former database and
/// Keychain enrollments intact when the owner chooses a new local log.
struct AppleHistoryRecovery {
    enum Version: Int, Codable { case v1 = 1 }
    private struct Pool: Codable {
        var version = Version.v1
        let pool: UUID
    }
    struct Generation: Codable, Equatable {
        var version = Version.v1
        let pool: UUID
        let log: UUID
    }
    let directory: URL
    let isDocument: Bool
    init(root: URL, scope: String, isDocument: Bool = false) {
        directory = root.appendingPathComponent("history-recovery-" + scope, isDirectory: true)
        self.isDocument = isDocument
    }

    private func pointer(_ vault: UUID) -> String { (isDocument ? "file-" : "") + vault.uuidString }

    func generation(for vault: UUID) throws -> Generation? {
        try read(Generation.self, named: pointer(vault))
    }

    func poolDirectory(_ id: UUID) -> URL {
        directory.appendingPathComponent(id.uuidString.lowercased(), isDirectory: true)
    }

    /// All new vault histories in this recovery root share one catalog key.
    /// Only an explicit repair may replace the pool used for future enrollments.
    func repair<T>(vault: UUID, replacing previous: Generation?, cancelled: () -> Bool,
                   enroll: (Generation) throws -> T) throws -> T {
        try locked { fd in
            guard try generation(for: vault) == previous, !cancelled() else { throw ChainError.conflict }
            let current = try read(Pool.self, named: "pool")?.pool
            var next = Generation(pool: current ?? UUID(), log: UUID())
            let result: T
            do { result = try enroll(next) }
            catch {
                guard current != nil, !cancelled() else { throw error }
                // The recovery catalog may itself have been lost. Its other
                // vaults keep their own pointers to it.
                next = Generation(pool: UUID(), log: UUID())
                result = try enroll(next)
            }
            guard !cancelled() else { throw ChainError.cancelled }
            if next.pool != current { try publish(Pool(pool: next.pool), named: "pool", directoryFD: fd) }
            try publish(next, named: pointer(vault), directoryFD: fd)
            return result
        }
    }

    func cachePool() throws -> UUID {
        try locked { fd in
            if let existing = try read(Pool.self, named: "pool") { return existing.pool }
            let id = UUID()
            try publish(Pool(pool: id), named: "pool", directoryFD: fd)
            return id
        }
    }

    private func read<T: Decodable>(_ type: T.Type, named name: String) throws -> T? {
        let url = directory.appendingPathComponent(name)
        var statBuffer = stat()
        if lstat(url.path, &statBuffer) < 0 {
            guard errno == ENOENT else { throw ChainError.auditFailure }
            return nil
        }
        return try JSONDecoder().decode(type, from: RegularInputFile.read(url, limit: 256, privateOnly: true))
    }

    private func locked<T>(_ perform: (Int32) throws -> T) throws -> T {
        try AppleAuditLocation.prepare(directory)
        let fd = Darwin.open(directory.path, O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else { throw ChainError.auditFailure }
        defer { close(fd) }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { throw ChainError.conflict }
        return try perform(fd)
    }

    private func publish<T: Encodable>(_ value: T, named name: String, directoryFD: Int32) throws {
        let bytes = try JSONEncoder().encode(value)
        let staging = UUID().uuidString + ".pending"
        let fd = openat(directoryFD, staging, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw ChainError.auditFailure }
        defer { close(fd); unlinkat(directoryFD, staging, 0) }
        let written = bytes.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
        guard written == bytes.count, fsync(fd) == 0, renameat(directoryFD, staging, directoryFD, name) == 0,
              fsync(directoryFD) == 0 else { throw ChainError.auditFailure }
    }
}
