#if os(macOS)
import ChainCore
import Darwin
import Foundation

/// One existing, owner-selected GnuPG installation and profile. A link may
/// select a known provider, never an arbitrary program from record metadata.
public struct GnuPG: Codable, Hashable, Sendable {
    public let provider: String
    public let program: String
    public let home: String
    // Detect replaced profiles and provider upgrades. Avoid binding to the
    // keybox itself: GnuPG can rewrite it during ordinary maintenance.
    private let directoryID: String
    private let executableID: String

    private static let installations = [
        ("homebrew", "/opt/homebrew/bin/gpg"), ("homebrew", "/usr/local/bin/gpg"),
        ("macgpg", "/usr/local/MacGPG2/bin/gpg"), ("macports", "/opt/local/bin/gpg")
    ]

    public static func resolve(provider: String?, directory: String?) throws -> Self {
        let fm = FileManager.default
        let path = directory ?? ProcessInfo.processInfo.environment["GNUPGHOME"]
            ?? fm.homeDirectoryForCurrentUser.appendingPathComponent(".gnupg").path
        guard path.hasPrefix("/"), path.utf8.count <= 4096, safe(path) else { throw ChainError.invalidInput }
        let url = URL(fileURLWithPath: path).standardizedFileURL
        let base = url.resolvingSymlinksInPath()
        // Never let a discovery request initialize an empty keyring. GnuPG
        // itself owns its sockets, locks, trust database and agent lifecycle.
        var info = stat()
        guard base.path.utf8.elementsEqual(url.path.utf8),
              lstat(base.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else { throw ChainError.denied }
        let directoryID = "\(info.st_dev):\(info.st_ino)"
        var found = false
        for name in ["pubring.kbx", "pubring.gpg", "public-keys.d/pubring.db"] {
            let ring = base.appendingPathComponent(name)
            guard lstat(ring.path, &info) == 0 else {
                guard errno == ENOENT else { throw ChainError.denied }
                continue
            }
            guard ring.resolvingSymlinksInPath().path.utf8.elementsEqual(ring.path.utf8),
                  info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(),
                  info.st_mode & 0o022 == 0 else { throw ChainError.denied }
            if info.st_size > 0 { found = true }
        }
        guard found else { throw ChainError.notFound }
        for (name, candidate) in installations where provider == nil || provider == name {
            let executable = URL(fileURLWithPath: candidate).resolvingSymlinksInPath().path
            guard executable.hasPrefix((candidate as NSString).deletingLastPathComponent + "/")
                    || (name == "homebrew" && (executable.hasPrefix("/opt/homebrew/Cellar/gnupg/")
                        || executable.hasPrefix("/usr/local/Cellar/gnupg/"))),
                  safe(executable), fm.isExecutableFile(atPath: executable),
                  lstat(executable, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
                  info.st_uid == 0 || info.st_uid == geteuid(), info.st_mode & 0o022 == 0 else { continue }
            let id = "\(info.st_dev):\(info.st_ino):\(info.st_size):\(info.st_mtimespec.tv_sec):\(info.st_mtimespec.tv_nsec)"
            return Self(provider: name, program: executable, home: base.path, directoryID: directoryID, executableID: id)
        }
        throw ChainError.dependencyMissing
    }

    package static func safe(_ text: String) -> Bool {
        !text.unicodeScalars.contains { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: true
            default: false
            }
        }
    }

    package func requireCurrent() throws {
        let current = try Self.resolve(provider: provider, directory: home)
        guard current == self, current.home.utf8.elementsEqual(home.utf8),
              current.program.utf8.elementsEqual(program.utf8) else { throw ChainError.conflict }
    }

    static func fingerprint(_ raw: String) throws -> String {
        guard [40, 64].contains(raw.utf8.count), raw.utf8.allSatisfy({
            (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
        }) else { throw ChainError.invalidInput }
        return raw.uppercased()
    }

    public struct Key: Codable, Equatable, Sendable {
        public let primary: String
        public let fingerprint: String
        public let identity: String
        public let expires: Int64?
        public let status: String
        public var canSign: Bool { status == "signer" || status == "token" }
    }

    public struct Inventory: Codable, Sendable {
        public let source: GnuPG
        public let keys: [Key]
        package var text: String {
            var lines = ["\(source.program)  ·  \(source.home)"]
            if keys.isEmpty { lines.append("No OpenPGP certificates found.") }
            for key in keys {
                let primary = key.fingerprint == key.primary
                if primary { lines.append("\n\(key.identity)") }
                lines.append("  \(primary ? "Primary" : " Subkey")  \(key.fingerprint)  \(key.status)")
            }
            return lines.joined(separator: "\n")
        }
    }

    // GnuPG doc/DETAILS: field 12 is the individual key's lower-case
    // capabilities plus the certificate's upper-case aggregate capabilities.
    // Field 15 is '+' for local, '#' for a stub, or a token serial number.
    static func parse(_ data: Data, now: Int64) throws -> [Key] {
        struct Row {
            let fingerprint: String
            let expires: Int64?
            let invalid: String?
            let capabilities: String
            let custody: String
        }
        var entries: [Key] = [], group: [Row] = [], identity: String?
        var pending: [String]?
        var seen = Set<String>()
        func finish() {
            guard let primary = group.first else { return }
            for row in group {
                let status: String
                if let invalid = primary.invalid ?? row.invalid { status = invalid }
                else if !row.capabilities.contains("s") { status = "cannot sign" }
                else if row.custody == "+" { status = "signer" }
                else if row.custody == "#" { status = "unavailable" }
                else if !row.custody.isEmpty && row.custody.allSatisfy({ $0.isASCII && $0.isHexDigit }) { status = "token" }
                else { status = "public only" }
                entries.append(Key(primary: primary.fingerprint, fingerprint: row.fingerprint,
                    identity: identity ?? "Unnamed certificate", expires: row.expires, status: status))
            }
            group.removeAll()
            identity = nil
        }
        for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
            let fields = line.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            guard fields.count >= 2, pending == nil || fields[0] == "fpr" else { throw ChainError.invalidInput }
            switch fields[0] {
            case "pub", "sub":
                if fields[0] == "pub" { finish() }
                else if group.isEmpty { throw ChainError.invalidInput }
                guard fields.count > 14 else { throw ChainError.invalidInput }
                pending = fields
            case "fpr":
                guard let key = pending, fields.count > 9 else { throw ChainError.invalidInput }
                let fp = try fingerprint(fields[9])
                guard seen.insert(fp).inserted else { throw ChainError.conflict }
                let end = Int64(key[6])
                guard key[6].isEmpty || end != nil else { throw ChainError.invalidInput }
                let invalid: String?
                if key[1] == "r" { invalid = "revoked" }
                else if key[1] == "e" || end.map({ $0 != 0 && $0 <= now }) == true { invalid = "expired" }
                else if key[11].contains("D") || !["-", "o", "q", "n", "m", "f", "u", "w", "s"].contains(key[1]) {
                    invalid = "unavailable"
                } else { invalid = nil }
                group.append(Row(fingerprint: fp, expires: end, invalid: invalid, capabilities: key[11], custody: key[14]))
                pending = nil
            case "uid":
                if identity == nil, fields.count > 9, !["r", "e", "i"].contains(fields[1]),
                   !fields[9].isEmpty, safe(fields[9]) { identity = String(fields[9].prefix(120)) }
            default: break
            }
        }
        guard pending == nil else { throw ChainError.invalidInput }
        finish()
        return entries
    }

    @available(macOSApplicationExtension, unavailable)
    package func process(_ arguments: [String]) throws -> Process {
        try requireCurrent()
        let task = Process()
        task.executableURL = URL(fileURLWithPath: program)
        task.currentDirectoryURL = URL(fileURLWithPath: "/")
        task.environment = ["PATH": "/usr/bin:/bin", "HOME": FileManager.default.homeDirectoryForCurrentUser.path,
                            "GNUPGHOME": home, "LC_ALL": "C"]
        task.arguments = ["--no-options", "--homedir", home, "--batch", "--no-tty", "--no-auto-check-trustdb",
                          "--no-auto-key-retrieve", "--no-auto-key-import", "--no-auto-key-locate"] + arguments
        task.standardError = FileHandle.nullDevice
        task.standardInput = FileHandle.nullDevice
        return task
    }

    @available(macOSApplicationExtension, unavailable)
    public func discover(checkpoint: () throws -> Void = {}) throws -> Inventory {
        let listing = try process(["--with-colons", "--with-secret", "--with-subkey-fingerprint", "--list-keys"])
        let data = try Self.collect(listing, limit: 4 * 1024 * 1024, checkpoint: checkpoint)
        try requireCurrent()
        return Inventory(source: self, keys: try Self.parse(data, now: Int64(Date().timeIntervalSince1970)))
    }

    @available(macOSApplicationExtension, unavailable)
    package static func collect(_ task: Process, limit: Int, timeout: Int = 30, checkpoint: () throws -> Void = {}) throws -> Data {
        let pipe = Pipe()
        task.standardOutput = pipe
        let deadline = ContinuousClock.now.advanced(by: .seconds(timeout))
        try checkpoint()
        try task.run()
        defer {
            if task.isRunning { kill(task.processIdentifier, SIGKILL) }
            try? pipe.fileHandleForReading.close()
            task.waitUntilExit()
        }
        var data = Data()
        let fd = pipe.fileHandleForReading.fileDescriptor
        var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        var buffer = [UInt8](repeating: 0, count: 8192)
        while true {
            try checkpoint()
            guard ContinuousClock.now < deadline else { throw ChainError.expired }
            let ready = poll(&descriptor, 1, 100)
            if ready == 0 || (ready < 0 && errno == EINTR) { continue }
            guard ready > 0 else { throw ChainError.processFailed }
            let count = Darwin.read(fd, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0, count <= limit - data.count else { throw ChainError.processFailed }
            if count == 0 { break }
            data.append(contentsOf: buffer.prefix(count))
        }
        while task.isRunning {
            try checkpoint()
            guard ContinuousClock.now < deadline else { throw ChainError.expired }
            usleep(10_000)
        }
        try checkpoint()
        guard task.terminationReason == .exit, task.terminationStatus == 0 else { throw ChainError.processFailed }
        return data
    }
}
#endif
