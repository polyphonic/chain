import ChainCore
import Darwin
import Foundation

/// A single inherited socket pair. Git needs all three standard descriptors
/// for its GPG protocol. Descriptor 3 carries one request and one response;
/// there is no listener, temporary file or reusable authorization token.
enum GitSigningPipe {
    private static let descriptor: Int32 = 3
    private static let key = "chain:git-commit"

    struct Signature: Codable {
        let armor: Data
        let status: Data
    }

    /// Once the signature is sent, even a timeout or a conflict can leave a
    /// commit in place. Never convert that outcome into a safe-to-retry error.
    struct UnconfirmedCommit: Error {}

    // This mode of `chain` only relays bytes. The calling owner process keeps
    // the vault, agent identity, selected signer and authentication context.
    static func relay(_ args: [String]) throws {
        guard args == ["--status-fd=2", "-bsau", key] else { throw ChainError.invalidInput }
        var address = sockaddr_un(), size = socklen_t(MemoryLayout<sockaddr_un>.size)
        let result = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(descriptor, $0, &size) }
        }
        guard result == 0, address.sun_family == AF_UNIX, address.sun_path.0 == 0 else { throw ChainError.denied }
        let bytes = try ChainCLI.boundedStdin(limit: 4096)
        try send(bytes, to: descriptor)
        let response = try receive(descriptor, limit: 96 * 1024, check: {})
        let signature = try Codec.decode(Signature.self, response)
        try FileHandle.standardError.write(contentsOf: signature.status)
        try FileHandle.standardOutput.write(contentsOf: signature.armor)
    }

    private static func send(_ data: Data, to fd: Int32) throws {
        var flag: Int32 = 1
        guard !data.isEmpty, setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &flag, socklen_t(MemoryLayout.size(ofValue: flag))) == 0,
              data.withUnsafeBytes({ Darwin.send(fd, $0.baseAddress, $0.count, MSG_DONTWAIT) }) == data.count,
              shutdown(fd, SHUT_WR) == 0 else { throw ChainError.processFailed }
    }

    private static func receive(_ fd: Int32, limit: Int, check: () throws -> Void) throws -> Data {
        var source = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        var buffer = [UInt8](repeating: 0, count: 4096), data = Data()
        let deadline = ContinuousClock.now.advanced(by: .seconds(180))
        while true {
            try check()
            guard ContinuousClock.now < deadline else { throw ChainError.expired }
            let ready = poll(&source, 1, 100)
            if ready == 0 || (ready < 0 && errno == EINTR) { continue }
            guard ready > 0 else { throw ChainError.processFailed }
            let count = Darwin.read(fd, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0, count <= limit - data.count else { throw ChainError.processFailed }
            if count == 0 {
                guard !data.isEmpty else { throw ChainError.processFailed }
                return data
            }
            data.append(contentsOf: buffer.prefix(count))
        }
    }

    private static func launch(_ task: Process, socket: Int32) throws -> pid_t {
        guard let directory = task.currentDirectoryURL, let arguments = task.arguments, let environment = task.environment,
              task.executableURL?.path == "/usr/bin/git" else { throw ChainError.invalidInput }
        var actions: posix_spawn_file_actions_t?, attributes: posix_spawnattr_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { throw ChainError.processFailed }
        defer { posix_spawn_file_actions_destroy(&actions) }
        guard posix_spawnattr_init(&attributes) == 0 else { throw ChainError.processFailed }
        defer { posix_spawnattr_destroy(&attributes) }
        guard posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETPGROUP)) == 0,
              posix_spawnattr_setpgroup(&attributes, 0) == 0,
              posix_spawn_file_actions_adddup2(&actions, socket, descriptor) == 0,
              posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0) == 0,
              posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0) == 0,
              posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0) == 0
        else { throw ChainError.processFailed }
        let command = ["/usr/bin/git", "-C", directory.path] + arguments + ["--gpg-sign=\(key)"]
        var argv = command.map { strdup($0) } + [nil]
        var env = environment.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer { for value in argv + env { free(value) } }
        var pid: pid_t = 0
        guard !argv.dropLast().contains(nil), !env.dropLast().contains(nil),
              posix_spawn(&pid, "/usr/bin/git", &actions, &attributes, &argv, &env) == 0 else { throw ChainError.processFailed }
        return pid
    }

    static func run(_ task: Process, check: @escaping () throws -> Void,
                    sign: (Data, @escaping () throws -> Void) throws -> Signature,
                    confirm: (Data, Signature) throws -> String) throws -> String {
        var sockets: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else { throw ChainError.processFailed }
        defer { close(sockets[0]); if sockets[1] >= 0 { close(sockets[1]) } }
        try check()
        let pid = try launch(task, socket: sockets[1])
        close(sockets[1]); sockets[1] = -1
        var status: Int32 = 0, reaped = false
        func running() throws -> Bool {
            guard !reaped else { return false }
            let result = waitpid(pid, &status, WNOHANG)
            if result < 0 && errno == EINTR { return true }
            reaped = result != 0
            guard result >= 0 else { throw ChainError.processFailed }
            return !reaped
        }
        defer {
            // Let the helper report failure and Git remove its own index lock.
            shutdown(sockets[0], SHUT_RDWR)
            if !reaped {
                for attempt in 0..<40 {
                    guard (try? running()) == true else { break }
                    if attempt == 20 { kill(-pid, SIGTERM) }
                    usleep(25_000)
                }
                if !reaped {
                    kill(-pid, SIGKILL)
                    while waitpid(pid, &status, 0) < 0 && errno == EINTR {}
                }
            }
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(180))
        func active() throws {
            try check()
            guard ContinuousClock.now < deadline else { throw ChainError.expired }
            guard try running() else { throw ChainError.processFailed }
        }
        let payload = try receive(sockets[0], limit: 4096, check: active)
        let signature = try sign(payload, active)
        try active()
        do {
            try send(Codec.encode(signature), to: sockets[0])
            while try running() {
                try check()
                guard ContinuousClock.now < deadline else { throw ChainError.expired }
                usleep(25_000)
            }
            guard status == 0 else { throw ChainError.processFailed }
            try check()
            return try confirm(payload, signature)
        } catch {
            throw UnconfirmedCommit()
        }
    }
}
