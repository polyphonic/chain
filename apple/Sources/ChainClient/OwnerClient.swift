#if os(macOS)
import Foundation
import Darwin
import ChainCore

/// Source-compatible alias for failures from either app integration path.
public typealias OwnerClientFailure = OwnerOperationFailure

/// A private helper connection for a native Mac app. Never pass it to an agent.
/// There is no credential cache. Close/lock drops pending responses and terminates
/// the helper; the application must clear its own models in onLock as well.
@available(macOSApplicationExtension, unavailable)
@MainActor public final class OwnerClient: OwnerConnection {
    public enum State: Equatable, Sendable { case disconnected, locked, unlocked }
    public private(set) var state = State.disconnected
    /// Empty for older helpers without method discovery; capability data contains no credentials.
    public private(set) var supportedMethods: Set<String> = []
    public var onLock: (@MainActor () -> Void)?
    private let executable: URL
    private let arguments: [String]
    private let environment: [String: String]
    private var process: Process?
    private var input: Pipe?, output: Pipe?
    private var reader: DispatchSourceRead?, writer: DispatchSourceWrite?, timer: DispatchSourceTimer?
    private var incoming = Data(), outgoing = Data()
    private var nextID: Int64 = 0, generation: UInt64 = 0
    private struct Pending {
        let method: String
        let started: ContinuousClock.Instant
        let continuation: CheckedContinuation<JSONValue, any Error>
    }
    private var pending: [Int64: Pending] = [:]
    private var unlockedAt: ContinuousClock.Instant?, activityAt: ContinuousClock.Instant?
    private var idleSeconds: Double = 300, lifetimeSeconds: Double = 3600
    private let requestTimeout: Double

    public convenience init(executable: URL, home: URL, vaultID: UUID = VaultDefaults.defaultID) throws {
        guard home.isFileURL, home.path.hasPrefix("/") else { throw ChainError.invalidInput }
        let arguments = ["--vault", vaultID.uuidString, "--json-errors", "serve", "--stdio"]
        try self.init(executable: executable, arguments: arguments, environment: ["CHAIN_HOME": home.path], requestTimeout: 90)
    }
    // Fixture-only configuration is internal and is not an authentication bypass in the CLI.
    init(executable: URL, arguments: [String], environment: [String: String] = [:], requestTimeout: Double = 90) throws {
        guard executable.isFileURL, executable.path.hasPrefix("/"), requestTimeout > 0,
              FileManager.default.isExecutableFile(atPath: executable.path) else { throw ChainError.invalidInput }
        self.executable = executable; self.arguments = arguments; self.requestTimeout = requestTimeout
        let allowed = Set(["HOME", "USER", "LOGNAME", "TMPDIR", "PATH", "LANG", "LC_ALL"])
        self.environment = ProcessInfo.processInfo.environment.filter { allowed.contains($0.key) }.merging(environment) { _, new in new }
    }
    isolated deinit { disconnect() }
    private func start() throws {
        if process != nil { return }
        let child = Process(), input = Pipe(), output = Pipe()
        child.executableURL = executable; child.arguments = arguments; child.environment = environment
        child.standardInput = input; child.standardOutput = output
        // Diagnostics cannot deadlock the helper or leak secrets into application logs.
        child.standardError = FileHandle.nullDevice
        let epoch = generation
        child.terminationHandler = { [weak self] _ in
            Task { @MainActor in
                guard let self, self.generation == epoch else { return }
                self.close(error: ChainError.processFailed)
            }
        }
        try child.run()
        self.process = child; self.input = input; self.output = output; state = .locked
        try? input.fileHandleForReading.close(); try? output.fileHandleForWriting.close()
        for fd in [input.fileHandleForWriting.fileDescriptor, output.fileHandleForReading.fileDescriptor] {
            guard fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) != -1 else { close(error: ChainError.processFailed); throw ChainError.processFailed }
        }
        guard fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) != -1 else { close(error: ChainError.processFailed); throw ChainError.processFailed }
        let reader = DispatchSource.makeReadSource(fileDescriptor: output.fileHandleForReading.fileDescriptor, queue: .main)
        reader.setEventHandler { [weak self] in MainActor.assumeIsolated { self?.readAvailable() } }
        self.reader = reader; reader.resume()
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + 0.1, repeating: 0.1)
        timer.setEventHandler { [weak self] in MainActor.assumeIsolated { self?.tick() } }
        self.timer = timer; timer.resume()
    }
    /// Always synchronous and local: even blocked output/authentication cannot delay lock.
    public func lock() { close(error: ChainError.authenticationRequired) }
    public func disconnect() { close(error: ChainError.cancelled) }
    private func close(error: Error) {
        generation &+= 1
        reader?.cancel(); writer?.cancel(); timer?.cancel(); reader = nil; writer = nil; timer = nil
        try? input?.fileHandleForWriting.close(); try? output?.fileHandleForReading.close()
        input = nil; output = nil; incoming.removeAll(keepingCapacity: false); outgoing.removeAll(keepingCapacity: false)
        let child = process; process = nil
        child?.terminationHandler = nil
        if child?.isRunning == true { child?.terminate() }
        unlockedAt = nil; activityAt = nil; supportedMethods = []
        let notify = state != .disconnected; state = .disconnected
        let waiting = pending; pending.removeAll()
        for (_, request) in waiting { request.continuation.resume(throwing: OwnerClientFailure(error, mayHaveCommitted: OwnerProtocol.mutations.contains(request.method))) }
        if notify { onLock?() }
    }
    private func tick() {
        let now = ContinuousClock.now
        if pending.values.contains(where: { $0.started.duration(to: now) >= .seconds(requestTimeout) }) { close(error: ChainError.processFailed); return }
        guard let unlockedAt, let activityAt else { return }
        if unlockedAt.duration(to: now) >= .seconds(lifetimeSeconds) || activityAt.duration(to: now) >= .seconds(idleSeconds) { lock() }
    }
    public func unlock() async throws {
        try start()
        let epoch = generation, began = ContinuousClock.now
        let capabilities = try await send("initialize")
        guard capabilities.object?["protocolVersion"]?.integer == 1, capabilities.object?["ownerSession"]?.bool == true else {
            close(error: ChainError.unsupported); throw ChainError.unsupported
        }
        if let methods = capabilities.object?["methods"] {
            guard let values = methods.array, values.count <= 200,
                  values.allSatisfy({ value in value.string.map { $0.utf8.count <= 128 } ?? false }) else {
                close(error: ChainError.invalidInput); throw ChainError.invalidInput
            }
            supportedMethods = Set(values.compactMap(\.string))
        }
        let status = try await send("session.unlock")
        guard generation == epoch, process != nil else { throw ChainError.authenticationRequired }
        guard status.object?["locked"]?.bool == false else { lock(); throw ChainError.authenticationRequired }
        // Server limits may be shorter, never longer than the public client policy.
        func seconds(_ key: String, maximum: Double) -> Double {
            guard let value = status.object?[key] else { return maximum }
            switch value { case .integer(let n): return max(0, min(maximum, Double(n)))
            case .number(let n): return max(0, min(maximum, n))
            default: return maximum }
        }
        idleSeconds = seconds("idleTimeoutSeconds", maximum: 300); lifetimeSeconds = seconds("maximumSessionSeconds", maximum: 3600)
        if state != .unlocked { unlockedAt = began; activityAt = began }
        state = .unlocked
    }
    /// Call only for actual user interaction; polling never calls this automatically.
    public func activity() async throws {
        let began = ContinuousClock.now
        _ = try await send("session.activity")
        guard state == .unlocked else { throw ChainError.authenticationRequired }; activityAt = began
    }
    public func request(_ method: String, params: [String: JSONValue] = [:]) async throws -> JSONValue {
        guard method.utf8.count <= 128, !method.hasPrefix("session.") || method == "session.status" else { throw ChainError.invalidInput }
        return try await send(method, params: params)
    }
    private func send(_ method: String, params: [String: JSONValue] = [:]) async throws -> JSONValue {
        guard process != nil else { throw ChainError.authenticationRequired }
        tick(); guard process != nil else { throw ChainError.authenticationRequired }
        guard pending.count < 32, nextID < Int64.max else { throw ChainError.conflict }
        nextID += 1; let id = nextID, epoch = generation
        let message = try Codec.encode(JSONValue.object(["jsonrpc": .string("2.0"), "id": .integer(id), "method": .string(method), "params": .object(params)]))
        guard message.count <= 1_048_576, outgoing.count + message.count + 1 <= 4 * 1_048_576 else { throw ChainError.invalidInput }
        let result: JSONValue = try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                pending[id] = Pending(method: method, started: .now, continuation: continuation)
                outgoing.append(message); outgoing.append(10); writeAvailable()
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                guard let self, self.generation == epoch, self.pending[id] != nil else { return }
                self.close(error: ChainError.cancelled)
            }
        }
        if Task.isCancelled {
            close(error: ChainError.cancelled)
            throw OwnerClientFailure(ChainError.cancelled, mayHaveCommitted: OwnerProtocol.mutations.contains(method))
        }
        guard generation == epoch, process != nil else { throw OwnerClientFailure(ChainError.authenticationRequired, mayHaveCommitted: OwnerProtocol.mutations.contains(method)) }
        return result
    }
    private func writeAvailable() {
        guard let handle = input?.fileHandleForWriting else { return }
        let fd = handle.fileDescriptor
        while !outgoing.isEmpty {
            let count = outgoing.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            if count < 0 && errno == EINTR { continue }
            if count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                if writer == nil {
                    let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: .main)
                    source.setEventHandler { [weak self] in MainActor.assumeIsolated { self?.writeAvailable() } }
                    writer = source; source.resume()
                }
                return
            }
            guard count > 0 else { close(error: ChainError.processFailed); return }
            outgoing.removeFirst(count)
        }
        writer?.cancel(); writer = nil
    }
    private func readAvailable() {
        guard let handle = output?.fileHandleForReading else { return }
        var bytes = [UInt8](repeating: 0, count: 65_536)
        // Limit work per main-queue callback, keeping local lock/timeout responsive.
        for _ in 0..<16 {
            let count = Darwin.read(handle.fileDescriptor, &bytes, bytes.count)
            if count < 0 && errno == EINTR { continue }
            if count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) { return }
            guard count > 0 else { close(error: ChainError.processFailed); return }
            incoming.append(contentsOf: bytes.prefix(count))
            guard incoming.count <= 17 * 1_048_576 else { close(error: ChainError.invalidInput); return }
            while let end = incoming.firstIndex(of: 10) {
                let line = Data(incoming[..<end]); incoming.removeSubrange(...end)
                guard receive(line) else { return }
            }
        }
    }
    private func receive(_ data: Data) -> Bool {
        guard !data.contains(0), String(data: data, encoding: .utf8) != nil,
              let row = try? Codec.decode(JSONValue.self, data).object,
              JSONInput.matches(row["jsonrpc"]?.string, "2.0"), let id = row["id"]?.integer,
              (row["result"] != nil) != (row["error"] != nil),
              let waiting = pending.removeValue(forKey: id) else { close(error: ChainError.invalidInput); return false }
        if let error = row["error"] {
            guard let detail = error.object?["data"], let problem = try? detail.decoded(MachineError.self),
                  problem.code.utf8.count <= 64, let code = ChainError(rawValue: problem.code) else {
                waiting.continuation.resume(throwing: OwnerClientFailure(ChainError.invalidInput, mayHaveCommitted: OwnerProtocol.mutations.contains(waiting.method)))
                close(error: ChainError.invalidInput); return false
            }
            waiting.continuation.resume(throwing: OwnerClientFailure(problem: problem))
            if code == .authenticationRequired { lock(); return false }
        } else { waiting.continuation.resume(returning: row["result"]!) }
        return true
    }
}
#endif
