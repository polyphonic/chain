import ChainCore
import Foundation
import Darwin

/// Cooperative cancellation for a single synchronous MCP transport. The native
/// approval callback polls this on the same thread; it never touches server state
/// concurrently or grants permission by itself.
public final class MCPCancellation {
    fileprivate var probe: (() throws -> Void)?
    public init() {}
    public var isCancelled: Bool {
        do { try probe?(); return false } catch { return true }
    }
}

public enum MCPStdio {
    public static func serve(_ server: MCPServer, cancellation: MCPCancellation = MCPCancellation()) throws {
        try MCPConnection(server: server, cancellation: cancellation).run()
    }
}

/// Server and store remain confined to the calling thread. Checkpoints service
/// cancellation even during native approval; synchronous storage itself cannot
/// be interrupted, but its result is checked before disclosure.
private final class MCPConnection {
    private struct Request {
        let data: Data
        let id: MCPRequestID?
        let method: String?
        let received = ContinuousClock.now
    }
    private let server: MCPServer
    private let cancellation: MCPCancellation
    private var input = Data(), queue: [Request] = []
    private var queuedBytes = 0, eof = false
    private var scannedBytes = 0
    private var frameBudget = 128.0
    private var frameTime = ProcessInfo.processInfo.systemUptime
    private var active: Request?, cancelled = false
    private var deadline: TimeInterval = 0
    private var fatal: Error?
    private var now: TimeInterval { ProcessInfo.processInfo.systemUptime }

    init(server: MCPServer, cancellation: MCPCancellation) {
        self.server = server; self.cancellation = cancellation
    }
    func run() throws {
        let inputFlags = fcntl(STDIN_FILENO, F_GETFL), outputFlags = fcntl(STDOUT_FILENO, F_GETFL)
        guard inputFlags >= 0, outputFlags >= 0 else { throw ChainError.processFailed }
        let oldSignal = signal(SIGPIPE, SIG_IGN)
        defer {
            cancellation.probe = nil
            _ = fcntl(STDIN_FILENO, F_SETFL, inputFlags)
            _ = fcntl(STDOUT_FILENO, F_SETFL, outputFlags)
            signal(SIGPIPE, oldSignal)
        }
        guard fcntl(STDIN_FILENO, F_SETFL, inputFlags | O_NONBLOCK) == 0,
              fcntl(STDOUT_FILENO, F_SETFL, outputFlags | O_NONBLOCK) == 0 else { throw ChainError.processFailed }
        cancellation.probe = { [weak self] in
            guard let self else { throw ChainError.cancelled }
            try self.checkpoint()
        }
        while true {
            try readAvailable()
            guard !queue.isEmpty else {
                if eof { return }
                try waitFor(STDIN_FILENO, events: Int16(POLLIN)); continue
            }
            let request = queue.removeFirst(); queuedBytes -= request.data.count
            active = request; cancelled = false; deadline = now + 60
            let response = server.handle(request.data, checkpoint: checkpoint)
            if let fatal { throw fatal }
            do {
                try checkpoint()
                if let response {
                    let bytes = try JSONSerialization.data(withJSONObject: response, options: [.sortedKeys])
                    guard bytes.count <= MCPServer.maximumResponseBytes else { throw ChainError.invalidInput }
                    try write(bytes + Data([10]))
                }
            } catch ChainError.cancelled {
                // No response for a cancelled request. Already-written bytes cannot
                // be recalled; cancellation after a partial write closes the stream.
            }
            active = nil
            if let fatal { throw fatal }
        }
    }
    private func checkpoint() throws {
        do { try readAvailable() }
        catch { fatal = error; throw error }
        if active?.method != "initialize", now >= deadline { cancelled = true }
        // A peer can send a whole batch and disconnect before the first
        // frame becomes active, or close only the response pipe. Never start
        // a new owner prompt for that peer. Include time spent in the queue.
        if server.requiresLiveApproval, let active, active.method == "tools/call" {
            var output = pollfd(fd: STDOUT_FILENO, events: Int16(POLLOUT), revents: 0)
            if eof || ContinuousClock.now >= active.received.advanced(by: .seconds(60))
                || Darwin.poll(&output, 1, 0) < 0
                || output.revents & Int16(POLLHUP | POLLERR | POLLNVAL) != 0 {
                cancelled = true
            }
        }
        guard !cancelled else { throw ChainError.cancelled }
    }
    private func readAvailable() throws {
        guard !eof else { return }
        var buffer = [UInt8](repeating: 0, count: 8192)
        for _ in 0..<16 {
            let count = Darwin.read(STDIN_FILENO, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            if count < 0 && [EAGAIN, EWOULDBLOCK].contains(errno) { return }
            guard count >= 0 else { throw ChainError.processFailed }
            if count == 0 {
                eof = true
                guard input.isEmpty else { throw ChainError.invalidInput }
                if active != nil {
                    cancelled = true
                    queue = []; queuedBytes = 0
                }
                return
            }
            input.append(contentsOf: buffer.prefix(count))
            while let end = input.dropFirst(scannedBytes).firstIndex(of: 10) {
                guard input.distance(from: input.startIndex, to: end) <= 1_048_576 else { throw ChainError.invalidInput }
                try refillFrameBudget()
                guard frameBudget >= 1 else { throw ChainError.invalidInput }
                frameBudget -= 1
                let data = Data(input[..<end]); input.removeSubrange(...end)
                scannedBytes = 0
                let frame = try classify(data)
                if let cancel = frame.cancel {
                    if let id = cancel {
                        if active?.id == id && active?.method != "initialize" { cancelled = true }
                        queue.removeAll { request in
                            guard request.id == id, request.method != "initialize" else { return false }
                            queuedBytes -= request.data.count; return true
                        }
                    }
                    continue
                }
                let id = frame.id, method = frame.method
                if let id, active?.id == id || queue.contains(where: { $0.id == id }) { throw ChainError.invalidInput }
                guard queue.count < 32, queuedBytes + data.count <= 4 * 1024 * 1024 else { throw ChainError.invalidInput }
                queue.append(Request(data: data, id: id, method: method)); queuedBytes += data.count
            }
            scannedBytes = input.count
            guard input.count <= 1_048_576 else { throw ChainError.invalidInput }
        }
    }
    /// Frame rate: 128 frames, refilled at 64 per second of monotonic uptime.
    private func refillFrameBudget() throws {
        struct Bucket: Decodable { let budget: Double; let time: Double }
        let bucket = try Codec.decode(Bucket.self, RustEngineBridge.request(.mcpRefill, .object([
            "budget": .number(frameBudget), "last": .number(frameTime), "now": .number(now), "rate": .number(64), "capacity": .number(128)])))
        frameBudget = bucket.budget; frameTime = bucket.time
    }
    /// Classify one frame: a request (with its ID/method when valid) or a
    /// cancellation notification (`cancel` is nil for a malformed one).
    private func classify(_ data: Data) throws -> (id: MCPRequestID?, method: String?, cancel: MCPRequestID??) {
        struct Frame: Decodable { let kind: String; let id: JSONValue?; let method: String? }
        let frame = try Codec.decode(Frame.self, RustEngineBridge.call(.mcpClassify, data))
        func identifier(_ value: JSONValue?) -> MCPRequestID? {
            switch value {
            case .string(let text): .text(text)
            case .integer(let number): .number(number)
            default: nil
            }
        }
        switch frame.kind {
        case "cancel": return (nil, nil, .some(identifier(frame.id)))
        case "ignored": return (nil, nil, .some(nil))
        default: return (identifier(frame.id), frame.method, nil)
        }
    }
    private func waitFor(_ fd: Int32, events: Int16) throws {
        var descriptor = pollfd(fd: fd, events: events, revents: 0)
        let result = Darwin.poll(&descriptor, 1, 100)
        if result < 0 && errno == EINTR { return }
        guard result >= 0, descriptor.revents & Int16(POLLERR | POLLNVAL) == 0 else { throw ChainError.processFailed }
    }
    private func write(_ bytes: Data) throws {
        let end = now + 5
        var offset = 0
        while offset < bytes.count {
            do {
                try checkpoint()
                try server.validatePendingResponse()
                try checkpoint()
            }
            catch {
                if offset > 0 { fatal = ChainError.cancelled }
                throw error
            }
            guard now < end else { throw ChainError.processFailed }
            let count = bytes.withUnsafeBytes { raw in
                Darwin.write(STDOUT_FILENO, raw.baseAddress!.advanced(by: offset), min(16_384, bytes.count - offset))
            }
            if count < 0 && errno == EINTR { continue }
            if count < 0 && [EAGAIN, EWOULDBLOCK].contains(errno) {
                try waitFor(STDOUT_FILENO, events: Int16(POLLOUT)); continue
            }
            guard count > 0 else { throw ChainError.processFailed }
            offset += count
        }
    }
}
