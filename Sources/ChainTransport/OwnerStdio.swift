import Foundation
import Darwin
import ChainCore

/// Private inherited pipes only: no listener, token file, terminal or authentication bypass.
/// Input, pending requests and output are bounded. Slow readers never block native lock events.
@MainActor public final class OwnerStdio {
    private let session: OwnerSession
    private let exitOnLock: Bool
    private var observedUnlocked = false
    private var input = Data(), requests: [Data] = []
    private var scannedBytes = 0
    private var queuedBytes = 0
    private var output = Data(), outputOffset = 0
    private var outputEpoch: UInt64 = 0
    private var processing = false, finished = false
    private var requestDeadline: TimeInterval = 0, outputDeadline: TimeInterval = 0
    private var now: TimeInterval { ProcessInfo.processInfo.systemUptime }
    private var reader: DispatchSourceRead?
    private var writer: DispatchSourceWrite?
    private var timer: DispatchSourceTimer?
    private var signals: [DispatchSourceSignal] = []
    private var continuation: CheckedContinuation<Void, any Error>?
    private var inputFlags: Int32 = 0, outputFlags: Int32 = 0

    private init(_ session: OwnerSession, exitOnLock: Bool) { self.session = session; self.exitOnLock = exitOnLock }
    public static func serve(_ session: OwnerSession, exitOnLock: Bool = false) async throws {
        let transport = OwnerStdio(session, exitOnLock: exitOnLock)
        try await transport.run()
    }
    static func inheritedPipe(_ descriptor: Int32) -> Bool {
        var info = stat()
        guard fstat(descriptor, &info) == 0 else { return false }
        if info.st_mode & S_IFMT == S_IFIFO { return true }
        // Node uses an unnamed AF_UNIX socket pair for its stdio pipes.
        guard info.st_mode & S_IFMT == S_IFSOCK else { return false }
        var address = sockaddr_un(), size = socklen_t(MemoryLayout<sockaddr_un>.size)
        let status = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(descriptor, $0, &size) }
        }
        return status == 0 && address.sun_family == AF_UNIX && address.sun_path.0 == 0
    }
    private func run() async throws {
        guard Self.inheritedPipe(STDIN_FILENO), Self.inheritedPipe(STDOUT_FILENO) else { throw ChainError.invalidInput }
        inputFlags = fcntl(STDIN_FILENO, F_GETFL)
        outputFlags = fcntl(STDOUT_FILENO, F_GETFL)
        guard inputFlags >= 0, outputFlags >= 0 else { throw ChainError.processFailed }
        defer {
            _ = fcntl(STDIN_FILENO, F_SETFL, inputFlags)
            _ = fcntl(STDOUT_FILENO, F_SETFL, outputFlags)
        }
        guard fcntl(STDIN_FILENO, F_SETFL, inputFlags | O_NONBLOCK) == 0,
              fcntl(STDOUT_FILENO, F_SETFL, outputFlags | O_NONBLOCK) == 0 else { throw ChainError.processFailed }
        try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            let reader = DispatchSource.makeReadSource(fileDescriptor: STDIN_FILENO, queue: .main)
            reader.setEventHandler { MainActor.assumeIsolated { self.readReady() } }
            self.reader = reader; reader.resume()
            let timer = DispatchSource.makeTimerSource(queue: .main)
            timer.schedule(deadline: .now(), repeating: .milliseconds(100))
            timer.setEventHandler { MainActor.assumeIsolated {
                self.session.expireIfNeeded()
                if self.exitOnLock {
                    if !self.session.isLocked { self.observedUnlocked = true }
                    else if self.observedUnlocked { self.finish(); return }
                }
                if self.processing && self.now >= self.requestDeadline { self.finish(ChainError.processFailed) }
                if !self.output.isEmpty && (self.outputEpoch != self.session.authorizationEpoch || self.now >= self.outputDeadline) { self.finish() }
            } }
            self.timer = timer; timer.resume()
            for number in [SIGTERM, SIGINT, SIGHUP, SIGPIPE] {
                signal(number, SIG_IGN)
                let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
                source.setEventHandler { MainActor.assumeIsolated { self.finish() } }
                signals.append(source); source.resume()
            }
        }
    }
    private func readReady() {
        guard !finished else { return }
        var buffer = [UInt8](repeating: 0, count: 8192)
        // A finite read budget leaves time for OS events even if a parent floods its pipe.
        for _ in 0..<16 {
            let count = Darwin.read(STDIN_FILENO, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            if count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) { return }
            guard count > 0 else { finish(count == 0 ? nil : ChainError.processFailed); return }
            input.append(contentsOf: buffer.prefix(count))
            while let end = input.dropFirst(scannedBytes).firstIndex(of: 10) {
                let length = input.distance(from: input.startIndex, to: end)
                guard length <= OwnerSession.maximumRequestBytes else { finish(ChainError.invalidInput); return }
                let line = Data(input[..<end]); input.removeSubrange(...end)
                scannedBytes = 0
                guard requests.count < 32, queuedBytes + line.count <= 4 * 1024 * 1024 else { finish(ChainError.invalidInput); return }
                // A lock request cancels a pending authentication immediately, before its queued acknowledgment.
                if let request = try? Codec.decode(JSONValue.self, line).object,
                   JSONInput.matches(request["jsonrpc"]?.string, "2.0"), JSONInput.matches(request["method"]?.string, "session.lock"),
                   request["id"] != nil, request["params"] == nil || request["params"]?.object == [:] {
                    session.lock()
                    if !output.isEmpty { finish(); return }
                }
                requests.append(line); queuedBytes += line.count
                pump()
            }
            scannedBytes = input.count
            guard input.count <= OwnerSession.maximumRequestBytes else { finish(ChainError.invalidInput); return }
        }
    }
    private func pump() {
        guard !finished, !processing, output.isEmpty, !requests.isEmpty else { return }
        let request = requests.removeFirst(); queuedBytes -= request.count; processing = true
        requestDeadline = now + 60
        Task { @MainActor in
            let response = await session.handle(request)
            guard !finished else { return }
            processing = false
            if !session.isLocked { observedUnlocked = true }
            guard response.count <= 17 * 1024 * 1024 else { finish(ChainError.invalidInput); return }
            output = response + Data([10]); outputOffset = 0; outputEpoch = session.authorizationEpoch
            outputDeadline = now + 5
            let writer = DispatchSource.makeWriteSource(fileDescriptor: STDOUT_FILENO, queue: .main)
            writer.setEventHandler { MainActor.assumeIsolated { self.writeReady() } }
            self.writer = writer; writer.resume()
        }
    }
    private func writeReady() {
        guard !finished else { return }
        session.expireIfNeeded()
        guard outputEpoch == session.authorizationEpoch, now < outputDeadline else { finish(); return }
        let count = output.withUnsafeBytes { bytes in
            Darwin.write(STDOUT_FILENO, bytes.baseAddress!.advanced(by: outputOffset), min(65_536, output.count - outputOffset))
        }
        if count < 0 && [EINTR, EAGAIN, EWOULDBLOCK].contains(errno) { return }
        guard count > 0 else { finish(ChainError.processFailed); return }
        outputOffset += count
        if outputOffset == output.count {
            output = Data(); outputOffset = 0; writer?.cancel(); writer = nil; pump()
        }
    }
    private func finish(_ error: Error? = nil) {
        guard !finished else { return }; finished = true
        session.close()
        reader?.cancel(); writer?.cancel(); timer?.cancel(); signals.forEach { $0.cancel() }
        reader = nil; writer = nil; timer = nil; signals = []
        input = Data(); requests = []; output = Data()
        let completion = continuation; continuation = nil
        if let error { completion?.resume(throwing: error) } else { completion?.resume() }
    }
}
