import Foundation
import Darwin
import ChainCore

/// One local clipboard lease over private inherited pipes, never storage access.
/// EOF also clears when the parent crashes; the lease outlives the owner's read worker.
@MainActor public final class ClipboardLeaseStdio {
    private let copy: (String, TimeInterval) throws -> Void
    private let clear: () -> Void
    private var reader: DispatchSourceRead?, timer: DispatchSourceTimer?
    private var signals: [DispatchSourceSignal] = []
    private var continuation: CheckedContinuation<Void, any Error>?
    private var input = Data(), finished = false, copied = false, standalone = false
    private var deadline = ProcessInfo.processInfo.systemUptime + 5
    private var expires: TimeInterval = .greatestFiniteMagnitude
    private init(copy: @escaping (String, TimeInterval) throws -> Void, clear: @escaping () -> Void) {
        self.copy = copy; self.clear = clear
    }
    public static func serve(copy: @escaping (String, TimeInterval) throws -> Void, clear: @escaping () -> Void) async throws {
        try await ClipboardLeaseStdio(copy: copy, clear: clear).run()
    }
    private func run() async throws {
        guard OwnerStdio.inheritedPipe(STDIN_FILENO), OwnerStdio.inheritedPipe(STDOUT_FILENO) else { throw ChainError.invalidInput }
        let inputFlags = fcntl(STDIN_FILENO, F_GETFL), outputFlags = fcntl(STDOUT_FILENO, F_GETFL)
        guard inputFlags >= 0, outputFlags >= 0,
              fcntl(STDIN_FILENO, F_SETFL, inputFlags | O_NONBLOCK) == 0,
              fcntl(STDOUT_FILENO, F_SETFL, outputFlags | O_NONBLOCK) == 0 else { throw ChainError.processFailed }
        defer { _ = fcntl(STDIN_FILENO, F_SETFL, inputFlags); _ = fcntl(STDOUT_FILENO, F_SETFL, outputFlags) }
        try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            let reader = DispatchSource.makeReadSource(fileDescriptor: STDIN_FILENO, queue: .main)
            reader.setEventHandler { MainActor.assumeIsolated { self.readReady() } }
            self.reader = reader; reader.resume()
            let timer = DispatchSource.makeTimerSource(queue: .main)
            timer.schedule(deadline: .now(), repeating: .milliseconds(50))
            timer.setEventHandler { MainActor.assumeIsolated {
                if ProcessInfo.processInfo.systemUptime >= self.deadline || Date().timeIntervalSince1970 >= self.expires { self.finish() }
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
        var bytes = [UInt8](repeating: 0, count: 8192)
        for _ in 0..<16 {
            let count = Darwin.read(STDIN_FILENO, &bytes, bytes.count)
            if count < 0 && errno == EINTR { continue }
            if count < 0 && [EAGAIN, EWOULDBLOCK].contains(errno) { return }
            if count == 0, copied, standalone {
                // A one-shot CLI exits after the receipt. The guardian still owns
                // the deadline. Interactive leases always clear on pipe closure.
                reader?.cancel(); reader = nil
                return
            }
            guard count > 0 else { finish(count == 0 ? nil : ChainError.processFailed); return }
            guard !copied, input.count + count <= 131_072 else { finish(ChainError.invalidInput); return }
            input.append(contentsOf: bytes.prefix(count))
            if let end = input.firstIndex(of: 10) {
                do {
                    guard end == input.count - 1 else { throw ChainError.invalidInput }
                    let value = try Codec.decode(JSONValue.self, Data(input.prefix(end)))
                    guard let object = value.object else { throw ChainError.invalidInput }
                    standalone = object["standalone"] == .bool(true)
                    guard Set(object.keys) == (standalone ? ["value", "expiresAt", "standalone"] : ["value", "expiresAt"]),
                          let text = object["value"]?.string, text.utf8.count <= 16_384 else { throw ChainError.invalidInput }
                    let expiration: Double
                    switch object["expiresAt"] { case .number(let n): expiration = n; case .integer(let n): expiration = Double(n); default: throw ChainError.invalidInput }
                    let lifetime = expiration - Date().timeIntervalSince1970
                    guard lifetime.isFinite, lifetime > 0, lifetime <= 30 else { throw ChainError.expired }
                    try copy(text, lifetime); copied = true; input = Data()
                    expires = expiration; deadline = ProcessInfo.processInfo.systemUptime + lifetime
                    let receipt = Array("{\"copied\":true}\n".utf8)
                    guard receipt.withUnsafeBytes({ Darwin.write(STDOUT_FILENO, $0.baseAddress!, receipt.count) }) == receipt.count else { throw ChainError.processFailed }
                } catch { finish(error) }
                return
            }
        }
    }
    private func finish(_ error: Error? = nil) {
        guard !finished else { return }; finished = true
        clear(); input = Data()
        reader?.cancel(); timer?.cancel(); signals.forEach { $0.cancel() }
        reader = nil; timer = nil; signals = []
        let completion = continuation; continuation = nil
        if let error { completion?.resume(throwing: error) } else { completion?.resume() }
    }
}
