import Foundation
import ChainCore

/// Explicit CLI opt-in only. No persisted cache, cookies, credential storage,
/// redirects or arbitrary destination; the core passes only a hash prefix.
final class PwnedPasswordsClient {
    private let deadline = ContinuousClock.now.advanced(by: .seconds(60))
    private let configuration: URLSessionConfiguration

    init(configuration: URLSessionConfiguration = .ephemeral) {
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        configuration.timeoutIntervalForRequest = 5
        configuration.timeoutIntervalForResource = 5
        self.configuration = configuration
    }

    static func request(prefix: String) throws -> URLRequest {
        guard prefix.utf8.count == 5,
              prefix.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) }) else { throw ChainError.invalidInput }
        var request = URLRequest(url: URL(string: "https://api.pwnedpasswords.com/range/\(prefix)")!)
        request.httpMethod = "GET"
        request.timeoutInterval = 5
        request.setValue("true", forHTTPHeaderField: "Add-Padding")
        request.setValue("Chain-Password-Health", forHTTPHeaderField: "User-Agent")
        request.setValue("text/plain", forHTTPHeaderField: "Accept")
        return request
    }

    func lookup(prefix: String, checkpoint: () throws -> Void) throws -> Data {
        if Task.isCancelled { throw ChainError.cancelled }
        try checkpoint()
        guard ContinuousClock.now < deadline else { throw ChainError.processFailed }
        let request = try Self.request(prefix: prefix)
        let receiver = RangeReceiver(expectedURL: request.url!)
        let session = URLSession(configuration: configuration, delegate: receiver, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let task = session.dataTask(with: request)
        let requestDeadline = min(deadline, ContinuousClock.now.advanced(by: .seconds(5)))
        task.resume()
        while receiver.finished.wait(timeout: .now() + .milliseconds(50)) == .timedOut {
            if Task.isCancelled { throw ChainError.cancelled }
            try checkpoint()
            guard ContinuousClock.now < requestDeadline else { throw ChainError.processFailed }
        }
        try checkpoint()
        if Task.isCancelled { throw ChainError.cancelled }
        guard ContinuousClock.now < requestDeadline else { throw ChainError.processFailed }
        return try receiver.result()
    }
}

private final class RangeReceiver: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    let finished = DispatchSemaphore(value: 0)
    private let expectedURL: URL
    private let lock = NSLock()
    private var bytes = Data()
    private var accepted = false
    private var failed = false
    init(expectedURL: URL) { self.expectedURL = expectedURL }

    func result() throws -> Data {
        lock.lock(); defer { lock.unlock() }
        guard accepted, !failed, !bytes.isEmpty else { throw ChainError.processFailed }
        return bytes
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void) {
        let valid = (response as? HTTPURLResponse)?.statusCode == 200 && response.url == expectedURL
            && response.expectedContentLength <= PwnedPasswordRange.maximumBytes
        lock.lock(); accepted = valid; failed = !valid; lock.unlock()
        completionHandler(valid ? .allow : .cancel)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        if data.count > PwnedPasswordRange.maximumBytes - bytes.count { failed = true }
        if !failed { bytes.append(data) }
        let cancel = failed
        lock.unlock()
        if cancel { dataTask.cancel() }
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
        lock.lock(); failed = failed || error != nil; lock.unlock()
        finished.signal()
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust
            ? .performDefaultHandling : .cancelAuthenticationChallenge, nil)
    }
}
