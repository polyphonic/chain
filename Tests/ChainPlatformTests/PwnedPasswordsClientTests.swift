import XCTest
import ChainCore
@testable import ChainCLI

private final class SyntheticRangeProtocol: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let prefix = request.url!.lastPathComponent
        if prefix == "00003" { return } // A server that never sends a response.
        if prefix == "00004" {
            client?.urlProtocol(self, didFailWithError: NSError(domain: "synthetic-sensitive-upstream-message", code: 7)); return
        }
        let length = prefix == "00001" ? String(PwnedPasswordRange.maximumBytes + 1) : nil
        let response = HTTPURLResponse(url: request.url!, statusCode: prefix == "00000" ? 500 : 200,
                                       httpVersion: "HTTP/1.1", headerFields: length.map { ["Content-Length": $0] })!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        let data = prefix == "00002" ? Data(repeating: 65, count: PwnedPasswordRange.maximumBytes + 1)
            : Data((String(repeating: "A", count: 35) + ":1\r\n").utf8)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class PwnedPasswordsClientTests: XCTestCase {
    private func client() -> PwnedPasswordsClient {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [SyntheticRangeProtocol.self]
        return PwnedPasswordsClient(configuration: config)
    }
    func testRequestContainsOnlyPrefixAndPrivacyHeaders() throws {
        let request = try PwnedPasswordsClient.request(prefix: "ABCDE")
        XCTAssertEqual(request.url?.absoluteString, "https://api.pwnedpasswords.com/range/ABCDE")
        XCTAssertEqual(request.httpMethod, "GET"); XCTAssertNil(request.httpBody)
        XCTAssertEqual(request.value(forHTTPHeaderField: "Add-Padding"), "true")
        XCTAssertNil(request.value(forHTTPHeaderField: "Authorization")); XCTAssertNil(request.value(forHTTPHeaderField: "Cookie"))
        for invalid in ["", "ABCD", "abcdef", "ABCDF/extra", "ABC?F", "ABCDE\n"] {
            XCTAssertThrowsError(try PwnedPasswordsClient.request(prefix: invalid))
        }
        XCTAssertEqual(try PwnedPasswordRange.parse(client().lookup(prefix: "ABCDE", checkpoint: {})), [String(repeating: "A", count: 35)])
    }
    func testStatusSizeAndNetworkErrorsAreRedacted() {
        for prefix in ["00000", "00001", "00002", "00004"] {
            XCTAssertThrowsError(try client().lookup(prefix: prefix, checkpoint: {})) { XCTAssertEqual($0 as? ChainError, .processFailed) }
        }
    }
    func testCancellationInterruptsAnUnresponsiveRequest() {
        var checks = 0
        let started = ContinuousClock.now
        XCTAssertThrowsError(try client().lookup(prefix: "00003", checkpoint: {
            checks += 1
            if checks >= 3 { throw ChainError.cancelled }
        })) { XCTAssertEqual($0 as? ChainError, .cancelled) }
        XCTAssertLessThan(started.duration(to: .now), .seconds(1))
    }
}
