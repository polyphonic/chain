import Foundation
import ChainCore

public struct AppleRecoveryEngine: RecoveryEngine {
    public init() {}
    public func encrypt(_ data: Data, to destination: URL, password: String) throws {
        try RecoveryArchive.encrypt(data, to: destination, password: password)
    }
    public func decrypt(_ source: URL, password: String) throws -> Data {
        try RecoveryArchive.decrypt(source, password: password)
    }
}
