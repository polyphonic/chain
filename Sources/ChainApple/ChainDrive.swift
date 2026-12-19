import Foundation
import ChainCore

/// Only the entitled host resolves the container. Discovery must not create it.
public enum ChainDrive {
    public static let identifier = "iCloud.chain"

    public static func documents(create: Bool = false) throws -> URL {
        let containers = Bundle.main.object(forInfoDictionaryKey: "NSUbiquitousContainers") as? [String: Any]
        return try resolve(containers: containers, create: create) {
            FileManager.default.url(forUbiquityContainerIdentifier: $0)
        }
    }

    static func resolve(containers: [String: Any]?, create: Bool, lookup: (String) -> URL?) throws -> URL {
        guard let containers, containers.count == 1, containers[identifier] != nil else { throw ChainError.unsupported }
        guard let root = lookup(identifier) else { throw ChainError.syncUnavailable }
        let directory = root.appending(path: "Documents", directoryHint: .isDirectory)
        if create {
            var coordination: NSError?
            var creation: Error?
            NSFileCoordinator().coordinate(writingItemAt: directory, options: [], error: &coordination) { url in
                do { try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true) }
                catch { creation = error }
            }
            if let coordination { throw coordination }
            if let creation { throw creation }
        }
        let info = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard info.isDirectory == true, info.isSymbolicLink != true else { throw ChainError.invalidInput }
        return directory
    }
}
