import Foundation
import ChainCore

enum FavoriteCommand {
    case list, get(UUID), set(UUID, Bool, String)
    init(_ args: inout Arguments) throws {
        let action = try args.command()
        if action == "list" { self = .list }
        else {
            guard ["get", "add", "remove", "delete", "rm"].contains(action),
                  let id = UUID(uuidString: try args.positional()), id != FolderCatalog.recordID else { throw ChainError.invalidInput }
            if action == "get" { self = .get(id) }
            else {
                let revision = try args.require("--expected-revision")
                guard UUID(uuidString: revision) != nil || (revision.hasPrefix("legacy-") && revision.count == 71 && revision.dropFirst(7).allSatisfy({ $0.isASCII && $0.isHexDigit })) else { throw ChainError.invalidInput }
                self = .set(id, action == "add", revision)
            }
        }
        try args.finish()
    }
    /// Parse first, authenticate once, and print metadata-only receipts.
    func execute(_ access: AccessController) throws -> Data {
        switch self {
        case .list: try Codec.encode(access.favorites(caller: .human))
        case .get(let id): try Codec.encode(access.favorite(id, caller: .human))
        case .set(let id, let favorite, let revision):
            try Codec.encode(access.setFavorite(favorite, for: id, expectedRevision: revision, caller: .human))
        }
    }
}
