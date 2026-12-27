import Foundation
import ChainCore

/// Parse all input before native authentication. Execution returns metadata only;
/// assigning a folder must never print the RecordEnvelope's credential payload.
enum FolderCommand {
    case list
    case create(VaultFolder)
    case rename(UUID, String, String)
    case delete(UUID, String)
    case assign(UUID, UUID?, String)
    case repair(String, UUID)

    init(_ args: inout Arguments, assignmentFlag: String = "--folder") throws {
        func id(_ raw: String) throws -> UUID {
            guard let value = UUID(uuidString: raw), value != FolderCatalog.recordID else { throw ChainError.invalidInput }
            return value
        }
        func revision(_ raw: String) throws -> String {
            guard UUID(uuidString: raw) != nil || (raw.hasPrefix("legacy-") && raw.count == 71 && raw.dropFirst(7).allSatisfy({ $0.isHexDigit && $0.isASCII })) else { throw ChainError.invalidInput }
            return raw
        }
        switch try args.command() {
        case "list": self = .list
        case "create": self = .create(try VaultFolder(name: args.require("--name")))
        case "rename":
            let folderID = try id(args.positional()), name = try args.require("--name")
            _ = try VaultFolder(id: folderID, name: name)
            self = .rename(folderID, name, try revision(args.require("--expected-revision")))
        case "delete", "rm", "remove":
            let folderID = try id(args.positional())
            guard args.flag("--yes") else { throw ChainError.invalidInput }
            self = .delete(folderID, try revision(args.require("--expected-revision")))
        case "assign":
            let itemID = try id(args.positional()), clear = args.flag("--clear"), raw = try args.option(assignmentFlag)
            guard clear != (raw != nil) else { throw ChainError.invalidInput }
            self = .assign(itemID, try raw.map(id), try revision(args.require("--expected-revision")))
        case "repair":
            guard args.flag("--yes") else { throw ChainError.invalidInput }
            self = .repair(try revision(args.require("--expected-revision")), try id(args.require("--preserve-as")))
        default: throw ChainError.invalidInput
        }
        try args.finish()
    }
    /// Caller must complete device-owner authentication immediately beforehand.
    func execute(_ access: AccessController) throws -> Data {
        switch self {
        case .list: return try Codec.encode(access.folders(caller: .human))
        case .create(let folder):
            let snapshot = try access.folders(caller: .human)
            guard !snapshot.folders.contains(where: { $0.name.localizedCaseInsensitiveCompare(folder.name) == .orderedSame }) else { throw ChainError.conflict }
            return try Codec.encode(access.replaceFolders(snapshot.folders + [folder], expectedRevision: snapshot.revision, caller: .human))
        case .rename(let id, let name, let revision):
            let snapshot = try access.folders(caller: .human)
            guard snapshot.revision == revision else { throw ChainError.conflict }
            guard let index = snapshot.folders.firstIndex(where: { $0.id == id }) else { throw ChainError.notFound }
            guard !snapshot.folders.contains(where: { $0.id != id && $0.name.localizedCaseInsensitiveCompare(name) == .orderedSame }) else { throw ChainError.conflict }
            var folders = snapshot.folders; folders[index].name = name
            return try Codec.encode(access.replaceFolders(folders, expectedRevision: revision, caller: .human))
        case .delete(let id, let revision):
            let snapshot = try access.folders(caller: .human)
            guard snapshot.revision == revision else { throw ChainError.conflict }
            guard snapshot.folders.contains(where: { $0.id == id }) else { throw ChainError.notFound }
            return try Codec.encode(access.replaceFolders(snapshot.folders.filter { $0.id != id }, expectedRevision: revision, caller: .human))
        case .assign(let item, let folder, let revision):
            return try Codec.encode(RecordReceipt(access.assignFolder(folder, to: item, expectedRevision: revision, caller: .human).item))
        case .repair(let revision, let id):
            return try Codec.encode(access.repairFolders(expectedRevision: revision, preserveAs: id, caller: .human))
        }
    }
}
