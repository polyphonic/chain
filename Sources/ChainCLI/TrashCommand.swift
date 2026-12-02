import Foundation
import ChainCore

/// Parse before authentication; return recovery metadata, never retained fields.
enum TrashCommand {
    case list(summaries: Bool)
    case inspect(UUID, String?)
    case restore(UUID, String?)
    case purge(UUID, String?)

    init(_ args: inout Arguments) throws {
        let action = try args.command()
        if action == "list" { self = .list(summaries: args.flag("--summaries")) }
        else {
            guard ["inspect", "restore", "purge"].contains(action),
                  let id = try UUID(uuidString: args.positional()), id != FolderCatalog.recordID else { throw ChainError.invalidInput }
            let expected = try args.option("--expected-revision")
            if let expected {
                guard UUID(uuidString: expected) != nil || (expected.hasPrefix("legacy-") && expected.count == 71 && expected.dropFirst(7).allSatisfy({ $0.isHexDigit && $0.isASCII })) else { throw ChainError.invalidInput }
            }
            if action != "inspect", !args.flag("--yes") { throw ChainError.invalidInput }
            switch action {
            case "inspect": self = .inspect(id, expected)
            case "restore": self = .restore(id, expected)
            default: self = .purge(id, expected)
            }
        }
        try args.finish()
    }
    /// Caller completes device-owner authentication before execution.
    func execute(_ access: AccessController) throws -> Data {
        func revision(_ id: UUID, _ expected: String?) throws -> String {
            if let expected { return expected }
            guard let summary = try access.recentlyDeletedSummaries(caller: .human).first(where: { $0.id == id }) else { throw ChainError.notFound }
            return try RecordRevision.token(summary)
        }
        switch self {
        case .list(let summaries):
            return try summaries ? Codec.encode(access.recentlyDeletedSummaries(caller: .human)) : Codec.encode(access.recentlyDeleted(caller: .human))
        case .inspect(let id, let expected):
            return try Codec.encode(access.inspectDeleted(id, expectedRevision: revision(id, expected), caller: .human))
        case .restore(let id, let expected):
            return try Codec.encode(access.restoreDeleted(id, expectedRevision: revision(id, expected), caller: .human))
        case .purge(let id, let expected):
            try access.purgeDeleted(id, expectedRevision: revision(id, expected), caller: .human)
            return try Codec.encode(["permanentlyDeleted": id.uuidString])
        }
    }
}
