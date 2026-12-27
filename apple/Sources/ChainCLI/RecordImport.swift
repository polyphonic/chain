import Foundation
import ChainCore

struct RecordImportCommand {
    let format: String
    let path: String?
    let apply: Bool
    init(_ args: inout Arguments) throws {
        format = try args.positional()
        guard format == "chain-json" || CredentialImportFormat(rawValue: format) != nil else { throw ChainError.invalidInput }
        path = try args.option("--file")
        let stdin = args.flag("--stdin")
        guard (path != nil) != stdin else { throw ChainError.invalidInput }
        apply = args.flag("--apply")
        try args.finish()
    }
    func load() throws -> PreparedRecordImport {
        let bytes = try path.map { try ChainCLI.privateInputFile(URL(fileURLWithPath: $0).standardizedFileURL, limit: 16 * 1024 * 1024) }
            ?? ChainCLI.boundedStdin(limit: 16 * 1024 * 1024)
        return try PreparedRecordImport(data: bytes, format: format)
    }
}

/// Decoded before the native authentication prompt; execution still requires
/// the dispatcher's authenticated human controller. Neither case contains grants.
enum PreparedRecordImport: CustomStringConvertible {
    case csv(CredentialImport)
    case records(RecoveryBundle)
    var description: String { "PreparedRecordImport(redacted)" }
    init(data: Data, format: String) throws {
        guard data.count <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
        if format == "chain-json" {
            let bundle = try Codec.decode(RecoveryBundle.self, data)
            try bundle.validate()
            self = .records(bundle)
        } else {
            guard let format = CredentialImportFormat(rawValue: format) else { throw ChainError.invalidInput }
            self = .csv(try CredentialImport(data: data, format: format))
        }
    }
    func execute(_ access: AccessController, apply: Bool) throws -> RecordImportResult {
        switch self {
        case .csv(let input): return .csv(try access.importCredentials(input, apply: apply, caller: .human))
        case .records(let bundle): return .records(try apply ? access.restore(bundle, caller: .human) : access.restorePlan(bundle, caller: .human))
        }
    }
}
enum RecordImportResult: Encodable {
    case csv([ImportRow])
    case records(RestorePlan)
    func encode(to encoder: Encoder) throws {
        switch self {
        case .csv(let rows): try rows.encode(to: encoder)
        case .records(let plan): try plan.encode(to: encoder)
        }
    }
}
