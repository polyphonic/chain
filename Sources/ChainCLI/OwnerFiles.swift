import Foundation
import CryptoKit
import ChainCore
import ChainApple

/// Short-lived review receipts for the private owner pipe. Bind the bytes and
/// destination plan to this helper without retaining a password or open file.
struct OwnerFiles: Sendable {
    private let key = SymmetricKey(size: .bits256)

    static func fileRecord(_ file: URL, data: Data, label: String, localOnly: Bool) throws -> CredentialRecord {
        let attachment = try CredentialAttachment(name: file.lastPathComponent, data: data)
        return try CredentialRecord(label: label, category: .secureNote,
            fields: ["value": attachment.name, "attachment": attachment.value()],
            fieldTypes: ["attachment": .attachment],
            metadata: ["chain.app": .object(["kind": .string("file"), "fileType": .string("public.data")])],
            storagePolicy: localOnly ? .localOnly : .iCloud)
    }

    func perform(_ method: String, _ params: [String: JSONValue], _ access: AccessController) throws -> JSONValue {
        guard let path = params["path"]?.string, path.hasPrefix("/"), path.utf8.count <= 4096,
              !path.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else { throw ChainError.invalidInput }
        let file = URL(fileURLWithPath: path)
        func password() throws -> String {
            guard let value = params["password"]?.string, (16...512).contains(value.utf8.count) else { throw ChainError.invalidInput }
            return value
        }
        if method == "file.backup" {
            guard Set(params.keys) == ["path", "password"] else { throw ChainError.invalidInput }
            return try .encoded(access.backup(to: file, password: password(), caller: .human))
        }
        let apply = method == "file.apply"
        guard apply || method == "file.preview", let format = params["format"]?.string else { throw ChainError.invalidInput }
        let archive = format == "chain-archive"
        let attachment = format == "attachment" || format == "attachment-local"
        var keys: Set<String> = ["path", "format"]
        if archive { keys.insert("password") }
        if attachment { keys.insert("label") }
        if apply { keys.insert("receipt") }
        guard Set(params.keys) == keys else { throw ChainError.invalidInput }

        let data = try access.perform(.human, .importPreview) {
            if archive { return try RecoveryArchive.decrypt(file, password: password()) }
            if attachment { return try RegularInputFile.read(file, limit: CredentialAttachment.maximumBytes) }
            return try ChainCLI.privateInputFile(file, limit: 16 * 1024 * 1024)
        }
        var context = HMAC<SHA256>(key: key)
        context.update(data: try Codec.encode([path, format]))
        context.update(data: Data(SHA256.hash(data: data)))
        func receipt<T: Encodable>(_ plan: T) throws -> String {
            var mac = context
            mac.update(data: try Codec.encode(plan))
            return Data(mac.finalize()).base64EncodedString()
        }
        func verify<T: Encodable>(_ plan: T) throws {
            guard try receipt(plan) == params["receipt"]?.string else { throw ChainError.conflict }
        }
        func result<T: Encodable>(_ plan: T) throws -> JSONValue {
            .object(["plan": try .encoded(plan), "receipt": .string(try receipt(plan))])
        }
        if archive {
            let bundle = try Codec.decode(RecoveryBundle.self, data)
            return try result(apply ? access.restore(bundle, caller: .human, review: verify) : access.restorePlan(bundle, caller: .human))
        }
        if attachment {
            guard let label = params["label"]?.string else { throw ChainError.invalidInput }
            let record = try Self.fileRecord(file, data: data, label: label, localOnly: format == "attachment-local")
            struct FilePlan: Encodable {
                let label: String
                let bytes: Int
                let storagePolicy: RecordStoragePolicy
            }
            let plan = FilePlan(label: record.label, bytes: data.count, storagePolicy: record.storagePolicy)
            if apply {
                try verify(plan)
                _ = try access.createRecord(record, caller: .human)
            }
            return try result(plan)
        }
        guard let kind = CredentialImportFormat(rawValue: format) else { throw ChainError.invalidInput }
        let input = try CredentialImport(data: data, format: kind)
        return try result(access.importCredentials(input, apply: apply, caller: .human, review: verify))
    }
}
