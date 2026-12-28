import Foundation

/// Only owner-selected attachments reach these parsers. Never evaluate a config
/// file, run a credential provider or follow references to another profile.
public enum DeveloperKey {
    package static func backup(label: String, source: URL, data: Data) throws -> CredentialRecord {
        let attachment = try CredentialAttachment(name: source.lastPathComponent, data: data)
        let request = ["label": label, "path": source.path, "attachment": try attachment.value()]
        return try Codec.decode(CredentialRecord.self, RustRecord.call(.keyBackup, RustRecord.encoded(request)))
    }

    public static func isSSH(_ data: Data) -> Bool {
        guard data.count <= CredentialAttachment.keePassImportBytes,
              let text = String(data: data, encoding: .utf8), !text.contains("\0") else { return false }
        let lines = text.split(whereSeparator: \.isNewline)
        return lines.count > 2 && ["OPENSSH", "RSA", "EC", "ENCRYPTED", ""].contains { kind in
            let name = kind.isEmpty ? "PRIVATE KEY" : "\(kind) PRIVATE KEY"
            return lines.first == "-----BEGIN \(name)-----" && lines.last == "-----END \(name)-----"
                && !lines.dropFirst().dropLast().contains(where: { $0.hasPrefix("-----") })
        }
    }

    public static func awsProfiles(_ data: Data) throws -> [String] {
        try profiles(data).keys.sorted()
    }

    public static func awsResponse(_ data: Data, profile: String) throws -> Data {
        guard let values = try profiles(data)[profile],
              let id = values["aws_access_key_id"], let secret = values["aws_secret_access_key"] else {
            throw ChainError.invalidInput
        }
        var result: [String: Any] = ["Version": 1, "AccessKeyId": id, "SecretAccessKey": secret]
        if let token = values["aws_session_token"] { result["SessionToken"] = token }
        return try JSONSerialization.data(withJSONObject: result)
    }

    private static func profiles(_ data: Data) throws -> [String: [String: String]] {
        guard data.count <= CredentialAttachment.keePassImportBytes,
              let text = String(data: data, encoding: .utf8) else { throw ChainError.invalidInput }
        var result: [String: [String: String]] = [:]
        var current: String?
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }
            if line.first == "[", line.last == "]" {
                let name = String(line.dropFirst().dropLast())
                guard name.wholeMatch(of: /[a-zA-Z0-9_.-]{1,128}/) != nil, result[name] == nil else {
                    throw ChainError.invalidInput
                }
                current = name
                result[name] = [:]
                continue
            }
            guard let current, let split = line.firstIndex(of: "=") else { throw ChainError.invalidInput }
            let field = line[..<split].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: split)...].trimmingCharacters(in: .whitespaces)
            guard ["aws_access_key_id", "aws_secret_access_key", "aws_session_token"].contains(field),
                  result[current]?[field] == nil, !value.isEmpty,
                  value.utf8.allSatisfy({ (33...126).contains($0) }) else { throw ChainError.invalidInput }
            result[current]?[field] = value
        }
        guard !result.isEmpty, result.values.allSatisfy({
            $0["aws_access_key_id"] != nil && $0["aws_secret_access_key"] != nil
        }) else { throw ChainError.invalidInput }
        return result
    }
}
