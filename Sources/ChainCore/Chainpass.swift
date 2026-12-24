import Foundation

/// One launcher, one credential, one destination. There is deliberately no
/// string-valued provider response, generic request or reusable approval.
package struct Chainpass {
    package enum Operation: String, CaseIterable {
        case aws = "aws-identity", basic = "https-basic"
        case vercel = "vercel-project", neon = "neon-project", google = "gcp-project"

        package var tool: String { "chainpass_" + rawValue.replacingOccurrences(of: "-", with: "_") }
        var category: Category {
            switch self {
            case .aws: .secureNote
            case .basic: .password
            default: .apiKey
            }
        }
    }

    package enum Result {
        case verified
        case awsAccount(String)

        func response(for operation: Operation) throws -> String {
            switch (operation, self) {
            case (.aws, .awsAccount(let number)) where number.wholeMatch(of: /[0-9]{12}/) != nil:
                return #"{"account":"\#(number)"}"#
            case (.basic, .verified), (.vercel, .verified), (.neon, .verified), (.google, .verified):
                return #"{"verified":true}"#
            default: throw ChainError.processFailed
            }
        }
    }

    package let operation: Operation
    package let target: String
    package let vault: UUID
    package let item: UUID
    package let agent: String

    package init(operation: Operation, target: String, vault: UUID, item: UUID, agent: String) throws {
        guard Grant.validAgent(agent), item != FolderCatalog.recordID, (1...96).contains(target.utf8.count)
        else { throw ChainError.invalidInput }
        let valid: Bool
        switch operation {
        case .basic:
            valid = target.wholeMatch(of: /(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}/) != nil
        case .aws: valid = target.wholeMatch(of: /[A-Za-z0-9_.-]+/) != nil
        case .google: valid = target.wholeMatch(of: /[0-9]{1,20}/) != nil
        case .neon, .vercel: valid = target.wholeMatch(of: /[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}/) != nil
        }
        guard valid else { throw ChainError.invalidInput }
        self.operation = operation; self.target = target; self.vault = vault; self.item = item; self.agent = agent
    }

    package var destination: String {
        switch operation {
        case .aws: "https://sts.us-east-1.amazonaws.com"
        case .basic: "https://\(target)/"
        case .vercel: "https://api.vercel.com/v9/projects/\(target)"
        case .neon: "https://console.neon.tech/api/v2/projects/\(target)"
        case .google: "https://cloudresourcemanager.googleapis.com/v3/projects/\(target)"
        }
    }

    package static func validBearer(_ token: String) -> Bool {
        token.utf8.count <= 4096 && token.wholeMatch(of: /[A-Za-z0-9._~+\/-]+=*/) != nil
    }

    package func projectRecord(token: String) throws -> CredentialRecord {
        let provider: String
        switch operation {
        case .neon: provider = "Neon"
        case .vercel: provider = "Vercel"
        case .google: provider = "Google Cloud"
        default: throw ChainError.invalidInput
        }
        guard Self.validBearer(token) else { throw ChainError.invalidInput }
        return try CredentialRecord(label: "\(provider): \(target)", category: .apiKey,
            fields: ["value": token, "url": destination], storagePolicy: .localOnly)
    }

    private func review(_ summary: ItemSummary) throws -> String {
        let reason = switch operation {
        case .aws: "Use AWS profile \(target) once at \(destination) and share the account number?"
        case .basic: "Send this login once to \(destination) for HTTP Basic authentication? Share success only."
        default: "Use this token once to check \(destination)? Share success only."
        }
        // Refuse misleading or truncated titles instead of silently changing
        // which credential the owner appears to be approving.
        let label = summary.label
        guard !label.isEmpty, label.utf8.count <= 80, label.unicodeScalars.allSatisfy({
            !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0)
                && !$0.properties.isDefaultIgnorableCodePoint && !$0.properties.isBidiControl
        }) else { throw ChainError.denied }
        return """
        \(reason)
        Item: \(label) (\(item.uuidString.prefix(8)))
        Vault: \(vault.uuidString.prefix(8)) • Unverified launcher: \(agent)
        """
    }

    package typealias Approval = (String, () -> Bool) throws -> Void
    package typealias Execute = (Chainpass, SecretItem, () throws -> Void) throws -> Result

    package func server(access: AccessController, policy: @escaping () throws -> Void,
                        approve: @escaping Approval, execute: @escaping Execute) throws -> MCPServer {
        var bound: ItemSummary?
        let protected: Set<String> = switch operation {
        case .aws: ["attachment"]
        case .basic: ["username", "password"]
        default: ["value"]
        }
        func check() throws {
            try policy()
            if let bound {
                guard let current = try access.store.summary(item),
                      try Codec.encode(current) == Codec.encode(bound) else { throw ChainError.conflict }
            }
            // A parallel read grant could independently disclose the credential.
            // Refuse even dormant grants until the owner has removed them.
            guard try !access.store.grants().contains(where: {
                $0.itemIDs.contains(item) && !$0.fields.isDisjoint(with: protected)
            }) else { throw ChainError.denied }
            try policy()
        }
        return try MCPServer(accessResult: .success(access), agent: agent, requireAgentAccess: check,
                             gitCommit: nil, passTool: operation.tool, performPass: {
            try access.performRecorded(.agent(agent), .authentication, item: item, chainpass: operation,
                                       grantedField: { nil }, validateReturn: check) {
                try policy()
                guard let summary = try access.store.summary(item),
                      summary.category == operation.category, summary.revision != nil,
                      bound == nil || bound == summary else { throw ChainError.denied }
                bound = summary
                try check()
                do { try approve(review(summary), { (try? policy()) == nil }) }
                catch ChainError.authenticationRequired { throw ChainError.denied }
                try check()
                let record = try access.store.read(item)
                guard try Codec.encode(record.summary) == Codec.encode(summary),
                      record.metadata["chain.system"] == nil, record.metadata[TrashRecord.key] == nil
                else { throw ChainError.denied }
                try check()
                let result = try execute(self, record, check)
                try check()
                return try result.response(for: operation)
            }
        })
    }
}
