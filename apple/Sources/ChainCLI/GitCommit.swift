import ChainApple
import ChainClient
import ChainCore
import ChainTransport
import Darwin
import Foundation

/// Git runs its own commit transaction, including local hooks. This executable
/// acts as its OpenPGP program for that invocation only. Approval takes place
/// on the actual commit Git submits, after hooks have run.
struct GitCommit {
    let repository: URL
    let message: String
    private let gitHome: URL
    private let worktreeID: WorktreeID

    // The root can survive a replacement of .git. A linked worktree has a
    // regular file here instead of a directory, so also watch that file for
    // edits. Git legitimately changes the contents of a .git directory.
    private struct WorktreeID: Equatable {
        let device: dev_t
        let inode: ino_t
        let gitDevice: dev_t
        let gitInode: ino_t
        let pointerRevision: String?

        init(_ url: URL) throws {
            var info = stat()
            guard url.resolvingSymlinksInPath().path.utf8.elementsEqual(url.path.utf8),
                  lstat(url.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR else { throw ChainError.conflict }
            device = info.st_dev
            inode = info.st_ino
            guard lstat(url.appendingPathComponent(".git").path, &info) == 0 else { throw ChainError.conflict }
            gitDevice = info.st_dev
            gitInode = info.st_ino
            switch info.st_mode & S_IFMT {
            case S_IFDIR: pointerRevision = nil
            case S_IFREG: pointerRevision = "\(info.st_size):\(info.st_ctimespec.tv_sec):\(info.st_ctimespec.tv_nsec)"
            default: throw ChainError.conflict
            }
        }
    }

    init(repository: URL, message: String, gitHome: URL = FileManager.default.homeDirectoryForCurrentUser) throws {
        self.repository = repository.resolvingSymlinksInPath().standardizedFileURL
        self.gitHome = gitHome
        guard GnuPG.safe(self.repository.path), GnuPG.safe(message), message.utf8.count <= 120,
              !message.isEmpty, message == message.trimmingCharacters(in: .whitespacesAndNewlines)
        else { throw ChainError.invalidInput }
        self.message = message
        worktreeID = try WorktreeID(self.repository)
    }

    private func git(_ arguments: [String]) -> Process {
        let task = Process()
        task.currentDirectoryURL = repository
        task.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        task.arguments = ["--no-replace-objects", "-c", "core.fsmonitor=false"] + arguments
        task.standardInput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        task.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
                            "HOME": gitHome.path,
                            "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1"]
        return task
    }

    private func line(_ args: [String], checkpoint: () throws -> Void) throws -> String {
        let data = try GnuPG.collect(git(args), limit: 8192, checkpoint: checkpoint)
        guard data.last == 10, let value = String(data: data.dropLast(), encoding: .utf8),
              !value.isEmpty, GnuPG.safe(value) else { throw ChainError.invalidInput }
        return value
    }

    struct Snapshot: Equatable {
        let root: String
        let branch: String
        let parent: String?
        let tree: String
        let message: String

        static func == (lhs: Self, rhs: Self) -> Bool {
            lhs.root.utf8.elementsEqual(rhs.root.utf8) && lhs.branch.utf8.elementsEqual(rhs.branch.utf8)
                && lhs.tree == rhs.tree && lhs.parent == rhs.parent && lhs.message.utf8.elementsEqual(rhs.message.utf8)
        }

        // Ordinary initial and single-parent commits only. Reject other object
        // types, extra headers, a changed index/parent and rewritten messages.
        func check(_ bytes: Data) throws -> String {
            guard bytes.count <= 4096, let text = String(data: bytes, encoding: .utf8) else { throw ChainError.invalidInput }
            let prefix = "tree \(tree)\n" + (parent.map { "parent \($0)\n" } ?? "")
            let suffix = "\n\n\(message)\n"
            guard bytes.starts(with: prefix.utf8), bytes.count > prefix.utf8.count + suffix.utf8.count,
                  bytes.suffix(suffix.utf8.count).elementsEqual(suffix.utf8) else { throw ChainError.conflict }
            let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
            let offset = parent == nil ? 1 : 2
            guard lines.count == offset + 5 else { throw ChainError.invalidInput }
            let author = String(lines[offset]), committer = String(lines[offset + 1])
            guard author.hasPrefix("author "), committer.hasPrefix("committer "),
                  author.dropFirst(7).utf8.elementsEqual(committer.dropFirst(10).utf8),
                  GnuPG.safe(author), author.utf8.count <= 200,
                  author.wholeMatch(of: /author [^<>]+ <[^<> ]+> [0-9]{1,12} [+-][0-9]{4}/) != nil
            else { throw ChainError.invalidInput }
            return String(author.dropFirst(7))
        }
    }

    func snapshot(checkpoint: () throws -> Void = {}) throws -> Snapshot {
        func get(_ args: [String]) throws -> String { try line(args, checkpoint: checkpoint) }
        let root = try URL(fileURLWithPath: get(["rev-parse", "--show-toplevel"])).resolvingSymlinksInPath().path
        guard root.utf8.elementsEqual(repository.path.utf8) else { throw ChainError.conflict }
        let branch = try get(["symbolic-ref", "HEAD"])
        let tree = try get(["write-tree"])
        let parent: String?
        do { parent = try get(["rev-parse", "--verify", "HEAD"]) }
        catch ChainError.processFailed {
            let refs = try GnuPG.collect(git(["for-each-ref", "--count=1", "--format=%(objectname)", branch]),
                                         limit: 128, checkpoint: checkpoint)
            guard refs.isEmpty else { throw ChainError.conflict }
            parent = nil
        }
        guard branch.hasPrefix("refs/heads/"), Self.validObject(tree),
              parent.map(Self.validObject) ?? true else { throw ChainError.conflict }
        if parent != nil {
            guard try get(["rev-parse", "HEAD^{tree}"]) != tree else { throw ChainError.conflict }
        }
        return Snapshot(root: root, branch: branch, parent: parent, tree: tree, message: message)
    }

    static func validObject(_ value: String) -> Bool {
        [40, 64].contains(value.utf8.count) && value.allSatisfy { $0.isASCII && $0.isHexDigit }
    }

    func commit(signer: SigningLink.Saved, access: AccessController, executable: URL, agent: String? = nil,
                checkpoint checkPolicy: @escaping () throws -> Void = {},
                approve: (String, () -> Bool) throws -> Void = AppleAgentApproval.authorizeGit) throws -> String {
        let caller = agent.map(Caller.agent) ?? .human
        let who = agent.map { "Agent \($0): " } ?? ""
        func checkpoint() throws {
            try checkPolicy()
            guard !Task.isCancelled else { throw ChainError.cancelled }
            guard try WorktreeID(repository) == worktreeID else { throw ChainError.conflict }
        }
        try checkpoint()
        try signer.link.validate(checkpoint: checkpoint)
        let original = try snapshot(checkpoint: checkpoint)
        let task = git(["-c", "gpg.format=openpgp", "-c", "gpg.openpgp.program=\(executable.path)",
                        "commit", "--quiet", "-m", message])
        return try GitSigningPipe.run(task, check: checkpoint) { bytes, active in
            let author = try original.check(bytes)
            func recheck() throws {
                try active()
                guard try SigningLink.read(signer.id, access) == signer,
                      try snapshot(checkpoint: active) == original else { throw ChainError.conflict }
                try active()
            }
            try recheck()
            let review = """
            \(who)Sign this commit with \(signer.link.name) (\(signer.link.source.provider))?
            Key: \(signer.link.fingerprint)
            Subject: \(message)
            Repository: \(original.root)
            Branch: \(original.branch)
            Author and committer: \(author)
            Parent: \(original.parent ?? "initial commit")
            Tree: \(original.tree)
            """
            try access.perform(caller, .authentication, item: signer.id, validateReturn: recheck) {
                try approve(review, { (try? active()) == nil })
            }
            try signer.link.validate(checkpoint: active)
            return try access.perform(.human, .read, item: signer.id, validateReturn: recheck) {
                try recheck()
                return try signer.link.signature(bytes, checkpoint: active)
            }
        } confirm: { payload, signature in
            let oid = try verify(payload, signature, branch: original.branch, checkpoint: checkpoint)
            guard try SigningLink.read(signer.id, access) == signer else { throw ChainError.conflict }
            try checkpoint()
            return oid
        }
    }

    private func verify(_ payload: Data, _ signature: GitSigningPipe.Signature, branch: String,
                        checkpoint: () throws -> Void) throws -> String {
        // Compare the entire object, including the exact armor we returned to
        // Git. A hook replacing HEAD after the commit must not yield success.
        let oid = try line(["rev-parse", "--verify", "HEAD"], checkpoint: checkpoint)
        guard Self.validObject(oid), try line(["symbolic-ref", "HEAD"], checkpoint: checkpoint).utf8.elementsEqual(branch.utf8),
              let separator = payload.range(of: Data("\n\n".utf8)) else { throw ChainError.conflict }
        let header = oid.utf8.count == 64 ? "gpgsig-sha256" : "gpgsig"
        let armor = String(decoding: signature.armor.dropLast(), as: UTF8.self).replacingOccurrences(of: "\n", with: "\n ")
        var expected = payload
        expected.insert(contentsOf: "\n\(header) \(armor)".utf8, at: separator.lowerBound)
        guard try GnuPG.collect(git(["cat-file", "commit", oid]), limit: 96 * 1024, checkpoint: checkpoint) == expected,
              try line(["rev-parse", "--verify", "HEAD"], checkpoint: checkpoint) == oid else { throw ChainError.conflict }
        return oid
    }

    @MainActor static func run(_ args: inout Arguments, vault: UUID?) async throws {
        let action = try args.command()
        guard let vault, let host = Bundle.main.executableURL else { throw ChainError.invalidInput }
        if action == "mcp" {
            try serve(&args, vault: vault, host: host)
            return
        }
        guard action == "commit" else { throw ChainError.invalidInput }
        let name = try args.require("--key"), message = try args.require("-m")
        try args.finish()
        let git = try Self(repository: URL(fileURLWithPath: FileManager.default.currentDirectoryPath), message: message)
        let access = try ChainCLI.vault(id: vault).access
        try await HumanAuthentication.authorize(access) {
            try await AppleDeviceAuthenticator().authenticate(
                reason: "Use \(name) for a Git commit in \(git.repository.path)? Git will run local hooks. Review the signature separately.\nSubject: \(message)",
                cancelled: { Task.isCancelled })
        }
        let saved = try SigningLink.named(name, access)
        try ChainCLI.output(["commit": git.commit(signer: saved, access: access, executable: host)])
    }

    // The launcher fixes the vault, link and trusted worktree. No tool argument
    // can select a file, program, Git flag, environment variable or key.
    @MainActor private static func serve(_ args: inout Arguments, vault: UUID, host: URL) throws {
        let id = try ChainCLI.uuid(args.require("--key")), agent = try args.require("--agent")
        let directory = try args.require("--repo")
        try args.finish()
        let cancellation = MCPCancellation()
        let policy = try MacAgentAccess()
        let server = try signingServer(directory: directory, id: id, agent: agent, host: host,
                                       access: ChainCLI.agentVault(id: vault).access, checkPolicy: {
            guard !cancellation.isCancelled else { throw ChainError.cancelled }
            try policy.requireEnabled(for: vault, in: .keychain)
        }, approve: AppleAgentApproval.authorizeGit)
        try MCPStdio.serve(server, cancellation: cancellation)
    }

    static func signingServer(directory: String, id: UUID, agent: String, host: URL, access: AccessController,
                              gitHome: URL = FileManager.default.homeDirectoryForCurrentUser,
                              checkPolicy: @escaping () throws -> Void,
                              approve: @escaping (String, () -> Bool) throws -> Void) throws -> MCPServer {
        let repository = URL(fileURLWithPath: directory).standardizedFileURL
        guard directory.hasPrefix("/"), GnuPG.safe(directory), Grant.validAgent(agent) else { throw ChainError.invalidInput }
        let original = try WorktreeID(repository)
        func check() throws {
            try checkPolicy()
            guard try WorktreeID(repository) == original else { throw ChainError.conflict }
        }
        var boundSigner: SigningLink.Saved?
        return try MCPServer(accessResult: .success(access), agent: agent, requireAgentAccess: check, gitCommit: { message in
            try check()
            let git = try Self(repository: repository, message: message, gitHome: gitHome)
            guard git.worktreeID == original else { throw ChainError.conflict }
            try access.perform(.agent(agent), .authentication, item: id, validateReturn: check) {
                try approve("Allow agent \(agent) to run Git and local hooks in \(repository.path)? Only approve a trusted repository. Signing requires a second review.\nSubject: \(message)",
                            { (try? check()) == nil })
            }
            guard try access.list(.human, checkpoint: check).contains(where: {
                $0.id == id && $0.storagePolicy == .localOnly && $0.category == .secureNote && $0.label.hasPrefix(SigningLink.prefix)
            }) else { throw ChainError.denied }
            let saved = try SigningLink.read(id, access)
            guard boundSigner == nil || boundSigner == saved else { throw ChainError.conflict }
            boundSigner = saved
            return try git.commit(signer: saved, access: access, executable: host, agent: agent,
                                  checkpoint: checkPolicy, approve: approve)
        })
    }
}

extension SigningLink {
    fileprivate func signature(_ bytes: Data, checkpoint: () throws -> Void) throws -> GitSigningPipe.Signature {
        guard !bytes.isEmpty, bytes.count <= 4096 else { throw ChainError.invalidInput }
        let task = try source.process(["--status-fd=1", "--armor", "--detach-sign", "--local-user", fingerprint + "!", "--output", "-"])
        let input = Pipe()
        task.standardInput = input
        try input.fileHandleForWriting.write(contentsOf: bytes)
        try input.fileHandleForWriting.close()
        let data = try GnuPG.collect(task, limit: 65536, timeout: 120, checkpoint: checkpoint)
        try source.requireCurrent()
        guard let response = String(data: data, encoding: .utf8),
              let begin = response.range(of: "-----BEGIN PGP SIGNATURE-----"),
              let end = response.range(of: "-----END PGP SIGNATURE-----\n"), begin.upperBound < end.lowerBound
        else { throw ChainError.processFailed }
        let created = response.split(separator: "\n").filter { $0.hasPrefix("[GNUPG:] SIG_CREATED ") }
        guard created.count == 1, let status = created.first, status.hasPrefix("[GNUPG:] SIG_CREATED D "),
              status.split(separator: " ").last.map(String.init) == fingerprint,
              !response[begin.lowerBound..<end.upperBound].contains("[GNUPG:]")
        else { throw ChainError.processFailed }
        return .init(armor: Data(response[begin.lowerBound..<end.upperBound].utf8), status: Data((status + "\n").utf8))
    }
}
