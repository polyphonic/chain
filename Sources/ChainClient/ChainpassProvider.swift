#if os(macOS)
import ChainCore
import Darwin
import Foundation
import Security

/// The child receives one credential through a private pipe. No arguments,
/// environment, working directory or output are supplied by the MCP client.
package enum ChainpassProvider {
    private static let aws = "/usr/local/aws-cli/aws"
    private static let curl = "/usr/bin/curl"

    package static func execute(_ request: Chainpass, _ item: SecretItem,
                                _ check: () throws -> Void) throws -> Chainpass.Result {
        if request.operation == .aws { try verifyAWS() }
        return try perform(request, item, check: check) { process, limit in
            try GnuPG.collect(process, limit: limit, timeout: 15, checkpoint: check)
        }
    }

    // The test target can inspect the final Process or connect it to a
    // disposable fixture. Production has no alternate endpoint or program flag.
    package static func perform(_ request: Chainpass, _ item: SecretItem, check: () throws -> Void,
                                run: (Process, Int) throws -> Data) throws -> Chainpass.Result {
        func child(_ program: String, _ arguments: [String], input: Data) throws -> Process {
            guard input.count <= 8192 else { throw ChainError.invalidInput }
            let process = Process(), pipe = Pipe()
            process.executableURL = URL(fileURLWithPath: program)
            process.arguments = arguments
            process.environment = ["PATH": "/usr/bin:/bin", "HOME": "/var/empty", "LC_ALL": "C"]
            process.currentDirectoryURL = URL(fileURLWithPath: "/var/empty")
            process.standardError = FileHandle.nullDevice
            process.standardInput = pipe
            try pipe.fileHandleForWriting.write(contentsOf: input)
            try pipe.fileHandleForWriting.close()
            return process
        }
        guard item.summary.id == request.item else { throw ChainError.denied }
        switch request.operation {
        case .aws:
            guard item.summary.category == .secureNote, item.fieldType("attachment") == .attachment,
                  let raw = item.fields["attachment"] else { throw ChainError.denied }
            let file = try CredentialAttachment(value: raw)
            let input = try DeveloperKey.awsResponse(file.data, profile: request.target)
            let process = try child(aws, ["sts", "get-caller-identity", "--region", "us-east-1",
                "--endpoint-url", request.destination, "--output", "json", "--no-cli-pager",
                "--cli-connect-timeout", "4", "--cli-read-timeout", "8"], input: input)
            // AWS accepts a regular config file, not a pipe. An unlinked,
            // read-only descriptor contains the fixed provider command only.
            // /bin/cat consumes the JSON on stdin. AWS diagnostics cannot be
            // written to this descriptor or forwarded to the MCP host.
            let config = try awsConfiguration()
            defer { try? config.close() }
            process.standardError = config
            process.environment?.merge([
                "AWS_CONFIG_FILE": "/dev/fd/2", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
                "AWS_EC2_METADATA_DISABLED": "true", "AWS_MAX_ATTEMPTS": "1",
                "AWS_CLI_AUTO_PROMPT": "off", "AWS_PAGER": ""
            ]) { _, new in new }
            try check()
            let output = try run(process, 4096)
            guard let row = try JSONSerialization.jsonObject(with: output) as? [String: Any],
                  let account = row["Account"] as? String,
                  account.wholeMatch(of: /[0-9]{12}/) != nil else { throw ChainError.processFailed }
            return .awsAccount(account)
        case .basic, .vercel, .neon, .google:
            let common = ["--disable", "--proto", "=https", "--noproxy", "*", "--silent",
                          "--connect-timeout", "4", "--max-time", "10", "--max-redirs", "0",
                          "--max-filesize", "1048576", "--url", request.destination]
            let header: String
            let basic = request.operation == .basic
            let head = ["--head", "--output", "/dev/null", "--write-out", "%{response_code}"]
            if basic {
                let login = try LoginCredential(item: item)
                guard item.fieldType("username") == .plaintext, item.fieldType("password") == .password,
                      item.fieldType("url") == .plaintext, let site = login.website,
                      site.utf8.elementsEqual(request.destination.utf8) || site.utf8.elementsEqual(request.destination.utf8.dropLast()),
                      !login.username.isEmpty, !login.username.utf8.contains(0x3a), !login.password.isEmpty,
                      !login.username.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
                      !login.password.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
                else { throw ChainError.denied }
                // Don't send a password to an ordinary public web page.
                let probe = try child(curl, common + head.dropLast() + ["%{response_code}\n%header{www-authenticate}"], input: Data())
                try check()
                let challenge = try run(probe, 4096)
                guard String(decoding: challenge, as: UTF8.self).lowercased().hasPrefix("401\nbasic ")
                else { throw ChainError.denied }
                let credentials = Data("\(login.username):\(login.password)".utf8)
                header = "Basic " + credentials.base64EncodedString()
            } else {
                guard item.summary.category == .apiKey, item.fieldType("url") == .plaintext, let url = item.fields["url"],
                      url.utf8.elementsEqual(request.destination.utf8),
                      item.fieldType("value") == .password, let value = item.fields["value"],
                      value.wholeMatch(of: /[A-Za-z0-9._~+\/=-]{1,4096}/) != nil else { throw ChainError.denied }
                header = "Bearer " + value
            }
            let options = basic ? head : ["--write-out", "\n%{response_code}"]
            let process = try child(curl, common + options + ["--header", "@-"],
                                    input: Data("Authorization: \(header)\n".utf8))
            try check()
            let output = try run(process, basic ? 3 : 1_048_580)
            if basic {
                guard output == Data("200".utf8) else { throw ChainError.processFailed }
            } else {
                guard output.suffix(4) == Data("\n200".utf8),
                      let row = try JSONSerialization.jsonObject(with: output.dropLast(4)) as? [String: Any]
                else { throw ChainError.processFailed }
                let matches = switch request.operation {
                case .vercel: row["id"] as? String == request.target
                case .neon: (row["project"] as? [String: Any])?["id"] as? String == request.target
                case .google: row["name"] as? String == "projects/\(request.target)"
                default: false
                }
                guard matches else { throw ChainError.processFailed }
            }
            return .verified
        }
    }

    package static func verifyAWS() throws {
        // The official pkg installs the CLI and its runtime under a root-owned
        // directory. Never resolve a launcher from PATH or the project tree.
        func trustedType(_ path: String) throws -> mode_t {
            var info = stat()
            guard lstat(path, &info) == 0, info.st_uid == 0, info.st_mode & 0o022 == 0,
                  access(path, W_OK) != 0 else { throw ChainError.dependencyMissing }
            return info.st_mode & S_IFMT
        }
        let root = "/usr/local/aws-cli"
        for path in ["/usr", "/usr/local", root] {
            guard try trustedType(path) == S_IFDIR else { throw ChainError.dependencyMissing }
        }
        guard try trustedType(aws) == S_IFREG else { throw ChainError.dependencyMissing }
        // The signed launcher does not seal its adjacent Python runtime or
        // service definitions. Require the whole package tree to be protected.
        var pending = [root]
        while let directory = pending.popLast() {
            for entry in try FileManager.default.contentsOfDirectory(atPath: directory) {
                let path = directory + "/" + entry
                switch try trustedType(path) {
                case S_IFDIR: pending.append(path)
                case S_IFREG: break
                default: throw ChainError.dependencyMissing
                }
            }
        }
        var code: SecStaticCode?, requirement: SecRequirement?
        let rule = #"anchor apple generic and certificate leaf[subject.OU] = "94KV3E626L""#
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: aws) as CFURL, [], &code) == errSecSuccess,
              let code, SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess,
              let requirement, SecStaticCodeCheckValidity(code, [], requirement) == errSecSuccess
        else { throw ChainError.dependencyMissing }
    }

    private static func awsConfiguration() throws -> FileHandle {
        // Ignore TMPDIR from the launcher. Create with read-only permissions,
        // then unlink before writing anything. The creator alone has a writer.
        var path = [CChar](repeating: 0, count: Int(PATH_MAX))
        let length = confstr(_CS_DARWIN_USER_TEMP_DIR, &path, path.count)
        guard length > 1, length <= path.count else { throw ChainError.processFailed }
        let directory = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_DIRECTORY)
        guard directory >= 0 else { throw ChainError.processFailed }
        defer { close(directory) }
        var parent = stat()
        guard fstat(directory, &parent) == 0, parent.st_uid == geteuid(), parent.st_mode & 0o077 == 0
        else { throw ChainError.processFailed }
        let name = "chain-aws." + UUID().uuidString
        let writer = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o400)
        guard writer >= 0 else { throw ChainError.processFailed }
        defer { close(writer) }
        let reader = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard unlinkat(directory, name, 0) == 0, reader >= 0 else {
            if reader >= 0 { close(reader) }
            throw ChainError.processFailed
        }
        let file = FileHandle(fileDescriptor: reader, closeOnDealloc: true)
        var a = stat(), b = stat()
        guard fstat(writer, &a) == 0, fstat(reader, &b) == 0, a.st_dev == b.st_dev, a.st_ino == b.st_ino,
              a.st_mode & S_IFMT == S_IFREG, a.st_mode & 0o777 == 0o400,
              a.st_nlink == 0, a.st_size == 0 else { throw ChainError.processFailed }
        let bytes = Array("[default]\ncredential_process = /bin/cat\n".utf8)
        guard write(writer, bytes, bytes.count) == bytes.count else { throw ChainError.processFailed }
        return file
    }
}
#endif
