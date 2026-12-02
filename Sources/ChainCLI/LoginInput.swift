import Foundation
import Darwin
import ChainCore

enum LoginInput {
    static func hidden(_ prompt: String, limit: Int, allowEmpty: Bool = false) throws -> String {
        // Apple's libc handles echo suppression and restores terminal state on
        // signals. Require a terminal; never fall back to echoed/piped input.
        let capacity = limit + 2 // one extra byte detects upstream truncation
        let buffer = UnsafeMutablePointer<CChar>.allocate(capacity: capacity)
        buffer.initialize(repeating: 0, count: capacity)
        defer {
            _ = memset_s(buffer, capacity, 0, capacity)
            buffer.deallocate()
        }
        guard readpassphrase(prompt, buffer, capacity, RPP_REQUIRE_TTY | RPP_ECHO_OFF) != nil else {
            throw errno == ENOTTY || errno == ENXIO ? ChainError.terminalRequired : ChainError.cancelled
        }
        let count = strnlen(buffer, capacity)
        guard count <= limit, let value = String(data: Data(bytes: buffer, count: count), encoding: .utf8)
        else { throw ChainError.invalidInput }
        guard allowEmpty || !value.isEmpty else { throw ChainError.cancelled }
        return value
    }

    static func read(website: String?, json: Bool) throws -> LoginCredential {
        try LoginCredential.validateWebsite(website)
        if json { return try decode(readJSON(), website: website) }
        // Hide usernames too: neither credential is written into terminal history
        // or agent-visible prompt output. Do not trim/normalize password bytes.
        let username = try hidden("Username (hidden): ", limit: 256, allowEmpty: true)
        // Stay below the terminal's canonical line buffer so long pastes cannot
        // silently become truncated passwords. JSON input supports 4096 bytes.
        let password = try hidden("Password (hidden): ", limit: 512)
        let confirmation = try hidden("Confirm password (hidden): ", limit: 512)
        guard password.utf8.elementsEqual(confirmation.utf8) else { throw ChainError.confirmationMismatch }
        return try LoginCredential(username: username, password: password, website: website)
    }

    static func decode(_ data: Data, website: String?) throws -> LoginCredential {
        guard data.count <= 32_768,
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: String],
              Set(object.keys).isSubset(of: ["username", "password"]),
              let password = object["password"]
        else { throw ChainError.invalidInput }
        return try LoginCredential(username: object["username"] ?? "", password: password, website: website)
    }

    private static func readJSON() throws -> Data {
        guard isatty(STDIN_FILENO) == 0 else { throw ChainError.invalidInput }
        var data = Data(), bytes = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = Darwin.read(STDIN_FILENO, &bytes, bytes.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { throw ChainError.invalidInput }
            if count == 0 { return data }
            guard data.count + count <= 32_768 else { throw ChainError.invalidInput }
            data.append(contentsOf: bytes.prefix(count))
        }
    }
}
