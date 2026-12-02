import ChainCore
import ChainAudit
import Foundation
import Security
import Darwin

/// Pending and active states let an interrupted enrollment resume with the same key.
protocol AuditKeyCustody {
    func read() throws -> Data?
    func add(_ state: Data) throws
    func activate(_ state: Data) throws
}

extension AppleAuditLocation {
    static let keyServiceSuffix = ".audit-key.v1"
    static let catalogKeySuffix = ".audit-catalog-key.v1"
    public static func isKeyService(_ service: String) -> Bool {
        service.hasSuffix(keyServiceSuffix) || service.hasSuffix(catalogKeySuffix)
    }
    /// Backfill the Kind column even for logs no longer registered on this device.
    /// Neither the lookup nor the update requests the value of a key.
    @discardableResult public static func refreshAuditKeyKinds(_ configuration: KeychainConfiguration) throws -> Int {
        guard configuration.accessGroup != nil else { throw ChainError.invalidInput }
        var updated = 0
        for catalog in [false, true] {
            let template = AppleAuditKey(configuration: configuration, account: "", isCatalogKey: catalog)
            var query = template.selector
            query.removeValue(forKey: kSecAttrAccount as String)
            query[kSecReturnAttributes as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitAll
            var result: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            if status == errSecItemNotFound { continue }
            guard status == errSecSuccess, let rows = result as? [[String: Any]] else { throw ChainError.auditFailure }
            for row in rows where row[kSecAttrDescription as String] as? String != "Chain Audit Key" {
                guard let account = row[kSecAttrAccount as String] as? String else { throw ChainError.auditFailure }
                let key = AppleAuditKey(configuration: configuration, account: account, isCatalogKey: catalog)
                let status = SecItemUpdate(key.selector as CFDictionary, [kSecAttrDescription as String: "Chain Audit Key"] as CFDictionary)
                if status == errSecItemNotFound { continue }
                guard status == errSecSuccess else { throw ChainError.auditFailure }
                updated += 1
            }
        }
        return updated
    }
}

struct AppleAuditKey: AuditKeyCustody {
    let configuration: KeychainConfiguration
    let account: String
    var isCatalogKey = false

    fileprivate var selector: [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: configuration.namespace + (isCatalogKey ? AppleAuditLocation.catalogKeySuffix : AppleAuditLocation.keyServiceSuffix),
            kSecAttrAccount as String: account, kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true]
        if let group = configuration.accessGroup { q[kSecAttrAccessGroup as String] = group }
        return q
    }
    func read() throws -> Data? {
        var q = selector
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw ChainError.auditFailure }
        return data
    }
    func exists() throws -> Bool {
        let status = SecItemCopyMatching(selector as CFDictionary, nil)
        if status == errSecItemNotFound { return false }
        guard status == errSecSuccess else { throw ChainError.auditFailure }
        return true
    }
    func add(_ state: Data) throws {
        var q = selector
        q[kSecAttrLabel as String] = isCatalogKey ? "Chain Access History (This Device)" : "Chain Vault Access History"
        q[kSecAttrDescription as String] = "Chain Audit Key"
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        q[kSecValueData as String] = state
        guard SecItemAdd(q as CFDictionary, nil) == errSecSuccess else { throw ChainError.auditFailure }
    }
    func activate(_ state: Data) throws {
        guard SecItemUpdate(selector as CFDictionary, [kSecValueData as String: state] as CFDictionary) == errSecSuccess
        else { throw ChainError.auditFailure }
    }
}

/// Rust borrows this context only during an enrollment or catalog call.
final class AuditKeyCallbacks {
    let keys: any AuditKeyCustody
    init(_ keys: any AuditKeyCustody) { self.keys = keys }
}

func readAuditKey(_ context: UnsafeMutableRawPointer?, _ bytes: UnsafeMutablePointer<UInt8>?) -> Int32 {
    guard let context, let bytes else { return 1 }
    let keys = Unmanaged<AuditKeyCallbacks>.fromOpaque(context).takeUnretainedValue().keys
    do {
        guard var data = try keys.read() else { return 3 }
        defer { data.resetBytes(in: data.indices) }
        guard data.count == 33 else { return 2 }
        data.copyBytes(to: bytes, count: 33)
        return 0
    } catch { return 2 }
}

func saveAuditKey(_ context: UnsafeMutableRawPointer?, _ bytes: UnsafePointer<UInt8>?) -> Int32 {
    guard let context, let bytes else { return 1 }
    let keys = Unmanaged<AuditKeyCallbacks>.fromOpaque(context).takeUnretainedValue().keys
    var data = Data(bytes: bytes, count: 33)
    defer { data.resetBytes(in: data.indices) }
    do {
        if bytes.pointee == 0 { try keys.add(data) } else { try keys.activate(data) }
        return 0
    } catch { return 2 }
}

/// One instance per enrollment, with read/add/activate serialized by Rust's vault lock.
/// Earlier versions own their existing keys; never shadow or replace one on read failure.
final class CatalogAuditKey: AuditKeyCustody {
    let root: URL
    let scope: String
    let account: String
    let legacy: any AuditKeyCustody
    let catalogKey: any AuditKeyCustody
    private var usesLegacy = false

    init(root: URL, scope: String, account: String, legacy: any AuditKeyCustody, catalogKey: any AuditKeyCustody) {
        self.root = root; self.scope = scope; self.account = account
        self.legacy = legacy; self.catalogKey = catalogKey
    }

    func read() throws -> Data? {
        if let existing = try legacy.read() {
            usesLegacy = true
            return existing
        }
        var state = Data(count: 33)
        defer { state.resetBytes(in: state.indices) }
        return try access(&state, write: false) ? state : nil
    }

    func add(_ state: Data) throws { try store(state) }
    func activate(_ state: Data) throws {
        if usesLegacy { try legacy.activate(state) }
        else { try store(state) }
    }
    private func store(_ value: Data) throws {
        var state = value
        defer { state.resetBytes(in: state.indices) }
        guard try access(&state, write: true) else { throw ChainError.auditFailure }
    }
    private func access(_ state: inout Data, write: Bool) throws -> Bool {
        let path = Array(root.path(percentEncoded: false).utf8)
        let scopeBytes = Array(scope.utf8), accountBytes = Array(account.utf8)
        guard state.count == 33, scopeBytes.count == 64, accountBytes.count == 64 else { throw ChainError.auditFailure }
        let context = AuditKeyCallbacks(catalogKey)
        let status = withExtendedLifetime(context) {
            state.withUnsafeMutableBytes { bytes in
                chain_audit_apple_catalog_state(path, path.count, scopeBytes, accountBytes, write ? 1 : 0,
                    bytes.bindMemory(to: UInt8.self).baseAddress, Unmanaged.passUnretained(context).toOpaque(),
                    readAuditKey, saveAuditKey)
            }
        }
        if !write && status == 3 { return false }
        guard status == 0 else { throw ChainError.auditFailure }
        return true
    }
}

/// Key state for unsigned development builds, which cannot use the data-protection
/// Keychain. It lives in a private file beside the receipts, so it protects nothing
/// against the same user; the CLI selects it only for an unentitled host with CHAIN_HOME.
struct DevelopmentAuditKey: AuditKeyCustody {
    let directory: URL
    let name: String

    func read() throws -> Data? {
        let fd = Darwin.open(directory.appendingPathComponent(name).path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 && errno == ENOENT { return nil }
        guard fd >= 0 else { throw ChainError.auditFailure }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == getuid(),
              info.st_mode & 0o077 == 0, info.st_size == 33 else { throw ChainError.auditFailure }
        var state = Data(count: 33)
        let count = state.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, 33) }
        guard count == 33 else { state.resetBytes(in: state.indices); throw ChainError.auditFailure }
        return state
    }
    func add(_ state: Data) throws {
        try write(state, flags: O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)
    }
    func activate(_ state: Data) throws {
        try write(state, flags: O_WRONLY | O_NOFOLLOW | O_CLOEXEC)
    }
    private func write(_ state: Data, flags: Int32) throws {
        let fd = Darwin.open(directory.appendingPathComponent(name).path, flags, 0o600)
        guard fd >= 0 else { throw ChainError.auditFailure }
        defer { close(fd) }
        let count = state.withUnsafeBytes { Darwin.pwrite(fd, $0.baseAddress, state.count, 0) }
        guard count == state.count, fsync(fd) == 0 else { throw ChainError.auditFailure }
    }
}
