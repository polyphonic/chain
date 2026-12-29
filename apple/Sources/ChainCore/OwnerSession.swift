import Foundation

public struct BackendCapabilities: Encodable, Sendable {
    public let protocolVersion = OwnerProtocol.version
    public let methods: [String]
    public let metadataSearch = true
    public let passwordHealth = true
    public let clientGrantRevocation = true
    public let recordVersions = [1, 2, 3, 4]
    public let ownerSession = true
    public let wholeRecordReads = true
    public let vaultSnapshots = true
    public let clientChosenIDs = true
    public let opaqueMetadata = true
    public let optionalUsernames = true
    public let httpURLs = true
    public let queryURLs = true
    public let conditionalWrites: Bool
    public let changeTokens = true
    public let folderCatalog = true
    public let favorites = true
    public let autoFillReader = true
    public let namespaceConfiguration = true
    public let generatorKinds = ["password", "pin", "passphrase"]
    public let importFormats = ["apple-csv", "chrome-csv", "firefox-csv", "generic-csv"]
    public let batchCreate = true
    public let passwordStdin = true
    public let jsonErrors = true
    public let passkeys = false // Native AuthenticationServices performs registration/assertion.
    public let passkeyRecords = true
    public let linkedOTPLocalOnly = true
    public let wifiCredentials = true
    public let recoveryCodes = true
    public let recentlyDeleted = true
    public let trashRecoveryDays = 30
    public let categories = Category.allCases.map(\.rawValue)
    public let localOnlyCredentials = false
    public let persistentAgentGrants = true
    public let grantVersions = [1, 2]
    public let itemGrantPolicy = true
    public let wildcardAgents = true
    public let approveOnUse = true
    public let attachmentBytes = CredentialAttachment.maximumBytes
    public let fieldBytes = 16_384
    public let metadataBytes = RecordMetadata.maximumBytes
    public fileprivate(set) var idleTimeoutSeconds: TimeInterval = 300
    public let maximumSessionSeconds = 3600
    public let appMustForwardLockEvents = true
    public let signedIntegrationVerified = false
    public init(conditionalWrites: Bool = true, vaultCatalog: Bool = false, qrImport: Bool = false, qrExport: Bool = false, ownerFiles: Bool = false) {
        self.conditionalWrites = conditionalWrites
        methods = OwnerProtocol.methods.filter {
            (vaultCatalog || $0 != "vault.list") && (qrImport || $0 != "totp.decodeQR") && (qrExport || $0 != "wifi.qr") && (ownerFiles || !$0.hasPrefix("file."))
        }.sorted()
    }
}

/// A rendered Wi-Fi QR symbol. It encodes the network password: owner-only,
/// never logged, cached or offered to agents.
public struct OwnerQRSymbol: Sendable {
    public let lines: [String]
    public let width: Int
    public let png: Data
    public init(lines: [String], width: Int, png: Data) { self.lines = lines; self.width = width; self.png = png }
}

/// Owner-only JSON-RPC over an inherited private pipe. Never attach this to an MCP host.
/// Serialized by its main-actor host; native authentication is asynchronous.
@MainActor public final class OwnerSession: OwnerConnection {
    public typealias FileOperation = @Sendable (String, [String: JSONValue], AccessController) throws -> JSONValue
    public static let maximumRequestBytes = 1_048_576
    private let backend: OwnerSessionBackend
    private var capabilities: BackendCapabilities
    private let authenticate: @MainActor () async throws -> Void
    private let clock: () -> TimeInterval
    private var idleTimeout: TimeInterval { capabilities.idleTimeoutSeconds }
    private let lifetime: TimeInterval
    private var unlockedAt: TimeInterval?
    private var lastActivity: TimeInterval = 0
    private var authenticating = false
    private var authenticationEpoch: UInt64?
    private var generation: UInt64 = 0
    private var closed = false
    private var operationInProgress = false
    private var operationGate: OwnerOperationGate?
    public private(set) var lockReason = "startup"

    public init(vault: sending OwnedVault, idleTimeout: TimeInterval = 300, maximumLifetime: TimeInterval = 3600,
                clock: @escaping () -> TimeInterval = OwnerSession.continuousTime,
                catalog: (@Sendable () throws -> [VaultDescriptor])? = nil,
                qrDecoder: (@Sendable (String) throws -> String)? = nil,
                 qrEncoder: (@Sendable (String) throws -> OwnerQRSymbol)? = nil,
                 fileOperation: FileOperation? = nil,
                authenticate: @escaping @MainActor () async throws -> Void) throws {
        guard try SessionPolicy.validLimits(idle: idleTimeout, lifetime: maximumLifetime) else { throw ChainError.invalidInput }
        capabilities = BackendCapabilities(conditionalWrites: vault.supportsConditionalWrites, vaultCatalog: catalog != nil,
                                           qrImport: qrDecoder != nil, qrExport: qrEncoder != nil, ownerFiles: fileOperation != nil)
        backend = OwnerSessionBackend(vault: vault, catalog: catalog, qrDecoder: qrDecoder, qrEncoder: qrEncoder, fileOperation: fileOperation); self.clock = clock
        capabilities.idleTimeoutSeconds = idleTimeout; lifetime = maximumLifetime; self.authenticate = authenticate
    }
    nonisolated private static let origin = ContinuousClock.now
    nonisolated public static func continuousTime() -> TimeInterval {
        let d = origin.duration(to: .now).components
        return Double(d.seconds) + Double(d.attoseconds) / 1e18
    }
    public var authenticationAllowed: Bool { authenticating && authenticationEpoch == generation && !closed }
    public var authorizationEpoch: UInt64 { generation }
    public var supportedMethods: Set<String> { Set(capabilities.methods) }
    public var isLocked: Bool { expireIfNeeded(); return unlockedAt == nil }
    public func lock(reason: String = "client") {
        operationGate?.invalidate()
        generation &+= 1; unlockedAt = nil
        lockReason = SessionPolicy.lockReason(reason)
    }
    public func close() { closed = true; lock(reason: "disconnect") }
    /// For an embedded owner changing its own settings, never an RPC method.
    /// A longer setting cannot revive an expired session or reset its start.
    public func setIdleTimeout(_ seconds: TimeInterval) throws {
        guard try SessionPolicy.validLimits(idle: seconds, lifetime: lifetime) else { throw ChainError.invalidInput }
        expireIfNeeded()
        capabilities.idleTimeoutSeconds = seconds
        expireIfNeeded()
    }
    public func activity() throws {
        try requireUnlocked()
        lastActivity = clock()
    }
    public func expireIfNeeded() {
        guard let start = unlockedAt else { return }
        let now = clock()
        do {
            if let reason = try SessionPolicy.expiry(unlockedAt: start, lastActivity: lastActivity, now: now,
                                                     idle: idleTimeout, lifetime: lifetime) { lock(reason: reason) }
        } catch { lock(reason: "lifetime") } // Fail closed: an engine failure locks the session.
    }
    private func requireUnlocked() throws {
        expireIfNeeded()
        guard !closed, unlockedAt != nil else { throw ChainError.authenticationRequired }
    }
    public func unlock() async throws {
        try Task.checkCancellation()
        guard !closed else { throw ChainError.cancelled }
        if !isLocked { return }
        guard !authenticating, !operationInProgress else { throw ChainError.conflict }
        let epoch = generation; authenticating = true; authenticationEpoch = epoch
        defer { authenticating = false; authenticationEpoch = nil }
        try await HumanAuthentication.authorize(record: { outcome, request in
            try await self.backend.authenticationReceipt(outcome, request: request)
        }, evaluate: {
            try await self.authenticate()
            try Task.checkCancellation()
            guard self.generation == epoch, !self.closed else { throw ChainError.cancelled }
        })
        guard generation == epoch, !closed else { throw ChainError.cancelled }
        unlockedAt = clock(); lastActivity = clock(); lockReason = ""
    }
    private func status() -> JSONValue {
        .object(["locked": .bool(isLocked), "reason": .string(lockReason),
                 "idleTimeoutSeconds": .number(idleTimeout), "maximumSessionSeconds": .number(lifetime)])
    }
    private func keys(_ params: [String: JSONValue], _ allowed: Set<String>) throws {
        guard Set(params.keys).isSubset(of: allowed) else { throw ChainError.invalidInput }
    }
    private func result<T: Encodable>(_ value: T) throws -> JSONValue { try .encoded(value) }

    /// Typed app APIs use this same dispatcher as the helper protocol, including
    /// unlock, lifecycle, cancellation and post-I/O checks. No Caller.human shortcut.
    public func request(_ method: String, params: [String: JSONValue] = [:]) async throws -> JSONValue {
        guard method.utf8.count <= 128, !method.hasPrefix("session.") || method == "session.status" else { throw ChainError.invalidInput }
        let epoch = generation
        let input = try Codec.encode(JSONValue.object(["jsonrpc": .string("2.0"), "id": .string(UUID().uuidString),
            "method": .string(method), "params": .object(params)]))
        let response = try Codec.decode(JSONValue.self, await handle(input))
        if Task.isCancelled { throw OwnerOperationFailure(ChainError.cancelled, mayHaveCommitted: OwnerProtocol.mutations.contains(method)) }
        if let result = response.object?["result"] {
            if !["initialize", "capabilities", "session.status"].contains(method) {
                guard !isLocked, !closed, epoch == generation else {
                    throw OwnerOperationFailure(ChainError.authenticationRequired, mayHaveCommitted: OwnerProtocol.mutations.contains(method))
                }
            }
            return result
        }
        guard let detail = response.object?["error"]?.object?["data"],
              let problem = try? detail.decoded(MachineError.self), ChainError(rawValue: problem.code) != nil else {
            throw OwnerOperationFailure(ChainError.processFailed, mayHaveCommitted: OwnerProtocol.mutations.contains(method))
        }
        throw OwnerOperationFailure(problem: problem)
    }

    /// Embedded owner only. Keep the page and its audit receipts in the same
    /// authorized operation, even when a second process is writing history.
    public func activityPage(before cursor: RustAuditStore.Cursor?) async throws -> RustAuditStore.Page {
        try await withUnlockedOperation { gate in
            try await backend.activityPage(before: cursor, gate: gate)
        }
    }

    /// Manual backup for an authenticated, embedded owner. Do not add this
    /// to the wire protocol: the archive includes device-only records.
    public func manualBackup() async throws -> RecoveryBundle {
        try await withUnlockedOperation { gate in
            try await backend.manualBackup(gate: gate)
        }
    }

    private func withUnlockedOperation<T: Sendable>(_ run: (OwnerOperationGate) async throws -> T) async throws -> T {
        try Task.checkCancellation()
        try requireUnlocked()
        let epoch = generation
        guard !operationInProgress, let unlockedAt else { throw ChainError.conflict }
        operationInProgress = true
        let remaining = min(lifetime - (clock() - unlockedAt), idleTimeout - (clock() - lastActivity))
        let gate = OwnerOperationGate(timeout: remaining)
        operationGate = gate
        defer { gate.invalidate(); operationGate = nil; operationInProgress = false }
        let value = try await run(gate)
        // Deliver queued OS lock/EOF events before returning any secret-bearing response.
        await Task.yield()
        try Task.checkCancellation()
        try requireUnlocked()
        guard epoch == generation else { throw ChainError.authenticationRequired }
        return value
    }

    /// Responses contain stable codes, never raw input, passwords or exception descriptions in errors.
    public func handle(_ data: Data) async -> Data {
        var requestID = JSONValue.null
        var mayHaveCommitted = false
        do {
            guard data.count <= Self.maximumRequestBytes else { throw RPCFailure(-32700) }
            let request = try Codec.decode(OwnerRequest.self, RustRecord.call(.ownerRequest, data))
            requestID = request.id
            if let code = request.error {
                if code == -32602 { throw ChainError.invalidInput }
                throw RPCFailure(code)
            }
            guard let method = request.method, let params = request.params else { throw ChainError.storageFailure }
            let value: JSONValue
            switch method {
            case "initialize", "capabilities": try keys(params, []); value = try result(capabilities)
            case "session.status": try keys(params, []); value = status()
            case "session.unlock": try keys(params, []); try await unlock(); value = status()
            case "session.lock": try keys(params, []); lock(); value = status()
            case "session.activity": try keys(params, []); try activity(); value = status()
            default:
                value = try await withUnlockedOperation { gate in
                    mayHaveCommitted = OwnerProtocol.mutations.contains(method)
                    return try await backend.operation(method, params, gate: gate)
                }
            }
            return try Codec.encode(JSONValue.object(["jsonrpc": .string("2.0"), "id": requestID, "result": value]))
        } catch {
            let failure = error as? RPCFailure
            let editFailure = error as? OwnerOperationFailure
            let reported: Error = editFailure.flatMap { ChainError(rawValue: $0.problem.code) } ?? (error is CancellationError ? ChainError.cancelled :
                error is DecodingError || error is EncodingError ? ChainError.invalidInput : error)
            let code: Int64
            switch (reported as? CredentialImportFailure)?.code ?? (reported as? RecoveryRestoreFailure)?.code ?? (reported as? FieldInputFailure)?.code ?? (reported as? ImportRowsFailure)?.code ?? (reported as? ChainError) {
            case .invalidInput: code = -32602
            case .unsupported: code = -32601
            case .authenticationRequired: code = -32001
            case .conflict: code = -32009
            default: code = failure?.code ?? -32000
            }
            let problem = editFailure?.problem ?? MachineError(failure == nil ? reported : ChainError.invalidInput,
                                       mayHaveCommitted: mayHaveCommitted ? true : false)
            let response = JSONValue.object(["jsonrpc": .string("2.0"), "id": requestID,
                "error": .object(["code": .integer(code), "message": .string(failure == nil ? problem.message : "Invalid JSON-RPC request"),
                                   "data": (try? .encoded(problem)) ?? .null])])
            return (try? Codec.encode(response)) ?? Data()
        }
    }
    private struct OwnerRequest: Decodable {
        let id: JSONValue
        let method: String?
        let params: [String: JSONValue]?
        let error: Int64?
    }
    private struct RPCFailure: Error { let code: Int64; init(_ code: Int64) { self.code = code } }

}

/// The vault is confined to this actor. Native Keychain calls do not block lock events.
/// Its initializer transfers use of the vault: a host must not use the supplied instance concurrently.
private actor OwnerSessionBackend {
    private let vault: OwnedVault
    private let access: AccessController
    private let catalog: (@Sendable () throws -> [VaultDescriptor])?
    /// Host-supplied: absolute private image path -> otpauth URI. Never writes.
    private let qrDecoder: (@Sendable (String) throws -> String)?
    /// Host-supplied: Wi-Fi QR payload -> rendered symbol. Never writes files.
    private let qrEncoder: (@Sendable (String) throws -> OwnerQRSymbol)?
    private let fileOperation: OwnerSession.FileOperation?
    init(vault: sending OwnedVault, catalog: (@Sendable () throws -> [VaultDescriptor])?, qrDecoder: (@Sendable (String) throws -> String)?,
         qrEncoder: (@Sendable (String) throws -> OwnerQRSymbol)? = nil, fileOperation: OwnerSession.FileOperation?) {
        self.vault = vault; access = vault.access; self.catalog = catalog; self.qrDecoder = qrDecoder; self.qrEncoder = qrEncoder
        self.fileOperation = fileOperation
    }
    func authenticationReceipt(_ outcome: AuditOutcome, request: UUID) throws { try access.record(.human, .authentication, outcome, request: request) }
    private func integer(_ params: [String: JSONValue], _ key: String, default value: Int) throws -> Int {
        guard let raw = params[key] else { return value }
        guard let result = raw.integer, let exact = Int(exactly: result) else { throw ChainError.invalidInput }; return exact
    }
    private func id(_ params: [String: JSONValue], _ key: String = "id") throws -> UUID {
        guard let text = params[key]?.string, let value = UUID(uuidString: text) else { throw ChainError.invalidInput }; return value
    }
    private func text(_ params: [String: JSONValue], _ key: String) throws -> String {
        guard let value = params[key]?.string else { throw ChainError.invalidInput }; return value
    }
    private func selector(_ params: [String: JSONValue], _ key: String) throws -> String {
        let value = try text(params, key)
        guard value.utf8.count <= 128 else { throw ChainError.invalidInput }
        return value
    }
    private func bool(_ params: [String: JSONValue], _ key: String, default value: Bool = false) throws -> Bool {
        guard let item = params[key] else { return value }
        guard let result = item.bool else { throw ChainError.invalidInput }; return result
    }
    private func keys(_ params: [String: JSONValue], _ allowed: Set<String>) throws {
        guard Set(params.keys).isSubset(of: allowed) else { throw ChainError.invalidInput }
    }
    private func result<T: Encodable>(_ value: T) throws -> JSONValue { try .encoded(value) }

    private func mutationResult(_ receipt: RecordReceipt) throws -> JSONValue {
        // Bind follow-up disclosure to the write that just completed. A newer
        // record must not be returned as though it were this mutation's result.
        try result(access.withHumanRecord(receipt.item.id, expectedRevision: RecordRevision.token(receipt.item), caller: .human) {
            try RecordEnvelope($0)
        })
    }

    func manualBackup(gate: OwnerOperationGate) throws -> RecoveryBundle {
        try access.withOperationCheckpoint({ try gate.check() }) {
            try access.recoveryBundle(caller: .human)
        }
    }

    func activityPage(before cursor: RustAuditStore.Cursor?, gate: OwnerOperationGate) throws -> RustAuditStore.Page {
        try access.withOperationCheckpoint({ try gate.check() }) {
            try access.ownerActivityPage(before: cursor)
        }
    }
    func operation(_ method: String, _ params: [String: JSONValue], gate: OwnerOperationGate) throws -> JSONValue {
        try access.withOperationCheckpoint({ try gate.check() }) {
            let value = try dispatch(method, params)
            try gate.check()
            return value
        }
    }
    private func dispatch(_ method: String, _ params: [String: JSONValue]) throws -> JSONValue {
        try Task.checkCancellation()
        switch method {
        case "file.preview", "file.apply", "file.backup":
            guard let fileOperation else { throw ChainError.unsupported }
            return try fileOperation(method, params, access)
        case "vault.initialize":
            try keys(params, ["name"]); return try result(vault.initialize(name: params["name"] == nil ? "Personal" : text(params, "name"), caller: .human))
        case "vault.status": try keys(params, []); return try result(vault.status(caller: .human))
        case "vault.list":
            try keys(params, []); guard let catalog else { throw ChainError.unsupported }
            return try result(access.perform(.human, .vaultStatus) { try catalog() })
        case "vault.rename": try keys(params, ["name"]); return try result(vault.rename(text(params, "name"), caller: .human))
        case "vault.delete":
            // Only an empty vault (no entries, Recently Deleted items or grants); audited.
            try keys(params, []); try vault.deleteEmpty(caller: .human); return .object(["deleted": .bool(true)])
        case "vault.snapshot": try keys(params, []); return try result(access.snapshot(caller: .human))
        case "vault.cloudBackup": try keys(params, []); return try result(access.cloudRecoveryBundle(caller: .human))
        case "vault.changeToken": try keys(params, []); return .object(["changeToken": .string(try access.changeToken(caller: .human))])
        case "favorite.list": try keys(params, []); return try result(access.favorites(caller: .human))
        case "favorite.get": try keys(params, ["id"]); return try result(access.favorite(id(params), caller: .human))
        case "favorite.set":
            try keys(params, ["id", "favorite", "expectedRevision"])
            guard let favorite = params["favorite"]?.bool else { throw ChainError.invalidInput }
            return try result(access.setFavorite(favorite, for: id(params), expectedRevision: text(params, "expectedRevision"), caller: .human))
        case "folder.list": try keys(params, []); return try result(access.folders(caller: .human))
        case "folder.repair":
            try keys(params, ["expectedRevision", "preserveAs"])
            return try result(access.repairFolders(expectedRevision: text(params, "expectedRevision"), preserveAs: id(params, "preserveAs"), caller: .human))
        case "folder.replace":
            try keys(params, ["folders", "expectedRevision"])
            guard let folders = params["folders"], params["expectedRevision"] != nil else { throw ChainError.invalidInput }
            let revision = params["expectedRevision"] == .null ? nil : try text(params, "expectedRevision")
            return try result(access.replaceFolders(folders.decoded([VaultFolder].self), expectedRevision: revision, caller: .human))
        case "folder.assign":
            try keys(params, ["id", "folderID", "expectedRevision"])
            guard params["folderID"] != nil else { throw ChainError.invalidInput }
            let folderID = params["folderID"] == .null ? nil : try id(params, "folderID")
            return try result(access.assignFolder(folderID, to: id(params), expectedRevision: text(params, "expectedRevision"), caller: .human))
        case "record.list": try keys(params, []); return try result(access.list(.human))
        case "library.list": try keys(params, []); return try result(access.libraryRows())
        case "record.search":
            try keys(params, ["query", "category"])
            let rawCategory = try params["category"].map { _ in try selector(params, "category") }
            let category = rawCategory.flatMap(Category.init(rawValue:))
            guard rawCategory == nil || category != nil else { throw ChainError.invalidInput }
            return try result(access.searchMetadata(text(params, "query"), category: category, caller: .human))
        case "security.check": try keys(params, []); return try result(access.passwordHealth(caller: .human))
        case "audit.list":
            try keys(params, ["actor", "itemID", "outcome", "limit"])
            let actor = try params["actor"].map { _ in try selector(params, "actor") }
            let item = try params["itemID"].map { _ in try id(params, "itemID") }
            let outcome = try params["outcome"].map { _ in
                guard let value = AuditOutcome(rawValue: try selector(params, "outcome")) else { throw ChainError.invalidInput }
                return value
            }
            let limit = try integer(params, "limit", default: 100)
            guard (1...100).contains(limit) else { throw ChainError.invalidInput }
            let query = try AuditQuery(actor: actor, itemID: item, outcome: outcome, limit: limit)
            return try result(access.events(caller: .human, query: query))
        case "record.get": try keys(params, ["id"]); return try result(access.record(id(params), caller: .human))
        case "record.disclose":
            try keys(params, ["id", "expectedRevision", "field", "purpose", "loginID", "loginRevision"])
            guard let purpose = try OwnerDisclosurePurpose(rawValue: selector(params, "purpose")),
                  (params["loginID"] == nil) == (params["loginRevision"] == nil),
                  params["loginID"] == nil || purpose == .liveCode else { throw ChainError.invalidInput }
            let login = try params["loginID"].map { _ in (try id(params, "loginID"), try text(params, "loginRevision")) }
            return try access.disclose(id: id(params), revision: text(params, "expectedRevision"),
                field: text(params, "field"), purpose: purpose, login: login)
        case "record.present":
            try keys(params, ["id"])
            let presentation = try access.presentation(id(params), reveal: false, caller: .human)
            guard var response = try result(presentation).object else { throw ChainError.invalidInput }
            response["revision"] = .string(try RecordRevision.token(presentation.item))
            return .object(response)
        case "record.inspect":
            try keys(params, ["id"])
            let receipt = try access.inspectRecord(id(params), caller: .human)
            guard var response = try result(receipt).object else { throw ChainError.invalidInput }
            response["revision"] = .string(try RecordRevision.token(receipt.item))
            return .object(response)
        case "field.copy":
            try keys(params, ["id", "field", "expectedRevision"])
            return try result(access.copyableValue(id(params), field: text(params, "field"),
                expectedRevision: text(params, "expectedRevision"), caller: .human))
        case "record.validate":
            try keys(params, ["id", "record"])
            guard let payload = params["record"] else { throw ChainError.invalidInput }
            return try CredentialFieldDiagnosis.attributing(record: payload) {
                let record = try payload.decoded(CredentialRecord.self)
                let draftID = params["id"] == nil ? UUID() : try id(params)
                return try access.perform(.human, .read) {
                    _ = try record.item(id: draftID)
                    return .object(["valid": .bool(true), "id": .string(draftID.uuidString.lowercased())])
                }
            }
        case "totp.decodeQR":
            try keys(params, ["path"])
            guard let qrDecoder else { throw ChainError.unsupported }
            let path = try text(params, "path")
            guard path.utf8.count <= 1024, path.utf8.first == 47, !path.utf8.contains(0) else { throw ChainError.invalidInput }
            return try access.perform(.human, .read) {
                // An unsaved draft, exactly like totp.parse; saving stays an explicit create.
                let item = try TOTPCredential(uri: qrDecoder(path)).item(label: "OTP draft")
                return try result(RecordEnvelope(item))
            }
        case "wifi.qr":
            // The symbol encodes the network password: an audited, revision-bound owner read.
            try keys(params, ["id", "expectedRevision"])
            guard let qrEncoder else { throw ChainError.unsupported }
            let credential = try access.wifi(id(params), expectedRevision: text(params, "expectedRevision"), caller: .human)
            let symbol = try qrEncoder(credential.qrPayload)
            guard symbol.width > 0, symbol.width <= 256, symbol.lines.count <= 128,
                  symbol.lines.allSatisfy({ $0.count == symbol.width }), symbol.png.count <= 512 * 1024 else { throw ChainError.processFailed }
            return .object(["lines": .array(symbol.lines.map(JSONValue.string)), "width": .number(Double(symbol.width)),
                            "png": .string(symbol.png.base64EncodedString())])
        case "totp.parse":
            try keys(params, ["uri"])
            return try access.perform(.human, .read) {
                let item = try TOTPCredential(uri: text(params, "uri")).item(label: "OTP draft")
                return try result(RecordEnvelope(item))
            }
        case "record.create":
            try keys(params, ["id", "record", "allowDuplicate"])
            guard let payload = params["record"] else { throw ChainError.invalidInput }
            let receipt = try CredentialFieldDiagnosis.attributing(record: payload) {
                try access.createRecord(payload.decoded(CredentialRecord.self), id: params["id"] == nil ? UUID() : id(params),
                                        allowDuplicate: bool(params, "allowDuplicate"), caller: .human)
            }
            return try mutationResult(receipt)
        case "record.password.edit":
            var persisted = false
            do {
                try keys(params, ["id", "password", "expectedRevision"])
                let summary = try access.passwordEdit(id(params), password: text(params, "password"), expectedRevision: text(params, "expectedRevision"), caller: .human) { persisted = true }
                return try result(summary)
            } catch {
                throw OwnerOperationFailure(error, mayHaveCommitted: persisted || (error as? ChainError) == .storageFailure)
            }
        case "record.replace":
            try keys(params, ["id", "record", "expectedRevision", "allowCategoryChange", "allowStoragePolicyChange"])
            guard let payload = params["record"] else { throw ChainError.invalidInput }
            let receipt = try CredentialFieldDiagnosis.attributing(record: payload) {
                try access.replaceRecord(id(params), record: payload.decoded(CredentialRecord.self),
                    expectedRevision: text(params, "expectedRevision"), allowCategoryChange: bool(params, "allowCategoryChange"), allowStoragePolicyChange: bool(params, "allowStoragePolicyChange"), caller: .human)
            }
            return try mutationResult(receipt)
        case "record.delete":
            try keys(params, ["id", "expectedRevision"]); let itemID = try id(params)
            try access.delete(itemID, expectedRevision: text(params, "expectedRevision"), caller: .human)
            return .object(["deleted": .string(itemID.uuidString.lowercased())])
        case "archive.summaries": try keys(params, []); return try result(access.archivedSummaries(caller: .human))
        case "archive.inspect":
            try keys(params, ["id", "expectedRevision"])
            return try result(access.inspectArchive(id(params), expectedRevision: text(params, "expectedRevision"), caller: .human))
        case "archive.move", "archive.restore":
            try keys(params, ["id", "expectedRevision"])
            return try result(access.changeArchive(id(params), expectedRevision: text(params, "expectedRevision"),
                                                  restoring: method == "archive.restore", caller: .human))
        case "trash.list": try keys(params, []); return try result(access.recentlyDeleted(caller: .human))
        case "trash.summaries": try keys(params, []); return try result(access.recentlyDeletedSummaries(caller: .human))
        case "trash.inspect":
            try keys(params, ["id", "expectedRevision"])
            return try result(access.inspectDeleted(id(params), expectedRevision: text(params, "expectedRevision"), caller: .human))
        case "trash.move":
            try keys(params, ["id", "expectedRevision", "retentionDays"])
            guard let retention = TrashRetention(rawValue: try integer(params, "retentionDays", default: 30)) else { throw ChainError.invalidInput }
            return try result(access.moveToTrash(id(params), expectedRevision: text(params, "expectedRevision"), retention: retention, caller: .human))
        case "trash.restore":
            try keys(params, ["id", "expectedRevision"])
            return try result(access.restoreDeleted(id(params), expectedRevision: text(params, "expectedRevision"), caller: .human))
        case "trash.purge":
            try keys(params, ["id", "expectedRevision"]); let itemID = try id(params)
            try access.purgeDeleted(itemID, expectedRevision: text(params, "expectedRevision"), caller: .human)
            return .object(["permanentlyDeleted": .string(itemID.uuidString.lowercased())])
        case "recoveryCode.use":
            try keys(params, ["id", "expectedRevision"])
            return .object(["code": .string(try access.consumeRecoveryCode(id(params), expectedRevision: text(params, "expectedRevision"), caller: .human)), "state": .string("used")])
        case "record.batchCreate":
            try keys(params, ["records"])
            guard let rows = params["records"]?.array, !rows.isEmpty, rows.count <= 100 else { throw ChainError.invalidInput }
            // Validate every row and ID before the first insert. Writes are individually atomic.
            let parsed = try rows.map { row -> (UUID, CredentialRecord, Bool) in
                guard let object = row.object, let payload = object["record"] else { throw ChainError.invalidInput }
                try keys(object, ["id", "record", "allowDuplicate"])
                return try (id(object), CredentialFieldDiagnosis.attributing(record: payload) { try payload.decoded(CredentialRecord.self) }, bool(object, "allowDuplicate"))
            }
            guard Set(parsed.map(\.0)).count == parsed.count else { throw ChainError.invalidInput }
            for (itemID, record, _) in parsed {
                try access.store.validateInsertion(record.item(id: itemID))
            }
            let results = try parsed.map { itemID, record, duplicates -> JSONValue in
                try access.checkOperation()
                do {
                    let receipt = try access.createRecord(record, id: itemID, allowDuplicate: duplicates, caller: .human)
                    return .object(["id": .string(itemID.uuidString.lowercased()), "result": try mutationResult(receipt)])
                } catch {
                    // A conflict can follow a committed write or its readback.
                    return .object(["id": .string(itemID.uuidString.lowercased()), "error": try result(MachineError(error, mayHaveCommitted: true))])
                }
            }
            return .object(["results": .array(results), "atomic": .bool(false)])
        case "totp.import":
            try keys(params, ["id", "label", "uri", "loginID", "allowDuplicate", "storagePolicy"])
            let policyText = try params["storagePolicy"].map { _ in try selector(params, "storagePolicy") } ?? "iCloud"
            guard let policy = RecordStoragePolicy(rawValue: policyText) else { throw ChainError.invalidInput }
            return try result(access.importOTP(uri: text(params, "uri"), label: text(params, "label"),
                id: params["id"] == nil ? UUID() : id(params), loginID: params["loginID"] == nil ? nil : id(params, "loginID"),
                allowDuplicate: bool(params, "allowDuplicate"), storagePolicy: policy, caller: .human))
        case "totp.link":
            try keys(params, ["id", "loginID", "expectedRevision"])
            let loginID = params["loginID"] == nil || params["loginID"] == .null ? nil : try id(params, "loginID")
            _ = try access.linkOTP(id(params), loginID: loginID, expectedRevision: text(params, "expectedRevision"), caller: .human)
            return try result(access.record(id(params), caller: .human))
        case "totp.get":
            try keys(params, ["id", "expectedRevision"])
            return try result(access.totp(id(params), expectedRevision: params["expectedRevision"] == nil ? nil : text(params, "expectedRevision"), caller: .human))
        case "generate":
            let kind = params["kind"] == nil ? "password" : try selector(params, "kind")
            let generated = try access.perform(.human, .generate) {
                switch kind {
                case "password":
                    try keys(params, ["kind", "length", "symbols", "digits"])
                    return try PasswordGenerator.generate(length: integer(params, "length", default: 24), symbols: bool(params, "symbols", default: true), digits: bool(params, "digits", default: true))
                case "pin":
                    try keys(params, ["kind", "length"]); return try PasswordGenerator.pin(length: integer(params, "length", default: 6))
                case "passphrase":
                    try keys(params, ["kind", "words", "separator"])
                    return try PasswordGenerator.passphrase(words: integer(params, "words", default: 6), separator: params["separator"] == nil ? "-" : text(params, "separator"))
                default: throw ChainError.invalidInput
                }
            }
            return .object(["value": .string(generated)])
        case "import.preview", "import.apply":
            try keys(params, ["format", "csv"])
            guard let format = CredentialImportFormat(rawValue: try selector(params, "format")) else { throw ChainError.unsupported }
            let csv = try text(params, "csv")
            let input = try access.perform(.human, .importPreview) { try CredentialImport(data: Data(csv.utf8), format: format) }
            return try result(access.importCredentials(input, apply: method == "import.apply", caller: .human))
        case "autofill.identities": try keys(params, []); return try result(AutoFillReader(access: access).identities())
        case "autofill.password":
            try keys(params, ["id", "expectedRevision"])
            let login = try AutoFillReader(access: access).credential(id(params), expectedRevision: text(params, "expectedRevision"))
            return .object(["username": .string(login.username), "password": .string(login.password)])
        case "autofill.code":
            try keys(params, ["id", "expectedRevision", "otpID", "otpRevision"])
            let output = try access.disclose(id: id(params, "otpID"), revision: text(params, "otpRevision"),
                field: "value", purpose: .liveCode, login: (id(params), text(params, "expectedRevision")))
            guard let code = output.object?["code"] else { throw ChainError.auditFailure }
            return .object(["code": code])
        case "grant.list":
            try keys(params, ["agent"])
            let agent = try params["agent"].map { _ in try text(params, "agent") }
            guard agent == nil || Grant.validAgent(agent!) else { throw ChainError.invalidInput }
            return try result(access.grants(caller: .human).filter { agent == nil || $0.includes(agent: agent!) })
        case "grant.revocationPlan":
            try keys(params, ["agent"])
            return try result(access.grantRevocationPlan(agent: text(params, "agent"), caller: .human))
        case "grant.revokeAgent":
            try keys(params, ["agent", "expectedRevision", "includeAnyAgent"])
            return try result(access.revokeAgentGrants(agent: text(params, "agent"), expectedRevision: text(params, "expectedRevision"),
                includeAnyAgent: bool(params, "includeAnyAgent"), caller: .human))
        case "grant.create":
            try keys(params, ["agent", "audience", "lifetime", "approval", "itemIDs", "fields", "ttlSeconds"])
            guard let itemIDs = params["itemIDs"]?.array, let fields = params["fields"]?.array,
                  itemIDs.count <= 100, fields.count <= 32 else { throw ChainError.invalidInput }
            let ids = try Set(itemIDs.map { value -> UUID in guard let s = value.string, let id = UUID(uuidString: s) else { throw ChainError.invalidInput }; return id })
            let names = try Set(fields.map { value -> String in
                guard let s = value.string, s.utf8.count <= 64 else { throw ChainError.invalidInput }
                return s
            })
            guard ids.count == itemIDs.count, names.count == fields.count else { throw ChainError.invalidInput }
            guard let audience = GrantAudience(rawValue: params["audience"] == nil ? "exact" : try selector(params, "audience")),
                  let lifetime = GrantLifetime(rawValue: params["lifetime"] == nil ? "temporary" : try selector(params, "lifetime")),
                  let approval = GrantApproval(rawValue: params["approval"] == nil ? "automatic" : try selector(params, "approval")) else { throw ChainError.invalidInput }
            let expiresAt: Date?
            if lifetime == .untilRevoked {
                guard params["ttlSeconds"] == nil else { throw ChainError.invalidInput }; expiresAt = nil
            } else {
                guard let ttl = params["ttlSeconds"]?.integer else { throw ChainError.invalidInput }
                expiresAt = Date().addingTimeInterval(Double(ttl))
            }
            let grant = try Grant(agent: params["agent"] == nil ? nil : text(params, "agent"), audience: audience,
                lifetime: lifetime, approval: approval, itemIDs: ids, fields: names, expiresAt: expiresAt)
            try access.grant(grant, caller: .human); return try result(grant)
        case "grant.replaceForItem":
            try keys(params, ["id", "expected", "desired"])
            guard let expected = params["expected"], let desired = params["desired"] else { throw ChainError.invalidInput }
            return try result(access.replaceItemGrants(id(params), expected: expected.decoded([Grant].self), desired: desired.decoded([Grant].self), caller: .human))
        case "grant.revoke": try keys(params, ["id"]); try access.revoke(id(params), caller: .human); return .object(["revoked": .bool(true)])
        case "grant.revokeReviewed":
            try keys(params, ["expected"])
            guard let expected = params["expected"] else { throw ChainError.invalidInput }
            try access.revokeReviewedGrant(expected.decoded(Grant.self), caller: .human)
            return .object(["revoked": .bool(true)])
        default: throw ChainError.unsupported
        }
    }
}
