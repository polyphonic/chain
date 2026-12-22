import ChainAudit
import Foundation

public struct AccessReceipt: Codable, Sendable, Identifiable {
    public let event: AuditEvent
    public let action: String
    public let fields: [String]
    public let grantID: UUID?
    public let approval: GrantApproval?
    public var id: UUID { event.id }
}

enum OwnerDisclosurePurpose: String {
    case liveCode, attachmentPreview, attachmentShare
    var native: UInt32 {
        switch self {
        case .liveCode: return CHAIN_LIVE_CODE.rawValue
        case .attachmentPreview: return CHAIN_ATTACHMENT_PREVIEW.rawValue
        case .attachmentShare: return CHAIN_ATTACHMENT_SHARE.rawValue
        }
    }
}

/// Swift owns the native lifetime and copies borrowed buffers during synchronous calls.
public final class RustAuditStore: RotatingAuditSink {
    private let handle: OpaquePointer
    private let lock = NSLock()
    public let vaultID: UUID

    public init(directory: URL, vaultID: UUID, key: Data, create: Bool) throws {
        guard key.count == 32, directory.isFileURL else { throw ChainError.invalidInput }
        self.vaultID = vaultID
        var out: OpaquePointer?
        let path = Array(directory.path(percentEncoded: false).utf8)
        var uuid = vaultID.uuid
        let status = withUnsafeBytes(of: &uuid) { id in
            key.withUnsafeBytes { secret in
                chain_audit_open(path, path.count, id.bindMemory(to: UInt8.self).baseAddress,
                    secret.bindMemory(to: UInt8.self).baseAddress, create ? 1 : 0, &out)
            }
        }
        guard status == 0, let out else { throw ChainError.auditFailure }
        handle = out
    }
    deinit { chain_audit_close(handle) }

    /// Takes sole ownership of a handle returned by the native enrollment ABI.
    package init(enrolled handle: OpaquePointer, vaultID: UUID) {
        self.handle = handle
        self.vaultID = vaultID
    }

    public func append(_ event: AuditEvent) throws {
        let data = try Codec.encode(event)
        try lock.withLock {
            guard data.withUnsafeBytes({ chain_audit_append(handle, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }) == 0
            else { throw ChainError.auditFailure }
        }
    }

    func append(_ event: AuditEvent, chainpass: Chainpass.Operation) throws {
        let data = try Codec.encode(event), tool = Array(chainpass.tool.utf8)
        let status = lock.withLock {
            data.withUnsafeBytes {
                chain_audit_append_chainpass(handle, $0.bindMemory(to: UInt8.self).baseAddress, $0.count,
                                             tool, tool.count)
            }
        }
        guard status == 0 else { throw ChainError.auditFailure }
    }

    func append(_ event: AuditEvent, field: String, grant: Grant) throws {
        let data = try Codec.encode(event), fieldBytes = Array(field.utf8)
        var uuid = grant.id.uuid
        let status = lock.withLock {
            data.withUnsafeBytes { bytes in
                withUnsafeBytes(of: &uuid) { id in
                    chain_audit_append_granted_read(handle, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count,
                        fieldBytes, fieldBytes.count, id.bindMemory(to: UInt8.self).baseAddress, grant.approval == .onUse)
                }
            }
        }
        guard status == 0 else { throw ChainError.auditFailure }
    }

    public struct Cursor: Codable, Sendable, Equatable {
        public let time: Double
        public let sequence: Int64
        public let portableID: String?
    }
    public struct Page: Decodable, Sendable {
        public let rows: [AccessReceipt]
        public let next: Cursor?
        public let capacityPercent: Int?
    }
    private struct Request: Encodable {
        var limit: Int; let actor: String?; let itemID: UUID?; let outcome: AuditOutcome?
        let since: Double?; let until: Double?; var before: Cursor?; let ascending: Bool
    }
    private final class Buffer { var data: Data? }
    private func page(_ request: Request) throws -> Page {
        let input = try Codec.encode(request), buffer = Buffer()
        let status = input.withUnsafeBytes { p in
            chain_audit_owner_page(handle, p.bindMemory(to: UInt8.self).baseAddress, p.count, Unmanaged.passUnretained(buffer).toOpaque()) {
                context, bytes, size in
                guard let context, let bytes else { return }
                Unmanaged<Buffer>.fromOpaque(context).takeUnretainedValue().data = Data(bytes: bytes, count: size)
            }
        }
        guard status == 0, let output = buffer.data else { throw ChainError.auditFailure }
        return try Codec.decode(Page.self, output)
    }
    func ownerPage(before cursor: Cursor? = nil) throws -> Page {
        try lock.withLock {
            try Task.checkCancellation()
            guard cursor?.portableID == nil else { throw ChainError.invalidInput }
            return try page(Request(limit: 100, actor: nil, itemID: nil, outcome: nil, since: nil, until: nil,
                                    before: cursor, ascending: false))
        }
    }
    public func recentReceipts(matching verified: Set<UUID>? = nil) throws -> [AccessReceipt] {
        try lock.withLock {
            var result = [AccessReceipt]()
            let limit = min(verified?.count ?? 100, 100)
            guard limit > 0 else { return result }
            var request = Request(limit: 100, actor: nil, itemID: nil, outcome: nil, since: nil, until: nil, ascending: false)
            repeat {
                try Task.checkCancellation()
                let batch = try page(request)
                result += batch.rows.lazy.filter { verified?.contains($0.id) ?? true }.prefix(limit - result.count)
                request.before = batch.next
            } while result.count < limit && request.before != nil
            return result
        }
    }
    func latest(_ filter: AuditQuery, actor: String?, checkpoint: () throws -> Void) throws -> [AuditEvent] {
        try latestReceipts(filter, actor: actor, checkpoint: checkpoint).map(\.event)
    }
    func latestReceipts(_ filter: AuditQuery, actor: String?, checkpoint: () throws -> Void) throws -> [AccessReceipt] {
        try lock.withLock {
            var request = Request(limit: 100, actor: actor ?? filter.actor, itemID: filter.itemID, outcome: filter.outcome,
                since: filter.since?.timeIntervalSince1970, until: filter.until?.timeIntervalSince1970, ascending: false)
            var rows = [AccessReceipt]()
            repeat {
                try checkpoint()
                request.limit = min(100, filter.limit - rows.count)
                let batch = try page(request)
                rows.append(contentsOf: batch.rows); request.before = batch.next
            } while request.before != nil && rows.count < filter.limit
            try checkpoint()
            return rows.reversed()
        }
    }
    public func forEachEvent(_ visit: (AuditEvent) throws -> Void) throws {
        try lock.withLock {
            var request = Request(limit: 100, actor: nil, itemID: nil, outcome: nil, since: nil, until: nil, ascending: true)
            repeat {
                let batch = try page(request)
                for row in batch.rows { try visit(row.event) }
                request.before = batch.next
            } while request.before != nil
        }
    }
    public func events() throws -> [AuditEvent] {
        var result = [AuditEvent]()
        try forEachEvent { result.append($0) }
        return result
    }
    /// A page in local commit order. A late event with an older wall clock is still exported.
    public func replicationBatch(after: Int64, endingAt end: Int64 = .max) throws -> (through: Int64, bytes: Data) {
        try lock.withLock {
            var through = after
            let buffer = Buffer()
            let status = chain_audit_export_batch(handle, after, end, &through, Unmanaged.passUnretained(buffer).toOpaque()) { ctx, bytes, size in
                guard let ctx, let bytes else { return }
                Unmanaged<Buffer>.fromOpaque(ctx).takeUnretainedValue().data = Data(bytes: bytes, count: size)
            }
            guard status == 0, let bytes = buffer.data else { throw ChainError.auditFailure }
            return (through, bytes)
        }
    }
    /// Retry-safe for identical IDs. A different payload with an existing ID rejects the entire batch.
    public func mergeReplicationBatch(_ bytes: Data) throws {
        try lock.withLock {
            guard bytes.withUnsafeBytes({ chain_audit_merge_batch(handle, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }) == 0
            else { throw ChainError.auditFailure }
        }
    }
    package func capacity() throws -> [String: Int64] {
        try lock.withLock {
            var bytes: Int64 = 0, limit: Int64 = 0
            guard chain_audit_capacity(handle, &bytes, &limit) == 0 else { throw ChainError.auditFailure }
            return ["allocatedBytes": bytes, "limitMiB": limit,
                    "remainingBytes": max(0, limit * 1_048_576 - bytes)]
        }
    }
    package func increaseCapacity(to mib: Int64) throws {
        try lock.withLock {
            guard chain_audit_increase_capacity(handle, mib) == 0 else { throw ChainError.auditFailure }
        }
    }
    public func rotate() throws -> AuditRotation {
        try lock.withLock {
            guard chain_audit_checkpoint(handle) == 0 else { throw ChainError.auditFailure }
            return AuditRotation(rotated: false, archivedSegments: 0)
        }
    }
    package func repairMarker(source: String, authorize: Bool) throws -> Bool {
        try lock.withLock {
            let bytes = Array(source.utf8)
            switch chain_audit_repair_marker(handle, bytes, bytes.count, authorize) {
            case 0: return true
            case 3 where !authorize: return false
            default: throw ChainError.auditFailure
            }
        }
    }

    private final class ReadContext {
        let check: () throws -> Void
        let read: () throws -> SecretItem
        var record: NSData?
        var result: JSONValue?
        var failure: Error?
        init(check: @escaping () throws -> Void, read: @escaping () throws -> SecretItem) {
            self.check = check; self.read = read
        }
        func fail(_ error: Error) -> Int32 {
            failure = error
            switch error as? ChainError {
            case .conflict: return 8
            case .notFound: return 3
            case .expired: return 9
            default: return 7
            }
        }
    }
    func disclose(id: UUID, revision: String, field: String, purpose: OwnerDisclosurePurpose,
                  check: @escaping () throws -> Void, read: @escaping () throws -> SecretItem) throws -> JSONValue {
        let context = ReadContext(check: check, read: read)
        var callbacks = ChainAuditOwner(context: Unmanaged.passUnretained(context).toOpaque(), check: { ctx, _, _, _, _ in
            guard let ctx else { return 7 }
            let c = Unmanaged<ReadContext>.fromOpaque(ctx).takeUnretainedValue()
            do { try c.check(); return 0 } catch { return c.fail(error) }
        }, read: { ctx, _, output, length in
            guard let ctx, let output, let length else { return 7 }
            let c = Unmanaged<ReadContext>.fromOpaque(ctx).takeUnretainedValue()
            do {
                let record = try Codec.encode(c.read()) as NSData
                c.record = record; output.pointee = record.bytes.assumingMemoryBound(to: UInt8.self); length.pointee = record.length
                return 0
            } catch { return c.fail(error) }
        }, deliver: { ctx, name, nameLength, bytes, size, expiry in
            guard let ctx, let bytes else { return }
            let c = Unmanaged<ReadContext>.fromOpaque(ctx).takeUnretainedValue()
            let value = Data(bytes: bytes, count: size)
            if expiry > 0, let code = String(data: value, encoding: .utf8) {
                c.result = .object(["code": .string(code), "expiresAt": .number(expiry)])
            } else if let name, let filename = String(bytes: UnsafeBufferPointer(start: name, count: nameLength), encoding: .utf8) {
                c.result = .object(["filename": .string(filename), "data": .string(value.base64EncodedString())])
            }
        })
        var uuid = id.uuid
        let rev = Array(revision.utf8), key = Array(field.utf8)
        let status = lock.withLock {
            withUnsafeBytes(of: &uuid) { id in
                chain_audit_owner_read(handle, &callbacks, purpose.native, id.bindMemory(to: UInt8.self).baseAddress, rev, rev.count, key, key.count)
            }
        }
        if status == 2 { throw ChainError.auditFailure }
        if let error = context.failure { throw error }
        switch status {
        case 0: guard let result = context.result else { throw ChainError.auditFailure }; return result
        case 3: throw ChainError.notFound
        case 7: throw ChainError.denied
        case 8: throw ChainError.conflict
        case 9: throw ChainError.expired
        case 10: throw ChainError.unsupported
        default: throw ChainError.auditFailure
        }
    }
}
