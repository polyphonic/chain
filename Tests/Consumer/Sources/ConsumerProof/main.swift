import Foundation
import ChainCore
import ChainApple

enum ProofError: Error { case failed }
func require(_ condition: Bool) throws {
    guard condition else { throw ProofError.failed }
}

// This synthetic consumer has no UI, authentication bypass, or real Keychain.
// Production callers must authenticate humans before using Caller.human.
actor Session {
    private let vault: OwnedVault
    private let access: AccessController

    init() throws {
        let vault = OwnedVault(store: MemoryStore(), audit: MemoryAudit())
        try vault.initialize(name: "Synthetic consumer", caller: .human)
        self.vault = vault
        access = vault.access
    }

    func addRecord(_ number: Int) throws {
        let record = try CredentialRecord(label: "Synthetic note \(number)", category: .secureNote,
                                          fields: ["value": "synthetic-\(number)"], tags: ["fixture"])
        let receipt = try access.createRecord(record, caller: .human)
        try require(receipt.item.category == .secureNote && receipt.fields == ["value"])
    }

    func verify() throws {
        try require(vault.status(caller: .human).itemCount == 16)
        let login = try LoginCredential(username: "synthetic-user", password: "synthetic-password", website: "https://example.com")
        let receipt = try access.createLogin(login, label: "Synthetic login", caller: .human)
        let id = receipt.item.id
        try require(access.verifyLogin(id, caller: .human).verified)
        let caller = Caller.agent("consumer-proof")
        do { _ = try access.read(id, field: "username", caller: caller); throw ProofError.failed }
        catch ChainError.denied { }
        let grant = try Grant(agent: "consumer-proof", itemIDs: [id], fields: ["username"], expiresAt: Date().addingTimeInterval(60))
        try require(access.grantPreview(grant, caller: .human).fields == ["username"])
        try access.grant(grant, caller: .human)
        try require(access.read(id, field: "username", caller: caller) == "synthetic-user")
        do { _ = try access.read(id, field: "password", caller: caller); throw ProofError.failed }
        catch ChainError.denied { }
        try access.revoke(grant.id, caller: .human)
        do { _ = try access.read(id, field: "username", caller: caller); throw ProofError.failed }
        catch ChainError.denied { }

        let typed = try CredentialRecord(label: "Typed API", category: .apiKey,
            fields: ["value": "synthetic-key", "username": "visible", "otp": "JBSWY3DPEHPK3PXP"],
            fieldTypes: ["value": .password, "username": .plaintext, "otp": .mfa])
        let typedID = try access.createRecord(typed, caller: .human).item.id
        let display = try access.presentation(typedID, caller: .human)
        try require(display.fields.first { $0.key == "value" }?.value == nil)
        try require(display.fields.first { $0.key == "username" }?.value == "visible")
        let revealed = try access.presentation(typedID, reveal: true, caller: .human)
        try require(revealed.fields.first { $0.key == "otp" }?.value?.count == 6)
        try require(revealed.fields.first { $0.key == "otp" }?.expiresAt != nil)

        let bundle = try Codec.decode(RecoveryBundle.self, Codec.encode(access.recoveryBundle(caller: .human)))
        let restored = OwnedVault(store: MemoryStore(), audit: MemoryAudit())
        try restored.initialize(name: "Synthetic restore", caller: .human)
        let destination = restored.access
        try require(destination.restorePlan(bundle, caller: .human).canApply)
        _ = try destination.restore(bundle, caller: .human)
        try require(destination.verifyLogin(id, caller: .human).verified)
        try require(destination.inspectRecord(typedID, caller: .human).fieldTypes == typed.fieldTypes)
        try require(destination.grants(caller: .human).isEmpty)
        let receipts = try access.events(caller: caller, query: AuditQuery(limit: 100))
        try require(!receipts.isEmpty && receipts.allSatisfy { $0.actor == caller.auditName })
    }
}

let session = try Session()
try await withThrowingTaskGroup(of: Void.self) { group in
    for number in 0..<16 { group.addTask { try await session.addRecord(number) } }
    try await group.waitForAll()
}
try await session.verify()
print("ChainCore external consumer: serialized writes, login, typed presentation, scoped grants, revocation, audit and recovery passed.")


// New owner and extension surfaces compile from a real external package.
let configuration = try KeychainConfiguration(accessGroup: "SYNTHETIC.io.example.chain")
_ = configuration.autoFillReader(audit: MemoryAudit()) // constructs only; never queries a real Keychain
let owner = try OwnerSession(vault: OwnedVault(store: MemoryStore(), audit: MemoryAudit()), authenticate: {})
func request(_ method: String, params: [String: JSONValue] = [:]) async throws -> JSONValue {
    let data = try Codec.encode(JSONValue.object(["jsonrpc": .string("2.0"), "id": .integer(1), "method": .string(method), "params": .object(params)]))
    return try Codec.decode(JSONValue.self, await owner.handle(data))
}
let unlocked = try await request("session.unlock")
try require(unlocked.object?["result"]?.object?["locked"]?.bool == false)
_ = try await request("vault.initialize")
let chosenID = UUID().uuidString
let record = try CredentialRecord(label: "Synthetic app PIN", category: .password, fields: ["password": "123456"], metadata: ["favorite": .bool(true)])
let created = try await request("record.create", params: ["id": .string(chosenID), "record": .encoded(record)])
try require(created.object?["result"]?.object?["item"]?.object?["summary"]?.object?["id"]?.string?.lowercased() == chosenID.lowercased())
let snapshot = try await request("vault.snapshot")
try require(snapshot.object?["result"]?.object?["records"]?.array?.count == 1)
// A UI can use this same typed surface with OwnerClient on Mac or OwnerSession
// on iOS, without building protocol dictionaries or selecting Caller.human.
let connection: any OwnerConnection = owner
let appID = UUID(uuidString: chosenID)!
let appRecord = try await connection.record(appID)
try require(try await connection.search("Synthetic app PIN").map(\.id) == [appID])
try require(try await connection.search("123456").isEmpty)
try require(try await connection.passwordHealth().checked == 1)
let folder = try VaultFolder(name: "Synthetic app folder")
let folderSnapshot = try await connection.replaceFolders([folder], expectedRevision: nil)
try require(folderSnapshot.folders == [folder])
let assigned = try await connection.assignFolder(folder.id, to: appID, expectedRevision: appRecord.revision)
try require(assigned.item.metadata["favorite"] == .bool(true))
let appGrant = try Grant(agent: "synthetic-app", itemIDs: [appID], fields: ["password"], expiresAt: Date().addingTimeInterval(60))
_ = try await connection.replaceItemGrants(appID, expected: [], desired: [appGrant])
let plan = try await connection.grantRevocationPlan(agent: "synthetic-app")
try require(try await connection.revokeAgentGrants(agent: "synthetic-app", expectedRevision: plan.revision).complete)
let reviewedGrant = try Grant(agent: "synthetic-reviewed", itemIDs: [appID], fields: ["password"], expiresAt: Date().addingTimeInterval(60))
_ = try await connection.replaceItemGrants(appID, expected: [], desired: [reviewedGrant])
try await connection.revokeGrant(reviewedGrant)
try require(try await connection.grants().isEmpty)
owner.close()
do { _ = try await connection.search("Synthetic"); throw ProofError.failed }
catch let error as OwnerOperationFailure { try require(error.problem.code == "authenticationRequired") }
print("Chain public owner connection: typed CRUD, metadata search, health, folders, grant revocation and lock passed; Apple extension API linked without Keychain access.")
