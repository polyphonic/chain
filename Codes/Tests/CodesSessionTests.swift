import AppKit
import SwiftUI

// Standalone probe. Only database commands on a throwaway file go to the CLI.
// No system login item changes, authentication prompts or general pasteboard writes.
private actor SyntheticOwner: CodesOwner {
    let executable: URL
    let directory: URL
    let vaultID = UUID()
    let codeID = UUID()
    private var started: AsyncStream<Void>.Continuation
    let requests: AsyncStream<Void>
    private var response: CheckedContinuation<Data, Never>?

    init(executable: URL, directory: URL) {
        self.executable = executable
        self.directory = directory
        (requests, started) = AsyncStream.makeStream()
    }

    func completeLate() {
        response?.resume(returning: Data("[{\"id\":\"\(codeID)\",\"category\":\"totp\",\"label\":\"Late\"}]".utf8))
        response = nil
    }

    func run(_ arguments: [String], factors: Data?) async throws -> Data {
        if arguments == ["vault", "list", "--json"], factors == nil {
            return Data("""
            [{"id":"\(vaultID)","name":"Synthetic","backend":"keychain"},
             {"id":"\(UUID())","name":"File","path":"/Synthetic.kdbx","backend":"keepass"}]
            """.utf8)
        }
        if arguments == ["--vault", vaultID.uuidString, "ls", "--codes", "--json"], factors == nil {
            return await withCheckedContinuation { response = $0; started.yield(()) }
        }
        let file = directory.appending(path: "Synthetic.kdbx").path
        guard let factors, let input = try JSONSerialization.jsonObject(with: factors) as? [String: Any] else {
            throw CodesError.unavailable
        }
        if arguments.contains("clip") {
            precondition(arguments.count == 6 && Array(arguments.prefix(3)) == ["--vault", file, "clip"])
            precondition(UUID(uuidString: arguments[3]) != nil && arguments.suffix(2) == ["--totp", "--stdin-json"])
            precondition(input["keyFile"] as? String == directory.appending(path: "test.key").path)
            return Data("{\"copied\":true}".utf8)
        }
        precondition([["db", "create", file, "--stdin-json"], ["db", "add", file, "--stdin-json"],
                      ["--vault", file, "ls", "--codes", "--json", "--stdin-json"]].contains(arguments)
            || (arguments.count == 7 && Array(arguments.prefix(3)) == ["--vault", file, "show"] &&
                UUID(uuidString: arguments[3]) != nil && arguments.suffix(3) == ["--totp", "--reveal", "--stdin-json"]))
        let child = Process(), source = Pipe(), output = Pipe()
        child.executableURL = executable
        child.environment = ["HOME": directory.path, "CHAIN_HOME": directory.appending(path: "catalog").path,
                             "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        child.arguments = arguments
        child.standardInput = source
        child.standardOutput = output
        child.standardError = FileHandle.nullDevice
        try child.run()
        try source.fileHandleForWriting.write(contentsOf: factors)
        try source.fileHandleForWriting.close()
        let reply = try output.fileHandleForReading.readToEnd() ?? Data()
        child.waitUntilExit()
        guard child.terminationStatus == 0 else { throw CodesError.unavailable }
        return reply
    }
}

private struct ReceiptOwner: CodesOwner {
    let vault = Vault(id: UUID(), name: "Synthetic")
    let id = UUID()
    let receipt: String
    var write: (@MainActor @Sendable () -> Void)?

    func run(_ arguments: [String], factors: Data?) async throws -> Data {
        precondition(factors == nil)
        let scope = ["--vault", vault.id.uuidString]
        if arguments == scope + ["ls", "--codes", "--json"] {
            return Data("[{\"id\":\"\(id)\",\"category\":\"password\",\"label\":\"Mail\"}]".utf8)
        }
        precondition(arguments == scope + ["clip", id.uuidString, "--totp"])
        await write?()
        return Data(receipt.utf8)
    }
}

@main struct CodesSessionTests {
    @MainActor private static func checkStatusControls() async throws {
        let _ = NSApplication.shared
        let original = NSApp.appearance
        defer { NSApp.appearance = original }
        let popover = NSPopover()
        let status = CodesStatusItem(popover: popover)
        let events = [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification,
                      NSWorkspace.sessionDidResignActiveNotification]
        var locks = 0
        var removals = 0
        precondition(CodesIdle.duration(0) == nil && CodesIdle.duration(-2) == .seconds(60))
        precondition(CodesIdle.choices.filter { $0 > 0 }.allSatisfy { CodesIdle.duration($0) == .seconds(60 * $0) })
        precondition(status.actions().items.map(\.title) == ["Lock Chain Codes", "Lock After", "", "Quit Chain Codes"])
        status.install(fullApp: true, lock: { locks += 1 }, idle: { _ in }, activity: {}, revealChanged: {},
                       removed: { removals += 1 }, open: {}, dismiss: {}) { EmptyView() }
        status.isVisible = true
        precondition(MenuBarIcon.mark.isTemplate)
        for name: NSAppearance.Name in [.darkAqua, .aqua, .darkAqua] {
            NSApp.appearance = NSAppearance(named: name)
            try await Task.sleep(for: .milliseconds(100))
            precondition(popover.effectiveAppearance.name == name)
            precondition(status.actions().effectiveAppearance.name == name)
        }
        let menu = status.actions()
        precondition(menu.items.map(\.title) == ["Lock Chain Codes", "Lock After", "Show Codes For", "", "Quit Chain"])
        for (index, choices, saved) in [(1, CodesIdle.choices, CodesIdle.saved), (2, CodesIdle.revealChoices, CodesIdle.revealMinutes)] {
            let items = menu.items[index].submenu!.items
            precondition(items.map(\.tag) == choices && items.filter { $0.state == .on }.map(\.tag) == [saved])
        }
        precondition(menu.items[1].submenu!.items.last?.title == "Never")
        let initial = locks
        status.isVisible = false
        try await Task.sleep(for: .milliseconds(120))
        precondition(!status.isVisible && locks == initial + 1 && removals == 1)
        status.isVisible = true
        precondition(status.isVisible)
        for event in events { NSWorkspace.shared.notificationCenter.post(name: event, object: nil) }
        precondition(locks == initial + 4)
        status.remove()
        NSWorkspace.shared.notificationCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
        precondition(locks == initial + 5 && removals == 1)
    }

    @MainActor private static func checkReceiptsAndExpiry() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let copy = CodesCopy(board: board), first = UUID(), second = UUID()
        board.clearContents()
        copy.record(first)
        try await Task.sleep(for: .milliseconds(2100))
        precondition(copy.id == first)
        board.clearContents()
        copy.record(second)
        try await Task.sleep(for: .milliseconds(220))
        precondition(copy.id == second)
        board.clearContents()
        board.setString("replacement", forType: .string)
        try await Task.sleep(for: .milliseconds(220))
        precondition(copy.id == nil && board.string(forType: .string) == "replacement")
        for receipt in [#"{"copied":false}"#, #"{"copied":true,"extra":true}"#, #"{"code":"123456"}"#] {
            let owner = ReceiptOwner(receipt: receipt)
            let session = CodesSession(owner: owner)
            session.select(owner.vault)
            await session.operation?.value
            precondition(session.entries?.first?.id == owner.id)
            session.perform(copy: UUID())
            precondition(session.operation == nil)
            session.search = "Mail"
            session.perform(copy: owner.id)
            await session.operation?.value
            precondition(session.entries == nil && session.vault == owner.vault && session.search.isEmpty)
            precondition(session.status?.hasPrefix("Couldn’t") == true && session.status?.contains("123456") == false)
            session.lock()
        }

        let owner = ReceiptOwner(receipt: #"{"copied":true}"#, write: {
            board.clearContents()
            board.setString("123456", forType: .string)
            for marker in ["org.nspasteboard.ConcealedType", "org.nspasteboard.TransientType"] {
                board.setData(Data(), forType: .init(marker))
            }
        })
        let changing = CodesSession(owner: owner, board: board)
        changing.select(owner.vault)
        await changing.operation?.value
        for _ in 0..<2 {
            changing.perform(copy: owner.id)
            await changing.operation?.value
            changing.search = "hidden"
            precondition(changing.copied.id == owner.id)
            changing.search = ""
        }
        board.clearContents()
        try await Task.sleep(for: .milliseconds(200))
        precondition(changing.copied.id == nil)
        changing.perform(copy: owner.id)
        await changing.operation?.value
        board.clearContents()
        board.setString("new copy", forType: .string)
        precondition(changing.copied.id == nil)
        changing.configure(timeout: CodesIdle.duration(30))
        precondition(changing.entries?.first?.id == owner.id, "Changing inactivity to 30 minutes locked Codes")
        changing.configure(timeout: nil)
        precondition(changing.entries?.first?.id == owner.id)
        changing.lock()
        precondition(board.string(forType: .string) == "new copy")
        let expiring = CodesSession(owner: owner, timeout: .milliseconds(250))
        expiring.select(owner.vault)
        await expiring.operation?.value
        precondition(expiring.entries?.first?.id == owner.id)
        expiring.search = "Mail"
        try await Task.sleep(for: .milliseconds(500))
        precondition(expiring.entries == nil && expiring.vault == owner.vault && expiring.search.isEmpty)
        expiring.perform(copy: owner.id)
        precondition(expiring.operation == nil)
    }

    @MainActor static func main() async throws {
        try await checkStatusControls()
        let codes = URL(filePath: CommandLine.arguments[1])
        let binary = codes.appending(path: "Contents/Helpers/Chain.app/Contents/MacOS/chain")
        precondition(SignedChain.verify(codes, identifier: "io.polyphonic.chain.codes", developerID: true))
        precondition(SignedChain.verify(binary, identifier: "io.polyphonic.chain.cli", developerID: true))
        // The embedded CLI is also named Chain.app. Neither it nor the
        // standalone app should cause the companion to quit on its own.
        let isolated = [codes.appending(path: "Contents/Helpers")]
        precondition(SignedChain.handoff(running: [], folders: isolated) == .standalone)
        precondition(SignedChain.handoff(running: [codes, binary], folders: isolated) == .standalone)
        if CommandLine.arguments.count > 2 {
            let paid = URL(filePath: CommandLine.arguments[2])
            precondition(SignedChain.handoff(running: [paid], folders: isolated) == .running)
            precondition(SignedChain.handoff(running: [], folders: isolated + [paid.deletingLastPathComponent()]) == .launch(paid))
        }
        precondition(!SignedChain.verify(codes, identifier: SignedChain.fullApp))
        precondition(!SignedChain.verify(binary, identifier: SignedChain.fullApp))
        try await checkReceiptsAndExpiry()

        let folder = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: folder) }
        let owner = SyntheticOwner(executable: binary, directory: folder)
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let session = CodesSession(owner: owner, board: board)
        session.perform()
        await session.operation?.value
        precondition(session.vaults.count == 2 && session.vault?.id == owner.vaultID)
        session.select(session.vaults[1], unlock: false)
        precondition(session.file?.path == "/Synthetic.kdbx" && session.operation == nil)
        var requests = owner.requests.makeAsyncIterator()
        session.select(session.vaults[0])
        let pending = session.operation!
        await requests.next()
        session.lock()
        await owner.completeLate()
        await pending.value
        precondition(pending.isCancelled && session.entries == nil && session.vaults.count == 2 && session.vault?.id == owner.vaultID)

        let file = folder.appending(path: "Synthetic.kdbx"), key = folder.appending(path: "test.key")
        try Data(0..<32).write(to: key)
        let password = "synthetic-session-only"
        let factors = ["masterPassword": password, "keyFile": key.path]
        _ = try await owner.run(["db", "create", file.path, "--stdin-json"], factors: JSONEncoder().encode(factors))
        let record: [String: Any] = ["version": 1, "category": "totp", "label": "Synthetic",
                                     "fields": ["value": "JBSWY3DPEHPK3PXP"]]
        var input: [String: Any] = factors
        input["record"] = record
        _ = try await owner.run(["db", "add", file.path, "--stdin-json"], factors: JSONSerialization.data(withJSONObject: input))
        let original = try Data(contentsOf: file)
        session.open(file)
        for (pass, factor) in [(password, nil), ("synthetic-wrong", key)] {
            session.keyFile = factor
            session.password = pass
            session.perform()
            await session.operation?.value
            precondition(session.entries == nil && session.password.isEmpty && session.status != nil)
        }
        session.password = password
        session.keyFile = key
        session.perform()
        await session.operation?.value
        precondition(session.entries?.map(\.label) == ["Synthetic"] && session.password.isEmpty)
        session.configure(timeout: CodesIdle.duration(30))
        session.showCodes()
        let end = session.revealEnd!, entry = session.entries![0].id
        let code = await session.displayCode(entry, until: end)
        precondition(code?.value.count == 6 && (code?.expiresAt.timeIntervalSinceNow ?? 999) <= 30)
        if ProcessInfo.processInfo.environment["CHAIN_CODES_TIMED_TEST"] == "1" {
            precondition(CodesIdle.revealMinutes == 1)
            try await Task.sleep(for: .seconds(max(0, code!.expiresAt.timeIntervalSinceNow) + 0.15))
            let next = await session.displayCode(entry, until: end)
            precondition(next?.value.count == 6 && next!.expiresAt > code!.expiresAt && next!.expiresAt > Date())
            try await Task.sleep(until: end + .milliseconds(300), clock: .continuous)
            precondition(session.revealEnd == nil && session.entries?.first?.id == entry)
            print("The signed helper refreshed the code at rollover and the reveal expired independently of Codes.")
        }
        session.hideCodes()
        let hidden = await session.displayCode(entry, until: end)
        precondition(hidden == nil)
        session.perform(copy: session.entries![0].id)
        await session.operation?.value
        // The fake owner returns an acknowledgement without writing the board.
        precondition(session.status == nil && session.entries != nil && session.copied.id == nil)
        session.lock()
        precondition(session.revealEnd == nil)
        precondition(session.password.isEmpty && session.file == file && session.keyFile == nil && session.entries == nil)
        let expiring = CodesSession(owner: owner, timeout: .milliseconds(20))
        expiring.open(file)
        expiring.keyFile = key
        expiring.password = password
        try await Task.sleep(for: .milliseconds(150))
        precondition(expiring.password.isEmpty && expiring.file == file && expiring.keyFile == nil)
        expiring.configure(timeout: nil)
        expiring.open(file)
        expiring.password = password
        expiring.keyFile = key
        expiring.perform()
        await expiring.operation?.value
        try await Task.sleep(for: .milliseconds(150))
        precondition(expiring.entries?.count == 1)
        expiring.lock()
        precondition(expiring.entries == nil && expiring.keyFile == nil && !expiring.canQuickUnlock)
        let final = try Data(contentsOf: file)
        precondition(original == final)
        print("Passed handoff identity, late cancellation, signed file unlock, factor failures, copy receipts, lock and expiry before and after unlock.")
    }
}
