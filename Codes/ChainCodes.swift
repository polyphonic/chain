import AppKit
import CryptoKit
import LocalAuthentication
import ServiceManagement
import SwiftUI
import UniformTypeIdentifiers

// The signed owner performs authentication, audit and clipboard expiry. The
// companion receives current codes only during an explicit reveal, never seeds.
private actor Owner: CodesOwner {
    func run(_ arguments: [String], factors: Data? = nil) async throws -> Data {
        let child = Process()
        child.executableURL = try SignedChain.executable()
        child.environment = ["HOME": NSHomeDirectory(), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        child.arguments = arguments
        let input = Pipe(), output = Pipe()
        child.standardInput = input
        child.standardOutput = output
        child.standardError = FileHandle.nullDevice
        try Task.checkCancellation()
        try child.run()
        return try await withTaskCancellationHandler {
            defer { if child.isRunning { child.terminate() } }
            try Task.checkCancellation()
            if let factors { try input.fileHandleForWriting.write(contentsOf: factors) }
            try input.fileHandleForWriting.close()
            var data = Data()
            while let chunk = try output.fileHandleForReading.read(upToCount: 65536), !chunk.isEmpty {
                try Task.checkCancellation()
                data.append(chunk)
                guard data.count <= 8_388_608 else { throw CodesError.unavailable }
            }
            child.waitUntilExit()
            try Task.checkCancellation()
            guard child.terminationStatus == 0 else { throw CodesError.unavailable }
            return data
        } onCancel: {
            if child.isRunning { child.terminate() }
        }
    }
}

@MainActor private final class Lifecycle: NSObject, NSApplicationDelegate {
    private let status = CodesStatusItem()
    private let session = CodesSession(owner: Owner())
    private var handingOff = false
    private var installations: [DispatchSourceFileSystemObject] = []
    private let folders = FileManager.default.urls(for: .applicationDirectory, in: [.localDomainMask, .userDomainMask])

    func applicationDidFinishLaunching(_ note: Notification) {
        let workspace = NSWorkspace.shared
        workspace.notificationCenter.addObserver(self, selector: #selector(checkForChain),
                                                  name: NSWorkspace.didLaunchApplicationNotification, object: nil)
        // Finder can install Chain by moving it into Applications without opening it.
        for folder in folders {
            let descriptor = Darwin.open(folder.path, O_EVTONLY | O_CLOEXEC)
            guard descriptor >= 0 else { continue }
            let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: descriptor, eventMask: .write, queue: .main)
            source.setEventHandler { [weak self] in self?.checkForChain() }
            source.setCancelHandler { Darwin.close(descriptor) }
            installations.append(source)
            source.resume()
        }
        status.install(lock: { [session] in session.lock() },
                       idle: { [session] in session.configure(timeout: CodesIdle.duration($0)) },
                       activity: { [session] in session.activity() },
                       revealChanged: { [session] in session.hideCodes() }, open: { [session] in
            session.configure(timeout: CodesIdle.duration(CodesIdle.saved))
            session.activity()
            if session.entries == nil { session.perform(discover: true) }
        }, dismiss: { [session] in
            session.hideCodes()
            session.password = ""
            if session.entries == nil && session.operation == nil { session.keyFile = nil }
        }) { [session] in CodesPanel(session: session) }
        checkForChain()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        status.show()
        return true
    }

    @objc private func checkForChain() {
        guard !handingOff else { return }
        let identifier = SignedChain.fullApp
        let running = NSRunningApplication.runningApplications(withBundleIdentifier: identifier).compactMap(\.bundleURL)
        let url: URL
        switch SignedChain.handoff(running: running, folders: folders) {
        case .standalone: return
        case .running: finishHandoff(); return
        case .launch(let app): url = app
        }
        handingOff = true
        session.lock(forget: true)
        let config = NSWorkspace.OpenConfiguration()
        config.activates = false
        config.addsToRecentItems = false
        NSWorkspace.shared.openApplication(at: url, configuration: config) { [weak self] app, _ in
            Task { @MainActor in
                guard let self else { return }
                if let app, app.bundleIdentifier == identifier, app.bundleURL?.standardizedFileURL == url.standardizedFileURL,
                   SignedChain.verify(url, identifier: identifier) {
                    self.finishHandoff()
                } else {
                    self.handingOff = false
                    self.session.status = "Couldn’t open Chain. You can still use Chain Codes."
                }
            }
        }
    }

    private func finishHandoff() {
        handingOff = true
        session.lock(forget: true)
        if SMAppService.mainApp.status == .enabled { try? SMAppService.mainApp.unregister() }
        NSApp.terminate(nil)
    }
}

@main struct ChainCodes: App {
    @NSApplicationDelegateAdaptor(Lifecycle.self) private var lifecycle

    init() {
        if CommandLine.arguments.contains("--self-test") {
            do {
                let binary = try SignedChain.executable()
                guard !SignedChain.verify(Bundle.main.bundleURL, identifier: "io.polyphonic.chain.cli") else { exit(1) }
                for scheme in [ColorScheme.light, .dark] {
                    guard NSImage(named: CodesPanel.vaultAsset(scheme))?.isValid == true else { exit(1) }
                }
                let probe = Process()
                probe.executableURL = binary
                probe.arguments = ["engine", "self-test", "--require-rust"]
                probe.standardInput = FileHandle.nullDevice
                probe.standardOutput = FileHandle.nullDevice
                try probe.run()
                probe.waitUntilExit()
                guard probe.terminationStatus == 0 else { exit(1) }
                print("Verified embedded owner and terminal, rejected the companion as a helper and passed the engine check.")
                exit(0)
            } catch { exit(1) }
        }
    }

    var body: some Scene {
        Settings { CodesIdlePicker().padding() }
    }
}

private struct CodesPanel: View {
    @Environment(\.colorScheme) private var scheme
    @Bindable var session: CodesSession
    @State private var choosing = false
    @State private var enroll = false
    @State private var asking = false
    @State private var usingPassword = false
    @AppStorage(CodesIdle.key) private var idle = 1
    @State private var atLogin = SMAppService.mainApp.status == .enabled

    static func vaultAsset(_ scheme: ColorScheme) -> String {
        scheme == .dark ? "PreviewPolishedGoldDark" : "PreviewPolishedGoldLight"
    }

    private var panelWidth: CGFloat {
        var labels = session.entries?.map(\.label) ?? session.vaults.map(\.name)
        if let file = session.file { labels.append(file.lastPathComponent) }
        if let key = session.keyFile { labels.append(key.lastPathComponent) }
        let longest = labels.reduce(CGFloat.zero) {
            max($0, ($1 as NSString).size(withAttributes: [.font: NSFont.systemFont(ofSize: 13)]).width)
        }
        return min(500, max(358, ceil(longest) + 180))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            CodesHeader(name: session.vault?.name ?? session.file?.deletingPathExtension().lastPathComponent,
                        choosing: $choosing, detail: session.file?.path ?? session.vault.map { "\($0.name) · Keychain Vault\n\($0.id.uuidString)" },
                        lock: session.entries == nil ? nil : { session.lock(); choosing = false })
            if choosing {
                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(session.vaults) { location in
                            Button {
                                if location != session.vault { session.select(location, unlock: false) }
                                choosing = false; enroll = false
                            } label: {
                                HStack {
                                    if location.url == nil { Image(systemName: "key.icloud").frame(width: 22) }
                                    else { Image(Self.vaultAsset(scheme)).resizable().frame(width: 22, height: 22) }
                                    Text(location.name).lineLimit(1)
                                    Spacer()
                                    Text(location.url == nil ? "Keychain Vault" : "KeePass Vault")
                                        .font(.caption).foregroundStyle(.secondary)
                                    if location.id == session.vault?.id { Image(systemName: "checkmark") }
                                }.frame(height: 32).contentShape(.rect)
                            }.buttonStyle(.plain).help(location.path ?? "\(location.name) · Keychain Vault")
                        }
                    }
                }.frame(height: min(228, CGFloat(session.vaults.count) * 38))
                Button("Open KeePass Vault…") { choose(key: false) }
            } else if session.operation != nil && session.entries == nil {
                HStack {
                    ProgressView().controlSize(.small); Text("Waiting for Chain…")
                    Spacer(); Button("Cancel") { session.lock() }
                }
            } else if let entries = session.entries {
                if entries.isEmpty {
                    Text("No authenticator codes in this vault.").foregroundStyle(.secondary)
                } else {
                    HStack(spacing: 8) {
                        CodesSearch(text: $session.search)
                        let showing = session.revealEnd != nil
                        let label = showing ? "Hide Codes" : "Show Codes"
                        Button(label, systemImage: showing ? "eye.slash" : "eye") {
                            if showing { session.hideCodes() } else { session.showCodes() }
                        }
                        .labelStyle(.iconOnly).buttonStyle(.borderless).controlSize(.large)
                        .help(label).accessibilityLabel(label)
                    }
                    let query = session.search.trimmingCharacters(in: .whitespacesAndNewlines)
                    let matches = entries.filter { query.isEmpty || $0.label.localizedStandardContains(query) }
                    ScrollView {
                        LazyVStack(spacing: 4) {
                            ForEach(matches) { entry in
                                let copied = session.copied.id == entry.id
                                Button { session.perform(copy: entry.id) } label: {
                                    HStack {
                                        Text(entry.label).lineLimit(1)
                                        Spacer()
                                        if let end = session.revealEnd {
                                            CurrentCode(session: session, id: entry.id, end: end).id(end)
                                        }
                                        Image(systemName: copied ? "checkmark" : "doc.on.doc")
                                            .foregroundStyle(copied ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
                                            .frame(width: 16).accessibilityHidden(true)
                                    }.padding(.horizontal, 8).frame(maxWidth: .infinity, minHeight: 34)
                                        .contentShape(.rect)
                                }.buttonStyle(.plain).disabled(session.operation != nil)
                                    .help(copied ? "Copied · Copy again" : "Copy code for \(entry.label)")
                                    .accessibilityLabel("Copy code for \(entry.label)")
                                    .accessibilityValue(copied ? "Copied" : "")
                            }
                        }
                    }.frame(height: min(300, CGFloat(matches.count) * 38))
                        .scrollIndicators(.never).id(query)
                    if matches.isEmpty { Text("No matches").foregroundStyle(.secondary) }
                }
            } else if session.file != nil {
                if session.canQuickUnlock && !usingPassword {
                    CodesUnlockButton(method: "Touch ID") { session.perform(quick: true) }
                        .disabled(session.requiresKey && session.keyFile == nil)
                    Button("Use Vault Password") { usingPassword = true }.buttonStyle(.borderless)
                } else {
                    SecureField("Vault password", text: $session.password).privacySensitive()
                        .textFieldStyle(.roundedBorder).controlSize(.large)
                        .onSubmit { if !session.password.isEmpty { session.perform(enroll: enroll) } }
                        .onChange(of: session.password) { session.activity() }
                    if SecureEnclave.isAvailable && LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) {
                        Toggle("Use Touch ID for quick unlock", isOn: Binding(get: { enroll }, set: { if $0 { asking = true } else { enroll = false } }))
                    }
                    CodesUnlockButton(method: "Vault Password") { session.perform(enroll: enroll) }
                        .disabled(session.password.isEmpty || (session.requiresKey && session.keyFile == nil))
                }
                HStack {
                    Button(session.keyFile?.lastPathComponent ?? (session.requiresKey ? "Choose required key file…" : "Choose key file…")) {
                        choose(key: true)
                    }.lineLimit(1).truncationMode(.middle)
                    if session.keyFile != nil { Button("Clear") { session.keyFile = nil } }
                }.controlSize(.small)
            } else if session.vault != nil {
                CodesUnlockButton(method: LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
                                  ? "Touch ID or Mac Password" : "Mac Password") { session.perform() }
            } else {
                Button("Open KeePass Vault…") { choose(key: false) }
            }
            if let status = session.status { Text(status).font(.callout).foregroundStyle(.secondary) }
            Divider()
            HStack {
                Toggle("Open at login", isOn: Binding(get: { atLogin }, set: { enabled in
                    do {
                        if enabled { try SMAppService.mainApp.register() }
                        else { try SMAppService.mainApp.unregister() }
                        atLogin = SMAppService.mainApp.status == .enabled
                    } catch { session.status = "Check Login Items in System Settings." }
                }))
                Spacer()
            }.controlSize(.small)
        }
        .padding(16).frame(width: panelWidth).fixedSize(horizontal: false, vertical: true)
        .tint(Color(red: 0.77, green: 0.59, blue: 0.12))
        .onChange(of: session.epoch) { usingPassword = false; enroll = false; asking = false }
        .onChange(of: idle) { session.configure(timeout: CodesIdle.duration(idle)) }
        .onChange(of: session.search) { session.activity() }
        .onChange(of: choosing) {
            if choosing { session.hideCodes() }
            session.activity()
        }
        .alert("Allow Chain Codes to use Touch ID?", isPresented: $asking) {
            Button("Allow") { enroll = true }
            Button("Don’t Allow", role: .cancel) {}
        } message: {
            Text("Use Touch ID for up to seven days, or until you switch vaults or quit. You’ll still need any key file.")
        }
    }

    private func choose(key: Bool) {
        let token = session.epoch
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        if !key { panel.allowedContentTypes = [UTType(filenameExtension: "kdbx") ?? .data] }
        guard panel.runModal() == .OK, token == session.epoch, let url = panel.url else { return }
        if key {
            if session.file != nil { session.keyFile = url; session.activity() }
        } else {
            session.open(url)
            choosing = false; enroll = false
        }
    }
}

private struct CurrentCode: View {
    let session: CodesSession
    let id: UUID
    let end: ContinuousClock.Instant
    @State private var value: String?

    var body: some View {
        Text(verbatim: value ?? "••• •••")
            .font(.system(.body, design: .monospaced).bold()).privacySensitive()
            .task {
                while !Task.isCancelled, let code = await session.displayCode(id, until: end) {
                    let remaining = code.expiresAt.timeIntervalSinceNow
                    if remaining > 0 { value = code.value }
                    do { try await Task.sleep(for: .seconds(max(0.05, remaining))) } catch { return }
                    value = nil
                }
            }
            .onDisappear { value = nil }
    }
}
