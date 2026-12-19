#if os(macOS)
import AppKit
import SwiftUI

/// Follow a single pasteboard write across searches and popover reopenings.
/// Only the change counter is needed; never read back a copied code.
@MainActor @Observable final class CodesCopy {
    private let board: NSPasteboard
    private var watch: Task<Void, Never>?
    private var change: Int?
    private var row: UUID?

    init(board: NSPasteboard = .general) { self.board = board }

    var id: UUID? { change == board.changeCount ? row : nil }

    func record(_ id: UUID) {
        reset()
        let token = board.changeCount
        change = token
        row = id
        watch = Task { [weak self] in
            while self != nil {
                do { try await Task.sleep(for: .milliseconds(150)) } catch { return }
                guard !Task.isCancelled, let self, self.change == token else { return }
                if self.board.changeCount != token { self.reset(); return }
            }
        }
    }

    func reset() {
        watch?.cancel()
        watch = nil
        change = nil
        row = nil
    }
}

/// Use one anchored popover. Only a secondary click starts AppKit menu tracking.
@MainActor final class CodesStatusItem: NSObject, NSPopoverDelegate {
    private var item: NSStatusItem?
    private let popover: NSPopover
    private var appearance: NSKeyValueObservation?
    private var content: (() -> AnyView)?
    private var onLock: (() -> Void)?
    private var fullApp = false
    private var onIdle: ((Int) -> Void)?
    private var onRevealChange: (() -> Void)?
    private var visibility: NSKeyValueObservation?
    private var lastVisibility: Bool?
    private var monitor: Any?
    private var onDismiss: (() -> Void)?
    private var onOpen: (() -> Void)?

    init(popover: NSPopover = NSPopover()) {
        self.popover = popover
        super.init()
    }

    func install<Panel: View>(fullApp: Bool = false, lock: @escaping () -> Void,
                              idle: @escaping (Int) -> Void, activity: @escaping () -> Void,
                              revealChanged: (() -> Void)? = nil,
                              removed: (@MainActor () -> Void)? = nil,
                              open: @escaping () -> Void, dismiss: @escaping () -> Void,
                              @ViewBuilder panel: @escaping () -> Panel) {
        guard item == nil else { return }
        self.fullApp = fullApp
        onLock = lock; onIdle = idle; onOpen = open; onDismiss = dismiss
        onRevealChange = revealChanged
        content = { AnyView(panel().tint(Color(nsColor: .controlAccentColor))) }
        // App appearance follows macOS. Library windows and the status button
        // (whose contrast depends on the wallpaper) can each differ from it.
        popover.appearance = NSApp.effectiveAppearance
        appearance = NSApp.observe(\.effectiveAppearance) { [weak self] _, _ in
            Task { @MainActor in self?.popover.appearance = NSApp.effectiveAppearance }
        }
        popover.behavior = .transient
        popover.animates = false
        popover.delegate = self
        let status = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        item = status
        status.behavior = [.removalAllowed]
        status.autosaveName = "Chain Codes"
        visibility = status.observe(\.isVisible, options: [.initial, .new]) { [weak self] status, change in
            guard let visible = change.newValue else { return }
            let identifier = ObjectIdentifier(status)
            Task { @MainActor in
                guard let self, let status = self.item, ObjectIdentifier(status) == identifier else { return }
                // AppKit can send the same visibility change twice.
                guard self.lastVisibility != visible else { return }
                self.lastVisibility = visible
                guard !visible else { return }
                self.secure()
                // A Command-drag also turns off the host's Settings switch.
                // An explicit restore can already have shown the item again.
                if !status.isVisible { removed?() }
            }
        }
        monitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .scrollWheel]) { [weak self] event in
            if self?.contains(event.window) == true { activity() }
            return event
        }
        if let button = status.button {
            button.image = MenuBarIcon.mark
            button.setAccessibilityLabel("Chain Codes")
            button.toolTip = "Chain Codes"
            button.target = self
            button.action = #selector(pressed(_:))
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }
        let workspace = NSWorkspace.shared.notificationCenter
        for event in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification,
                      NSWorkspace.sessionDidResignActiveNotification] {
            workspace.addObserver(self, selector: #selector(secure), name: event, object: nil)
        }
        NotificationCenter.default.addObserver(self, selector: #selector(secure),
                                               name: NSApplication.willTerminateNotification, object: nil)
        DistributedNotificationCenter.default().addObserver(self, selector: #selector(secure),
            name: Notification.Name("com.apple.screenIsLocked"), object: nil)
    }

    func remove() {
        secure()
        visibility = nil
        lastVisibility = nil
        appearance = nil
        if let monitor { NSEvent.removeMonitor(monitor); self.monitor = nil }
        if let item { NSStatusBar.system.removeStatusItem(item) }
        item = nil
        NSWorkspace.shared.notificationCenter.removeObserver(self)
        NotificationCenter.default.removeObserver(self)
        DistributedNotificationCenter.default().removeObserver(self)
        content = nil; onLock = nil; onIdle = nil; onRevealChange = nil; onOpen = nil; onDismiss = nil
    }

    var isVisible: Bool {
        get { item?.isVisible == true }
        set { item?.isVisible = newValue }
    }

    func contains(_ window: NSWindow?) -> Bool {
        guard let window, let item else { return false }
        return window === item.button?.window || window === popover.contentViewController?.view.window
    }

    @objc private func secure() {
        onLock?()
        popover.close()
    }

    @objc private func quit() { secure(); NSApp.terminate(nil) }

    @objc private func setIdle(_ sender: NSMenuItem) {
        UserDefaults.standard.set(sender.tag, forKey: CodesIdle.key)
        onIdle?(sender.tag)
    }

    @objc private func setReveal(_ sender: NSMenuItem) {
        UserDefaults.standard.set(sender.tag, forKey: CodesIdle.revealKey)
        onRevealChange?()
    }

    func actions() -> NSMenu {
        let menu = NSMenu()
        menu.appearance = NSApp.effectiveAppearance
        menu.addItem(withTitle: "Lock Chain Codes", action: #selector(secure), keyEquivalent: "").target = self
        func durations(_ title: String, choices: [Int], current: Int, action: Selector) {
            let submenu = NSMenu(title: title)
            for minutes in choices {
                let option = submenu.addItem(withTitle: CodesIdle.label(minutes), action: action, keyEquivalent: "")
                option.target = self
                option.tag = minutes
                option.state = current == minutes ? .on : .off
            }
            menu.addItem(withTitle: title, action: nil, keyEquivalent: "").submenu = submenu
        }
        durations("Lock After", choices: CodesIdle.choices, current: CodesIdle.saved, action: #selector(setIdle(_:)))
        if onRevealChange != nil {
            durations("Show Codes For", choices: CodesIdle.revealChoices, current: CodesIdle.revealMinutes, action: #selector(setReveal(_:)))
        }
        menu.addItem(.separator())
        let title = fullApp ? "Quit Chain" : "Quit Chain Codes"
        menu.addItem(withTitle: title, action: #selector(quit), keyEquivalent: "q").target = self
        return menu
    }

    @objc private func pressed(_ sender: NSStatusBarButton) {
        let event = NSApp.currentEvent
        if event?.type == .rightMouseUp || event?.modifierFlags.contains(.control) == true {
            popover.close()
            actions().popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.minY), in: sender)
        } else if popover.isShown {
            popover.close()
        } else if let content {
            onOpen?()
            let host = NSHostingController(rootView: content().environment(\.scenePhase, .active))
            host.sizingOptions = [.preferredContentSize]
            popover.contentViewController = host
            popover.contentSize = host.sizeThatFits(in: NSSize(width: 500, height: 640))
            popover.show(relativeTo: sender.bounds, of: sender, preferredEdge: .minY)
            popover.contentViewController?.view.window?.makeKey()
        }
    }

    func popoverDidClose(_ notification: Notification) {
        onDismiss?()
        popover.contentViewController = nil
    }
}

enum CodesIdle {
    static let key = "codes.idleMinutes"
    static let revealKey = "codes.revealMinutes"
    static let revealChoices = [1, 5, 15, 30]
    static var saved: Int { minutes(UserDefaults.standard.object(forKey: key) as? Int ?? 1) }
    static var revealMinutes: Int {
        let value = UserDefaults.standard.integer(forKey: revealKey)
        return revealChoices.contains(value) ? value : 1
    }
    static let choices = [1, 2, 5, 10, 15, 30, 60, 0]
    static func minutes(_ saved: Int) -> Int { choices.contains(saved) ? saved : 1 }
    static func duration(_ saved: Int) -> Duration? {
        let value = minutes(saved)
        return value == 0 ? nil : .seconds(60 * value)
    }
    static func label(_ minutes: Int) -> String {
        switch minutes {
        case 0: "Never"
        case 1: "1 minute"
        case 60: "1 hour"
        default: "\(minutes) minutes"
        }
    }
}

struct CodesIdlePicker: View {
    @AppStorage(CodesIdle.key) private var saved = 1
    var body: some View {
        Picker("Lock Codes after inactivity", selection: Binding(
            get: { CodesIdle.minutes(saved) }, set: { saved = $0 }
        )) {
            ForEach(CodesIdle.choices, id: \.self) { minutes in
                Text(CodesIdle.label(minutes)).tag(minutes)
            }
        }
    }
}

struct CodesVaultIcon: View {
    let isFile: Bool

    var body: some View {
        Image(systemName: isFile ? "lock.doc" : "key.icloud")
            .font(.title3).foregroundStyle(.secondary)
            .frame(width: 24, height: 24).accessibilityHidden(true)
    }
}

struct CodesHeader: View {
    let name: String?
    @Binding var choosing: Bool
    var detail: String?
    var lock: (() -> Void)?
    var body: some View {
        HStack(spacing: 12) {
            Button { choosing.toggle() } label: {
                HStack(spacing: 6) {
                    Text(name ?? "Select Vault").lineLimit(1).truncationMode(.middle)
                    Image(systemName: choosing ? "chevron.up" : "chevron.down").font(.caption.bold())
                }.contentShape(.rect)
            }
            .accessibilityLabel("Switch Vault").accessibilityValue(name ?? "Select Vault")
            .help(detail.map { "Switch Vault\n\($0)" } ?? "Switch Vault")
            Spacer(minLength: 0)
            if let lock {
                Button("Lock", systemImage: "lock", action: lock)
                    .buttonStyle(.borderless).help("Lock Chain Codes")
            }
        }
    }
}

struct CodesSearch: View {
    @Binding var text: String
    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary).accessibilityHidden(true)
            TextField("Search Codes", text: $text).textFieldStyle(.plain)
                .help("Filter codes by name")
            if !text.isEmpty {
                Button("Clear Search", systemImage: "xmark.circle.fill") { text = "" }
                    .buttonStyle(.plain).labelStyle(.iconOnly).help("Clear Search")
            }
        }
        .padding(.horizontal, 9).frame(height: 30)
        .background(.quaternary.opacity(0.55), in: .rect(cornerRadius: 8))
    }
}

struct CodesUnlockButton: View {
    let method: String
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            Label("Unlock with \(method)", systemImage: method == "Touch ID" ? "touchid" : "key")
                .frame(maxWidth: .infinity, minHeight: 28)
        }
        .buttonStyle(.borderedProminent).controlSize(.large)
        .keyboardShortcut(.defaultAction)
    }
}
#endif
