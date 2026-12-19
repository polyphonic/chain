#if os(macOS)
import AppKit
import SwiftUI

/// Use one anchored popover. Only a secondary click starts AppKit menu tracking.
@MainActor final class CodesStatusItem: NSObject, NSPopoverDelegate {
    private var item: NSStatusItem?
    private let popover = NSPopover()
    private var content: (() -> AnyView)?
    private var onLock: (() -> Void)?
    private var onHide: (() -> Void)?
    private var onDismiss: (() -> Void)?
    private var onOpen: (() -> Void)?

    func install<Panel: View>(lock: @escaping () -> Void, hide: (() -> Void)? = nil,
                              open: @escaping () -> Void, dismiss: @escaping () -> Void,
                              @ViewBuilder panel: @escaping () -> Panel) {
        guard item == nil else { return }
        onLock = lock; onHide = hide; onOpen = open; onDismiss = dismiss
        content = { AnyView(panel()) }
        popover.behavior = .transient
        popover.animates = false
        popover.delegate = self
        let status = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        item = status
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
        if let item { NSStatusBar.system.removeStatusItem(item) }
        item = nil
        NSWorkspace.shared.notificationCenter.removeObserver(self)
        NotificationCenter.default.removeObserver(self)
        DistributedNotificationCenter.default().removeObserver(self)
        content = nil; onLock = nil; onHide = nil; onOpen = nil; onDismiss = nil
    }

    func contains(_ window: NSWindow?) -> Bool {
        guard let window, let item else { return false }
        return window === item.button?.window || window === popover.contentViewController?.view.window
    }

    @objc private func secure() {
        onLock?()
        popover.close()
    }

    @objc private func hide() { secure(); onHide?() }
    @objc private func quit() { secure(); NSApp.terminate(nil) }

    func actions() -> NSMenu {
        let menu = NSMenu()
        menu.addItem(withTitle: "Lock Chain Codes", action: #selector(secure), keyEquivalent: "").target = self
        if onHide != nil {
            menu.addItem(withTitle: "Hide Chain Codes from Menu Bar", action: #selector(hide), keyEquivalent: "").target = self
        }
        menu.addItem(.separator())
        let title = onHide == nil ? "Quit Chain Codes" : "Quit Chain"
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
    static let choices = [1, 2, 5, 10, 15, 30, 60, 0]
    static func minutes(_ saved: Int) -> Int { choices.contains(saved) ? saved : 1 }
    static func duration(_ saved: Int) -> Duration? {
        let value = minutes(saved)
        return value == 0 ? nil : .seconds(60 * value)
    }
}

struct CodesIdlePicker: View {
    var inline = false
    @State private var expanded = false
    @AppStorage(CodesIdle.key) private var saved = 1

    private func label(_ minutes: Int) -> String {
        switch minutes {
        case 0: "Never"
        case 1: "1 minute"
        case 60: "1 hour"
        default: "\(minutes) minutes"
        }
    }

    var body: some View {
        if inline {
            Button {
                expanded.toggle()
            } label: {
                HStack {
                    Text("Lock Codes after inactivity")
                    Spacer()
                    Text(label(CodesIdle.minutes(saved))).foregroundStyle(.secondary)
                    Image(systemName: expanded ? "chevron.up" : "chevron.down")
                }.contentShape(.rect)
            }.buttonStyle(.plain)
            if expanded {
                LazyVGrid(columns: Array(repeating: GridItem(.flexible()), count: 4)) {
                    ForEach(CodesIdle.choices, id: \.self) { minutes in
                        Button(minutes == 0 || minutes == 60 ? label(minutes) : "\(minutes) min") {
                            saved = minutes
                            expanded = false
                        }
                        .accessibilityLabel(label(minutes))
                        .accessibilityAddTraits(minutes == saved ? .isSelected : [])
                    }
                }
            }
        } else {
            Picker("Lock Codes after inactivity", selection: Binding(
                get: { CodesIdle.minutes(saved) }, set: { saved = $0 }
            )) {
                ForEach(CodesIdle.choices, id: \.self) { minutes in
                    Text(label(minutes)).tag(minutes)
                }
            }
        }
    }
}

struct CodesHeader: View {
    let name: String?
    @Binding var choosing: Bool
    var body: some View {
        HStack(spacing: 12) {
            Text("Chain Codes").font(.title3.bold()).fixedSize()
            Spacer(minLength: 0)
            Button { choosing.toggle() } label: {
                HStack(spacing: 6) {
                    Text(name ?? "Select Vault").lineLimit(1).truncationMode(.middle)
                    Image(systemName: choosing ? "chevron.up" : "chevron.down").font(.caption.bold())
                }.contentShape(.rect)
            }
            .accessibilityLabel("Switch Vault").accessibilityValue(name ?? "Select Vault")
            .help("Switch Vault")
        }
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
