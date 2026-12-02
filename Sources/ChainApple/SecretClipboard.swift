#if os(macOS)
import AppKit
import ChainCore

/// A local clipboard lease. Expiry/lock clears only the contents this instance
/// wrote. Clipboard-manager hints are advisory; already copied values cannot be recalled.
@available(macOSApplicationExtension, unavailable)
@MainActor public final class SecretClipboard {
    private let board: NSPasteboard
    private var ownedChange: Int?
    private var timer: Task<Void, Never>?
    public init(pasteboard: NSPasteboard = .general) { board = pasteboard }

    public func copy(_ value: String, lifetime: TimeInterval = 30) throws {
        guard lifetime.isFinite, lifetime > 0, lifetime <= 120, value.utf8.count <= 16_384 else { throw ChainError.invalidInput }
        clear()
        let item = NSPasteboardItem()
        guard item.setString(value, forType: .string),
              item.setString("", forType: .init("org.nspasteboard.ConcealedType")),
              item.setString("", forType: .init("org.nspasteboard.TransientType")) else { throw ChainError.storageFailure }
        _ = board.prepareForNewContents(with: .currentHostOnly)
        guard board.writeObjects([item]) else { throw ChainError.storageFailure }
        let change = board.changeCount
        ownedChange = change
        timer = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(lifetime)) } catch { return }
            guard let self, self.ownedChange == change else { return }
            self.clear()
        }
    }

    public func clear() {
        timer?.cancel(); timer = nil
        if let ownedChange, board.changeCount == ownedChange { board.clearContents() }
        ownedChange = nil
    }
}
#endif
