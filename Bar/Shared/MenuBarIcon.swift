#if os(macOS)
import AppKit
import SwiftUI

@MainActor enum MenuBarIcon {
    static let mark: NSImage = {
        let renderer = ImageRenderer(content: ChainLinkMark())
        renderer.proposedSize = ProposedViewSize(width: 18, height: 18)
        renderer.scale = 3
        let image = renderer.nsImage ?? NSImage(systemSymbolName: "link", accessibilityDescription: "Chain")!
        image.isTemplate = true
        return image
    }()

}
#endif
