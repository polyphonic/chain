import SwiftUI

/// The four faces of the monochrome app icon, including its internal gaps.
nonisolated struct ChainLinkMark: Shape {
    func path(in rect: CGRect) -> Path {
        let scale = min(rect.width, rect.height) / 546
        var path = Path()
        let faces: [[CGPoint]] = [
            [.init(x: 208, y: 28), .init(x: 502, y: 28), .init(x: 110, y: 328), .init(x: 110, y: 126)],
            [.init(x: 502, y: 518), .init(x: 208, y: 518), .init(x: 600, y: 218), .init(x: 600, y: 420)],
            [.init(x: 600, y: 126), .init(x: 511.987, y: 37.987), .init(x: 383.119, y: 136.609), .init(x: 494, y: 281.493), .init(x: 600, y: 200.371)],
            [.init(x: 110, y: 420), .init(x: 198.013, y: 508.013), .init(x: 326.881, y: 409.391), .init(x: 216, y: 264.507), .init(x: 110, y: 345.629)]
        ]
        for face in faces {
            path.addLines(face)
            path.closeSubpath()
        }
        return path.applying(.init(a: scale, b: 0, c: 0, d: scale,
                                   tx: rect.midX - 355 * scale, ty: rect.midY - 273 * scale))
    }
}
