import SwiftUI

// 与网页控制台一致：颜色只留给数据和状态，橙是发出，蓝是收到；按钮用墨色。
extension Color {
    private static func pair(_ light: UInt32, _ dark: UInt32) -> Color {
        Color(nsColor: NSColor(name: nil) {
            let c = $0.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
            return NSColor(srgbRed: CGFloat(c >> 16 & 255) / 255, green: CGFloat(c >> 8 & 255) / 255, blue: CGFloat(c & 255) / 255, alpha: 1)
        })
    }
    static let ink = pair(0x14293a, 0xf2f2f2)
    static let onInk = pair(0xffffff, 0x000000)
    static let sent = pair(0xf47230, 0xee6d2b)
    static let received = pair(0x257de0, 0x338ced)
    static let good = pair(0x0a8a1d, 0x22b83a)
    static let warn = pair(0x7d5200, 0xe0a014)
    static let bad = pair(0xb3261e, 0xff7a73)
}

/// 主要动作。一个页面上最多一个。
struct InkButton: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration c: Configuration) -> some View {
        c.label
            .font(.body.weight(.medium))
            .foregroundStyle(Color.onInk)
            .padding(.horizontal, 16)
            .padding(.vertical, 7)
            .background(Color.ink.opacity(!enabled ? 0.35 : c.isPressed ? 0.75 : 1), in: RoundedRectangle(cornerRadius: 7))
            .contentShape(Rectangle())
    }
}

/// 图标：上面橙色的是发出，下面蓝色的是收到，合起来像一段流量图。画在 32×32 的格子里。
enum Mark {
    static let up: [(CGFloat, CGFloat)] = [(3, 15), (3, 9), (9, 7), (14, 12), (20, 5), (29, 11), (29, 15)]
    static let down: [(CGFloat, CGFloat)] = [(3, 18), (3, 22), (10, 25), (15, 20), (21, 26), (29, 22), (29, 18)]

    /// 菜单栏上的单色图标，关着时变淡。
    static func menu(on: Bool) -> NSImage {
        let image = NSImage(size: NSSize(width: 18, height: 18), flipped: true) { r in
            NSColor.black.withAlphaComponent(on ? 1 : 0.4).setFill()
            for shape in [up, down] {
                let p = NSBezierPath()
                for (i, q) in shape.enumerated() {
                    let at = NSPoint(x: q.0 * r.width / 32, y: q.1 * r.height / 32)
                    i == 0 ? p.move(to: at) : p.line(to: at)
                }
                p.close()
                p.fill()
            }
            return true
        }
        image.isTemplate = true
        return image
    }
}
struct MarkShape: Shape {
    let points: [(CGFloat, CGFloat)]
    func path(in r: CGRect) -> Path {
        Path { p in
            p.addLines(points.map { CGPoint(x: r.minX + $0.0 * r.width / 32, y: r.minY + $0.1 * r.height / 32) })
            p.closeSubpath()
        }
    }
}
struct MarkView: View {
    var body: some View {
        ZStack {
            MarkShape(points: Mark.up).fill(Color.sent)
            MarkShape(points: Mark.down).fill(Color.received)
        }
    }
}

/// 最近一分半的流量。发出的朝上，收到的朝下，共用一把尺子。
struct Ribbon: View {
    let flows: [Flow]

    var body: some View {
        // 至少按 1 Mbps 画，免得几个保活包看起来像满速。
        let top = max(flows.map { max($0.up, $0.down) }.max() ?? 0, 125_000)
        ZStack {
            // 开方：小流量也看得见，大流量不顶满。
            Wave(parts: flows.map { CGFloat(sqrt($0.up / top)) }, sign: -1).fill(Color.sent)
            Wave(parts: flows.map { CGFloat(sqrt($0.down / top)) }, sign: 1).fill(Color.received)
        }
        .accessibilityElement()
        .accessibilityLabel("最近一分半的流量")
    }
}
/// 从中线往一边长出的一片，每一秒占满高的几成。
struct Wave: Shape {
    let parts: [CGFloat]
    let sign: CGFloat
    func path(in r: CGRect) -> Path {
        let gap: CGFloat = 1.5
        let base = r.midY + sign * gap, room = r.height / 2 - gap - 2
        let step = r.width / CGFloat(max(parts.count - 1, 1))
        var p = Path()
        p.move(to: CGPoint(x: r.minX, y: base))
        for (i, part) in parts.enumerated() {
            p.addLine(to: CGPoint(x: r.minX + CGFloat(i) * step, y: base + sign * max(part * room, 1)))
        }
        p.addLine(to: CGPoint(x: r.maxX, y: base))
        p.closeSubpath()
        return p
    }
}
struct RateLabel: View {
    let name: String
    let bytes: Double
    let color: Color
    var big = false

    var body: some View {
        let (v, unit) = rate(bytes)
        HStack(alignment: .firstTextBaseline, spacing: 5) {
            Text(name).foregroundStyle(color).font(big ? .callout.weight(.medium) : .caption)
            Text(v).font(big ? .system(size: 26, weight: .semibold) : .callout.weight(.medium)).monospacedDigit()
            Text(unit).foregroundStyle(.secondary).font(big ? .callout : .caption)
        }
    }
}

/// 点一下就复制的地址。
struct Copyable: View {
    let text: String
    @State private var copied = false

    var body: some View {
        Button {
            copy(text)
            copied = true
            Task { try? await Task.sleep(for: .seconds(1.2)); copied = false }
        } label: {
            HStack(spacing: 5) {
                Text(text).monospacedDigit()
                Image(systemName: copied ? "checkmark" : "doc.on.doc").imageScale(.small).foregroundStyle(.secondary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("复制")
        .accessibilityLabel("复制 \(text)")
    }
}

struct Dot: View {
    let online: Bool
    var body: some View {
        Circle()
            .strokeBorder(online ? Color.good : Color.secondary, lineWidth: 1.5)
            .background(Circle().fill(online ? Color.good : .clear))
            .frame(width: 8, height: 8)
            .accessibilityLabel(online ? "在线" : "离线")
    }
}

/// 要人留意的一句话。
struct Notice: View {
    let text: String
    var color = Color.warn
    var body: some View {
        Label { Text(text).fixedSize(horizontal: false, vertical: true) } icon: { Image(systemName: "exclamationmark.triangle.fill") }
            .foregroundStyle(color)
            .font(.callout)
    }
}
