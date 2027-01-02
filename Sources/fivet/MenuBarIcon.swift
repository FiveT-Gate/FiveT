import AppKit

/// The menu bar icon in each state, in the style picked in Settings → General. In every style off is hollow or apart
/// where connected is solid or joined, so the two are never mixed up.
///
/// It is drawn into a plain template picture on a 20 × 18 pt canvas, with edges on whole points where the shape allows,
/// so they stay sharp on a normal (1x) display. Do not hand the status bar button an SF Symbol: macOS 26 lays it out on
/// the symbol's font metrics and clips its top and bottom on a 1x display.
enum MenuBarIcon: CaseIterable {
    case off
    /// The steps while connecting. `half` is also "waiting to reconnect".
    case half, almost
    case connected, error, scanning

    /// The raw values are saved in connections.json: do not rename them.
    enum Style: String, Codable, CaseIterable, Identifiable {
        case disguise, cat, ghost, ninja, submarine, dots, coffin, spout
        var id: String { rawValue }
        var title: String {
            switch self {
            case .disguise: return "Disguise"
            case .cat: return "Guard Cat"
            case .ghost: return "Ghost"
            case .ninja: return "Ninja"
            case .submarine: return "Submarine"
            case .dots: return "Five Dots"
            case .coffin: return "Coffin"
            case .spout: return "Spout"
            }
        }
    }

    static let size = NSSize(width: 20, height: 18)

    /// A VPN that connects by itself moves the icon this long, then the icon rests. Without internet NetBird keeps
    /// connecting for as long as that lasts, and each step costs about 12 ms of CPU, nearly all of it the menu bar's own
    /// drawing: 183 to 189 CPU s an hour all night (report 40, 2026-12-28).
    static let movesFor: TimeInterval = 60

    static func moves(connectingSince: TimeInterval?, now: TimeInterval) -> Bool {
        connectingSince.map { now - $0 < movesFor } ?? false
    }

    func image(_ style: Style) -> NSImage {
        let img = NSImage(size: Self.size, flipped: true) { _ in
            NSColor.black.set()
            draw(style)
            return true
        }
        img.isTemplate = true
        img.accessibilityDescription = "FiveT"
        return img
    }

    private func draw(_ style: Style) {
        switch style {
        case .disguise: disguise()
        case .cat: cat()
        case .ghost: ghost()
        case .ninja: ninja()
        case .submarine: submarine()
        case .dots: dots()
        case .coffin: coffin()
        case .spout: spout()
        }
    }

    // MARK: The styles

    /// Round glasses and a moustache, filled in piece by piece.
    private func disguise() {
        let left = Self.circle(5, 5, 4), right = Self.circle(15, 5, 4), moustache = Self.moustache()
        Self.line((8.6, 4), (11.4, 4), 1.5)   // the bridge of the glasses
        switch self {
        case .off:
            Self.outline(left, 1.4); Self.outline(right, 1.4); Self.outline(moustache, 1.2)
        case .half:
            left.fill(); Self.outline(right, 1.4); Self.outline(moustache, 1.2)
        case .almost:
            left.fill(); right.fill(); Self.outline(moustache, 1.2)
        case .connected:
            left.fill(); right.fill(); moustache.fill()
        case .error:   // crossed-out eyes, and the moustache comes off
            left.fill(); right.fill()
            Self.erase { Self.cross(5, 5, 1.6, 1.6); Self.cross(15, 5, 1.6, 1.6) }
            Self.moved(turn: 10, around: (10, 14)) { moustache.fill() }
        case .scanning:   // the right lens is a magnifying glass
            left.fill(); moustache.fill()
            Self.erase { Self.line((16.4, 7), (18.6, 9.2), 4) }
            Self.glass(14.4, 4.4, 3, 1.5, 2.2)
        }
    }

    /// Asleep when off, opens one eye, then the other, and stands guard when connected.
    private func cat() {
        let head = Self.shape((2.8, 2.6)) {
            $0.quad(4.2, 2, by: 2.8, 1); $0.to(7.6, 4.3); $0.quad(12.4, 4.3, by: 10, 3.7); $0.to(15.8, 2)
            $0.quad(17.2, 2.6, by: 17.2, 1); $0.to(17.2, 9.8); $0.quad(10, 16.2, by: 17.2, 16.2); $0.quad(2.8, 9.8, by: 2.8, 16.2)
        }
        func closed(_ x: CGFloat) { Self.stroke(Self.shape((x - 1.4, 9.8), close: false) { $0.quad(x + 1.4, 9.8, by: x, 11.4) }, 1.4) }
        func open(_ x: CGFloat) { Self.oval(x, 10, 1.4, 1.9).fill() }
        Self.stroke(head, 1.6)
        switch self {
        case .off: closed(6.8); closed(13.2)
        case .half: open(6.8); closed(13.2)
        case .almost: open(6.8); open(13.2)
        case .connected:
            head.fill(); Self.erase { open(6.8); open(13.2) }
        case .error:
            head.fill(); Self.erase { Self.cross(6.8, 10, 1.5, 1.5); Self.cross(13.2, 10, 1.5, 1.5) }
        case .scanning:   // wide eyes that look aside
            head.fill()
            Self.erase { Self.circle(6.8, 10, 2.5).fill(); Self.circle(13.2, 10, 2.5).fill() }
            Self.circle(8, 10, 1.2).fill(); Self.circle(14.4, 10, 1.2).fill()
        }
    }

    /// Hollow when off; comes up through the floor while connecting.
    private func ghost() {
        let body = Self.shape((3.75, 16.2)) {
            $0.to(3.75, 8); $0.appendArc(withCenter: NSPoint(x: 10, y: 8), radius: 6.25, startAngle: 180, endAngle: 360)
            for (x, y) in [(16.25, 16.2), (14.2, 14.5), (12.1, 16.2), (10, 14.5), (7.9, 16.2), (5.8, 14.5)] { $0.to(x, y) }
        }
        func eyes() { Self.oval(7.6, 8, 1.3, 1.8).fill(); Self.oval(12.4, 8, 1.3, 1.8).fill() }
        func solid(_ cut: () -> Void) { body.fill(); Self.stroke(body, 1.5); Self.erase(cut) }
        func risen(_ depth: CGFloat) {
            Self.clipped(0, 0, 20, 15) { Self.moved(down: depth) { solid(eyes) } }
            Self.bar(1, 16, 18, 1.5, 0.75).fill()   // the floor
        }
        switch self {
        case .off: Self.stroke(body, 1.5); eyes()
        case .half: risen(6)
        case .almost: risen(3)
        case .connected: solid(eyes)
        case .error: solid { Self.cross(7.4, 8, 1.4, 1.5); Self.cross(12.6, 8, 1.4, 1.5) }
        case .scanning: solid { Self.glass(9.3, 7.6, 2.6, 1.7, 2) }
        }
    }

    /// A bare face that puts on its mask, from the chin up.
    private func ninja() {
        let head = Self.circle(8.5, 9.5, 7.5)
        func eyes(_ look: CGFloat = 0) { Self.circle(6.1 + look, 9.3, 1.25).fill(); Self.circle(10.9 + look, 9.3, 1.25).fill() }
        func masked(_ inside: () -> Void) {
            head.fill()
            Self.erase { Self.bar(3, 7, 11, 4.5, 2.25).fill() }
            inside()
            Self.line((15.2, 7.4), (18.4, 5), 1.7); Self.line((15.4, 8), (18.6, 9.8), 1.7)   // the ends of the knot
        }
        switch self {
        case .off: Self.outline(head, 1.6); eyes()
        case .half, .almost:
            Self.outline(head, 1.6); eyes()
            Self.clipped(0, 11.5, 20, 7) { head.fill() }
            if self == .almost { Self.clipped(0, 0, 20, 7) { head.fill() } }
        case .connected: masked { eyes() }
        case .error: masked { Self.cross(6.1, 9.3, 1.05, 1.3); Self.cross(10.9, 9.3, 1.05, 1.3) }
        case .scanning: masked { eyes(1.5) }
        }
    }

    /// Hollow and on the water when off, dives while connecting: only the periscope stays above.
    private func submarine() {
        func boat(_ y: CGFloat, periscope: CGFloat = 4.8, hollow: Bool = false) {
            Self.bar(1.6, y, 14, 5.6, 2.8).fill()
            Self.bar(6.6, y - 2.4, 4.6, 4, 1.2).fill()
            Self.bar(15, y + 2, 2, 1.6, 0).fill(); Self.bar(16.2, y + 0.2, 1.7, 5.2, 0.8).fill()   // the propeller
            Self.erase {
                if hollow { Self.bar(2.8, y + 1.2, 11.6, 3.2, 1.6).fill(); Self.bar(7.8, y - 1.2, 2.2, 3, 0.4).fill() }
                else { for x in [5.4, 8.8, 12.2] { Self.circle(x, y + 2.8, 1).fill() } }
            }
            Self.stroke(Self.shape((9, y - 2), close: false) { $0.to(9, y - periscope); $0.to(6.8, y - periscope) }, 1.4)
        }
        func water(_ y: CGFloat, from: CGFloat = 1, waves: Int = 4, _ width: CGFloat = 1.5) {
            Self.stroke(Self.shape((from, y), close: false) {
                for i in 0..<waves { $0.quad(from + 4.5 * CGFloat(i + 1), y, by: from + 4.5 * CGFloat(i) + 2.25, y + (i % 2 == 0 ? -2.2 : 2.2)) }
            }, width)
        }
        func diving(_ y: CGFloat, water level: CGFloat) { boat(y); Self.erase { water(level, 3.5) }; water(level) }
        switch self {
        case .off: boat(6.4, hollow: true); water(15.6)
        case .half: diving(8.8, water: 12.6)
        case .almost: diving(10.2, water: 9.4)
        case .connected: boat(11.8, periscope: 7.6); water(7.4, from: 0.8, waves: 1); water(7.4, from: 10.4, waves: 2)
        case .error: water(3); Self.moved(right: 0.6, down: 3, turn: -28, around: (10, 9), scale: 0.8) { boat(7.5) }   // sinks nose first
        case .scanning: water(3.4); Self.glass(9, 10.4, 3.1, 1.8, 2.4)
        }
    }

    /// Five dots that link up into one network.
    private func dots() {
        let corners: [(CGFloat, CGFloat)] = [(3.5, 3.5), (3.5, 14.5), (16.5, 14.5), (16.5, 3.5)]
        for c in corners { Self.circle(c.0, c.1, 2.5).fill() }
        func centre(links: Int, _ r: CGFloat = 2.5) {
            Self.circle(10, 9, r).fill()
            for c in corners.prefix(links) { Self.line((10, 9), c, 1.8) }
        }
        switch self {
        case .off: centre(links: 0)
        case .half: centre(links: 2)
        case .almost: centre(links: 3)
        case .connected: centre(links: 4, 3)
        case .error: Self.line((10, 4.6), (10, 9.6), 2.2); Self.circle(10, 12.9, 1.3).fill()   // !
        case .scanning: Self.glass(9.3, 8.2, 2.6, 1.7, 2)
        }
    }

    /// The lid slides off a closed coffin, and a skeleton is home.
    private func coffin() {
        func box(_ dx: CGFloat = 0) -> NSBezierPath {
            Self.shape((7 + dx, 0.6)) { $0.to(13 + dx, 0.6); $0.to(16 + dx, 5.4); $0.to(13.4 + dx, 17.4); $0.to(6.6 + dx, 17.4); $0.to(4 + dx, 5.4) }
        }
        func lidCross(_ dx: CGFloat = 0) { Self.line((10 + dx, 4), (10 + dx, 12), 1.5); Self.line((7.6 + dx, 6.6), (12.4 + dx, 6.6), 1.5) }
        func open(_ dx: CGFloat, _ lid: CGFloat) {
            let b = box(dx), l = box(lid)
            b.fill()
            Self.erase { Self.circle(dx + 6.6, 6, 1.2).fill(); Self.circle(dx + 9.8, 6, 1.2).fill() }
            Self.erase { l.fill(); Self.stroke(l, 1.6) }
            Self.outline(l, 1.4); lidCross(lid)
        }
        switch self {
        case .off: Self.outline(box(), 1.5); lidCross()
        case .half: open(-1.6, 2.4)
        case .almost: open(-3.9, 3.9)
        case .connected:
            box().fill(); Self.stroke(box(), 1)
            Self.erase {   // skull, spine and ribs
                Self.oval(10, 5.6, 3.6, 3.4).fill(); Self.bar(8.2, 7.6, 3.6, 2.6, 0.6).fill()
                Self.line((10, 10), (10, 15.6), 1.1); Self.line((7.6, 12), (12.4, 12), 1.1); Self.line((8, 14.2), (12, 14.2), 1.1)
            }
            Self.circle(8.6, 5.6, 1).fill(); Self.circle(11.4, 5.6, 1).fill()
        case .error: box().fill(); Self.erase { Self.cross(10, 8, 2.8, 1.8) }
        case .scanning: box().fill(); Self.erase { Self.glass(9.2, 6.6, 2.7, 1.6, 2.2) }
        }
    }

    /// The picture-book whale swims left: sleeps when off, blows when connected, belly up when it fails.
    private func spout() {
        let body = Self.shape((1, 11.4)) {
            $0.quad(7, 6, by: 1, 6); $0.quad(13.4, 10.2, by: 11.4, 6); $0.quad(15, 6.8, by: 15, 9.6)
            $0.quad(11.8, 3.4, by: 12.2, 6.4); $0.quad(15.8, 4.6, by: 14.6, 3); $0.quad(19.6, 2.6, by: 16.8, 2.4)
            $0.quad(17.4, 6.8, by: 19.6, 5.8); $0.quad(8.6, 17, by: 18.4, 17); $0.quad(1, 11.4, by: 1, 17)
        }
        /// The tail stays solid: its two halves are too small for a line on each side.
        func hollow(from level: CGFloat) {
            Self.filled(body, from: level, 1.5)
            Self.clipped(11, 0, 9, 7) { body.fill() }
        }
        func water(_ y: CGFloat, _ h: CGFloat, _ w: CGFloat) {
            for side in [-1, 1] as [CGFloat] {
                Self.stroke(Self.shape((7, y), close: false) { $0.quad(7 + side * w, y - h * 0.55, by: 7 + side * w * 0.25, y - h * 1.5) }, 1.5)
            }
        }
        switch self {
        case .off: hollow(from: 18); Self.stroke(Self.shape((3.9, 11), close: false) { $0.quad(6.9, 11, by: 5.4, 13.1) }, 1.3)
        case .half: hollow(from: 13.6); Self.circle(5.2, 10.8, 1.1).fill(); Self.circle(7, 3.6, 1).fill()
        case .almost: hollow(from: 13.6); Self.circle(5.2, 10.8, 1.1).fill(); water(4.4, 2.6, 2)
        case .connected:
            body.fill(); water(4.8, 4.4, 2.8)
            Self.erase { Self.circle(5, 10.6, 1.2).fill(); Self.stroke(Self.shape((1, 13), close: false) { $0.quad(6.8, 13.2, by: 4.4, 15) }, 1.1) }
        case .error:
            Self.moved(turn: 180, around: (10, 10)) {
                Self.moved(down: 1) { body.fill(); Self.erase { Self.cross(5.4, 11, 1.5, 1.4) } }
            }
        case .scanning: body.fill(); Self.erase { Self.circle(5.6, 10.8, 3).fill() }; Self.circle(4.6, 10.8, 1.4).fill()
        }
    }

    // MARK: Shapes (y runs down, in points)

    private static func oval(_ x: CGFloat, _ y: CGFloat, _ rx: CGFloat, _ ry: CGFloat) -> NSBezierPath {
        NSBezierPath(ovalIn: NSRect(x: x - rx, y: y - ry, width: 2 * rx, height: 2 * ry))
    }

    private static func circle(_ x: CGFloat, _ y: CGFloat, _ r: CGFloat) -> NSBezierPath { oval(x, y, r, r) }

    private static func bar(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat, _ radius: CGFloat) -> NSBezierPath {
        NSBezierPath(roundedRect: NSRect(x: x, y: y, width: w, height: h), xRadius: radius, yRadius: radius)
    }

    private static func shape(_ start: (CGFloat, CGFloat), close: Bool = true, _ add: (NSBezierPath) -> Void) -> NSBezierPath {
        let p = NSBezierPath()
        p.move(to: NSPoint(x: start.0, y: start.1))
        add(p)
        if close { p.close() }
        return p
    }

    private static func stroke(_ p: NSBezierPath, _ width: CGFloat) {
        p.lineWidth = width
        p.lineCapStyle = .round
        p.lineJoinStyle = .round
        p.stroke()
    }

    private static func line(_ a: (CGFloat, CGFloat), _ b: (CGFloat, CGFloat), _ width: CGFloat) {
        stroke(shape(a, close: false) { $0.to(b.0, b.1) }, width)
    }

    private static func cross(_ x: CGFloat, _ y: CGFloat, _ r: CGFloat, _ width: CGFloat) {
        line((x - r, y - r), (x + r, y + r), width)
        line((x + r, y - r), (x - r, y + r), width)
    }

    /// A magnifying glass; `r` runs to the middle of the ring's line.
    private static func glass(_ x: CGFloat, _ y: CGFloat, _ r: CGFloat, _ width: CGFloat, _ handle: CGFloat) {
        stroke(circle(x, y, r), width)
        line((x + r * 0.75, y + r * 0.75), (x + r * 0.75 + handle, y + r * 0.75 + handle), width)
    }

    private static func moustache() -> NSBezierPath {
        shape((10, 12.2)) {
            $0.curve(to: NSPoint(x: 5.4, y: 11.5), controlPoint1: NSPoint(x: 8.8, y: 10.7), controlPoint2: NSPoint(x: 7, y: 10.5))
            $0.curve(to: NSPoint(x: 1, y: 12), controlPoint1: NSPoint(x: 4, y: 12.5), controlPoint2: NSPoint(x: 2.6, y: 12.9))
            $0.curve(to: NSPoint(x: 5.6, y: 17.2), controlPoint1: NSPoint(x: 1.3, y: 15.4), controlPoint2: NSPoint(x: 3, y: 17.2))
            $0.curve(to: NSPoint(x: 10, y: 15), controlPoint1: NSPoint(x: 7.7, y: 17.2), controlPoint2: NSPoint(x: 9.2, y: 16.5))
            $0.curve(to: NSPoint(x: 14.4, y: 17.2), controlPoint1: NSPoint(x: 10.8, y: 16.5), controlPoint2: NSPoint(x: 12.3, y: 17.2))
            $0.curve(to: NSPoint(x: 19, y: 12), controlPoint1: NSPoint(x: 17, y: 17.2), controlPoint2: NSPoint(x: 18.7, y: 15.4))
            $0.curve(to: NSPoint(x: 14.6, y: 11.5), controlPoint1: NSPoint(x: 17.4, y: 12.9), controlPoint2: NSPoint(x: 16, y: 12.5))
            $0.curve(to: NSPoint(x: 10, y: 12.2), controlPoint1: NSPoint(x: 13, y: 10.5), controlPoint2: NSPoint(x: 11.2, y: 10.7))
        }
    }

    /// A line inside the shape's edge, so the hollow shape is exactly as big as the filled one.
    private static func outline(_ p: NSBezierPath, _ width: CGFloat) {
        NSGraphicsContext.saveGraphicsState()
        p.addClip()
        p.lineWidth = width * 2
        p.stroke()
        NSGraphicsContext.restoreGraphicsState()
    }

    /// Hollow, with the part below `level` filled.
    private static func filled(_ p: NSBezierPath, from level: CGFloat, _ width: CGFloat = 1.3) {
        outline(p, width)
        clipped(0, level, 20, 20 - level) { p.fill() }
    }

    private static func erase(_ what: () -> Void) {
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current?.compositingOperation = .destinationOut
        what()
        NSGraphicsContext.restoreGraphicsState()
    }

    private static func clipped(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat, _ what: () -> Void) {
        NSGraphicsContext.saveGraphicsState()
        NSBezierPath(rect: NSRect(x: x, y: y, width: w, height: h)).addClip()
        what()
        NSGraphicsContext.restoreGraphicsState()
    }

    private static func moved(right: CGFloat = 0, down: CGFloat = 0, turn: CGFloat = 0, around c: (CGFloat, CGFloat) = (0, 0),
                              scale: CGFloat = 1, _ what: () -> Void) {
        NSGraphicsContext.saveGraphicsState()
        let t = NSAffineTransform()
        t.translateX(by: c.0 + right, yBy: c.1 + down)
        t.rotate(byDegrees: turn)
        t.scale(by: scale)
        t.translateX(by: -c.0, yBy: -c.1)
        t.concat()
        what()
        NSGraphicsContext.restoreGraphicsState()
    }
}

private extension NSBezierPath {
    func to(_ x: CGFloat, _ y: CGFloat) { line(to: NSPoint(x: x, y: y)) }

    /// A curve with one control point (NSBezierPath has its own only from macOS 14).
    func quad(_ x: CGFloat, _ y: CGFloat, by cx: CGFloat, _ cy: CGFloat) {
        let s = currentPoint
        curve(to: NSPoint(x: x, y: y), controlPoint1: NSPoint(x: s.x + (cx - s.x) * 2 / 3, y: s.y + (cy - s.y) * 2 / 3),
              controlPoint2: NSPoint(x: x + (cx - x) * 2 / 3, y: y + (cy - y) * 2 / 3))
    }
}

#if !DISTRIBUTION
extension MenuBarIcon {
    /// `FiveT --check-icon`: at the size of a 1x display every state of every style can be seen, no two states of a style
    /// look alike, connected is clearly heavier than off, and the icon rests while a VPN keeps connecting by itself. Also writes
    /// them all, enlarged, to $TMPDIR/fivet-icons.png (one style a row).
    static func runCheck() -> Int32 {
        var failed = 0
        func expect(_ ok: Bool, _ what: String) { if !ok { failed += 1; print("FAILED: \(what)") } }
        func pixels(_ look: MenuBarIcon, _ style: Style) -> [CGFloat] {
            let rep = bitmap(Int(size.width), Int(size.height)) { look.image(style).draw(in: NSRect(origin: .zero, size: size)) }
            var out: [CGFloat] = []
            for y in 0..<rep.pixelsHigh { for x in 0..<rep.pixelsWide { out.append(rep.colorAt(x: x, y: y)?.alphaComponent ?? 0) } }
            return out
        }
        expect(moves(connectingSince: 100, now: 159) && !moves(connectingSince: 100, now: 161) && !moves(connectingSince: nil, now: 100),
               "a VPN connecting by itself moves the icon for a minute, not all night")
        for style in Style.allCases {
            let all = allCases.map { ($0, pixels($0, style)) }
            func ink(_ look: MenuBarIcon) -> CGFloat { all.first { $0.0 == look }!.1.reduce(0, +) }
            expect(ink(.connected) > ink(.off) * 1.2, "\(style): connected is heavier than off (\(Int(ink(.connected))) and \(Int(ink(.off))))")
            for (i, a) in all.enumerated() {
                expect(a.1.reduce(0, +) > 40, "\(style): \(a.0) is easy to see (\(Int(a.1.reduce(0, +))))")
                for b in all.dropFirst(i + 1) {
                    let change = zip(a.1, b.1).reduce(0) { $0 + abs($1.0 - $1.1) }
                    expect(change > 5, "\(style): \(a.0) and \(b.0) look different (\(Int(change)) points)")
                }
            }
        }
        let k: CGFloat = 6, styles = Style.allCases
        let sheet = bitmap(Int(size.width * k) * allCases.count, Int(size.height * k) * styles.count) {
            for (row, style) in styles.enumerated() { for (i, look) in allCases.enumerated() {
                look.image(style).draw(in: NSRect(x: CGFloat(i) * size.width * k, y: CGFloat(styles.count - 1 - row) * size.height * k,
                                                  width: size.width * k, height: size.height * k))
            } }
        }
        try? sheet.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: NSTemporaryDirectory() + "fivet-icons.png"))
        print(failed == 0 ? "menu bar icon: all checks passed" : "menu bar icon: \(failed) failed")
        return failed == 0 ? 0 : 1
    }

    private static func bitmap(_ w: Int, _ h: Int, _ draw: () -> Void) -> NSBitmapImageRep {
        let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: w, pixelsHigh: h, bitsPerSample: 8, samplesPerPixel: 4,
                                   hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        draw()
        NSGraphicsContext.restoreGraphicsState()
        return rep
    }
}
#endif
