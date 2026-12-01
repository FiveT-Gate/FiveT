import AppKit

/// A line of the menu bar menu that keeps the menu open when it is clicked. A plain menu item closes the menu at
/// once, so a Connect click hid the very line that then said "Connecting…" and offered Stop. A line with its own view
/// gets the mouse itself and leaves the menu to the user. It draws like a menu item: a picture (the status dot), the
/// title, and the selection colour under the pointer. The keyboard still works: Return runs the item's action and
/// closes the menu, as for any item.
final class MenuRowView: NSView {
    /// Runs shortly after a click, so the line shows the new state without waiting for the next tick.
    static var afterClick: (() -> Void)?

    private var picture: NSImage?
    private var text = ""
    private var enabled = true
    private var hovering = false
    private let font = NSFont.menuFont(ofSize: 0)

    init() {
        super.init(frame: NSRect(x: 0, y: 0, width: 220, height: 22))
        autoresizingMask = [.width]
    }

    required init?(coder: NSCoder) { fatalError("not used") }

    func set(title: String, picture: NSImage?, enabled: Bool) {
        self.text = title
        self.picture = picture
        self.enabled = enabled
        let textWidth = ceil((title as NSString).size(withAttributes: [.font: font]).width)
        let width = min(380, 14 + (picture.map { $0.size.width + 7 } ?? 0) + textWidth + 20)
        let height = max(22, ceil(font.boundingRectForFont.height) + 6)
        if abs(frame.width - width) > 0.5 || frame.height != height { setFrameSize(NSSize(width: max(width, frame.width), height: height)) }
        needsDisplay = true
        setAccessibilityLabel(title)
    }

    override func draw(_ dirtyRect: NSRect) {
        let lit = enabled && (hovering || enclosingMenuItem?.isHighlighted == true)
        if lit {
            NSColor.selectedContentBackgroundColor.setFill()
            NSBezierPath(roundedRect: bounds.insetBy(dx: 5, dy: 1), xRadius: 5, yRadius: 5).fill()
        }
        let color: NSColor = !enabled ? .disabledControlTextColor : lit ? .selectedMenuItemTextColor : .labelColor
        var x: CGFloat = 14
        if let p = picture {
            p.draw(in: NSRect(x: x, y: ((bounds.height - p.size.height) / 2).rounded(), width: p.size.width, height: p.size.height))
            x += p.size.width + 7
        }
        let style = NSMutableParagraphStyle()
        style.lineBreakMode = .byTruncatingTail
        let h = ceil(font.boundingRectForFont.height)
        (text as NSString).draw(in: NSRect(x: x, y: ((bounds.height - h) / 2).rounded(), width: max(0, bounds.width - x - 12), height: h),
                                withAttributes: [.font: font, .foregroundColor: color, .paragraphStyle: style])
    }

    // MARK: Pointer

    override func updateTrackingAreas() {
        trackingAreas.forEach(removeTrackingArea)
        addTrackingArea(NSTrackingArea(rect: bounds, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect], owner: self))
        super.updateTrackingAreas()
    }

    override func mouseEntered(with event: NSEvent) { hovering = true; needsDisplay = true }
    override func mouseExited(with event: NSEvent) { hovering = false; needsDisplay = true }
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    override func mouseDown(with event: NSEvent) {}   // the click counts on release, as in a menu

    override func mouseUp(with event: NSEvent) {
        guard bounds.contains(convert(event.locationInWindow, from: nil)) else { return }
        press()
    }

    private func press() {
        guard enabled, let item = enclosingMenuItem, let action = item.action else { return }
        NSApp.sendAction(action, to: item.target, from: item)
        // A timer in the common modes: it must run while the menu is being tracked.
        let t = Timer(timeInterval: 0.3, repeats: false) { _ in Self.afterClick?() }
        RunLoop.main.add(t, forMode: .common)
    }

    override func isAccessibilityElement() -> Bool { true }
    override func accessibilityRole() -> NSAccessibility.Role? { .menuItem }
    override func accessibilityPerformPress() -> Bool { press(); return true }
}
