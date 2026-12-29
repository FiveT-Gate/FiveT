import SwiftUI
import AppKit

// MARK: - One code

/// A card like Proton Authenticator's (user decision 2026-12-24): what the code is for and its countdown on top, the code
/// under a line, and FiveT's own shortcut at the bottom.
struct SSOCodeCard: View {
    let id: UUID
    var nameFocus: FocusState<UUID?>.Binding
    let onRemove: () -> Void
    @ObservedObject private var store = SSOStore.shared
    @ObservedObject private var center = SSOCoordinator.shared
    @ObservedObject private var recording = ShortcutRecording.shared
    @Environment(\.colorScheme) private var scheme
    @ViewState private var revealError: String?

    private var nameBinding: Binding<String> {
        Binding(get: { store.entry(id: id)?.name ?? "" }, set: { new in store.mutate(id: id) { $0.name = new } })
    }

    var body: some View {
        if let entry = store.entry(id: id) {
            let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 5) {
                    SSOIcon(name: entry.name, account: entry.account, size: 36)
                    VStack(alignment: .leading, spacing: 0) {
                        InlineNameField(text: nameBinding, focus: nameFocus, id: id)
                        if !entry.account.isEmpty && entry.account != entry.name {
                            Text(entry.account).font(.subheadline).foregroundStyle(.secondary)
                                .lineLimit(1).truncationMode(.middle)
                                .padding(.leading, 7)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    CodeCountdown()
                }
                .frame(height: 42)   // the same with and without an account, so the lines of two cards meet
                .padding(.horizontal, 14).padding(.vertical, 9)
                Divider()
                VStack(alignment: .leading, spacing: 8) {
                    CodeReadout(secret: entry.secret)
                    HStack {
                        ShortcutChip(id: id)
                            // The room the keycaps keep for their hover shape hangs out, so the keys meet the code's edge.
                            .padding(.leading, entry.shortcut != nil && recording.activeID != id ? -6 : 0)
                        Spacer(minLength: 4)
                        actions(entry).padding(.trailing, -3)
                    }
                    if let message = recording.messages[id] ?? center.problems[id] ?? revealError {
                        Text(message).font(.subheadline).foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                    } else if recording.activeID == id {
                        Text("Press the keys you want. Esc cancels, Delete removes the shortcut.")
                            .font(.subheadline).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.horizontal, 14).padding(.vertical, 10)
            }
            .background(shape.fill(scheme == .dark ? Color.white.opacity(0.06) : .white)
                .shadow(color: .black.opacity(scheme == .dark ? 0 : 0.10), radius: 2, y: 1))
            .overlay(shape.strokeBorder(Color.primary.opacity(0.08)))
        }
    }

    private func actions(_ entry: SSOEntry) -> some View {
        Menu {
            Button("Copy Code") { copyCode(entry) }
            Button("Rename") { nameFocus.wrappedValue = id }
            // The ✕ next to the shortcut shows only under the pointer; this is the way in for
            // the keyboard and VoiceOver.
            if entry.shortcut != nil {
                Button("Remove Shortcut") { store.mutate(id: id) { $0.shortcut = nil } }
            }
            Button("Show Secret…") { showSecret(entry) }
            Divider()
            Button("Remove…", role: .destructive) { onRemove() }
        } label: {
            Image(systemName: "ellipsis.circle")
                .font(.system(size: 16))
                .accessibilityLabel("More actions for \(entry.name.isEmpty ? "this code" : entry.name)")
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
    }

    private func copyCode(_ entry: SSOEntry) {
        guard let code = TOTP.code(secret: entry.secret) else { return }
        SecretClipboard.copy(code)
        HUD.show("\(entry.name.isEmpty ? "Code" : entry.name): code copied", symbol: "doc.on.clipboard")
    }

    /// After Touch ID or the Mac password, like the secrets of a connection.
    private func showSecret(_ entry: SSOEntry) {
        revealError = nil
        LocalAuth.confirm("show the secret for “\(entry.name)”") { ok, why in
            guard ok else { revealError = why; return }
            let grouped = stride(from: 0, to: entry.secret.count, by: 4).map { i -> String in
                let start = entry.secret.index(entry.secret.startIndex, offsetBy: i)
                return String(entry.secret[start..<(entry.secret.index(start, offsetBy: 4, limitedBy: entry.secret.endIndex) ?? entry.secret.endIndex)])
            }.joined(separator: " ")
            let alert = NSAlert()
            alert.messageText = "Secret for “\(entry.name)”"
            alert.informativeText = "Anyone who has this can make your codes. Keep it private."
            let field = NSTextField(wrappingLabelWithString: grouped)
            field.isSelectable = true
            field.font = .monospacedSystemFont(ofSize: 15, weight: .regular)
            field.frame = NSRect(x: 0, y: 0, width: 340, height: 44)
            alert.accessoryView = field
            alert.addButton(withTitle: "Done")
            if let w = NSApp.keyWindow { alert.beginSheetModal(for: w) } else { alert.runModal() }
        }
    }
}

// MARK: - The icon

/// The service's icon, found from its name or the issuer in its account (Resources/sso-<key>.png, same
/// tile style as the VPN tab's logos). A service without a file gets a tile with its first letter.
struct SSOIcon: View {
    let name: String
    let account: String
    var size: CGFloat = 32

    /// The keys are the file names of Resources/sso-*.png; the first one found in the name wins, then the account's issuer.
    private static let known: [String] = {
        let dir = Bundle.main.resourceURL
        let files = (try? FileManager.default.contentsOfDirectory(at: dir ?? URL(fileURLWithPath: "/"), includingPropertiesForKeys: nil)) ?? []
        return files.map(\.lastPathComponent).filter { $0.hasPrefix("sso-") && $0.hasSuffix(".png") }
            .map { String($0.dropFirst(4).dropLast(4)) }.sorted { $0.count > $1.count }
    }()
    private static var cache: [String: NSImage] = [:]

    private static func key(_ text: String) -> String? {
        let lower = text.lowercased()
        let flat = lower.filter { $0.isLetter || $0.isNumber }
        let words = lower.split { !$0.isLetter && !$0.isNumber }
        // A short key ("eco") must start a word ("ECO IAM"), not sit inside one ("second").
        return known.first { k in k.count <= 3 ? words.contains { $0.hasPrefix(k) } : flat.contains(k) }
    }

    private var image: NSImage? {
        guard let k = Self.key(name) ?? Self.key(account) else { return nil }
        if let hit = Self.cache[k] { return hit }
        guard let url = Bundle.main.url(forResource: "sso-" + k, withExtension: "png"),
              let img = NSImage(contentsOf: url) else { return nil }
        Self.cache[k] = img
        return img
    }

    var body: some View {
        Group {
            if let image {
                Image(nsImage: image).resizable().interpolation(.high)
            } else {
                let letter = name.trimmingCharacters(in: .whitespaces).first.map { String($0).uppercased() } ?? "?"
                // A steady colour per name (hashValue changes every launch, so add up the characters).
                let hue = Double(name.lowercased().unicodeScalars.reduce(0) { ($0 &* 31 &+ Int($1.value)) % 360 }) / 360
                Text(letter)
                    .font(.system(size: size * 0.45, weight: .bold, design: .rounded))
                    .foregroundStyle(.white)
                    .frame(width: size, height: size)
                    .background(LinearGradient(colors: [Color(hue: hue, saturation: 0.55, brightness: 0.85),
                                                        Color(hue: hue, saturation: 0.7, brightness: 0.65)],
                                               startPoint: .top, endPoint: .bottom),
                                in: RoundedRectangle(cornerRadius: size * 0.22, style: .continuous))
            }
        }
        .frame(width: size, height: size)
        // A white icon needs an edge on a white card.
        .overlay(RoundedRectangle(cornerRadius: size * 0.22, style: .continuous).strokeBorder(Color.primary.opacity(0.10)))
        .accessibilityHidden(true)
    }
}

/// The name of a code, written in place: it looks like a label until the pointer is over it or it has
/// the keyboard, so a list of codes reads as a list and not as a form.
struct InlineNameField: View {
    @Binding var text: String
    var focus: FocusState<UUID?>.Binding
    let id: UUID
    @ViewState private var hovering = false

    var body: some View {
        let focused = focus.wrappedValue == id
        TextField("Name this code", text: $text, prompt: Text("Name this code").foregroundColor(.secondary))   // in a Form the title alone is a label, not a placeholder
            .labelsHidden()
            .multilineTextAlignment(.leading)
            .textFieldStyle(.plain)
            .font(.headline)
            .focused(focus, equals: id)
            // Return finishes the name, Esc leaves the field: without them nothing but clicking another
            // field got the cursor out of here.
            .onSubmit { focus.wrappedValue = nil }
            .onExitCommand { focus.wrappedValue = nil }
            .padding(.horizontal, 7)
            .padding(.vertical, 4)
            .background(RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(Color.primary.opacity(focused ? 0.10 : (hovering ? 0.06 : 0))))
            .overlay(RoundedRectangle(cornerRadius: 7, style: .continuous)
                .strokeBorder(Color.accentColor.opacity(focused ? 0.8 : 0), lineWidth: 1.5))
            .onHover { hovering = $0 }
            .help("Click to rename")
    }
}

// MARK: - The shortcut

/// A shortcut drawn as keycaps. Click it to record another; hover to remove it.
struct ShortcutChip: View {
    let id: UUID
    @ObservedObject private var store = SSOStore.shared
    @ObservedObject private var recording = ShortcutRecording.shared
    @ViewState private var hovering = false

    var body: some View {
        let isRecording = recording.activeID == id
        let shortcut = store.entry(id: id)?.shortcut
        let canClear = shortcut != nil && !isRecording
        HStack(spacing: 6) {
            Button {
                if isRecording { recording.stop() } else { recording.start(for: id) }
            } label: {
                label(isRecording: isRecording, shortcut: shortcut)
            }
            .buttonStyle(.plain)
            .help(isRecording ? "Press the keys you want. Esc cancels, Delete removes the shortcut."
                              : (shortcut == nil ? "Click, then press the keys that should type this code in any app."
                                                 : "Click to record a different shortcut."))
            .accessibilityLabel(isRecording ? "Recording a shortcut" : (shortcut.map { "Shortcut: \($0.spoken)" } ?? "No shortcut"))
            .accessibilityHint(isRecording ? "Press the keys you want" : "Activate to record a shortcut")

            // Kept in place (just hidden) so the row does not shift when the pointer comes and goes.
            Button { store.mutate(id: id) { $0.shortcut = nil } } label: {
                Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .opacity(canClear && hovering ? 1 : 0)
            .allowsHitTesting(canClear && hovering)
            .accessibilityHidden(!canClear)
            .accessibilityLabel("Remove the shortcut")
            .help("Remove the shortcut")

            if let s = shortcut, !isRecording, !s.worksInPasswordFields {
                // Tested: macOS does not let ⌥ or ⌥⇧ shortcuts through while a password field has the keyboard.
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .help("\(s.display) does not work while the cursor is in a password field: macOS blocks ⌥ shortcuts there. Add ⌃ or ⌘ to the shortcut if you need that.")
                    .accessibilityLabel("Does not work in password fields")
            }
        }
        .onHover { hovering = $0 }
    }

    @ViewBuilder
    private func label(isRecording: Bool, shortcut: KeyShortcut?) -> some View {
        if isRecording {
            HStack(spacing: 6) {
                if recording.held.isEmpty {
                    Text("Press the keys…")
                } else {
                    KeyCaps(parts: recording.held, tint: .accentColor)
                    Text("…")
                }
            }
            .font(.callout)
            .foregroundStyle(Color.accentColor)
            .padding(.horizontal, 10)
            .frame(minWidth: 124, minHeight: 28)
            .background(Capsule().fill(Color.accentColor.opacity(0.12)))
            .overlay(Capsule().strokeBorder(Color.accentColor.opacity(0.6), lineWidth: 1.5))
        } else if let shortcut {
            KeyCaps(parts: shortcut.parts)
                .padding(.horizontal, 6)
                .frame(minHeight: 28)
                .background(Capsule().fill(Color.primary.opacity(hovering ? 0.07 : 0)))
                .contentShape(Capsule())
        } else {
            Text("Add Shortcut")
                .font(.callout)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 8)
                .frame(minHeight: 24)   // as high as a keycap
                .overlay(Capsule().strokeBorder(Color.secondary.opacity(hovering ? 0.8 : 0.45),
                                                style: StrokeStyle(lineWidth: 1, dash: [4, 3])))
                .frame(minHeight: 28)   // the row and the click area stay as they were
                .contentShape(Rectangle())
        }
    }
}

/// The keys of a shortcut, each drawn as a small key.
struct KeyCaps: View {
    let parts: [String]
    var tint: Color = .primary

    var body: some View {
        HStack(spacing: 4) {
            ForEach(Array(parts.enumerated()), id: \.offset) { _, part in
                Text(part)
                    .font(.system(size: 13, weight: .medium, design: .rounded))
                    .foregroundStyle(tint)
                    .padding(.horizontal, part.count > 1 ? 6 : 0)
                    .frame(minWidth: 24, minHeight: 24)
                    .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(tint.opacity(0.10)))
                    .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(tint.opacity(0.20)))
            }
        }
    }
}

// MARK: - The code

/// Draws its content again on every whole second of the clock, which is where a code changes.
struct CodeClock<Content: View>: View {
    @ViewBuilder let content: (Date) -> Content
    /// The countdown runs only while somebody can see it: four of them cost about 30 CPU seconds an hour. The code
    /// itself still changes on the half minute.
    @ViewState private var ticking = true

    var body: some View {
        TimelineView(.periodic(from: Date(timeIntervalSince1970: 0), by: ticking ? 1 : TOTP.period)) { content($0.date) }
            .onReceive(SettingsRouter.shared.seen(.sso)) { ticking = $0 }
    }
}

/// The time every code has left: they all change on the same half minute.
struct CodeCountdown: View {
    var body: some View {
        CodeClock { CountdownRing(seconds: max(1, TOTP.secondsRemaining(at: $0))) }
    }
}

/// The code now, like an authenticator app. Click to copy it.
struct CodeReadout: View {
    let secret: String
    @ViewState private var copied = false

    var body: some View {
        CodeClock { date in
            if let code = TOTP.code(secret: secret, at: date) {
                Button {
                    SecretClipboard.copy(TOTP.code(secret: secret) ?? code)   // the code of this moment, not of the last tick
                    copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.3) { copied = false }
                } label: {
                    Text(copied ? "Copied" : code.prefix(3) + " " + code.suffix(3))
                        .font(.system(size: 26, weight: .semibold, design: .rounded).monospacedDigit())
                        .tracking(copied ? 0 : 1.5)
                        .foregroundStyle(copied ? Color.green : Color.primary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("Click to copy the current code")
                .accessibilityLabel("Current code \(code.map(String.init).joined(separator: " "))")
                .accessibilityHint("Activate to copy it")
            } else {
                Text("Invalid secret").foregroundStyle(.red)
            }
        }
    }
}

/// Time left in the code's 30 seconds: a ring that runs down, orange in the last 10 seconds, red in the last 5.
struct CountdownRing: View {
    let seconds: Int

    var body: some View {
        let tint: Color = seconds <= 5 ? .red : (seconds <= 10 ? .orange : .primary)
        ZStack {
            // Inset by half the line so the ring's outer edge is the 30 pt frame, not 3 pt outside it.
            Circle().inset(by: 1.5).stroke(Color.primary.opacity(0.12), lineWidth: 3)
            RingArc(seconds: seconds, tint: seconds <= 5 ? .systemRed : (seconds <= 10 ? .systemOrange : .controlAccentColor))
                .allowsHitTesting(false)
            // 11 pt: Apple's smallest Mac text is 10 pt. Centred by the ink of the digits, not by their
            // advance box: a "1" has its ink left of the middle of its box, so "12" looked pushed off.
            Text("\(seconds)")
                .font(.system(size: 11, weight: .semibold, design: .rounded))
                .foregroundStyle(tint)
                .offset(x: -Self.inkShift("\(seconds)"))
        }
        .frame(width: 30, height: 30)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(seconds) seconds left")
    }

    /// How far right of the middle of its advance box the ink of `text` sits, in points (negative: left).
    private static func inkShift(_ text: String) -> CGFloat {
        let base = NSFont.systemFont(ofSize: 11, weight: .semibold)
        let font = base.fontDescriptor.withDesign(.rounded).flatMap { NSFont(descriptor: $0, size: 11) } ?? base
        let line = CTLineCreateWithAttributedString(NSAttributedString(string: text, attributes: [.font: font]))
        return CTLineGetImageBounds(line, nil).midX - CGFloat(CTLineGetTypographicBounds(line, nil, nil, nil)) / 2
    }
}

/// The part of the ring that runs down, moved by Core Animation: as a SwiftUI animation that starts again every second
/// it never ended, and SwiftUI laid the whole window out on every frame, also hidden (half a core, report #15).
struct RingArc: NSViewRepresentable {
    let seconds: Int
    let tint: NSColor

    func makeNSView(context: Context) -> ArcView { ArcView(frame: .zero) }
    func updateNSView(_ view: ArcView, context: Context) { view.show(seconds, tint) }

    final class ArcView: NSView {
        private let arc = CAShapeLayer()
        private(set) var shown: Int?

        override init(frame: NSRect) {
            super.init(frame: frame)
            wantsLayer = true
            arc.fillColor = nil
            arc.lineWidth = 3
            arc.lineCap = .round
            layer?.addSublayer(arc)
        }
        required init?(coder: NSCoder) { fatalError("not used") }

        override func layout() {
            super.layout()
            guard bounds.width > 3 else { return }
            // From the top, clockwise; inset by half the line, like the grey ring under it.
            let path = CGMutablePath()
            path.addArc(center: CGPoint(x: bounds.midX, y: bounds.midY), radius: bounds.width / 2 - 1.5,
                        startAngle: .pi / 2, endAngle: -.pi * 3 / 2, clockwise: true)
            arc.path = path
        }

        func show(_ seconds: Int, _ tint: NSColor) {
            guard seconds != shown else { return }
            // Runs down smoothly, and jumps to a new code or after a rest instead of sweeping there.
            let jump = shown != seconds + 1 || seconds >= 29
            shown = seconds
            if jump { arc.removeAllAnimations() }
            CATransaction.begin()
            CATransaction.setDisableActions(jump)
            CATransaction.setAnimationDuration(1)
            CATransaction.setAnimationTimingFunction(CAMediaTimingFunction(name: .linear))
            arc.strokeEnd = CGFloat(seconds) / CGFloat(TOTP.period)
            effectiveAppearance.performAsCurrentDrawingAppearance { arc.strokeColor = tint.cgColor }
            CATransaction.commit()
        }
    }
}
