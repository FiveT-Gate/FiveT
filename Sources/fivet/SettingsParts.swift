import SwiftUI

// The pieces every Settings page is made of, so that a header, a Connect button, a status dot, a notice or an empty
// page looks and reads the same wherever it is. Everything else on a page is a standard control in a grouped Form.

/// The widest a grouped Form draws its sections; a header above one keeps to the same edges.
let formWidth: CGFloat = 704

/// The colour of a 0-100 score, the same for a subscription's servers and the scanned routes.
func scoreColor(_ score: Int) -> Color { score >= 70 ? .green : score >= 40 ? .orange : .red }

/// Green connected, orange busy, grey off. The colour says it all on screen, so VoiceOver gets the word.
struct StatusDot: View {
    enum Kind { case off, busy, on }
    let kind: Kind
    var body: some View {
        Circle().fill(kind == .on ? Color.green : kind == .busy ? .orange : .secondary.opacity(0.4))
            .frame(width: 8, height: 8)
            .accessibilityLabel(kind == .on ? "Connected" : kind == .busy ? "Busy" : "Not connected")
    }
}

/// A white symbol on a coloured tile, like the icons of System Settings.
struct SymbolMark<Fill: ShapeStyle>: View {
    let symbol: String
    let fill: Fill
    let size: CGFloat
    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size * (size < 30 ? 0.62 : 0.45), weight: .semibold))   // in a list the symbol fills its small tile
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(fill, in: RoundedRectangle(cornerRadius: size * 0.25, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// The icon of a row of the Connections list, by its id: a service's own logo, or a tile for Smart Connect and saved connections.
struct ConnectionMark: View {
    let id: UUID
    let size: CGFloat
    var body: some View {
        if id == SmartConnect.rowID {
            SymbolMark(symbol: "bolt.fill", fill: LinearGradient(colors: [.orange, .pink], startPoint: .topLeading, endPoint: .bottomTrailing), size: size)
        } else if id == NetBird.rowID {
            WindscribeMark(size: size, resource: NetBird.logoResource)
        } else if let m = WindscribeMax.service(for: id) {
            WindscribeMark(size: size, resource: m.backend.logoResource)
        } else if ConnectionStore.shared.connection(id: id)?.isOtherVPN == true {
            SymbolMark(symbol: "shield.fill", fill: Color.indigo.gradient, size: size)
        } else {
            SymbolMark(symbol: "briefcase.fill", fill: Color.blue.gradient, size: size)
        }
    }
}

/// A row of the Connections list: icon, name, and its state at the trailing edge.
struct SidebarRow: View {
    let id: UUID
    let title: String
    let status: StatusDot.Kind?
    var body: some View {
        HStack(spacing: 8) {
            ConnectionMark(id: id, size: 18)
            Text(title).lineLimit(1).frame(maxWidth: .infinity, alignment: .leading)
            if let status { StatusDot(kind: status) }
        }
        .padding(.vertical, 3)
        .listRowSeparator(.hidden)
        .tag(id)
    }
}

/// The top of a page: its icon, its name, one line on how it is doing, and its main button at the trailing edge.
struct PanelHeader<Mark: View, Actions: View>: View {
    let title: String
    let status: String
    var dot: StatusDot.Kind?
    var busy = false
    var isError = false
    @ViewBuilder let mark: Mark
    @ViewBuilder let actions: Actions
    var body: some View {
        HStack(spacing: 12) {
            mark
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.title2.weight(.semibold)).lineLimit(1).accessibilityAddTraits(.isHeader)
                HStack(spacing: 6) {
                    if busy { ProgressView().controlSize(.mini) } else if let dot { StatusDot(kind: dot).accessibilityHidden(true) }
                    Text(status).font(.subheadline).foregroundStyle(isError ? Color.red : .secondary).lineLimit(2)
                }
            }
            Spacer(minLength: 8)
            actions.controlSize(.large)
        }
        .frame(maxWidth: formWidth)
        .padding(.horizontal, 20).padding(.top, 16).padding(.bottom, 4)
        .frame(maxWidth: .infinity)
    }
}

/// Connect, Stop while it tries, Disconnect while it is up: the same words, size and place for every VPN.
struct ConnectButton: View {
    let status: StatusDot.Kind
    var disabled = false
    let connect: () -> Void
    let stop: () -> Void
    let disconnect: () -> Void
    var body: some View {
        Group {
            switch status {
            case .off: Button(action: connect) { Text("Connect").frame(minWidth: 90) }.buttonStyle(.borderedProminent)
            case .busy: Button(action: stop) { Text("Stop").frame(minWidth: 90) }
            case .on: Button(action: disconnect) { Text("Disconnect").frame(minWidth: 90) }
            }
        }
        .disabled(disabled)
    }
}

/// The eye next to a hidden password or secret: shows it after Touch ID or the Mac password, and hides it at once.
struct RevealButton: View {
    let what: String   // "the password"
    @Binding var shown: Bool
    @Binding var error: String?
    var body: some View {
        Button {
            if shown { shown = false; return }
            LocalAuth.confirm("show \(what)") { ok, why in shown = ok; error = why }
        } label: {
            Image(systemName: shown ? "eye.slash" : "eye").frame(width: 32, height: 16)   // as wide as "Copy" below it; both eyes the same size: the field does not move
        }
        .help("\(shown ? "Hide" : "Show") \(what)")
        .accessibilityLabel("\(shown ? "Hide" : "Show") \(what)")
    }
}

/// Something that did not work, or is worth knowing, above a page's content until it is closed.
struct NoticeBanner: View {
    let text: String
    var isError = true
    let dismiss: () -> Void
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "info.circle.fill")
                .foregroundStyle(isError ? Color.orange : Color.accentColor).accessibilityHidden(true)
            Text(text).fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled)
            Button(action: dismiss) { Image(systemName: "xmark") }
                .buttonStyle(.borderless).help("Dismiss").accessibilityLabel("Dismiss")
        }
        .padding(10)
        .background((isError ? Color.orange : Color.accentColor).opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .frame(maxWidth: formWidth)
        .padding(.horizontal, 20).padding(.vertical, 6)
        .frame(maxWidth: .infinity)
    }
}

/// A page with nothing on it yet: a symbol, what is missing, and the way on. (ContentUnavailableView needs macOS 14.)
struct EmptyPage<Actions: View>: View {
    let symbol: String
    let title: String
    let text: String
    @ViewBuilder let actions: Actions
    var body: some View {
        VStack(spacing: 12) {
            Image(systemName: symbol).font(.system(size: 40, weight: .light)).foregroundStyle(.secondary).accessibilityHidden(true)
            Text(title).font(.title2.weight(.semibold))
            Text(text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            actions.controlSize(.large).padding(.top, 4)
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: 420)
        .padding(20)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// The small grey text that explains a section: under it (as its footer) or in a row.
struct Note: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text).font(.subheadline).foregroundStyle(.secondary)
            .multilineTextAlignment(.leading)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A switch with what it does under its name, in one row.
struct ExplainedToggle: View {
    let title: String
    let detail: String
    @Binding var isOn: Bool
    init(_ title: String, detail: String, isOn: Binding<Bool>) { self.title = title; self.detail = detail; self._isOn = isOn }
    var body: some View {
        Toggle(isOn: $isOn) {
            Text(title)
            Text(detail)   // a Form draws a label's second Text small and grey under the first
        }
    }
}
