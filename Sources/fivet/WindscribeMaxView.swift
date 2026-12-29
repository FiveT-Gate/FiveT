import SwiftUI
import AppKit
import UniformTypeIdentifiers

private func minutes(_ seconds: TimeInterval) -> String {
    let m = Int((seconds / 60).rounded())
    return m < 1 ? "under a minute" : m < 90 ? "\(m) min" : String(format: "%.1f h", seconds / 3600)
}

// MARK: - Pieces

/// A number with a stepper (Apple HIG: a stepper does not show its value, so it sits next to a field that does, and the
/// field can be typed in for big changes). A typed value is held to the range.
private struct NumberRow: View {
    let title: String
    var detail: String?
    @Binding var value: Int
    let range: ClosedRange<Int>
    var step = 1
    var unit: String?
    init(_ title: String, detail: String? = nil, value: Binding<Int>, range: ClosedRange<Int>, step: Int = 1, unit: String? = nil) {
        self.title = title; self.detail = detail; self._value = value; self.range = range; self.step = step; self.unit = unit
    }
    var body: some View {
        LabeledContent {
            HStack(spacing: 6) {
                TextField(title, value: $value, format: .number.grouping(.never))
                    .labelsHidden().textFieldStyle(.roundedBorder).multilineTextAlignment(.trailing).monospacedDigit().frame(width: 56)
                    .onChange(of: value) { v in
                        let held = min(max(v, range.lowerBound), range.upperBound)
                        if held != v { value = held }
                    }
                if let unit { Text(unit).foregroundStyle(.secondary).frame(width: 12, alignment: .leading) }
                Stepper(title, value: $value, in: range, step: step).labelsHidden()
            }
        } label: {
            Text(title)
            if let detail { Text(detail) }
        }
    }
}

/// Wraps its children onto new lines, for the port buttons.
private struct FlowLayout: Layout {
    var spacing: CGFloat = 6
    private func place(_ width: CGFloat, _ subviews: Subviews) -> (size: CGSize, frames: [CGRect]) {
        var frames: [CGRect] = []
        var x: CGFloat = 0, y: CGFloat = 0, rowHeight: CGFloat = 0, widest: CGFloat = 0
        for s in subviews {
            let size = s.sizeThatFits(.unspecified)
            if x > 0 && x + size.width > width { x = 0; y += rowHeight + spacing; rowHeight = 0 }
            frames.append(CGRect(origin: CGPoint(x: x, y: y), size: size))
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
            widest = max(widest, x - spacing)
        }
        return (CGSize(width: widest, height: y + rowHeight), frames)
    }
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize { place(proposal.width ?? 400, subviews).size }
    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        for (s, f) in zip(subviews, place(bounds.width, subviews).frames) {
            s.place(at: CGPoint(x: bounds.minX + f.minX, y: bounds.minY + f.minY), proposal: .unspecified)
        }
    }
}

// MARK: - The logo

/// A service's own logo: the icon of its app (Resources/windscribe-logo.png, expressvpn-logo.png). A bolt when the file is not in the app.
private func serviceLogo(_ resource: String?) -> NSImage? {
    resource.flatMap { Bundle.main.url(forResource: $0, withExtension: "png") }.flatMap { NSImage(contentsOf: $0) }
}

struct WindscribeMark: View {
    let size: CGFloat
    let resource: String?
    var body: some View {
        if let logo = serviceLogo(resource) {
            // The logo files keep a transparent margin (the icon fills 104 of 128 px): enlarged by 128/104 so the
            // visible logo is as big as Smart Connect's tile, which fills its whole frame.
            Image(nsImage: logo).resizable().interpolation(.high)
                .frame(width: size * 1.23, height: size * 1.23)
                .frame(width: size, height: size)
        } else {
            SymbolMark(symbol: "bolt.fill", fill: LinearGradient(colors: [.cyan, .blue], startPoint: .topLeading, endPoint: .bottomTrailing), size: size)
        }
    }
}

// MARK: - The list row

/// A built-in service's row in the VPN tab: always there, never saved as a connection, so no remove.
struct WindscribeMaxRow: View {
    @ObservedObject var m: WindscribeMax
    var body: some View {
        SidebarRow(id: m.rowID, title: m.backend.title, status: m.scanning || m.busy != nil ? .busy : m.connected ? .on : .off)
        .help("Built in: drives the \(m.backend.name) app and finds the servers that work on this network. It cannot be removed.")
    }
}

// MARK: - The panel

struct WindscribeMaxPanel: View {
    @ObservedObject var m: WindscribeMax
    @ViewState private var page = WindscribeMaxPanel.firstPage

    enum Page: String, CaseIterable, Identifiable {
        case control = "Control", scan = "Scan", results = "Results"
        var id: String { rawValue }
    }

    private static var firstPage: Page {
        #if !DISTRIBUTION
        // Test copies: FIVET_WINDSCRIBE_PAGE=scan|results opens that page (for pictures of the window).
        if let name = ProcessInfo.processInfo.environment["FIVET_WINDSCRIBE_PAGE"], let p = Page(rawValue: name.capitalized) { return p }
        #endif
        return .control
    }

    private var headline: (text: String, dot: StatusDot.Kind) {
        if m.scanning { return ("Scanning \(m.scan?.done ?? 0)/\(m.scan?.total ?? 0)", .busy) }
        switch m.install {
        case .notInstalled: return ("Not installed", .off)
        case .noCLI: return ("No command line", .busy)
        case .ready:
            guard let s = m.status else { return (!m.backend.appRunning ? "Not open" : m.asked ? "Not answering" : "Checking…", .off) }
            if !s.isLoggedIn { return ("Sign in needed", .busy) }
            if s.isConnected { return (s.place.map { "Connected · \($0)" } ?? "Connected", .on) }
            return (s.isConnecting ? "Connecting…" : "Not connected", s.isConnecting ? .busy : .off)
        }
    }

    /// The state under the title, or what FiveT is doing right now.
    private var header: some View {
        PanelHeader(title: m.backend.title, status: m.busy ?? headline.text, dot: headline.dot, busy: m.busy != nil || m.scanning) {
            ConnectionMark(id: m.rowID, size: 44)
        } actions: {
            if m.install == .ready && m.status?.isLoggedIn == true {
                let up = m.connected || m.status?.isConnecting == true
                // Reconnect applies a new choice of location or protocol without a Disconnect first.
                if m.connected && !m.scanning && !m.connectingHere { Button("Reconnect") { m.connect() }.disabled(m.busy != nil) }
                ConnectButton(status: m.scanning || m.connectingHere ? .busy : up ? .on : .off,
                              disabled: m.busy != nil && !m.scanning && !m.connectingHere,
                              connect: { m.connect() }, stop: { if m.scanning { m.stopScan() } else { m.stopConnect() } }, disconnect: { m.disconnect() })
            }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            if m.install != .notInstalled { header }   // not installed: the screen below says it all, with its own picture
            if let n = m.notice { NoticeBanner(text: n.text, isError: n.isError) { m.notice = nil } }
            switch m.install {
            case .notInstalled, .noCLI:
                InstallCard(m: m)
            case .ready:
                if m.status == nil && !m.backend.appRunning {
                    // A closed app is never asked (that would open its window), so this is not "Asking…".
                    EmptyPage(symbol: "bolt.slash", title: "\(m.backend.name) Is Not Open", text: "Open the \(m.backend.name) app to connect it and scan from here.") {
                        Button("Open \(m.backend.name)…") { m.openApp() }.buttonStyle(.borderedProminent)
                    }
                } else if !m.asked {
                    HStack { ProgressView().controlSize(.small); Text("Asking \(m.backend.name)…").foregroundStyle(.secondary) }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if m.status == nil {
                    NotAnsweringCard(m: m)
                } else if m.status?.isLoggedIn != true {
                    SignInCard(m: m)
                } else {
                    VStack(spacing: 4) {
                        Picker("Page", selection: $page) {
                            ForEach(Page.allCases) { p in Text(p.rawValue).tag(p) }
                        }
                        .pickerStyle(.segmented).labelsHidden()
                        NetworkBar(m: m)
                    }
                    .frame(maxWidth: formWidth).padding(.horizontal, 20).padding(.top, 8)
                    switch page {
                    case .control: ControlPage(m: m)
                    case .scan: ScanPage(m: m, showResults: { page = .results })
                    case .results: ResultsPage(m: m)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .task(id: m.rowID) { await m.watch() }
    }
}

/// The Wi-Fi the scan results and settings below belong to. Each network keeps its own, and they change by themselves
/// when the Mac joins another one.
private struct NetworkBar: View {
    @ObservedObject var m: WindscribeMax
    @ObservedObject private var net = NetworkIdentity.shared

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: "wifi").foregroundStyle(.secondary)
            Text(m.networkName ?? "No network").font(.subheadline.weight(.medium)).lineLimit(1)
            Button { rename() } label: { Image(systemName: "pencil") }
                .buttonStyle(.borderless).foregroundStyle(.secondary).help("Rename this network").accessibilityLabel("Rename this network")
            Text("· \(m.results.filter(\.works).count) of \(m.results.count) routes work here").font(.subheadline).foregroundStyle(.secondary).lineLimit(1)
            Spacer(minLength: 8)
            if net.canAskForName {
                Button(net.locationStatus == .notDetermined ? "Show Wi-Fi Name" : "Allow Wi-Fi Name…") { net.askForWiFiName() }
                    .buttonStyle(.link).font(.subheadline)
                    .help("macOS hides the Wi-Fi name until you allow Location for FiveT. FiveT uses it only to label the saved results; it never leaves this Mac.")
            }
            if !m.otherNetworks.isEmpty {
                Menu("Other Networks") {
                    ForEach(m.otherNetworks, id: \.key) { n in
                        Menu("\(m.displayName(n.key)) · \(n.profile.results.filter(\.works).count) of \(n.profile.results.count)") {
                            Button("Forget This Network", role: .destructive) { m.forgetNetwork(n.key) }
                                .help("Deletes its name and its saved results and settings, in Windscribe and in Express.")
                        }
                    }
                }
                .menuStyle(.borderlessButton).controlSize(.small).fixedSize()
            }
        }
        // Its own group (HIG: group related items with negative space): room above and below, and the left edge of the section titles.
        .padding(.horizontal, 10).padding(.vertical, 6)
        .help("Results and scan settings are saved per network, and switch by themselves when the Wi-Fi changes.")
    }

    private func rename() {
        let alert = NSAlert()
        alert.messageText = "Name this network"
        alert.informativeText = "Its scan results and settings are kept under this name, and come back when the Mac joins this network again. Empty: the automatic name."
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.stringValue = m.networkName ?? ""
        alert.accessoryView = field
        alert.addButton(withTitle: "Save")
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = field
        let finish: (NSApplication.ModalResponse) -> Void = { if $0 == .alertFirstButtonReturn { m.renameNetwork(field.stringValue) } }
        if let w = NSApp.keyWindow { alert.beginSheetModal(for: w, completionHandler: finish) } else { finish(alert.runModal()) }
    }
}

// MARK: - Not installed, not answering, not signed in

/// FiveT's mascot peering through a magnifying glass at the dotted ghost of the Windscribe logo (the picture the maintainer
/// chose and accepted: Resources/windscribe-missing.png, 640 px, made from Resources/art/windscribe-missing-accepted.png
/// with the black background cut out, the brass hook above the logo removed, and its right and bottom edges faded, because the picture cuts the mascot off there).
/// Nothing is shown when the file is not in the app.
private let missingPicture: NSImage? = Bundle.main.url(forResource: "windscribe-missing", withExtension: "png").flatMap { NSImage(contentsOf: $0) }

private struct InstallCard: View {
    @ObservedObject var m: WindscribeMax
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        let missingApp = m.install == .notInstalled
        let name = m.backend.name
        ScrollView {
        VStack(spacing: 14) {
            if missingApp, m.backend.logoResource == "windscribe-logo", let picture = missingPicture {
                Image(nsImage: picture)
                    .resizable().scaledToFit()
                    .frame(maxWidth: 320)
                    // The logo's white dots would vanish on a light window: a thin dark edge keeps them there.
                    .shadow(color: scheme == .light ? .black.opacity(0.5) : .clear, radius: 0.7)
                    .accessibilityLabel("FiveT's mascot looking through a magnifying glass for the missing \(name) logo")
            } else {
                Image(systemName: missingApp ? "arrow.down.app" : "terminal")
                    .font(.system(size: 40, weight: .light)).foregroundStyle(.secondary).padding(.top, 24)
            }
            Text(missingApp ? "\(name) Is Not Installed" : "\(name)'s Command Line Is Missing")
                .font(.title2.weight(.semibold))
            Text(missingApp
                 ? "This row works through the \(name) app and its command line tool, which you install yourself: FiveT does not include them."
                 : "The \(name) app is on this Mac, but its command line tool (\(m.backend.hasPorts ? "windscribe-cli" : "expressvpnctl")) was not found. Install the latest \(name) over it: current versions include the tool.")
                .multilineTextAlignment(.center).foregroundStyle(.secondary).frame(maxWidth: 420)
            VStack(alignment: .leading, spacing: 6) {
                Label("Download and install the \(name) app", systemImage: "1.circle")
                Label("Open it and sign in to your account", systemImage: "2.circle")
                Label("Come back here: FiveT notices by itself", systemImage: "3.circle")
            }
            .font(.body).foregroundStyle(.secondary)
            HStack {
                Button { NSWorkspace.shared.open(m.backend.downloadURL) } label: { Label("Download \(name)…", systemImage: "arrow.down.circle") }
                    .buttonStyle(.borderedProminent).controlSize(.large)
                if !missingApp { Button("Open \(name)…") { m.openApp() }.controlSize(.large) }
            }
            HStack(spacing: 6) { ProgressView().controlSize(.mini); Text("Looking for \(name)…").font(.subheadline).foregroundStyle(.secondary) }
        }
        .frame(maxWidth: .infinity)
        .padding(.bottom, 8)
        }
    }
}

private struct NotAnsweringCard: View {
    @ObservedObject var m: WindscribeMax
    var body: some View {
        EmptyPage(symbol: "bolt.slash", title: "\(m.backend.name) Is Not Answering",
                  text: "Its command line is there, but the app did not reply. Open the app and try again."
                      + (m.rawStatus.isEmpty ? "" : "\n\n\(m.rawStatus)")) {
            Button("Open \(m.backend.name)…") { m.openApp() }.buttonStyle(.borderedProminent)
        }
    }
}

private struct SignInCard: View {
    @ObservedObject var m: WindscribeMax
    var body: some View {
        let state = m.status?.login ?? ""
        let busy = state.lowercased().contains("logging")
        EmptyPage(symbol: "person.crop.circle", title: busy ? "\(m.backend.name) Is Signing In…" : "Sign In to \(m.backend.name)",
                  text: (busy ? "This page opens up once it is done."
                              : "Open the \(m.backend.name) app and sign in with your account. FiveT can then connect it and scan for routes that work here.")
                      + (state.isEmpty ? "" : "\n\n\(m.backend.name) says: \(state)")) {
            if busy { ProgressView().controlSize(.small) }
            Button("Open \(m.backend.name)…") { m.openApp() }.buttonStyle(.borderedProminent)
        }
    }
}

// MARK: - Control

private struct ControlPage: View {
    @ObservedObject var m: WindscribeMax
    @ViewState private var picking = false

    private var s: WindscribeCLI.Status { m.status ?? WindscribeCLI.Status() }
    private var scannedTarget: Bool { m.target == WindscribeMax.scanned }

    var body: some View {
        Form {
            if let scan = m.scan { Section("Scan progress") { ScanProgress(scan: scan) } }
            Section("Connect to") {
                LabeledContent("Location") {
                    Button { picking = true } label: {
                        HStack(spacing: 6) { Text(m.targetLabel(m.target)).lineLimit(1); Image(systemName: "chevron.up.chevron.down").font(.caption2).foregroundStyle(.secondary) }
                    }
                    .popover(isPresented: $picking, arrowEdge: .bottom) {
                        TargetLocationList(m: m) { picking = false }.frame(width: 320, height: 420)
                    }
                }
                Picker("Protocol", selection: $m.proto) {
                    Text("Automatic").tag("")
                    ForEach(m.backend.protocols, id: \.self) { Text(m.backend.protocolName($0)).tag($0) }
                }
                .disabled(scannedTarget)
                // A port the new protocol does not have goes back to Automatic. One it has stays: a click on a
                // result sets protocol and port together, and this ran after it and wiped the port.
                .onChange(of: m.proto) { p in if !(m.ports[p] ?? []).contains(m.port) { m.port = 0 } }
                if m.backend.hasPorts {
                    Picker("Port", selection: $m.port) {
                        Text("Automatic").tag(0)
                        ForEach(m.ports[m.proto] ?? [], id: \.self) { Text(String($0)).tag($0) }
                    }
                    .disabled(m.proto.isEmpty || scannedTarget)
                }
            }
            if !m.scanning { StartScanSection(m: m) }
            Section(m.backend.name) {
                let about = m.backend.aboutRow(s)
                LabeledContent {
                    HStack {
                        Text(about.value)
                        Button("Open \(m.backend.name)…") { m.openApp() }
                    }
                } label: {
                    Text(about.label)
                    if !s.update.isEmpty { Text("Update available: \(s.update)") }
                }
            }
        }
        .formStyle(.grouped)
    }
}

/// Pick one place to connect to: the scanned ones, Windscribe's best, a whole country, or a city.
/// Laid out by hand (not a DisclosureGroup) so every row shares one left edge: a 18 pt column for the
/// arrow or icon, a 10 pt gap, then the name.
private struct TargetLocationList: View {
    @ObservedObject var m: WindscribeMax
    let done: () -> Void
    @ViewState private var query = ""
    @ViewState private var open = Set<String>()

    private let column: CGFloat = 18, gap: CGFloat = 10

    private func pick(_ t: String) { m.target = t; done() }

    private var q: String { query.trimmed.lowercased() }

    private func countries() -> [WindscribeCountry] {
        q.isEmpty ? m.countries : m.countries.filter { $0.name.lowercased().contains(q) || $0.code.lowercased() == q || $0.cities.contains { $0.lowercased().contains(q) } }
    }

    /// While searching, the cities that match (all of them when the country itself matched).
    private func cities(_ c: WindscribeCountry) -> [String] {
        guard !q.isEmpty, !c.name.lowercased().contains(q), c.code.lowercased() != q else { return c.cities }
        return c.cities.filter { $0.lowercased().contains(q) }
    }

    private func isOpen(_ c: WindscribeCountry) -> Bool { !q.isEmpty || open.contains(c.id) }

    private func check(_ on: Bool) -> some View { Image(systemName: "checkmark").opacity(on ? 1 : 0) }

    /// A top row (Scanned locations, Best location): its icon sits in the arrow column of the country rows.
    private func topRow(_ title: String, icon: String, target: String) -> some View {
        Button { pick(target) } label: {
            HStack(spacing: gap) {
                Image(systemName: icon).font(.system(size: 14)).frame(width: column)   // both filled, one size
                Text(title).lineLimit(1)
                Spacer(minLength: 8)
                if m.target == target { check(true) }
            }
            .padding(.vertical, 4).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func countryRow(_ c: WindscribeCountry) -> some View {
        let target = m.target(of: c)
        return HStack(spacing: gap) {
            Button {
                withAnimation(.easeInOut(duration: 0.2)) { if open.contains(c.id) { open.remove(c.id) } else { open.insert(c.id) } }
            } label: {
                Image(systemName: "chevron.right")   // turns a quarter when the country opens, like Advanced in the Forti form
                    .font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
                    .rotationEffect(.degrees(isOpen(c) ? 90 : 0))
                    .frame(width: column, height: 22).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(!q.isEmpty)   // a search shows its matches open
            Button { pick(target) } label: {
                HStack {
                    Text(c.name).lineLimit(1)
                    Text(c.continent).font(.subheadline).foregroundStyle(.secondary)
                    Spacer(minLength: 8)
                    if m.target == target { check(true) }
                }
                .padding(.vertical, 4).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
    }

    private func cityRow(_ city: String) -> some View {
        Button { pick(city) } label: {
            HStack {
                Text(city).lineLimit(1)
                Spacer(minLength: 8)
                if m.target == city { check(true) }
            }
            .padding(.leading, column + gap).padding(.vertical, 4).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    var body: some View {
        VStack(spacing: 0) {
            TextField("Search countries and cities", text: $query).textFieldStyle(.roundedBorder).padding(10)
            List {
                topRow(m.targetLabel(WindscribeMax.scanned), icon: "checkmark.seal.fill", target: WindscribeMax.scanned)
                topRow("Best location", icon: "star.fill", target: "best")
                ForEach(countries()) { c in
                    countryRow(c)
                    if isOpen(c) { ForEach(cities(c), id: \.self) { cityRow($0) } }
                }
            }
        }
    }
}

// MARK: - Scan

/// How far a scan is: the rows of a section (Control, Scan) or of a box (Results). Stop is in the header.
private struct ScanProgress: View {
    let scan: WindscribeMax.Scan
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("\(scan.done) of \(scan.total) tested · \(scan.worked) work").monospacedDigit()
            ProgressView(value: Double(scan.done), total: Double(max(scan.total, 1))).accessibilityLabel("Scan progress")
            Note((scan.current.isEmpty ? scan.step : "\(scan.current) — \(scan.step)") + (scan.left.map { " · about \(minutes($0)) left" } ?? ""))
        }
    }
}

private struct ScanPage: View {
    @ObservedObject var m: WindscribeMax
    let showResults: () -> Void
    @ViewState private var picking = false

    private var cityCount: Int { m.countries.reduce(0) { $0 + $1.cities.count } }
    private var scopeText: String {
        let chosen = m.settings.cities
        if chosen.isEmpty { return "Every city: \(cityCount) in \(m.countries.count) countries" }
        let countries = m.countries.filter { $0.cities.contains { chosen.contains($0) } }.count
        return "\(chosen.count) \(chosen.count == 1 ? "city" : "cities") in \(countries) \(countries == 1 ? "country" : "countries")"
    }

    var body: some View {
        Form {
            if let scan = m.scan { Section("Scan progress") { ScanProgress(scan: scan) } }
            if !m.scanning { StartScanSection(m: m) }
            Section("Where") {
                LabeledContent {
                    HStack {
                        if m.backend.canUpdateList {
                            if m.updatingServers { ProgressView().controlSize(.small) }
                            Button("Update List") { m.updateServers() }.disabled(m.updatingServers)
                        }
                        Button("Choose…") { picking = true }
                            .popover(isPresented: $picking, arrowEdge: .bottom) { ScanLocationList(m: m).frame(width: 340, height: 440) }
                    }
                } label: {
                    Text(scopeText)
                    Text(!m.backend.canUpdateList ? "Locations read from \(m.backend.name)"
                         : m.serversDownloaded ? "Server list downloaded from \(m.backend.name)" : "Server list built into FiveT")
                }
            }
            .disabled(m.scanning)
            Section(m.backend.hasPorts ? "Protocols and ports" : "Protocols") {
                ForEach(m.backend.protocols, id: \.self) { protocolRow($0) }
            }
            .disabled(m.scanning)
            Section("Test") {
                LabeledContent {
                    TextField("Ping host", text: $m.settings.pingHost, prompt: Text("1.1.1.1"))
                        .labelsHidden().textFieldStyle(.roundedBorder).multilineTextAlignment(.trailing).frame(width: 150)
                } label: {
                    Text("Ping host")
                    Text("The address pinged through each route.")
                }
                NumberRow("Pings per test", detail: "More pings give a steadier average and loss figure.", value: $m.settings.pingCount, range: 1...20)
                NumberRow("Connect timeout", detail: "A route that has not connected by then counts as failed.", value: $m.settings.timeout, range: 3...300, step: 5, unit: "s")
                NumberRow("Settle delay", detail: "A pause after a route connects, before it is measured.", value: $m.settings.settle, range: 0...60, unit: "s")
                ExplainedToggle("Stop at the first route that works", detail: "FiveT stays connected to it.", isOn: $m.settings.stopOnFirst)
                ExplainedToggle("Skip routes already tested", detail: "Carries on from an earlier scan instead of starting over.", isOn: $m.settings.resume)
                ExplainedToggle("Measure download speed", detail: "Up to 4 s and 25 MB for each route that works. Off: a faster scan that uses no data, scored on ping and web page time.", isOn: $m.settings.speedTest)
            }
            .disabled(m.scanning)
        }
        .formStyle(.grouped)
    }

    private func protocolRow(_ p: String) -> some View {
        let on = m.settings.protocols.contains(p)
        let stat = m.protocolStats.first { $0.proto == p }
        return VStack(alignment: .leading, spacing: 8) {
            Toggle(isOn: Binding(get: { on }, set: { v in
                if v {
                    m.settings.protocols.append(p)
                    // With no port ticked the protocol would add no test at all: it gets its first port back.
                    if (m.settings.ports[p] ?? []).isEmpty { m.settings.ports[p] = [m.ports[p]?.first ?? 0] }
                } else { m.settings.protocols.removeAll { $0 == p } }
            })) {
                Text(m.backend.protocolName(p))
                if let stat { Text("Worked \(stat.ok) of \(stat.total) times") }
            }
            if m.backend.hasPorts {
                FlowLayout {
                    ForEach(m.ports[p] ?? [], id: \.self) { port in
                        Toggle(String(port), isOn: Binding(get: { on && (m.settings.ports[p] ?? []).contains(port) }, set: { _ in
                            var list = m.settings.ports[p] ?? []
                            if let i = list.firstIndex(of: port) { list.remove(at: i) } else { list.append(port) }
                            m.settings.ports[p] = list
                            if !on && !list.isEmpty { m.settings.protocols.append(p) }
                        }))
                        .toggleStyle(.button).controlSize(.small).monospacedDigit()
                        .accessibilityLabel("Port \(String(port))")
                    }
                }
                .opacity(on ? 1 : 0.5)
            }
        }
    }
}

/// "N tests · about X min" and the Start scan button: on the Control page and on the Scan page.
private struct StartScanSection: View {
    @ObservedObject var m: WindscribeMax

    var body: some View {
        let plan = m.planned
        Section("Scan") {
            LabeledContent {
                Button("Start Scan") { askAndStart() }.disabled(plan.steps == 0 || m.busy != nil)
            } label: {
                Text(plan.steps == 0 ? "Nothing to test" : "\(plan.steps) tests · about \(minutes(plan.seconds))")
                Text(plan.steps == 0 ? "Pick locations and at least one \(m.backend.hasPorts ? "port" : "protocol"), or turn off “Skip routes already tested”."
                     : "\(m.backend.name) connects and disconnects for each one: the Mac's internet changes while it runs.")
            }
        }
    }

    /// A scan ends FiveT's own VPNs, so that is asked first.
    private func askAndStart() {
        let up = VPNManager.shared.connected.compactMap(\.connectionName)
        guard !up.isEmpty else { m.startScan(); return }
        let alert = NSAlert()
        alert.messageText = "Disconnect \(up.joined(separator: ", ")) to scan?"
        alert.informativeText = "The scan connects \(m.backend.name) over and over and tests the network itself, so every VPN and Forti connection of FiveT is disconnected first. Start them again afterwards from the menu."
        alert.addButton(withTitle: "Disconnect and Scan")
        alert.addButton(withTitle: "Cancel")
        let finish: (NSApplication.ModalResponse) -> Void = { if $0 == .alertFirstButtonReturn { m.startScan() } }
        if let w = NSApp.keyWindow { alert.beginSheetModal(for: w, completionHandler: finish) } else { finish(alert.runModal()) }
    }
}

/// The cities to test, by country; nothing ticked means all of them.
private struct ScanLocationList: View {
    @ObservedObject var m: WindscribeMax
    @ViewState private var query = ""

    private struct Entry: Identifiable {
        let country: WindscribeCountry
        let cities: [String]
        var id: String { country.id }
    }

    private func shown() -> [Entry] {
        let q = query.trimmed.lowercased()
        return m.countries.compactMap { c in
            guard !q.isEmpty else { return Entry(country: c, cities: c.cities) }
            if c.name.lowercased().contains(q) || c.code.lowercased() == q { return Entry(country: c, cities: c.cities) }
            let hit = c.cities.filter { $0.lowercased().contains(q) }
            return hit.isEmpty ? nil : Entry(country: c, cities: hit)
        }
    }

    private func ticked(_ city: String) -> Binding<Bool> {
        Binding(get: { m.settings.cities.contains(city) }, set: { if $0 { m.settings.cities.insert(city) } else { m.settings.cities.remove(city) } })
    }

    /// A country's box: ticked, empty, or a dash while only some of its cities are; a click then ticks them all.
    private func ticked(_ cities: [String]) -> [Binding<Bool>] {
        cities.map { city in Binding(get: { m.settings.cities.contains(city) }, set: { on in
            // SwiftUI sets every city in turn; the first call does them all, so the settings are saved once.
            if on { if !m.settings.cities.isSuperset(of: cities) { m.settings.cities.formUnion(cities) } }
            else if !m.settings.cities.isDisjoint(with: cities) { m.settings.cities.subtract(cities) }
        }) }
    }

    var body: some View {
        let list = shown()
        VStack(spacing: 0) {
            TextField("Search countries and cities", text: $query).textFieldStyle(.roundedBorder).padding(10)
            List {
                ForEach(list) { entry in
                    let c = entry.country
                    DisclosureGroup {
                        ForEach(entry.cities, id: \.self) { city in
                            Toggle(city, isOn: ticked(city)).toggleStyle(.checkbox)
                        }
                    } label: {
                        HStack {
                            Toggle(sources: ticked(c.cities), isOn: \.self) { Text(c.name) }.toggleStyle(.checkbox)
                            Text(c.continent).font(.subheadline).foregroundStyle(.secondary)
                            Spacer()
                            Text("\(c.cities.filter { m.settings.cities.contains($0) }.count)/\(c.cities.count)").font(.subheadline).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            Divider()
            HStack {
                Text(m.settings.cities.isEmpty ? "Nothing ticked: every city is tested" : "\(m.settings.cities.count) selected").font(.subheadline).foregroundStyle(.secondary)
                Spacer()
                Button("Clear") { m.settings.cities = [] }.disabled(m.settings.cities.isEmpty)
            }
            .padding(10)
        }
    }
}

// MARK: - Results

private struct ResultsPage: View {
    @ObservedObject var m: WindscribeMax
    @ViewState private var order = [KeyPathComparator(\WindscribeResult.scoreSort, order: .reverse)]
    @ViewState private var onlyWorking = true
    @ViewState private var selection = Set<String>()

    private var rows: [WindscribeResult] {
        m.results.filter { !onlyWorking || $0.works }.sorted(using: order)
    }

    /// The numbers behind a score, for the tooltip.
    private func details(_ r: WindscribeResult) -> String {
        var parts = [r.avg.map { String(format: "ping %.0f ms", $0) } ?? "", r.jitter.map { String(format: "jitter %.0f ms", $0) } ?? "",
                     r.loss.map { String(format: "loss %.0f%%", $0) } ?? ""]
        if let web = r.web { parts.append(web >= WindscribeCLI.webFailedMs ? "web page failed" : String(format: "web page %.0f ms", web)) }
        if let speed = r.speed { parts.append(String(format: "download %.0f Mb/s", speed)) }
        return "Score \(r.score ?? 0): " + parts.filter { !$0.isEmpty }.joined(separator: " · ")
    }

    private func confirmClear() {
        let alert = NSAlert()
        alert.messageText = "Delete all \(m.results.count) results?"
        alert.informativeText = "The next scan starts from nothing."
        alert.addButton(withTitle: "Delete").hasDestructiveAction = true
        alert.addButton(withTitle: "Cancel")
        let finish: (NSApplication.ModalResponse) -> Void = { if $0 == .alertFirstButtonReturn { m.clearResults() } }
        if let w = NSApp.keyWindow { alert.beginSheetModal(for: w, completionHandler: finish) } else { finish(alert.runModal()) }
    }

    var body: some View {
        if m.results.isEmpty {
            EmptyPage(symbol: "chart.bar.doc.horizontal", title: "No Results Yet",
                      text: "Run a scan: the routes that work on this network appear here, best score first.") {}
        } else {
            VStack(spacing: 12) {
                if let scan = m.scan { GroupBox("Scan progress") { ScanProgress(scan: scan).padding(6) } }
                best
                HStack {
                    Toggle("Show only routes that work", isOn: $onlyWorking).toggleStyle(.checkbox)
                    Spacer()
                    Button("Clear…", role: .destructive) { confirmClear() }.disabled(m.scanning)
                }
                Table(rows, selection: $selection, sortOrder: $order) {
                    TableColumn("Location", value: \.city) { r in
                        Text("\(r.city) · \(r.code)").lineLimit(1)
                    }
                    .width(min: 80, ideal: 100)   // with the others, all seven fit the window at its smallest
                    TableColumn("Route", value: \.proto) { r in Text(m.backend.hasPorts ? r.route : m.backend.protocolName(r.proto)).lineLimit(1) }
                        .width(min: 70, ideal: 72)
                    TableColumn("Score", value: \.scoreSort) { r in
                        if let score = r.score {
                            Text("\(score)").font(.body.weight(.semibold)).monospacedDigit().foregroundStyle(scoreColor(score))
                                .help(details(r))
                        } else {
                            Text(r.outcome.label).font(.subheadline).foregroundStyle(r.outcome == .noTraffic ? Color.orange : Color.secondary).lineLimit(1)
                        }
                    }
                    .width(min: 56, ideal: 56)
                    TableColumn("Speed", value: \.speedSort) { r in
                        Text(r.speed.map { $0 > 0 ? String(format: "%.0f Mb/s", $0) : "none" } ?? "—").monospacedDigit()
                    }
                    .width(min: 52, ideal: 52)
                    TableColumn("Web", value: \.webSort) { r in
                        Text(r.web.map { $0 >= WindscribeCLI.webFailedMs ? "failed" : String(format: "%.0f ms", $0) } ?? "—").monospacedDigit()
                    }
                    .width(min: 50, ideal: 50)
                    TableColumn("Ping", value: \.pingSort) { r in
                        Text(r.avg.map { String(format: "%.0f ms", $0) } ?? "—").monospacedDigit()
                    }
                    .width(min: 46, ideal: 46)
                    TableColumn("Loss", value: \.lossSort) { r in
                        Text(r.loss.map { String(format: "%.0f%%", $0) } ?? "—").monospacedDigit()
                    }
                    .width(min: 30, ideal: 30)
                }
                .contextMenu(forSelectionType: String.self) { ids in
                    if let r = m.results.first(where: { ids.contains($0.id) }) {
                        Button("Connect to \(r.city) · \(r.route)") { m.connect(r) }
                        Button("Copy Route") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString("\(r.place) \(r.route)", forType: .string)
                        }
                    }
                } primaryAction: { ids in
                    if let r = m.results.first(where: { ids.contains($0.id) }) { m.connect(r) }
                }
                .frame(minHeight: 180)
            }
            .frame(maxWidth: formWidth).padding(.horizontal, 20).padding(.top, 8).padding(.bottom, 16)
        }
    }

    private var best: some View {
        let top = Array(m.best.prefix(3))
        return Group {
            if !top.isEmpty {
                GroupBox("Best routes") {
                    VStack(spacing: 8) {
                    ForEach(Array(top.enumerated()), id: \.element.id) { i, r in
                        HStack(spacing: 10) {
                            Text("\(i + 1)").monospacedDigit().foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(r.place)
                                Text(m.backend.hasPorts ? "\(m.backend.protocolName(r.proto)) · port \(r.port)" : m.backend.protocolName(r.proto)).font(.subheadline).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text([r.speed.map { String(format: "%.0f Mb/s", $0) }, r.avg.map { String(format: "%.0f ms", $0) }].compactMap { $0 }.joined(separator: " · "))
                                .monospacedDigit().foregroundStyle(.secondary)
                            Text("\(r.score ?? 0)").font(.body.weight(.semibold)).monospacedDigit().foregroundStyle(scoreColor(r.score ?? 0)).help(details(r))
                            Button("Connect") { m.connect(r) }.disabled(m.busy != nil || m.scanning)
                        }
                    }
                    }
                    .padding(6)
                }
            }
        }
    }
}
