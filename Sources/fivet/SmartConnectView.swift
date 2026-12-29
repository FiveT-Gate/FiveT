import SwiftUI

/// Smart Connect's row at the top of the VPN tab's list.
struct SmartConnectRow: View {
    @ObservedObject var smart = SmartConnect.shared
    var body: some View {
        SidebarRow(id: SmartConnect.rowID, title: "Smart Connect", status: smart.running ? .busy : nil)
        .help("Built in: tests the VPNs that are switched on and connects the one with the best score. It cannot be removed.")
    }
}

/// Smart Connect's panel in the VPN tab: Connect on top, then the VPNs it chooses from (My VPNs, then the built-in ones), each with a switch.
struct SmartConnectTab: View {
    @ObservedObject var smart = SmartConnect.shared

    var body: some View {
        let entries = smart.entries
        let saved = entries.filter { !$0.builtIn }
        VStack(spacing: 0) {
            SmartHeader()
            Form {
                Section {} footer: {
                    Note("Connects your best VPN, and switches if it finds a better one.")
                }
                // Company first, as in the Connections list: brought up next to the VPN a run picks, never tested.
                let kept = smart.keptEntries
                if !kept.isEmpty {
                    Section("Company") {
                        ForEach(kept) { SmartRow(entry: $0) }
                    }
                }
                if !saved.isEmpty {
                    Section("My VPNs") {
                        ForEach(saved) { SmartRow(entry: $0) }
                    }
                }
                let built = entries.filter(\.builtIn)
                if !built.isEmpty {
                    Section("Built in") {
                        ForEach(built) { SmartRow(entry: $0) }
                    }
                }
            }
            .formStyle(.grouped)
        }
        // The built-in services are asked once when the panel opens: "Signed out" and the dots are then true.
        .task {
            for m in WindscribeMax.all where !m.scanning && m.busy == nil { await m.refresh() }
            await NetBird.shared.refresh()
        }
    }
}

private struct SmartHeader: View {
    @ObservedObject var smart = SmartConnect.shared
    // Watched so a "Connected to …" notice is redrawn when that VPN goes down.
    @ObservedObject var vpn = VPNManager.shared
    @ObservedObject var windscribe = WindscribeMax.windscribe
    @ObservedObject var express = WindscribeMax.express

    /// The last run's notice, unless it says a VPN is connected that is down by now.
    private var notice: String? {
        guard let id = smart.noticeConnection, !smart.isUp(id) else { return smart.notice }
        return smart.entries.first { $0.id == id }.map { "Disconnected from \($0.name)." }
    }

    var body: some View {
        let busy = smart.running || smart.retryPending
        PanelHeader(title: "Smart Connect", status: smart.running ? smart.step : notice ?? "Ready", dot: notice == nil ? .off : nil,
                    busy: smart.running, isError: !smart.running && notice != nil && smart.noticeIsError) {
            ConnectionMark(id: SmartConnect.rowID, size: 44)
        } actions: {
            ConnectButton(status: busy ? .busy : .off, connect: { smart.start() }, stop: { smart.stop() }, disconnect: {})
        }
    }
}

private struct SmartRow: View {
    let entry: SmartConnect.Entry
    @ObservedObject var smart = SmartConnect.shared
    @ObservedObject var vpn = VPNManager.shared
    // The built-in services' own state (connected or not) is shown in the dot.
    @ObservedObject var windscribe = WindscribeMax.windscribe
    @ObservedObject var express = WindscribeMax.express
    @ObservedObject var netbird = NetBird.shared

    private var connected: Bool {
        if entry.id == NetBird.rowID { return netbird.connected }
        return entry.builtIn ? WindscribeMax.service(for: entry.id)?.connected == true : vpn.status(for: entry.id)?.phase == .connected
    }

    var body: some View {
        HStack(spacing: 8) {
            // Only the services under "Built in" have a logo here, with the dot after the name; Company and My VPNs start with
            // the dot (user decisions 2026-12-24).
            let hasLogo = WindscribeMax.service(for: entry.id) != nil
            if hasLogo { ConnectionMark(id: entry.id, size: 18) } else { StatusDot(kind: connected ? .on : .off) }
            Text(entry.name).lineLimit(1).foregroundStyle(entry.unavailable == nil ? .primary : .secondary)
            if hasLogo { StatusDot(kind: connected ? .on : .off) }
            Spacer(minLength: 8)
            outcome
            Toggle(entry.name, isOn: Binding(get: { smart.isOn(entry) }, set: { smart.setOn($0, entry) }))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.mini)   // the size a grouped Form gives its own switches
                .disabled(entry.unavailable != nil || smart.running)
        }
    }

    @ViewBuilder private var outcome: some View {
        if let why = entry.unavailable {
            Text(why).font(.subheadline).foregroundStyle(.secondary)
        } else if smart.testing == entry.id {
            ProgressView().controlSize(.small)
        } else if let m = smart.results[entry.id] {
            if let f = m.failure {
                Text(f).font(.subheadline).foregroundStyle(.red).lineLimit(1)
            } else {
                HStack(spacing: 8) {
                    if let blocked = m.sitesFailed, !blocked.isEmpty { Text("Some sites blocked").foregroundStyle(.orange).lineLimit(1) }
                    if let s = m.speed { Text(String(format: "%.0f Mbit/s", s)).foregroundStyle(.secondary) }
                    if m.score == nil || smart.winner != entry.id, let n = m.note, n != SmartConnect.earlier { Text(n).foregroundStyle(.secondary) }
                    if let sc = m.score {
                        if smart.winner == entry.id {
                            Label("Best · \(sc)", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                        } else {
                            Text("Score \(sc)")
                        }
                    }
                }
                .font(.subheadline.monospacedDigit())
            }
        } else if smart.running && smart.isOn(entry) {
            Text("Waiting").font(.subheadline).foregroundStyle(.secondary)
        }
    }
}
