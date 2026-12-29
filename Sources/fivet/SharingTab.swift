import SwiftUI

/// The Sharing tab: a phone or TV on the same Wi-Fi uses this Mac's VPN (SharedVPN). The button and what is going on
/// come first; what to type and where appears once it is on. Laid out as a pane of System Settings.
struct SharingTab: View {
    @ObservedObject private var store = ConnectionStore.shared
    @ObservedObject private var share = SharedVPN.shared
    @ObservedObject private var network = NetworkIdentity.shared
    /// The Settings window forgets its pages when it closes; the device somebody sets up is the same one next time.
    @AppStorage("shareDevice") private var device = Device.iPhone
    @ViewState private var copied: String?
    @ViewState private var askNewPassword = false

    enum Device: String, CaseIterable, Identifiable {
        case iPhone = "iPhone", android = "Android", tv = "TV"
        var id: Self { self }

        var steps: [String] {
            switch self {
            case .iPhone: ["Open Settings → Wi-Fi → ⓘ next to this network.", "Tap Configure Proxy → Manual.", "Turn on Authentication, enter the details above, and save."]
            case .android: ["Open Settings → Wi-Fi and edit this network.", "Set Advanced options → Proxy to Manual.", "Enter the server and port. Sign in when the browser asks."]
            case .tv: ["Open the TV's network settings.", "Set Proxy to Manual.", "Enter the details above."]
            }
        }

        /// With an app that scans the QR code; nil: this device cannot.
        var scanSteps: [String]? {
            switch self {
            case .iPhone: ["Install Outline from the App Store.", "Scan the code with Camera.", "Add the server and tap Connect."]
            case .android: ["Install v2rayNG from github.com/2dust/v2rayNG.", "Tap +, then Import from QR code.", "Tap the start button."]
            case .tv: nil
            }
        }

        var limit: String? {
            switch self {
            case .iPhone: nil
            case .android: "Many apps other than the browser will not connect."
            case .tv: "Many TVs do not support this."
            }
        }
    }

    private var isOn: Bool { store.shareNetwork != nil }
    private var elsewhere: Bool { isOn && network.current != nil && network.current?.key != store.shareNetwork }

    var body: some View {
        VStack(spacing: 0) {
            header
            form
        }
    }

    private var form: some View {
        Form {
            Section {
                if isOn, case .waiting(let why) = share.state {
                    if elsewhere {
                        fix("Sharing works only on the network it was turned on in.", "Share on This Network") { store.shareNetwork = network.current?.key }
                    } else if why == SharedVPN.noVPN {
                        fix("Sharing starts when a VPN is connected.", "Choose VPN") { SettingsRouter.shared.tab = .connections }
                    }
                }
            } footer: {
                note("Keep this Mac awake while devices use its VPN.")
            }
            if isOn, case .on(let address) = share.state {
                Section {
                    value("Server", address)
                    value("Port", String(SharedVPN.port))
                    value("Username", SharedVPN.user)
                    value("Password", store.sharePassword, secret: true)
                } header: {
                    Text("Server Connection")
                } footer: {
                    HStack {
                        Spacer()
                        Button("Change Password…") { askNewPassword = true }
                    }
                }
                Section {
                    Picker("Device", selection: $device) {
                        ForEach(Device.allCases) { Text($0.rawValue).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    if let scanSteps = device.scanSteps {
                        method("With an App (Recommended)", "Scan once. Works in most apps.") {
                            HStack(spacing: 20) {
                                QRCode(text: SharedVPN.link(address: address, key: store.shareKey))
                                steps(scanSteps)
                            }
                            note("Show the code only to people you trust. If it stops connecting, scan again.")
                        }
                    }
                    method("Without an App", "Nothing to install. Calls and some games skip the VPN.") {
                        steps(device.steps, limit: device.limit)
                        note("Turn the proxy off when you stop sharing, or the device has no internet.")
                    }
                } header: {
                    Text("Device Setup")
                }
            }
        }
        .formStyle(.grouped)
        .confirmationDialog("Change the sharing password?", isPresented: $askNewPassword) {
            Button("Change Password") { share.newPasswordNow() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This makes a new QR code and a new proxy password. Devices that use the current ones lose their connection until you set them up again.")
        }
    }

    private var header: some View {
        PanelHeader(title: "Share VPN", status: status.text, dot: isOn ? status.dot : nil) {
            SymbolMark(symbol: "antenna.radiowaves.left.and.right", fill: Color.blue.gradient, size: 44)
        } actions: {
            if isOn {
                Button("Stop Sharing") { store.shareNetwork = nil }
            } else {
                Button("Start Sharing") { store.shareNetwork = network.current?.key }
                    .buttonStyle(.borderedProminent)
                    .disabled(network.current == nil)
            }
        }
    }

    private var status: (text: String, dot: StatusDot.Kind) {
        guard isOn else {
            return (network.current == nil ? "Connect this Mac to a Wi-Fi network first."
                    : "Let a phone or TV on the same Wi-Fi use this Mac's VPN.", .off)
        }
        switch share.state {
        case .off: return ("Starting…", .off)
        case .on: return ("On for devices on this network", .on)
        case .waiting(let why): return (elsewhere ? "Paused on this network" : why, .busy)
        }
    }

    private func steps(_ list: [String], limit: String? = nil) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(Array(list.enumerated()), id: \.offset) { i, step in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text("\(i + 1).").monospacedDigit().foregroundStyle(.secondary)
                    Text(step).fixedSize(horizontal: false, vertical: true)
                }
                .accessibilityElement(children: .combine)
            }
            if let limit {
                Label { Text(limit).fixedSize(horizontal: false, vertical: true) } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
                .font(.subheadline)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 4)
    }

    /// One way to set a device up: its name, what it gives, and the steps.
    private func method(_ title: String, _ about: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.headline).accessibilityAddTraits(.isHeader)
                note(about)
            }
            content()
        }
        .padding(.vertical, 6)
    }

    /// Why sharing waits, with the button that ends the wait.
    private func fix(_ text: String, _ button: String, action: @escaping () -> Void) -> some View {
        LabeledContent { Button(button, action: action) } label: { Text(text).foregroundStyle(.secondary) }
    }

    private func note(_ text: String) -> some View { Note(text) }

    /// One value: read from here and typed on the device, or copied (an iPhone or iPad of the same Apple Account can paste it).
    private func value(_ name: String, _ text: String, secret: Bool = false) -> some View {
        LabeledContent(name) {
            HStack(spacing: 8) {
                Text(text).font(.body.monospaced()).foregroundStyle(.primary).textSelection(.enabled)
                Button {
                    if secret { SecretClipboard.copy(text) } else {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(text, forType: .string)
                    }
                    copied = name
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.3) { if copied == name { copied = nil } }
                } label: {
                    Image(systemName: copied == name ? "checkmark" : "doc.on.doc").frame(width: 16)
                }
                .buttonStyle(.borderless)
                .help("Copy \(name.lowercased())")
                .accessibilityLabel(copied == name ? "Copied" : "Copy \(name.lowercased())")
            }
        }
    }
}

/// Always dark on white with a white edge, also in dark mode: cameras need both.
private struct QRCode: View {
    let text: String

    var body: some View {
        if let image = SharedVPN.qrCode(text) {
            Image(decorative: image, scale: 1)
                .interpolation(.none)
                .resizable()
                .frame(width: 150, height: 150)
                .padding(10)
                .background(.white, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .accessibilityElement()
                .accessibilityLabel("QR code that sets up the device")
                .accessibilityAddTraits(.isImage)
        }
    }
}
