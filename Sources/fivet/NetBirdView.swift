import SwiftUI
import AppKit
import UniformTypeIdentifiers

/// The NetBird line in the VPN tab's "Built in" list.
struct NetBirdRow: View {
    @ObservedObject var nb: NetBird
    var body: some View {
        SidebarRow(id: NetBird.rowID, title: "NetBird", status: nb.busy != nil ? .busy : nb.connected ? .on : .off)
        .help("Built in: drives the NetBird app on this Mac and types its login for you. It cannot be removed.")
    }
}

/// NetBird's page in the VPN tab: a header with the Connect button, then a grouped form like a connection's.
struct NetBirdPanel: View {
    @ObservedObject var nb: NetBird
    @ViewState private var showPassword = false
    @ViewState private var showSecret = false
    @ViewState private var revealError: String?
    @ViewState private var qrMessage: String?
    @ViewState private var qrFailed = false
    /// The secret before a pasted link, put back when the link cannot be used.
    @ViewState private var lastGoodSecret = ""

    var body: some View {
        VStack(spacing: 0) {
            header
            if !nb.installed {
                EmptyPage(symbol: "arrow.down.app", title: "NetBird Is Not Installed", text: "Install the NetBird app, sign in there once, then come back.") {
                    Button("Download NetBird…") { NSWorkspace.shared.open(URL(string: "https://docs.netbird.io/get-started/install/macos")!) }
                        .buttonStyle(.borderedProminent)
                }
            } else {
                Form {
                    if nb.connected, let s = nb.state { details(s) }
                    loginSection
                    Section("Session") {
                        ExplainedToggle("Keep me logged in", detail: "FiveT renews the login before it ends, and logs in again by itself if it has ended, while FiveT is running.",
                                        isOn: $nb.account.keepLoggedIn)
                    }
                }
                .formStyle(.grouped)
            }
        }
        .task { await nb.refresh(); lastGoodSecret = nb.account.totpSecret }
    }

    // MARK: Header

    private var header: some View {
        let status: StatusDot.Kind = nb.busy != nil ? .busy : nb.connected ? .on : .off
        return PanelHeader(title: "NetBird", status: nb.busy ?? nb.summary, dot: status, busy: nb.busy != nil) {
            ConnectionMark(id: NetBird.rowID, size: 44)
        } actions: {
            if nb.installed { ConnectButton(status: status, connect: { nb.connect() }, stop: { nb.cancel() }, disconnect: { nb.disconnect() }) }
        }
    }

    // MARK: Sections

    private func details(_ s: NetBird.State) -> some View {
        Section("Connection") {
            if !s.address.isEmpty { LabeledContent("Address") { Text(s.address).textSelection(.enabled) } }
            if !s.name.isEmpty { LabeledContent("Name") { Text(s.name).textSelection(.enabled) } }
            if !s.peers.isEmpty { LabeledContent("Peers connected", value: s.peers) }
            LabeledContent(s.sessionEnds == nil ? "Login" : "Login ends") {
                HStack {
                    if let end = s.sessionEnds { Text(end, format: .dateTime.weekday().hour().minute()) }
                    Button("Log In Again") { nb.renew() }.disabled(!nb.account.complete || nb.busy != nil)
                }
            }
        }
    }

    private var loginSection: some View {
        Section("Login") {
            TextField("Email", text: $nb.account.email).textContentType(.username)
            HStack {
                if showPassword { TextField("Password", text: $nb.account.password) } else { SecureField("Password", text: $nb.account.password) }
                if !nb.account.password.isEmpty {
                    RevealButton(what: "the password", shown: $showPassword, error: $revealError)
                }
            }
            HStack {
                if showSecret {
                    TextField("TOTP secret", text: $nb.account.totpSecret).font(.system(.body, design: .monospaced))
                } else {
                    SecureField("TOTP secret", text: $nb.account.totpSecret)
                }
                if !nb.account.totpSecret.isEmpty {
                    RevealButton(what: "the TOTP secret", shown: $showSecret, error: $revealError)
                }
            }
            // Pasting an otpauth:// link (what a QR code holds) into the field takes the secret out of it.
            .onChange(of: nb.account.totpSecret) { text in
                guard text.range(of: "otpauth(-migration)?:", options: [.regularExpression, .caseInsensitive]) != nil else { lastGoodSecret = text; return }
                nb.account.totpSecret = lastGoodSecret
                importQR(text: text.trimmingCharacters(in: .whitespacesAndNewlines), clipboard: NSPasteboard.general.changeCount)
            }
            HStack {
                Text("Secret from a QR code")
                Spacer()
                Menu {
                    Button("Paste Screenshot") { importQRFromClipboard() }
                    Button("Choose Image…") { importQRFromFile() }
                } label: { Label("Import QR Code", systemImage: "qrcode") }
                .fixedSize()
            }
            .help("Reads the one-time-code secret from a QR code: a screenshot of it (⌃⇧⌘4 copies one), an image file, a Google Authenticator export, or an otpauth:// link. You can also drop the picture on this row.")
            .onDrop(of: [.fileURL, .image], isTargeted: nil) { importQR(dropped: $0) }
            if let m = qrMessage {
                Text(m).font(.subheadline).foregroundStyle(qrFailed ? Color.red : Color.secondary)
            } else if nb.account.totpSecret.isEmpty {
                Text("Type or paste the secret, or import it from the setup QR code or a Google Authenticator export. FiveT types it into NetBird's login page, so you never paste a code. Leave it empty if the login page asks for none.")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            if !nb.account.totpSecret.isEmpty { TOTPPreview(secret: nb.account.totpSecret, tab: .connections) }
            if let e = revealError { Text(e).font(.subheadline).foregroundStyle(.red) }
            if let n = nb.notice { Text(n.text).font(.subheadline).foregroundStyle(n.isError ? Color.red : Color.secondary).textSelection(.enabled) }
        }
    }

    // MARK: One-time-code secret from a QR code (the same ways as a Forti connection's)

    /// The clipboard: a screenshot of the QR code, or an otpauth:// link copied as text.
    private func importQRFromClipboard() {
        let pb = NSPasteboard.general
        let copied = pb.changeCount
        if let text = pb.string(forType: .string), OTPAuthImport.looksLikeLink(text) { importQR(text: text, clipboard: copied); return }
        guard let image = NSImage(pasteboard: pb) else {
            qrFailed = true
            qrMessage = "The clipboard holds no picture. Take a screenshot of the QR code with ⌃⇧⌘4 (Control-Shift-Command-4 copies it), then choose Import QR Code → Paste Screenshot."
            return
        }
        importQR(image: image, clipboard: copied)
    }

    private func importQRFromFile() {
        let panel = NSOpenPanel()
        panel.message = "Choose a picture of the QR code: a screenshot, a photo, or a PDF page."
        panel.allowedContentTypes = [.image, .pdf]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        let done: (NSApplication.ModalResponse) -> Void = { response in
            guard response == .OK, let url = panel.url else { return }
            guard let image = NSImage(contentsOf: url) else {
                qrFailed = true
                qrMessage = "\(url.lastPathComponent) is not a picture FiveT can read."
                return
            }
            importQR(image: image)
        }
        if let w = NSApp.keyWindow { panel.beginSheetModal(for: w, completionHandler: done) } else { done(panel.runModal()) }
    }

    /// An image file or a picture dragged onto the row.
    private func importQR(dropped providers: [NSItemProvider]) -> Bool {
        guard let p = providers.first else { return false }
        let deliver: (NSImage?) -> Void = { image in
            DispatchQueue.main.async {
                guard let image else {
                    qrFailed = true
                    qrMessage = "That is not a picture FiveT can read. Drop a screenshot or photo of the QR code."
                    return
                }
                importQR(image: image)
            }
        }
        if p.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
            p.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
                let url = (item as? URL) ?? (item as? Data).flatMap { URL(dataRepresentation: $0, relativeTo: nil) }
                deliver(url.flatMap { NSImage(contentsOf: $0) })
            }
            return true
        }
        if p.canLoadObject(ofClass: NSImage.self) {
            _ = p.loadObject(ofClass: NSImage.self) { object, _ in deliver(object as? NSImage) }
            return true
        }
        return false
    }

    private func importQR(image: NSImage, clipboard: Int? = nil) {
        do { adopt(try OTPAuthImport.accounts(in: image), clipboard: clipboard) } catch { reportQR(error) }
    }

    private func importQR(text: String, clipboard: Int? = nil) {
        do { adopt(try OTPAuthImport.accounts(in: text), clipboard: clipboard) } catch { reportQR(error) }
    }

    /// Several accounts in one code: the user picks one.
    private func adopt(_ accounts: [OTPAuthImport.Account], clipboard: Int?) {
        guard accounts.count > 1 else { if let a = accounts.first { save(a, clipboard: clipboard) }; return }
        let alert = NSAlert()
        alert.messageText = "Which account is your NetBird login?"
        alert.informativeText = "This QR code holds \(accounts.count) accounts. Choose the one whose code you use to log in to NetBird."
            + (accounts.first?.exportPart.map { " It is \($0) of a Google Authenticator export: if the NetBird account is not listed, cancel and import the next one." } ?? "")
        let popup = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 320, height: 26), pullsDown: false)
        for a in accounts { popup.menu?.addItem(NSMenuItem(title: a.label, action: nil, keyEquivalent: "")) }
        let hints = ["netbird", nb.account.email.lowercased()].filter { $0.count >= 3 }
        if let i = accounts.firstIndex(where: { a in hints.contains { a.label.lowercased().contains($0) } }) { popup.selectItem(at: i) }
        alert.accessoryView = popup
        alert.addButton(withTitle: "Use This Account")
        alert.addButton(withTitle: "Cancel")
        let finish: (NSApplication.ModalResponse) -> Void = { response in
            guard response == .alertFirstButtonReturn, accounts.indices.contains(popup.indexOfSelectedItem) else { return }
            save(accounts[popup.indexOfSelectedItem], clipboard: clipboard)
        }
        if let w = NSApp.keyWindow { alert.beginSheetModal(for: w, completionHandler: finish) } else { finish(alert.runModal()) }
    }

    /// The clipboard held the secret (and clipboard managers keep what it holds): emptied once it is saved, unless something else was copied meanwhile.
    private func save(_ a: OTPAuthImport.Account, clipboard: Int?) {
        nb.account.totpSecret = a.secret
        lastGoodSecret = a.secret
        var cleared = false
        if let clipboard, NSPasteboard.general.changeCount == clipboard { NSPasteboard.general.clearContents(); cleared = true }
        qrFailed = false
        qrMessage = "Imported the secret for \(a.label). Check that the code below matches the one in your authenticator app."
            + (cleared ? " The clipboard was emptied, since it held the secret." : "")
        Log.shared.write("[NetBird] one-time-code secret imported from a QR code or otpauth link (\(a.label))")
    }

    private func reportQR(_ error: Error) {
        qrFailed = true
        qrMessage = (error as? OTPAuthImport.Failure)?.message ?? error.localizedDescription
    }
}
