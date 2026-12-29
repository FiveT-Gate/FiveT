import SwiftUI
import AppKit
import UniformTypeIdentifiers

// MARK: - Where a secret can come from

/// Where a one-time-code secret can come from besides typing it: a link or a picture of a QR code on
/// the clipboard, a picture in a file, or a picture dropped on the tab. The reading itself is
/// OTPAuthImport's.
enum QRImport {
    struct Result { var accounts: [OTPAuthImport.Account]; var clipboardChange: Int? = nil }

    enum Pasted { case text(String), picture(Result) }

    /// Whatever the clipboard holds: a key or link as text, or a picture of the QR code (⌃⇧⌘4 copies one). Text that is
    /// no key gives way to a picture: a copied image often carries its name or address as text.
    static func paste(from pb: NSPasteboard = .general) throws -> Pasted {
        let copied = pb.changeCount
        let text = pb.string(forType: .string)?.trimmed ?? ""
        if OTPAuthImport.looksLikeLink(text) || (OTPAuthImport.normalized(text)?.count ?? 0) >= 16 { return .text(text) }
        if let image = NSImage(pasteboard: pb) {
            return .picture(Result(accounts: try OTPAuthImport.accounts(in: image), clipboardChange: copied))
        }
        guard !text.isEmpty else {
            throw OTPAuthImport.Failure(message: "There is no key, link or picture on the clipboard. Copy one first, then press Paste.")
        }
        return .text(text)
    }

    static func chooseFile(_ done: @escaping (Swift.Result<Result, Error>) -> Void) {
        let panel = NSOpenPanel()
        panel.message = "Choose a picture of the QR code: a screenshot, a photo, or a PDF page."
        panel.allowedContentTypes = [.image, .pdf]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.begin { response in
            guard response == .OK, let url = panel.url else { return }
            guard let image = NSImage(contentsOf: url) else {
                done(.failure(OTPAuthImport.Failure(message: "\(url.lastPathComponent) is not a picture FiveT can read.")))
                return
            }
            done(Swift.Result { Result(accounts: try OTPAuthImport.accounts(in: image)) })
        }
    }

    /// A picture or an image file dropped on the tab. False when the drop holds neither.
    static func fromDrop(_ providers: [NSItemProvider], _ done: @escaping (Swift.Result<Result, Error>) -> Void) -> Bool {
        guard let p = providers.first else { return false }
        let deliver: (NSImage?) -> Void = { image in
            DispatchQueue.main.async {
                guard let image else {
                    done(.failure(OTPAuthImport.Failure(message: "That is not a picture FiveT can read. Drop a screenshot or photo of the QR code.")))
                    return
                }
                done(Swift.Result { Result(accounts: try OTPAuthImport.accounts(in: image)) })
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
}

/// A QR code (or export) with several accounts in it: tick the ones to add.
enum AccountPicker {
    private final class Ticks: NSObject {
        var boxes: [NSButton] = []
        weak var add: NSButton?
        @objc func changed() { add?.isEnabled = boxes.contains { $0.state == .on } }
    }

    static func choose(from accounts: [OTPAuthImport.Account], over window: NSWindow?,
                       _ done: @escaping ([OTPAuthImport.Account]) -> Void) {
        let alert = NSAlert()
        alert.messageText = "Which accounts do you want to add?"
        alert.informativeText = "This QR code holds \(accounts.count) accounts."
            + (accounts.first?.exportPart.map { " It is \($0) of a Google Authenticator export: if an account you need is not listed, cancel and import the next one." } ?? "")
        let ticks = Ticks()
        ticks.boxes = accounts.map { NSButton(checkboxWithTitle: $0.label, target: ticks, action: #selector(Ticks.changed)) }
        let list = NSStackView(views: ticks.boxes)
        list.orientation = .vertical
        list.alignment = .leading
        list.spacing = 8
        let rows = CGFloat(accounts.count)
        list.frame = NSRect(x: 0, y: 0, width: 330, height: rows * 26 + 8)
        let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 340, height: min(rows * 26 + 12, 230)))
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false
        scroll.documentView = list
        alert.accessoryView = scroll
        let add = alert.addButton(withTitle: "Add Selected")
        add.isEnabled = false
        ticks.add = add
        alert.addButton(withTitle: "Cancel")
        let finish: (NSApplication.ModalResponse) -> Void = { response in
            guard response == .alertFirstButtonReturn else { return }
            done(zip(accounts, ticks.boxes).filter { $0.1.state == .on }.map(\.0))
        }
        if let window { alert.beginSheetModal(for: window, completionHandler: finish) } else { finish(alert.runModal()) }
    }
}

// MARK: - The Add sheet

/// One Paste for everything (a screenshot of the QR code, a link or a key), and two fields.
struct SSOAddSheet: View {
    /// accounts, the name the user typed, and the clipboard change count when it held the secret.
    let onAdd: ([OTPAuthImport.Account], String?, Int?) -> Void
    @Environment(\.dismiss) private var dismiss
    @ViewState private var secretText = ""
    @ViewState private var name = ""
    @ViewState private var parsed: [OTPAuthImport.Account] = []
    @ViewState private var problem: String?
    @ViewState private var pasteChange: Int?
    @ViewState private var dropping = false
    private enum Field { case secret, name }
    @FocusState private var focus: Field?

    private func parse(_ text: String) {
        let t = text.trimmed
        problem = nil
        parsed = []
        guard !t.isEmpty else { return }
        if OTPAuthImport.looksLikeLink(t) {
            do { parsed = try OTPAuthImport.accounts(in: t) } catch { problem = (error as? OTPAuthImport.Failure)?.message ?? error.localizedDescription }
            return
        }
        // A page address pasted by mistake (the page that shows the secret, not the secret).
        if t.range(of: "^[A-Za-z][A-Za-z0-9+.-]*://", options: .regularExpression) != nil {
            problem = "That is a web address. Paste the secret key itself, or the otpauth:// link the page gives you."
            return
        }
        guard let secret = OTPAuthImport.normalized(t) else {
            problem = "That is not a secret key. A secret key is made of the letters A–Z and the digits 2–7; spaces are fine."
            return
        }
        guard secret.count >= 16 else { return }   // still being typed: Return says that it is too short
        parsed = [OTPAuthImport.Account(secret: secret, issuer: "", name: "")]
    }

    private func finish(_ result: Swift.Result<QRImport.Result, Error>) {
        switch result {
        case .success(let r):
            onAdd(r.accounts, name, r.clipboardChange)
            dismiss()
        case .failure(let e):
            problem = (e as? OTPAuthImport.Failure)?.message ?? e.localizedDescription
        }
    }

    /// ⌘V lands here too, so a screenshot can be pasted while the cursor is in the key field; in the name it stays a plain paste.
    private func paste() {
        if focus == .name, NSApp.currentEvent?.type == .keyDown {
            NSApp.sendAction(#selector(NSText.paste(_:)), to: nil, from: nil)
            return
        }
        do {
            switch try QRImport.paste() {
            case .text(let text):
                pasteChange = NSPasteboard.general.changeCount
                secretText = text
                parse(text)   // also when it is the same text again
            case .picture(let result): finish(.success(result))
            }
        } catch { finish(.failure(error)) }
    }

    private func add() {
        guard !parsed.isEmpty else {
            if problem == nil, !secretText.trimmed.isEmpty { problem = "This key is too short." }
            return
        }
        // Pasted with ⌘V instead of the Paste button: the clipboard holds the secret just the same.
        let pb = NSPasteboard.general
        let stillThere = pb.string(forType: .string)?.trimmed == secretText.trimmed
        onAdd(parsed, name, pasteChange ?? (stillThere ? pb.changeCount : nil))
        dismiss()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Add 2FA Code").font(.headline)

            VStack(spacing: 10) {
                Image(systemName: "qrcode").font(.system(size: 34)).foregroundStyle(.secondary).accessibilityHidden(true)
                Text("Drop a picture of the QR code here")
                HStack {
                    Button("Paste", action: paste).keyboardShortcut("v", modifiers: .command)
                    Button("Choose Image…") { QRImport.chooseFile(finish) }
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 18)
            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(dropping ? Color.accentColor.opacity(0.12) : Color.primary.opacity(0.04)))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(dropping ? Color.accentColor : Color.secondary.opacity(0.4), style: StrokeStyle(lineWidth: 1, dash: [5, 4])))

            VStack(alignment: .leading, spacing: 8) {
                Form {
                    SecureField("Secret Key", text: $secretText, prompt: Text("Or paste the key or link"))
                        .focused($focus, equals: .secret)
                        .onSubmit(add)
                        .onChange(of: secretText) { text in parse(text) }
                    TextField("Name", text: $name, prompt: Text(parsed.count == 1 ? SSOStore.suggestedName(for: parsed[0]) : "Optional"))
                        .focused($focus, equals: .name)
                        .onSubmit(add)
                }
                .formStyle(.columns)
                .textFieldStyle(.roundedBorder)
                answer.font(.subheadline).fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Add", action: add)
                    .keyboardShortcut(.defaultAction)
                    .disabled(parsed.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 420)
        .onDrop(of: [.fileURL, .image], isTargeted: $dropping) { QRImport.fromDrop($0, finish) }
        .onAppear {
            // Test copies: FIVET_SSO_ADD=<key> opens this sheet with the key in it (for pictures).
            if let key = ProcessInfo.processInfo.environment["FIVET_SSO_ADD"] { secretText = key }
            DispatchQueue.main.async { focus = .secret }   // ready to paste the moment the sheet opens
        }
    }

    /// One line about what is in the field: what is wrong, or the code it makes.
    @ViewBuilder private var answer: some View {
        if let problem {
            Label(problem, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
        } else if parsed.count > 1 {
            Text("This link holds \(parsed.count) accounts. You choose which to add next.").foregroundStyle(.secondary)
        } else if let secret = parsed.first?.secret {
            TimelineView(.periodic(from: Date(timeIntervalSince1970: 0), by: 1)) { ctx in
                let now = TOTP.code(secret: secret, at: ctx.date) ?? ""
                Label("Code now: \(String(now.prefix(3))) \(String(now.suffix(3))). It should match your authenticator app.", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
            }
        }
    }
}
