import SwiftUI

#if !DISTRIBUTION
/// `FiveT --check-sso [qr.png…]`: the SSO store against a throwaway FIVET_DATA_DIR. Prints PASS/FAIL lines.
enum SSOCheck {
    static func run(pictures: [String]) -> Int32 {
        guard let dir = ProcessInfo.processInfo.environment["FIVET_DATA_DIR"], !dir.isEmpty else {
            print("FAIL: set FIVET_DATA_DIR to an empty throwaway folder first"); return 2
        }
        var failed = 0
        func check(_ ok: Bool, _ what: String) { print((ok ? "PASS " : "FAIL ") + what); if !ok { failed += 1 } }
        let store = SSOStore.shared
        let conns = ConnectionStore.shared

        store.entries = []
        let a = SSOEntry(name: "Office", account: "x: a", secret: "JBSWY3DPEHPK3PXPJBSWY3DP", shortcut: KeyShortcut(keyCode: 19, modifiers: KeyShortcut.control | KeyShortcut.command))
        let b = SSOEntry(name: "Bank", secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        store.entries = [a, b]
        let backup: Data
        do { backup = try conns.backupData() } catch { print("FAIL backupData: \(error)"); return 1 }
        check(!backup.isEmpty && backup.prefix(8) == Data("FIVETBK1".utf8), "backup is a sealed .fivet file")
        check(!String(decoding: backup, as: UTF8.self).contains(a.secret), "the secret is not readable in the backup file")

        // Restore on a "new Mac": no codes yet.
        store.entries = []
        do { let msg = try conns.restore(from: backup); check(msg.contains("2 SSO code(s) added"), "restore says 2 SSO codes added (\(msg))") }
        catch { check(false, "restore threw \(error)") }
        check(store.entries.count == 2, "2 codes back after restore (\(store.entries.count))")
        let back = store.entries.first { $0.secret == a.secret }
        check(back?.name == "Office" && back?.account == "x: a" && back?.shortcut == a.shortcut, "name, account and shortcut survived")
        check(store.entries.first { $0.secret == b.secret }?.shortcut == nil, "a code with no shortcut stays without one")

        // Restoring again must not duplicate anything.
        _ = try? conns.restore(from: backup)
        check(store.entries.count == 2, "a second restore adds nothing (\(store.entries.count))")

        // A code already here with a different shortcut, and an incoming code whose shortcut is taken.
        store.entries = [SSOEntry(name: "Mine", secret: "MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK", shortcut: a.shortcut)]
        _ = try? conns.restore(from: backup)
        check(store.entries.count == 3, "merge keeps the existing code and adds the 2 new (\(store.entries.count))")
        check(store.entries.first { $0.secret == a.secret }?.shortcut == nil, "an incoming shortcut already in use is dropped")
        check(store.entries.first { $0.name == "Mine" }?.shortcut == a.shortcut, "the existing code keeps its shortcut")
        let data = try? Data(contentsOf: store.fileURL)
        check(data.map { String(decoding: $0, as: UTF8.self).contains("Mine") } == true, "sso.json was written at once")

        // A backup with no SSO codes (older FiveT) restores without touching the codes.
        store.entries = []
        let empty = try? conns.backupData()
        store.entries = [b]
        if let empty { _ = try? conns.restore(from: empty) }
        check(store.entries.count == 1, "a backup with no SSO codes leaves the codes alone")

        // FiveT's other files ride along: a network name and a Smart Connect result come back on a "new Mac",
        // and a second restore adds nothing (this Mac's own data wins).
        let names = conns.directory.appendingPathComponent("network-names.json")
        let smart = conns.directory.appendingPathComponent("smart-connect.json")
        try? Data(#"{"net-test":"Home"}"#.utf8).write(to: names)
        try? Data(#"{"net-test|00000000-0000-0000-0000-000000000001":{"score":80}}"#.utf8).write(to: smart)
        let full = try? conns.backupData()
        try? FileManager.default.removeItem(at: names)
        try? FileManager.default.removeItem(at: smart)
        if let full {
            let msg = (try? conns.restore(from: full)) ?? ""
            check(msg.contains("1 network name(s)") && msg.contains("1 Smart Connect result(s)"), "restore brings back a network name and a Smart Connect result (\(msg))")
            check(MainActor.assumeIsolated { NetworkIdentity.shared.names["net-test"] } == "Home", "the network name is in use after restore")
            check((try? Data(contentsOf: smart)).map { String(decoding: $0, as: UTF8.self).contains("net-test") } == true, "smart-connect.json was written")
            let again = (try? conns.restore(from: full)) ?? ""
            check(!again.contains("Also:"), "a second restore adds no names or results (\(again))")
        } else { check(false, "backupData with the extra files") }

        // A backup from before settings version 2 with the kill switch on: restored with it off, like a settings file from then.
        if let old = try? BackupFile.seal(Data(#"{"version":1,"killSwitch":true,"connections":[]}"#.utf8)) {
            _ = try? conns.restore(from: old)
            check(!conns.killSwitch, "an old backup does not turn the kill switch back on")
        }
        // The same for Open Some Filtered Sites Directly, which 1.36.0 (version 3) had turned on; a newer backup keeps the choice.
        for (version, on) in [(4, true), (3, false)] {
            _ = try? conns.restore(from: Data(#"{"version":\#(version),"serverlessSites":true,"connections":[]}"#.utf8))
            check(conns.serverlessSites == on, "a version \(version) backup with Open Some Filtered Sites Directly on restores it \(on ? "on" : "off")")
        }

        // Report #15: the countdown ring made SwiftUI lay the whole window out on every frame, half a core for as long as
        // Settings was open, also hidden. Six codes in a form, in a window behind everything and off the screen.
        SettingsRouter.shared.tab = .sso
        let window = NSWindow(contentRect: NSRect(x: -3000, y: -3000, width: 720, height: 540), styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: Form { ForEach(0..<6, id: \.self) { _ in CodeCountdown(); CodeReadout(secret: a.secret) } }.formStyle(.grouped))
        window.orderBack(nil)
        func rings(_ v: NSView) -> [Int] { ((v as? RingArc.ArcView)?.shown).map { [$0] } ?? v.subviews.flatMap(rings) }
        func right(_ shown: [Int]) -> Bool { shown.count == 6 && shown.allSatisfy { let off = abs($0 - TOTP.secondsRemaining()); return off <= 2 || off >= 28 } }
        RunLoop.main.run(until: Date().addingTimeInterval(2))
        let cpu = clock(), started = Date()
        RunLoop.main.run(until: started.addingTimeInterval(8))
        let load = Double(clock() - cpu) / Double(CLOCKS_PER_SEC) / Date().timeIntervalSince(started) * 100
        let shown = rings(window.contentView!), shownRight = right(shown)
        // Out of sight they rest, and are right again as soon as somebody can see them.
        var seen: [Bool] = []
        let watch = SettingsRouter.shared.seen(.sso).sink { seen.append($0) }
        SettingsRouter.shared.onScreen = false
        RunLoop.main.run(until: Date().addingTimeInterval(1))
        let rest = rings(window.contentView!)
        RunLoop.main.run(until: Date().addingTimeInterval(4))
        let rested = rings(window.contentView!)
        SettingsRouter.shared.onScreen = true
        RunLoop.main.run(until: Date().addingTimeInterval(1.5))
        let again = rings(window.contentView!), againRight = right(again)
        SettingsRouter.shared.tab = .general
        watch.cancel()
        window.close()
        check(seen == [true, false, true, false], "the codes are in sight only on their own tab of a visible window (\(seen))")
        if CGDisplayIsAsleep(CGMainDisplayID()) == 0 {
            check(shownRight, "six rings show the seconds left (\(shown))")
            check(rest.count == 6 && rested == rest || TOTP.secondsRemaining() > 24, "out of sight they rest (\(rest) then \(rested))")
            check(againRight, "back in sight they are right again (\(again))")
            check(load < 5, String(format: "six running countdowns take under 5%% of a core (%.1f%%)", load))
        } else { print("SKIP countdowns not measured: SwiftUI draws nothing while the display sleeps") }

        // The Add sheet's one Paste button: a key or link goes to the field, a picture is read as a QR code, also when text
        // rides along with it. On a clipboard of its own, never the user's.
        let pb = NSPasteboard(name: .init("fivet-check-sso-\(getpid())"))
        func pasted(_ text: String?, _ image: NSImage?) -> String {
            pb.clearContents()
            pb.writeObjects([text.map { $0 as NSString }, image].compactMap { $0 as? NSPasteboardWriting })
            do {
                switch try QRImport.paste(from: pb) {
                case .text(let t): return "text " + t
                case .picture(let r): return "picture " + r.accounts.map(\.secret).joined(separator: ",")
                }
            } catch { return "error" }
        }
        let link = "otpauth://totp/Office:jane?secret=\(a.secret)&issuer=Office"
        let qr = SharedVPN.qrCode(link).map { code in
            NSImage(size: NSSize(width: 400, height: 400), flipped: false) { all in
                NSColor.white.setFill(); all.fill()
                NSGraphicsContext.current?.cgContext.interpolationQuality = .none
                NSGraphicsContext.current?.cgContext.draw(code, in: all.insetBy(dx: 40, dy: 40)); return true
            }
        }
        check(qr != nil && pasted(nil, qr) == "picture \(a.secret)", "a copied QR picture is read")
        check(pasted("qr-code.png", qr) == "picture \(a.secret)", "a QR picture with its file name as text is read as the picture")
        check(pasted(" \(a.secret)\n", qr) == "text \(a.secret)", "a key goes to the field, also with a picture next to it")
        check(pasted(link, nil) == "text \(link)", "a link goes to the field")
        check(pasted("hello", nil) == "text hello", "other text goes to the field, which says what is wrong with it")
        check(pasted(nil, nil) == "error", "an empty clipboard is an error")
        pb.releaseGlobally()

        for path in pictures {
            guard let image = NSImage(contentsOf: URL(fileURLWithPath: path)) else { check(false, "\(path) is not a picture"); continue }
            do {
                let accounts = try OTPAuthImport.accounts(in: image)
                print("INFO \(path): \(accounts.count) account(s): " + accounts.map(\.label).joined(separator: " | "))
                for acc in accounts { print("INFO   \(acc.label) code now \(TOTP.code(secret: acc.secret) ?? "?")") }
            } catch { check(false, "\(path): \((error as? OTPAuthImport.Failure)?.message ?? "\(error)")") }
        }
        store.entries = []
        store.flush()
        print(failed == 0 ? "ALL PASS" : "\(failed) FAILED")
        return failed == 0 ? 0 : 1
    }
}
#endif
