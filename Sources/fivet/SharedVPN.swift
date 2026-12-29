import AppKit
import CoreImage.CIFilterBuiltins
import Darwin

/// Share VPN: a phone or TV on the same Wi-Fi uses this Mac's VPN (Settings → Sharing, off at first): a phone through a
/// VPN app that scans a QR code (Shadowsocks), a TV through an HTTP proxy with a password. Both are a second Xray, run as the user. It is there only while a VPN carries the
/// Mac's internet, and only on the network it was switched on in. What it sends is tied to the VPN's own network card:
/// a VPN that drops leaves the phone without internet, never on the open line.
@MainActor
final class SharedVPN: ObservableObject {
    static let shared = SharedVPN()
    nonisolated static let port = ConnectionStore.testCopy ? 1092 : 1091, scanPort = ConnectionStore.testCopy ? 1102 : 1101, user = "fivet", noVPN = "Waiting for a VPN."

    /// A test copy has its own port and key, so it never stops the installed app's proxy.
    private static let pidKey = ConnectionStore.testCopy ? "sharePID.test" : "sharePID"

    enum State: Equatable { case off, on(address: String), waiting(String) }
    @Published private(set) var state = State.off

    struct Place: Equatable { var lan: String, card: String }
    private var process: Process?
    private var place: Place?
    private var timer: Timer?
    private var looking = false

    /// Starts, stops or moves the proxy to fit the switch, the network and the VPN; every 5 s while the switch is on.
    func update() {
        guard let home = ConnectionStore.shared.shareNetwork else {
            timer?.invalidate(); timer = nil
            end()
            if state != .off { state = .off; Diag.event("share", ["on": false, "why": "switched off"]) }
            return
        }
        if timer == nil {
            let t = Timer(timeInterval: 5, repeats: true) { _ in MainActor.assumeIsolated { SharedVPN.shared.update() } }
            t.tolerance = 1
            RunLoop.main.add(t, forMode: .common)
            timer = t
        }
        guard !looking else { return }
        looking = true
        let here = NetworkIdentity.shared.current?.key
        Task {
            let found = await Task.detached { Self.place() }.value
            looking = false
            guard ConnectionStore.shared.shareNetwork == home else { return update() }
            guard let here else { return wait("Waiting for a network.") }   // also the first moment after launch
            if here != home { return wait("Paused: this is not the network you switched it on in.") }
            guard let found else { return wait(Self.noVPN) }
            if found != place || process?.isRunning != true { start(found) }
        }
    }

    /// The Mac's address in the local network and the VPN's card. nil: no VPN carries the internet.
    nonisolated private static func place() -> Place? {
        guard let card = VPNManager.outerAddress(toward: "1.1.1.1", port: 443)?.interface, isVPN(card),
              let wifi = NetworkIdentity.physicalInterface(), let lan = VPNManager.localIPv4Addresses()?.first(where: { $0.value == wifi })?.key else { return nil }
        return Place(lan: lan, card: card)
    }

    nonisolated static func isVPN(_ card: String) -> Bool { ["utun", "ppp", "ipsec", "tun", "tap"].contains { card.hasPrefix($0) } }

    private func wait(_ why: String) {
        end()
        guard state != .waiting(why) else { return }
        state = .waiting(why)
        Diag.event("share", ["on": false, "why": why])
    }

    private func end() {
        guard let p = process else { return }
        process = nil; place = nil
        p.terminate()
        UserDefaults.standard.removeObject(forKey: Self.pidKey)
    }

    /// The proxy of a FiveT that crashed still holds the port.
    private func endLeftover() {
        let pid = Int32(UserDefaults.standard.integer(forKey: Self.pidKey))
        guard pid > 0 else { return }
        UserDefaults.standard.removeObject(forKey: Self.pidKey)
        var path = [CChar](repeating: 0, count: 4096)
        guard proc_pidpath(pid, &path, UInt32(path.count)) > 0, String(cString: path).hasSuffix("/Helpers/xray") else { return }
        kill(pid, SIGTERM)
        usleep(200_000)
    }

    private func start(_ at: Place) {
        end()
        endLeftover()
        if ConnectionStore.shared.sharePassword.isEmpty { ConnectionStore.shared.sharePassword = Self.newPassword() }
        if ConnectionStore.shared.shareKey.isEmpty { ConnectionStore.shared.shareKey = Self.newKey() }
        let p = Process(), input = Pipe()
        p.executableURL = URL(fileURLWithPath: Setup.bundledXrayPath)
        p.arguments = ["run", "-c", "stdin:"]
        p.environment = ["PATH": "/usr/bin:/bin"]
        p.standardInput = input
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return wait("Xray could not start.") }
        let w = input.fileHandleForWriting
        _ = fcntl(w.fileDescriptor, F_SETNOSIGPIPE, 1)
        try? w.write(contentsOf: Self.config(at, password: ConnectionStore.shared.sharePassword, key: ConnectionStore.shared.shareKey))   // never on disk or in the arguments
        try? w.close()
        (process, place) = (p, at)
        UserDefaults.standard.set(Int(p.processIdentifier), forKey: Self.pidKey)
        Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            guard process === p else { return }
            guard p.isRunning else { return wait("Port \(Self.port) or \(Self.scanPort) is used by another program.") }
            state = .on(address: at.lan)
            Diag.event("share", ["on": true, "card": at.card])
        }
    }

    /// Letters and digits that cannot be mistaken for each other: it is typed on a phone or with a TV remote.
    nonisolated static func newPassword() -> String {
        let letters = Array("abcdefghjkmnpqrstuvwxyz23456789")
        var random = SystemRandomNumberGenerator()   // the system's secure one
        return String((0..<12).map { _ in letters.randomElement(using: &random)! })
    }

    /// Nobody types this one, and recorded traffic could be guessed at: twice as long.
    nonisolated static func newKey() -> String { newPassword() + newPassword() }

    private nonisolated static let method = "chacha20-ietf-poly1305"

    /// What the QR code holds: a Shadowsocks link, which Outline and v2rayNG add as a server.
    nonisolated static func link(address: String, key: String) -> String {
        let login = Data("\(method):\(key)".utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        return "ss://\(login)@\(address):\(scanPort)#FiveT"
    }

    nonisolated static func qrCode(_ text: String) -> CGImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        guard let small = filter.outputImage else { return nil }
        let image = small.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        return CIContext().createCGImage(image, from: image.extent)
    }

    nonisolated static func config(_ at: Place, password: String, key: String) -> Data {
        // The phone gets the internet, not this Mac or the networks around it.
        let near = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3", "::/0"]
        let c: [String: Any] = [
            "log": ["loglevel": "none"],
            "dns": ["servers": ["localhost"], "queryStrategy": "UseIPv4"],
            "inbounds": [["listen": at.lan, "port": port, "protocol": "http", "settings": ["accounts": [["user": user, "pass": password]]]] as [String: Any],
                         ["listen": at.lan, "port": scanPort, "protocol": "shadowsocks", "settings": ["method": method, "password": key, "network": "tcp,udp"]] as [String: Any]],
            "outbounds": [["tag": "vpn", "protocol": "freedom",
                           // Checked again at the address it dials: a name may answer differently the second time it is looked up.
                           "settings": ["finalRules": [["action": "block", "ip": near], ["action": "allow"]] as [[String: Any]]],
                           "streamSettings": ["sockopt": ["interface": at.card, "domainStrategy": "ForceIPv4"]]] as [String: Any],
                          ["tag": "no", "protocol": "blackhole"]],
            "routing": ["domainStrategy": "IPOnDemand",   // a name is looked up first, so one that points to a near address is refused too
                        "rules": [["type": "field", "ip": near, "outboundTag": "no"] as [String: Any]]],
        ]
        return (try? JSONSerialization.data(withJSONObject: c)) ?? Data()
    }

    func newPasswordNow() {
        ConnectionStore.shared.sharePassword = Self.newPassword()
        ConnectionStore.shared.shareKey = Self.newKey()
        end()
        update()
    }

    func stopForQuit() { timer?.invalidate(); timer = nil; end() }
}
