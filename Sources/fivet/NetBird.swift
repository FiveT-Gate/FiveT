import Foundation
import Combine

/// NetBird (the mesh VPN) as a built-in row of the VPN tab. FiveT drives the `netbird` command line of the NetBird
/// app that is installed on this Mac; its own root service does the tunnel, so FiveT needs no helper for it.
/// What FiveT adds is the login: when NetBird wants its SSO login (first time, or the session ended), FiveT opens the
/// login page in a hidden web view and types the saved email, password and one-time code (NetBirdLogin), so nobody
/// pastes them. Before the session ends it renews it (`netbird login --extend`), which keeps the tunnel up.
@MainActor
final class NetBird: ObservableObject {
    static let shared = NetBird()
    static let rowID = UUID(uuidString: "57D1B5C0-0000-4000-8000-00000000AAA4")!
    /// NetBird's own logo (the icon of its app, 128 px) in Resources, for the row and the header.
    static let logoResource = "netbird-logo"

    /// What the user typed in; saved in FiveT's folder next to connections.json (mode 0600), like a Forti login.
    struct Account: Codable, Equatable {
        var email = ""
        var password = ""
        /// Base32 secret of the one-time codes (empty: the login page asks for none).
        var totpSecret = ""
        /// Renew the session before it ends, and log in again by itself when it has ended.
        var keepLoggedIn = true
        var complete: Bool { !email.isEmpty && !password.isEmpty }
    }

    struct State: Equatable {
        /// The daemon's word: Connected, Connecting, Idle, NeedsLogin, LoginFailed, SessionExpired.
        var daemon: String
        var address = ""
        var name = ""
        var profile = ""
        var server = ""
        var sessionEnds: Date?
        var peers = ""
        var connected: Bool { daemon == "Connected" }
        var connecting: Bool { daemon == "Connecting" }
        var needsLogin: Bool { ["NeedsLogin", "LoginFailed", "SessionExpired"].contains(daemon) }
    }

    struct Notice: Equatable { var text: String; var isError: Bool }

    @Published var account: Account { didSet { if account != oldValue { save() } } }
    /// nil until NetBird has answered once, or when its service is not running.
    @Published private(set) var state: State? {
        didSet { connectingSince = state?.connecting == true ? connectingSince ?? ProcessInfo.processInfo.systemUptime : nil }
    }
    /// The uptime when it began to connect, by itself or asked to; nil when it is not connecting.
    private(set) var connectingSince: TimeInterval?
    @Published private(set) var asked = false
    @Published private(set) var busy: String?
    /// The menu bar icon blinks while this is true: a Connect, Disconnect or login the user asked for (not the quiet renewal FiveT does by itself).
    @Published private(set) var animates = false
    @Published var notice: Notice?

    var connected: Bool { state?.connected == true }
    var installed: Bool { Self.binary != nil }

    /// The command line: Homebrew (either prefix) or inside the NetBird app.
    nonisolated static let binary: String? = ["/opt/homebrew/bin/netbird", "/usr/local/bin/netbird", "/Applications/NetBird.app/Contents/MacOS/netbird"]
        .first { FileManager.default.isExecutableFile(atPath: $0) }

    private let fileURL: URL
    private var timer: Timer?
    private var task: Task<Void, Never>?
    private var login: NetBirdLogin?
    /// When the last automatic login (renew or sign-in) failed: no new try for half an hour, so a wrong password is not sent over and over.
    private var autoFailedAt: Date?

    private init() {
        fileURL = ConnectionStore.shared.directory.appendingPathComponent("netbird.json")
        if let data = try? Data(contentsOf: fileURL), let a = try? JSONDecoder().decode(Account.self, from: data) { account = a } else { account = Account() }
        // One look every 2 minutes (cheap: one command), only when NetBird is installed and a login is saved.
        let t = Timer(timeInterval: 120, repeats: true) { [weak self] _ in Task { @MainActor in self?.tick() } }
        RunLoop.main.add(t, forMode: .common)
        timer = t
        Task { await refresh() }
    }

    private func save() {
        do {
            try JSONEncoder().encode(account).write(to: fileURL, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
        } catch { Log.shared.write("NetBird: could not save the login: \(error)", level: .error) }
    }

    // MARK: Command line

    struct Output { var status: Int32; var text: String }

    /// Runs `netbird args…` to its end (off the main thread).
    nonisolated static func run(_ args: [String], timeout: TimeInterval = 20) async -> Output {
        guard let bin = binary else { return Output(status: 127, text: "NetBird is not installed.") }
        return await Task.detached {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: bin)
            p.arguments = args
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = pipe
            do { try p.run() } catch { return Output(status: 126, text: "\(error)") }
            let killer = DispatchWorkItem { if p.isRunning { p.terminate() } }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: killer)
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            killer.cancel()
            return Output(status: p.terminationStatus, text: String(decoding: data, as: UTF8.self))
        }.value
    }

    /// The host names of NetBird's own servers (management, signal, relays) in `netbird status --json`.
    nonisolated static func serverHosts(_ json: String) -> [String] {
        guard let data = json.data(using: .utf8), let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return [] }
        var urls = ["management", "signal"].compactMap { (o[$0] as? [String: Any])?["url"] as? String }
        urls += ((o["relays"] as? [String: Any])?["details"] as? [[String: Any]] ?? []).compactMap { $0["uri"] as? String }
        // "rels://host:443", "stun:host:3478", "https://host:443": the part between the scheme and the port.
        let hosts = urls.compactMap { u -> String? in
            let rest = u.split(separator: ":", maxSplits: 1).last.map { $0.drop(while: { $0 == "/" }) } ?? ""
            let host = rest.split(separator: ":").first.map(String.init) ?? ""
            return host.range(of: "^[A-Za-z0-9][A-Za-z0-9.-]*$", options: .regularExpression) != nil ? host.lowercased() : nil
        }
        return Array(Set(hosts)).sorted()
    }

    /// What to ask NetBird's own DNS to see it answer (beta log): its address, the last usable one of the NetBird network
    /// (100.92.255.254 in 100.92.0.0/16), and the first company domain it serves. NetBird's "available" flag stays "0/2"
    /// for a minute after a wake while the DNS answers fine (2026-12-19), so the beta log asks for real.
    nonisolated static func dnsProbe(_ json: String) -> (server: String, host: String)? {
        guard let data = json.data(using: .utf8), let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let cidr = o["netbirdIp"] as? String,
              let host = (o["dnsServers"] as? [[String: Any]])?.lazy.compactMap({ ($0["domains"] as? [String])?.first }).first
        else { return nil }
        let parts = cidr.split(separator: "/").map(String.init)
        guard parts.count == 2, NetTools.isIPv4(parts[0]), let bits = Int(parts[1]), (8...30).contains(bits) else { return nil }
        let ip = parts[0].split(separator: ".").reduce(UInt32(0)) { $0 << 8 | UInt32($1)! }
        let last = (ip | (UInt32.max >> UInt32(bits))) - 1
        return ([24, 16, 8, 0].map { String(last >> UInt32($0) & 255) }.joined(separator: "."), host)
    }

    /// How many of NetBird's DNS server groups answer, as "available/total" (beta log).
    nonisolated static func dnsHealth(_ json: String) -> String? {
        guard let data = json.data(using: .utf8), let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let groups = o["dnsServers"] as? [[String: Any]], !groups.isEmpty else { return nil }
        return "\(groups.filter { ($0["error"] as? String ?? "").isEmpty }.count)/\(groups.count)"
    }

    /// What NetBird's links to its peers do (beta log). NetBird goes on calling a peer connected while nothing comes from it.
    struct Link: Equatable {
        var peers: String               // connected/total
        var silent: Int                 // connected, but no WireGuard handshake for `silentAfter` s
        var relayed: Int
        var handshake: Int?             // age in seconds of the newest one
        var received: Int
        var relays: String              // available/total
        var management: Bool, signal: Bool
        var allSilent: Bool { silent > 0 && peers.hasPrefix("\(silent)/") }
    }
    /// WireGuard shakes hands every 2 minutes while anything is sent, and gives a session up after 3.
    static let silentAfter = 180

    nonisolated static func link(_ json: String, now: Date = Date()) -> Link? {
        guard let data = json.data(using: .utf8), let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let peers = o["peers"] as? [String: Any], let all = peers["details"] as? [[String: Any]] else { return nil }
        let up = all.filter { $0["status"] as? String == "Connected" }
        let ages = up.map { p -> Int in
            let t = p["lastWireguardHandshake"] as? String ?? ""
            let at = ISO8601DateFormatter.withFraction.date(from: t) ?? ISO8601DateFormatter().date(from: t)
            return at.map { Int(now.timeIntervalSince($0)) } ?? .max
        }
        let relays = o["relays"] as? [String: Any]
        func connected(_ key: String) -> Bool { (o[key] as? [String: Any])?["connected"] as? Bool ?? false }
        return Link(peers: "\(up.count)/\(all.count)", silent: ages.filter { $0 > silentAfter }.count,
                    relayed: up.filter { $0["connectionType"] as? String == "Relayed" }.count, handshake: ages.filter { $0 < 31_536_000 }.min(),   // "never" is the year 1
                    received: all.reduce(0) { $0 + ($1["transferReceived"] as? Int ?? 0) },
                    relays: "\(relays?["available"] as? Int ?? 0)/\(relays?["total"] as? Int ?? 0)",
                    management: connected("management"), signal: connected("signal"))
    }

    /// Parses `netbird status --json`.
    nonisolated static func parse(_ json: String) -> State? {
        guard let data = json.data(using: .utf8), let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let daemon = o["daemonStatus"] as? String else { return nil }
        var s = State(daemon: daemon)
        s.address = (o["netbirdIp"] as? String) ?? ""
        s.name = (o["fqdn"] as? String) ?? ""
        s.profile = (o["profileName"] as? String) ?? ""
        s.server = ((o["management"] as? [String: Any])?["url"] as? String) ?? ""
        if let t = o["sessionExpiresAt"] as? String { s.sessionEnds = ISO8601DateFormatter.withFraction.date(from: t) ?? ISO8601DateFormatter().date(from: t) }
        if let peers = o["peers"] as? [String: Any], let total = peers["total"] as? Int, let up = peers["connected"] as? Int { s.peers = "\(up) of \(total)" }
        return s
    }

    func refresh() async {
        guard installed else { state = nil; asked = true; return }
        let out = await Self.run(["status", "--json"])
        state = out.status == 0 ? Self.parse(out.text) : nil
        asked = true
        if state?.connected != true, !VPNManager.netbirdServerIPs.isEmpty { DispatchQueue.global(qos: .utility).async { VPNManager.forgetNetBirdServers() } }
    }

    // MARK: Connect, disconnect, renew

    /// Connect: `netbird up`, with the login typed by FiveT when NetBird asks for one.
    func connect() { start("Connecting…") { await $0.runLogin(["up", "--no-browser", "--interface-name", "utun101"], doing: "connect") } }

    /// Log in again now, without ending the tunnel.
    func renew(auto: Bool = false) { start("Renewing the login…", animates: !auto) { await $0.runLogin(["login", "--extend", "--no-browser"], doing: "renew") } }

    func disconnect() { start("Disconnecting…") { me in
        let out = await Self.run(["down"], timeout: 30)
        if out.status != 0 { me.notice = Notice(text: "NetBird did not disconnect: \(out.text.trimmingCharacters(in: .whitespacesAndNewlines))", isError: true) }
        Log.shared.write("NetBird: disconnected")
        DispatchQueue.global(qos: .utility).async { VPNManager.forgetNetBirdServers() }
    } }

    func cancel() { login?.stop(); task?.cancel() }

    private func start(_ what: String, animates blink: Bool = true, _ work: @escaping (NetBird) async -> Void) {
        guard busy == nil else { return }
        animates = blink
        busy = what
        notice = nil
        task = Task { [weak self] in
            guard let self else { return }
            await work(self)
            await self.refresh()
            self.busy = nil
            self.animates = false
        }
    }

    /// Runs a NetBird command that may need the SSO login, and types the login when its page link shows up.
    private func runLogin(_ args: [String], doing: String) async {
        guard let bin = Self.binary else { notice = Notice(text: "NetBird is not installed on this Mac.", isError: true); return }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: bin)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        let collected = Collected()
        let urlFound = AsyncStream<URL>.makeStream()
        pipe.fileHandleForReading.readabilityHandler = { h in
            let d = h.availableData
            guard !d.isEmpty else { return }
            let text = collected.add(String(decoding: d, as: UTF8.self))
            if let u = NetBirdLogin.loginURL(in: text) { urlFound.continuation.yield(u) }
        }
        do { try p.run() } catch {
            notice = Notice(text: "Could not run NetBird: \(error)", isError: true)
            return
        }
        Log.shared.write("NetBird: \(doing) started")
        // The login page link, if NetBird asks for a login: typed in by the driver.
        let watcher = Task { @MainActor [weak self] in
            for await url in urlFound.stream {
                guard let self else { return }
                self.busy = "Logging in…"
                guard self.account.complete else {
                    self.notice = Notice(text: "NetBird wants a login, and no email and password are saved here yet.", isError: true)
                    p.terminate()
                    return
                }
                let d = NetBirdLogin(email: self.account.email, password: self.account.password, secret: self.account.totpSecret)
                self.login = d
                if let failure = await d.run(url: url, until: { !p.isRunning }) {
                    self.notice = Notice(text: failure, isError: true)
                    Log.shared.write("NetBird: login failed: \(failure)", level: .error)
                    if p.isRunning { p.terminate() }
                } else {
                    Log.shared.write("NetBird: login page done")
                }
                self.login = nil
                return
            }
        }
        // Wait for the command to end; a login that never finishes is stopped after 4 minutes.
        let deadline = Date().addingTimeInterval(240)
        while p.isRunning, Date() < deadline, !Task.isCancelled { try? await Task.sleep(nanoseconds: 300_000_000) }
        if p.isRunning { p.terminate() }
        p.waitUntilExit()
        pipe.fileHandleForReading.readabilityHandler = nil
        urlFound.continuation.finish()
        login?.stop()
        _ = await watcher.value
        let text = collected.text.trimmingCharacters(in: .whitespacesAndNewlines)
        if p.terminationStatus != 0, notice == nil {
            notice = Notice(text: Self.shortReason(text), isError: true)
            Log.shared.write("NetBird: \(doing) ended with \(p.terminationStatus): \(Self.shortReason(text))", level: .error)
        } else if p.terminationStatus == 0 {
            Log.shared.write("NetBird: \(doing) done")
            // Up again: its servers go around the V2Ray VPN at once, not at the next 30 s check.
            DispatchQueue.global(qos: .utility).async {
                VPNManager.refreshNetBirdServers(askNetwork: FileManager.default.fileExists(atPath: Setup.killSwitchTokenFile))
            }
        }
    }

    /// The last meaningful line of NetBird's output.
    nonisolated static func shortReason(_ text: String) -> String {
        let line = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.last { !$0.isEmpty }
        return line.map { String($0.prefix(200)) } ?? "NetBird stopped without saying why."
    }

    // MARK: By itself

    /// Every 2 minutes: renews the session when it ends within 3 hours, and signs in again when it has ended.
    private func tick() {
        guard installed, account.complete else { return }
        Task {
            await refresh()
            guard busy == nil, account.keepLoggedIn, let s = state else { return }
            if let t = autoFailedAt, Date().timeIntervalSince(t) < 1800 { return }
            if s.connected, let end = s.sessionEnds, end.timeIntervalSinceNow < 3 * 3600 {
                Log.shared.write("NetBird: the session ends soon, renewing it")
                renew(auto: true)
            } else if s.needsLogin {
                Log.shared.write("NetBird: the session has ended, logging in again")
                connect()
            } else { return }
            while busy != nil { try? await Task.sleep(nanoseconds: 500_000_000) }
            autoFailedAt = (notice?.isError == true) ? Date() : nil
        }
    }

    /// A short line for the panel: "Connected · 100.92.1.2 · login lasts 8 h".
    var summary: String {
        guard let s = state else { return installed ? "NetBird's service did not answer." : "NetBird is not installed." }
        var parts = [s.connected ? "Connected" : s.connecting ? "Connecting" : s.needsLogin ? "Login needed" : "Disconnected"]
        if s.connected, !s.address.isEmpty { parts.append(s.address) }
        if let end = s.sessionEnds, s.connected {
            let h = Int(end.timeIntervalSinceNow / 3600)
            parts.append(end.timeIntervalSinceNow <= 0 ? "login ended" : h >= 1 ? "login lasts \(h) h" : "login ends in \(max(1, Int(end.timeIntervalSinceNow / 60))) min")
        }
        return parts.joined(separator: " · ")
    }
}

/// The text a command wrote so far, shared with the pipe's reader (a different thread).
private final class Collected: @unchecked Sendable {
    private let lock = NSLock()
    private var all = ""
    var text: String { lock.lock(); defer { lock.unlock() }; return all }
    func add(_ s: String) -> String { lock.lock(); defer { lock.unlock() }; all += s; return all }
}

private extension ISO8601DateFormatter {
    static let withFraction: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
}
