import Foundation
import Combine
import SwiftUI
import AppKit
import ServiceManagement

/// Persists connections + app settings to
/// ~/Library/Application Support/fivet/connections.json (mode 0600).
final class ConnectionStore: ObservableObject {
    static let shared = ConnectionStore()

    @Published var connections: [Connection] { didSet { persist() } }
    @Published var showNameInMenuBar: Bool { didSet { persist() } }
    @Published var menuBarIcon: MenuBarIcon.Style { didSet { persist() } }
    /// Detailed log: openfortivpn runs with -v, which prints a line per packet (~70 a second); that was most of
    /// FiveT's CPU and wrote ~360 MB a day (2026-12-22). So both switches turn themselves off: `logSwitchHours`.
    @Published var verboseLogging: Bool { didSet {
        if verboseLogging != oldValue { verboseLoggingUntil = verboseLogging ? Date().addingTimeInterval(Self.logSwitchHours.detailed * 3600) : nil }
        persist()
    } }
    /// Keep openfortivpn's per-packet "pppd ---> gateway" trace lines (thousands per minute).
    @Published var verbosePackets: Bool { didSet {
        if verbosePackets != oldValue { verbosePacketsUntil = verbosePackets ? Date().addingTimeInterval(Self.logSwitchHours.packets * 3600) : nil }
        persist()
    } }
    static let logSwitchHours = (detailed: 24.0, packets: 1.0)
    /// When Detailed log / packet traces switch themselves off (also after a restart of FiveT).
    @Published var verboseLoggingUntil: Date? { didSet { persist(); armLogSwitches() } }
    @Published var verbosePacketsUntil: Date? { didSet { persist(); armLogSwitches() } }
    private var logOffTimer: Timer?

    /// Switches Detailed log / packet traces off once their time is up, now or later. Main thread.
    func armLogSwitches() {
        logOffTimer?.invalidate(); logOffTimer = nil
        let now = Date()
        // Each switch-off sets its end time to nil, whose didSet calls this again for the other switch: return.
        if verbosePackets, let u = verbosePacketsUntil, u <= now { logSwitchExpired("Include packet traces"); verbosePackets = false; return }
        if verboseLogging, let u = verboseLoggingUntil, u <= now { logSwitchExpired("Detailed log"); verboseLogging = false; return }
        guard let next = [verbosePackets ? verbosePacketsUntil : nil, verboseLogging ? verboseLoggingUntil : nil].compactMap({ $0 }).min() else { return }
        let t = Timer(fire: next, interval: 0, repeats: false) { [weak self] _ in self?.armLogSwitches() }
        RunLoop.main.add(t, forMode: .common)
        logOffTimer = t
    }

    private func logSwitchExpired(_ name: String) {
        Log.shared.write("\(name) switched itself off (Settings → General → Troubleshooting): it costs CPU and disk; "
                         + "a tunnel that is up keeps its detail until it reconnects")
        Diag.event("log.switch.off", ["name": name])
    }
    /// Block the Mac's internet while a VPN that carries all traffic is down without having been switched off.
    @Published var killSwitch: Bool { didSet { persist() } }
    /// Anti Ban (AntiBan.swift): Claude and Claude Code (on for everyone), ChatGPT and Codex (off) reach the internet
    /// only through a VPN.
    @Published var antiBanClaude: Bool { didSet { persist() } }
    @Published var antiBanChatGPT: Bool { didSet { persist() } }
    var antiBan: Bool { antiBanClaude || antiBanChatGPT }
    /// The settings file's revision. 2 (1.35): the kill switch went off for everyone and Anti Ban for Claude on, once.
    /// 3 (1.36.0): Open Some Filtered Sites Directly went on for everyone, once. 4: it goes off again for everyone, once,
    /// and stays off until the user turns it on (the maintainer's decision, 2026-12-30).
    static let settingsVersion = 4
    /// A settings file written before `settingsVersion` (an empty or missing file is a new Mac: nothing to change).
    /// A copy started with FIVET_DATA_DIR (test copies and the QA lab), never the installed app.
    static var testCopy: Bool {
        #if DISTRIBUTION
        return false
        #else
        return !(ProcessInfo.processInfo.environment["FIVET_DATA_DIR"] ?? "").isEmpty
        #endif
    }
    static func needsMigration(fileVersion: Int?, hasFile: Bool) -> Bool { hasFile && (fileVersion ?? 1) < settingsVersion }
    /// A VPN that stays down after a few reconnect tries hands over to the next VPN in the list.
    @Published var autoFailover: Bool { didSet { persist() } }
    /// V2Ray and Outline as a local SOCKS proxy only, nothing routed. "VPN for Chosen Apps" was removed for users
    /// (2026-12-20): only a test copy (the Smart Connect lab, Tools/qa-smart-connect.py) still runs it; see `testCopy`.
    @Published var appsOnly: Bool { didSet { persist() } }
    @Published var vpnApps: [String] { didSet { persist() } }
    /// Smart Connect: the VPNs the user switched off (saved connections and the built-in rows, by id). Off rather than
    /// on, so a VPN added later takes part without a visit to the tab.
    @Published var smartOff: Set<UUID> { didSet { persist() } }
    /// V2Ray and Outline: .ir names and Iranian addresses skip the server and go direct.
    @Published var bypassIran: Bool { didSet { persist() } }
    /// V2Ray and Outline: these domains (and their subdomains) also skip the server, like .ir names. Applies at the next connect.
    @Published var bypassDomains: [String] { didSet { persist() } }
    /// V2Ray and Outline: the sites in `V2RayConfig.serverlessDomains` skip the server and go out directly, their TLS
    /// hello split so the filter cannot read the name (Serverless for Iran). On by default: those sites see the user's own address.
    @Published var serverlessSites: Bool { didSet { persist() } }
    /// V2Ray and Outline: names on FiveT's ad and tracker list are not looked up or connected to. On by default.
    /// Applies at the next connect.
    @Published var adBlock: Bool { didSet { persist() } }
    /// Local SOCKS5 proxy on 127.0.0.1:1090 whose connections always leave over Wi-Fi/Ethernet, around the VPN.
    @Published var directProxy: Bool { didSet {
        if !directProxy { directProxyUntil = nil }
        persist(); DirectProxy.shared.set(on: directProxy)
    } }
    /// When set, the direct proxy switches itself off at this time (also after a restart of FiveT).
    @Published var directProxyUntil: Date? { didSet { persist(); DirectProxy.shared.arm() } }
    /// Share VPN (SharedVPN): the network it was switched on in; nil: off. A backup does not switch it on elsewhere.
    @Published var shareNetwork: String? { didSet { persist(); MainActor.assumeIsolated { SharedVPN.shared.update() } } }
    @Published var sharePassword: String { didSet { persist() } }
    /// The secret inside the QR code. Never the typed password: that one crosses the Wi-Fi readable.
    @Published var shareKey: String { didSet { persist() } }
    /// Settings → General → MCP: run the MCP server so assistants can control the app.
    @Published var mcpEnabled: Bool { didSet { persist() } }
    /// Updates download in the background and install when no tunnel is up.
    var autoUpdate: Bool { true }   // always on for everyone since 1.34.2 (the maintainer's decision); no switch

    /// A host name for bypass_domains: lower case, letters/digits/hyphens in dot-separated labels, at least one dot.
    static func cleanDomain(_ raw: String) -> String? {
        let d = raw.trimmingCharacters(in: .whitespaces).lowercased()
        let labels = d.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, d.count <= 253, labels.allSatisfy({ l in
            !l.isEmpty && l.count <= 63 && !l.hasPrefix("-") && !l.hasSuffix("-")
                && l.unicodeScalars.allSatisfy { ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "-" }
        }) else { return nil }
        return d
    }

    let directory: URL
    let fileURL: URL
    private var isLoading = true
    private var pendingSave: DispatchWorkItem?

    private struct FileFormat: Codable {
        var version: Int = ConnectionStore.settingsVersion
        var showNameInMenuBar: Bool = true
        var menuBarIcon: MenuBarIcon.Style?   // nil: a file from before the choice, or a style this FiveT does not have
        var verboseLogging: Bool = false
        var verbosePackets: Bool = false
        var killSwitch: Bool = false
        var antiBanClaude: Bool = true
        var antiBanChatGPT: Bool = false
        var autoFailover: Bool = false
        var appsOnly: Bool = false
        var vpnApps: [String] = []
        var smartOff: Set<UUID> = []
        var bypassDomains: [String] = []
        var serverlessSites: Bool = false
        var adBlock: Bool = true
        var directProxy: Bool = false
        var directProxyUntil: Date?
        var shareNetwork: String?
        var sharePassword: String = ""
        var shareKey: String = ""
        var verboseLoggingUntil: Date?
        var verbosePacketsUntil: Date?
        var bypassIran: Bool?   // nil: a file from before this was one setting for all connections
        var mcpEnabled: Bool = true
        var connections: [Connection] = []
        /// Connections in the file that could not be read. Not saved: CodingKeys leaves it out.
        var unreadable = 0
        /// Only in a .fivet backup: the SSO tab's codes (connections.json never holds them, sso.json does).
        var ssoCodes: [SSOEntry]?
        /// Only in a .fivet backup: FiveT's other files (`backupFiles`) as they are on disk, by file name.
        var files: [String: Data]?
        /// Only in a .fivet backup: switches kept outside connections.json.
        var startAtLogin: Bool?
        var hiddenSwitches: [String: Bool]?

        private enum CodingKeys: String, CodingKey {
            case version, showNameInMenuBar, menuBarIcon, verboseLogging, verbosePackets, killSwitch, antiBanClaude, antiBanChatGPT, autoFailover, appsOnly, vpnApps, smartOff, bypassIran, bypassDomains, serverlessSites, adBlock, directProxy, directProxyUntil, shareNetwork, sharePassword, shareKey, verboseLoggingUntil, verbosePacketsUntil, mcpEnabled, connections, ssoCodes, files, startAtLogin, hiddenSwitches
        }
        /// One list entry that decodes to nil instead of failing the whole file.
        private struct Lossy: Decodable {
            let value: Connection?
            init(from decoder: Decoder) throws { value = try? Connection(from: decoder) }
        }

        init() {}
        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            version = try c.decodeIfPresent(Int.self, forKey: .version) ?? 1
            showNameInMenuBar = try c.decodeIfPresent(Bool.self, forKey: .showNameInMenuBar) ?? true
            menuBarIcon = try? c.decodeIfPresent(MenuBarIcon.Style.self, forKey: .menuBarIcon)
            verboseLogging = try c.decodeIfPresent(Bool.self, forKey: .verboseLogging) ?? false
            verbosePackets = try c.decodeIfPresent(Bool.self, forKey: .verbosePackets) ?? false
            killSwitch = try c.decodeIfPresent(Bool.self, forKey: .killSwitch) ?? false
            antiBanClaude = try c.decodeIfPresent(Bool.self, forKey: .antiBanClaude) ?? true
            antiBanChatGPT = try c.decodeIfPresent(Bool.self, forKey: .antiBanChatGPT) ?? false
            autoFailover = try c.decodeIfPresent(Bool.self, forKey: .autoFailover) ?? false
            appsOnly = try c.decodeIfPresent(Bool.self, forKey: .appsOnly) ?? false
            vpnApps = try c.decodeIfPresent([String].self, forKey: .vpnApps) ?? []
            smartOff = try c.decodeIfPresent(Set<UUID>.self, forKey: .smartOff) ?? []
            bypassIran = try c.decodeIfPresent(Bool.self, forKey: .bypassIran)
            bypassDomains = try c.decodeIfPresent([String].self, forKey: .bypassDomains) ?? []
            serverlessSites = try c.decodeIfPresent(Bool.self, forKey: .serverlessSites) ?? false
            adBlock = try c.decodeIfPresent(Bool.self, forKey: .adBlock) ?? true
            directProxy = try c.decodeIfPresent(Bool.self, forKey: .directProxy) ?? false
            directProxyUntil = try? c.decodeIfPresent(Date.self, forKey: .directProxyUntil)
            shareNetwork = try? c.decodeIfPresent(String.self, forKey: .shareNetwork)
            sharePassword = try c.decodeIfPresent(String.self, forKey: .sharePassword) ?? ""
            shareKey = try c.decodeIfPresent(String.self, forKey: .shareKey) ?? ""
            verboseLoggingUntil = try? c.decodeIfPresent(Date.self, forKey: .verboseLoggingUntil)
            verbosePacketsUntil = try? c.decodeIfPresent(Date.self, forKey: .verbosePacketsUntil)
            mcpEnabled = try c.decodeIfPresent(Bool.self, forKey: .mcpEnabled) ?? true
            // One connection FiveT cannot read (written by a newer version, say) must not cost the others.
            let all = try c.decodeIfPresent([Lossy].self, forKey: .connections) ?? []
            connections = all.compactMap(\.value)
            unreadable = all.count - connections.count
            ssoCodes = try? c.decodeIfPresent([SSOEntry].self, forKey: .ssoCodes)
            files = try? c.decodeIfPresent([String: Data].self, forKey: .files)
            startAtLogin = try? c.decodeIfPresent(Bool.self, forKey: .startAtLogin)
            hiddenSwitches = try? c.decodeIfPresent([String: Bool].self, forKey: .hiddenSwitches)
        }
    }

    private init() {
        let fm = FileManager.default
        let base = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        var dir = base.appendingPathComponent("fivet", isDirectory: true)
        #if !DISTRIBUTION
        // Test copies (fivet-test-copy skill) keep their connections away from the real app's.
        if let test = ProcessInfo.processInfo.environment["FIVET_DATA_DIR"], !test.isEmpty {
            dir = URL(fileURLWithPath: test, isDirectory: true)
        }
        #endif
        directory = dir
        fileURL = directory.appendingPathComponent("connections.json")
        try? fm.createDirectory(at: directory, withIntermediateDirectories: true,
                                attributes: [.posixPermissions: 0o700])

        var loaded = FileFormat()
        var seeded = false
        let data = try? Data(contentsOf: fileURL)
        if let data, let f = try? JSONDecoder().decode(FileFormat.self, from: data) {
            loaded = f
        } else {
            loaded.connections = Connection.seeds
            seeded = true
        }
        // A file that is there but cannot be read (damaged, or partly from a newer FiveT) is kept under
        // another name before the save below replaces it: it holds the user's connections and passwords.
        var setAside: String?
        if let data, !data.isEmpty, seeded || loaded.unreadable > 0 {
            let name = "connections.unreadable-\(Int(Date().timeIntervalSince1970)).json"
            if fm.createFile(atPath: directory.appendingPathComponent(name).path, contents: data, attributes: [.posixPermissions: 0o600]) {
                setAside = name
            }
        }
        // Connections saved with blank lines pasted into their fields (a field shows only the first
        // line, so no one saw them) are repaired once here and saved again below.
        var repaired: [(name: String, fields: [String])] = []
        for i in loaded.connections.indices {
            let fields = loaded.connections[i].cleanPastedFields()
            if !fields.isEmpty { repaired.append((loaded.connections[i].name, fields)) }
        }
        connections = loaded.connections
        showNameInMenuBar = loaded.showNameInMenuBar
        menuBarIcon = loaded.menuBarIcon ?? .disguise
        verboseLogging = loaded.verboseLogging
        verbosePackets = loaded.verbosePackets
        killSwitch = loaded.killSwitch
        antiBanClaude = loaded.antiBanClaude
        antiBanChatGPT = loaded.antiBanChatGPT
        // Once, for everyone (the maintainer's decision, 2026-12-20): the kill switch off, even where it was on, and
        // Anti Ban for Claude on, ChatGPT off. A file from before has version 1 (or none).
        let migrate = Self.needsMigration(fileVersion: loaded.version, hasFile: data?.isEmpty == false)
        if migrate && loaded.version < 2 { killSwitch = false; antiBanClaude = true; antiBanChatGPT = false }
        autoFailover = loaded.autoFailover
        appsOnly = Self.testCopy && loaded.appsOnly   // a user's old "VPN for Chosen Apps" ends here: the whole Mac uses the VPN
        vpnApps = Self.testCopy ? loaded.vpnApps : []
        smartOff = loaded.smartOff
        // It used to be set per connection: on, unless every V2Ray connection had it off.
        let v2ray = loaded.connections.filter(\.isV2Ray)
        bypassIran = loaded.bypassIran ?? (v2ray.isEmpty || v2ray.contains(where: \.v2rayIranDirect))
        bypassDomains = loaded.bypassDomains
        serverlessSites = loaded.serverlessSites && !(migrate && loaded.version < 4)
        adBlock = loaded.adBlock
        directProxy = loaded.directProxy
        shareNetwork = loaded.shareNetwork
        sharePassword = loaded.sharePassword
        shareKey = loaded.shareKey
        directProxyUntil = loaded.directProxyUntil
        // A switch saved on without an end time (before 1.34.3.3) gets its full time from now.
        verboseLoggingUntil = loaded.verboseLogging ? loaded.verboseLoggingUntil ?? Date().addingTimeInterval(Self.logSwitchHours.detailed * 3600) : nil
        verbosePacketsUntil = loaded.verbosePackets ? loaded.verbosePacketsUntil ?? Date().addingTimeInterval(Self.logSwitchHours.packets * 3600) : nil
        mcpEnabled = loaded.mcpEnabled
        isLoading = false
        if seeded || migrate || !repaired.isEmpty || loaded.unreadable > 0 { save() }
        if migrate { Log.shared.write("settings: " + (loaded.version < 2 ? "the Kill Switch is now off and Anti Ban is on for Claude; " : "")
                                      + "Open Some Filtered Sites Directly is now off (a one-time change in this version)") }
        if data?.isEmpty == false, seeded || loaded.unreadable > 0 {
            Log.shared.write("connections.json could not be read"
                             + (seeded ? "" : " in full (\(loaded.unreadable) connection(s) left out)")
                             + (setAside.map { "; the file as it was is kept as \($0)" } ?? ", and no copy of it could be kept"), level: .error)
        }
        for r in repaired {
            Log.shared.write("[\(r.name)] cleaned the pasted text in its saved \(r.fields.joined(separator: ", "))")
        }
    }

    /// Saves shortly after the last change, not on every one: typing in Settings changes
    /// `connections` with each keystroke, and each save rewrites the whole file. Main thread only.
    func persist() {
        guard !isLoading else { return }
        pendingSave?.cancel()
        let work = DispatchWorkItem { [weak self] in self?.save() }
        pendingSave = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5, execute: work)
    }

    /// Writes a change that is still waiting (at quit).
    func flush() {
        guard let work = pendingSave else { return }
        work.cancel()
        save()
    }

    private func snapshot() -> FileFormat {
        var f = FileFormat()
        f.showNameInMenuBar = showNameInMenuBar
        f.menuBarIcon = menuBarIcon
        f.verboseLogging = verboseLogging
        f.verbosePackets = verbosePackets
        f.killSwitch = killSwitch
        f.antiBanClaude = antiBanClaude
        f.antiBanChatGPT = antiBanChatGPT
        f.autoFailover = autoFailover
        f.appsOnly = appsOnly
        f.vpnApps = vpnApps
        f.smartOff = smartOff
        f.bypassIran = bypassIran
        f.bypassDomains = bypassDomains
        f.serverlessSites = serverlessSites
        f.adBlock = adBlock
        f.directProxy = directProxy
        f.directProxyUntil = directProxyUntil
        f.shareNetwork = shareNetwork
        f.sharePassword = sharePassword
        f.shareKey = shareKey
        f.verboseLoggingUntil = verboseLoggingUntil
        f.verbosePacketsUntil = verbosePacketsUntil
        f.mcpEnabled = mcpEnabled
        f.connections = connections
        return f
    }

    private func encoded(_ f: FileFormat) throws -> Data {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try enc.encode(f)
    }

    private func save() {
        pendingSave = nil
        do {
            try encoded(snapshot()).write(to: fileURL, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
        } catch {
            Log.shared.write("ERROR saving connections.json: \(error)", level: .error)
        }
    }

    // MARK: Backup file (.fivet)

    /// FiveT's files besides connections.json and sso.json that a backup carries: the NetBird login, the names given to
    /// networks, Smart Connect's measurements and history, and the Windscribe/Express Max scans. Left out on purpose: login-failures.json
    /// (a restored count could block a login) and caches FiveT fills again by itself (windscribe-servers.json, learned addresses).
    static let backupFiles = ["netbird.json", "network-names.json", "network-rules.json", "smart-connect.json", "smart-history.json", "windscribe-max.json", "expressvpn-max.json"]
    /// Switches kept in UserDefaults, set only with `defaults write`.
    static let hiddenSwitches = ["smartClassic", "diagnostics", "smartHistoryActs"]

    /// Every connection (with its saved passwords and one-time-code secrets), every setting and FiveT's other
    /// files, as the bytes of a .fivet file: connections.json's format, encrypted (see BackupFile).
    func backupData() throws -> Data {
        var f = snapshot()
        let codes = SSOStore.shared.entries
        if !codes.isEmpty { f.ssoCodes = codes }
        var files: [String: Data] = [:]
        for name in Self.backupFiles {
            if let d = try? Data(contentsOf: directory.appendingPathComponent(name)) { files[name] = d }
        }
        f.files = files
        f.startAtLogin = SMAppService.mainApp.status == .enabled
        f.hiddenSwitches = Dictionary(uniqueKeysWithValues: Self.hiddenSwitches.map { ($0, UserDefaults.standard.bool(forKey: $0)) })
        return try BackupFile.seal(encoded(f))
    }

    /// The parts of a backup kept outside connections.json. The NetBird login replaces this Mac's; names, measurements and
    /// scans are added only for networks this Mac has none for (its own are newer). Returns what came in, for the user.
    private func restoreExtras(_ f: FileFormat) -> [String] { MainActor.assumeIsolated { restoreExtrasOnMain(f) } }   // restore runs on the main thread

    @MainActor private func restoreExtrasOnMain(_ f: FileFormat) -> [String] {
        var parts: [String] = []
        let files = f.files ?? [:]
        if let d = files["netbird.json"], let a = try? JSONDecoder().decode(NetBird.Account.self, from: d), a.complete {
            NetBird.shared.account = a
            parts.append("the NetBird login")
        }
        if let d = files["network-names.json"], let names = try? JSONDecoder().decode([String: String].self, from: d) {
            let new = names.filter { NetworkIdentity.shared.names[$0.key] == nil && !$0.value.trimmed.isEmpty }
            for (key, name) in new { NetworkIdentity.shared.setName(name, for: key, onlyIfNew: true) }
            if !new.isEmpty { parts.append("\(new.count) network name(s)") }
        }
        if let d = files["network-rules.json"] {
            let n = NetworkRules.shared.restore(d)
            if n > 0 { parts.append("\(n) network rule(s)") }
        }
        if let d = files["smart-connect.json"] {
            let n = SmartConnect.shared.restoreRemembered(d)
            if n > 0 { parts.append("\(n) Smart Connect result(s)") }
        }
        if let d = files["smart-history.json"], SmartLearner.shared.restore(d) { parts.append("Smart Connect's history") }
        for m in [WindscribeMax.windscribe, WindscribeMax.express] {
            if let d = files[m.backend.fileName] {
                let n = m.restoreProfiles(d)
                if n > 0 { parts.append("\(m.backend.title) scans of \(n) network(s)") }
            }
        }
        if let on = f.startAtLogin, on != (SMAppService.mainApp.status == .enabled) {
            do {
                if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
                parts.append("Start at login \(on ? "on" : "off")")
            } catch { Log.shared.write("import: could not turn Start at login \(on ? "on" : "off"): \(error)", level: .error) }
        }
        for (key, on) in f.hiddenSwitches ?? [:] where Self.hiddenSwitches.contains(key) { UserDefaults.standard.set(on, forKey: key) }
        return parts
    }

    /// Reads a .fivet file: its settings replace this Mac's, its connections are added (one with the
    /// same id as a saved connection replaces it). Throws, changing nothing, when it is not a FiveT file.
    /// Returns what happened, as a sentence for the user.
    func restore(from data: Data) throws -> String {
        var f: FileFormat
        let plain = try BackupFile.open(data)
        do { f = try JSONDecoder().decode(FileFormat.self, from: plain) }
        catch { throw NSError(domain: "fivet", code: 1, userInfo: [NSLocalizedDescriptionKey: "This is not a FiveT settings file."]) }
        // A backup from before this version gets the same one-time change as a settings file from then.
        if f.version < 2 { f.killSwitch = false; f.antiBanClaude = true; f.antiBanChatGPT = false }
        if f.version < 4 { f.serverlessSites = false }
        var added = 0, replaced = 0
        var list = connections
        for c in f.connections {
            if let i = list.firstIndex(where: { $0.id == c.id }) { list[i] = c; replaced += 1 } else { list.append(c); added += 1 }
        }
        connections = list
        showNameInMenuBar = f.showNameInMenuBar
        menuBarIcon = f.menuBarIcon ?? menuBarIcon
        verboseLogging = f.verboseLogging
        verbosePackets = f.verbosePackets
        if killSwitch != f.killSwitch { killSwitch = f.killSwitch; VPNManager.shared.killSwitchChanged() }
        if antiBanClaude != f.antiBanClaude || antiBanChatGPT != f.antiBanChatGPT {
            antiBanClaude = f.antiBanClaude; antiBanChatGPT = f.antiBanChatGPT; AntiBan.apply()
        }
        autoFailover = f.autoFailover
        smartOff = f.smartOff
        bypassIran = f.bypassIran ?? bypassIran
        bypassDomains = f.bypassDomains
        serverlessSites = f.serverlessSites
        adBlock = f.adBlock
        directProxy = f.directProxy
        directProxyUntil = f.directProxyUntil
        mcpEnabled = f.mcpEnabled
        Log.shared.write("imported a .fivet file: \(added) connection(s) added, \(replaced) replaced, \(f.unreadable) unreadable")
        let codes = SSOStore.shared.merge(f.ssoCodes ?? [])
        if codes > 0 { Log.shared.write("imported \(codes) SSO code(s) from the .fivet file") }
        let extras = restoreExtras(f)
        if !extras.isEmpty { Log.shared.write("imported from the .fivet file: \(extras.joined(separator: ", "))") }
        return "Imported \(added) new and \(replaced) updated connection(s) and the settings."
            + (codes > 0 ? " \(codes) SSO code(s) added." : "")
            + (extras.isEmpty ? "" : " Also: \(extras.joined(separator: ", ")).")
            + (f.unreadable > 0 ? " \(f.unreadable) could not be read (made by a newer FiveT?)." : "")
    }

    func connection(id: UUID) -> Connection? {
        connections.first { $0.id == id }
    }

    /// A connection named by a person or a program (MCP tools, the CLI, fivet:// links): the exact
    /// name ignoring case first, then the id, then a name that starts with it, if only one does.
    static func find(_ raw: String, in conns: [Connection]) -> Connection? {
        let q = raw.trimmed
        guard !q.isEmpty else { return nil }
        // The saved name trimmed too: a connection saved as " VPN" could not be reached by any name.
        if let c = conns.first(where: { $0.name.trimmed.caseInsensitiveCompare(q) == .orderedSame }) { return c }
        if let id = UUID(uuidString: q), let c = conns.first(where: { $0.id == id }) { return c }
        let prefix = conns.filter { $0.name.lowercased().hasPrefix(q.lowercased()) }
        return prefix.count == 1 ? prefix[0] : nil
    }

    /// Only the exact name (ignoring case) or the id: a saved fivet:// link must not reach another
    /// connection after a rename, and a web page must not reach one by a single letter.
    static func findExact(_ raw: String, in conns: [Connection]) -> Connection? {
        let q = raw.trimmed
        guard !q.isEmpty else { return nil }
        if let c = conns.first(where: { $0.name.trimmed.caseInsensitiveCompare(q) == .orderedSame }) { return c }   // a saved " VPN" too
        if let id = UUID(uuidString: q) { return conns.first { $0.id == id } }
        return nil
    }

    func update(_ c: Connection) {
        if let i = connections.firstIndex(where: { $0.id == c.id }) {
            connections[i] = c
        }
    }

    /// Changes one field of the stored copy without clobbering others with a stale snapshot.
    func mutate(id: UUID, _ change: (inout Connection) -> Void) {
        if let i = connections.firstIndex(where: { $0.id == id }) {
            change(&connections[i])
        }
    }

    @discardableResult
    func add() -> Connection {
        let c = Connection()
        connections.append(c)
        return c
    }

    /// Adds a connection made elsewhere (an imported OpenVPN profile).
    @discardableResult
    func add(_ c: Connection) -> Connection {
        connections.append(c)
        return c
    }

    func remove(id: UUID) {
        connections.removeAll { $0.id == id }
    }

    func binding(for id: UUID) -> Binding<Connection> {
        Binding(
            get: { self.connections.first { $0.id == id } ?? Connection() },
            set: { new in
                if let i = self.connections.firstIndex(where: { $0.id == id }) {
                    // Every edit in Settings passes here: a paste with blank lines is cleaned at once.
                    var c = new
                    let breaks = c.lineBreakCount
                    c.cleanPastedFields()
                    self.connections[i] = c
                    // SwiftUI does not put a different value into a field while it is being edited, so
                    // the field would keep showing the paste (its last line, which is empty) until it
                    // is left. Ending the edit shows the cleaned text now. Only the edit that removed
                    // line breaks does this: one that is left in a password must not take the focus
                    // away at every keystroke.
                    if c.lineBreakCount < breaks { DispatchQueue.main.async { NSApp.keyWindow?.makeFirstResponder(nil) } }
                }
            }
        )
    }
}
