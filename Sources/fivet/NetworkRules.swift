import Foundation
import Combine

/// What to do when the Mac comes to a network: Smart Connect, one VPN, or no VPN. Set only by an assistant
/// (`set_network_rule`) and followed without a word (the user's choice, 2026-12-24). A network without a rule: nothing.
struct NetworkRule: Codable, Equatable {
    enum Action: String, Codable { case smartConnect = "smart_connect", connect, vpnOff = "vpn_off" }
    var action: Action
    var vpn: UUID?
    /// The network's name when the rule was made, for a network the Mac is not on now.
    var network: String
    /// VPN off only: the Wi-Fi's own name then, when macOS gave it. Another name now: another network posing as this one.
    var ssid: String?

    /// VPN off takes protection away, so it needs a network that is known for certain: by its router's hardware address
    /// (a key "ip:…" is any network with that router address) and, when both can be read, the same Wi-Fi name.
    static func certain(key: String) -> Bool { !key.hasPrefix("ip:") }
    func mayFollow(key: String, ssid now: String) -> Bool {
        action != .vpnOff || (Self.certain(key: key) && (ssid ?? "").isEmpty == now.isEmpty && (ssid ?? "") == now)
    }

    /// A network's name in a question to the person: one line, no quotes, nothing that could pass for FiveT's own words.
    static func plain(_ name: String) -> String {
        String(String.UnicodeScalarView(name.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0) && !"\"“”".unicodeScalars.contains($0) }).prefix(40))
    }

    enum Step: Equatable { case nothing, smart, connect(UUID), off }

    /// `up`: the internet VPN that is up or on its way (a move to another network reconnects it). Smart Connect is for
    /// a Mac without one; a rule for a VPN that was deleted does nothing.
    func step(up: Bool, ruleVPNUp: Bool, exists: Bool) -> Step {
        switch action {
        case .smartConnect: return up ? .nothing : .smart
        case .connect: return vpn.map { exists && !ruleVPNUp ? .connect($0) : .nothing } ?? .nothing
        case .vpnOff: return up ? .off : .nothing
        }
    }
}

@MainActor
final class NetworkRules {
    static let shared = NetworkRules()
    private var url: URL { ConnectionStore.shared.directory.appendingPathComponent("network-rules.json") }
    private(set) lazy var rules: [String: NetworkRule] = (try? JSONDecoder().decode([String: NetworkRule].self, from: Data(contentsOf: url))) ?? [:]
    private var watch: AnyCancellable?

    /// The network whose arrival was handled last. Kept over a restart of FiveT, so an update never undoes what the
    /// person did by hand since they came to this network.
    private static let handled = "networkRuleHandled"

    func start() {
        guard watch == nil else { return }
        // A few seconds: the tunnels that were up first see the new network themselves.
        watch = NetworkIdentity.shared.$current.compactMap { $0?.key }.removeDuplicates().debounce(for: .seconds(4), scheduler: RunLoop.main)
            .sink { key in MainActor.assumeIsolated { NetworkRules.shared.arrived(key) } }
    }

    private func arrived(_ key: String) {
        guard UserDefaults.standard.string(forKey: Self.handled) != key else { return }
        UserDefaults.standard.set(key, forKey: Self.handled)
        follow(key)
    }

    func follow(_ key: String) {
        guard let rule = rules[key] else { return }
        guard rule.mayFollow(key: key, ssid: NetworkIdentity.shared.current?.ssid ?? "") else {
            Diag.event("network.rule", ["action": rule.action.rawValue, "name": "", "did": false, "why": "not certain it is this network"])
            return Log.shared.write("network rule for \(rule.network): not followed, it is not certain that this is the same network; the VPN stays on")
        }
        let vpn = VPNManager.shared, smart = SmartConnect.shared
        let live = vpn.sessions.filter { $0.phase == .connecting || $0.phase == .connected }.compactMap(\.connectionID)
        let others = live.filter { ConnectionStore.shared.connection(id: $0)?.isOtherVPN == true }
        let builtIn = WindscribeMax.all.filter { $0.status?.isConnected == true }
        let c = rule.vpn.flatMap { ConnectionStore.shared.connection(id: $0) }
        let step = rule.step(up: !others.isEmpty || !builtIn.isEmpty || smart.running, ruleVPNUp: rule.vpn.map(live.contains) == true, exists: c != nil)
        Diag.event("network.rule", ["action": rule.action.rawValue, "name": c?.name ?? "", "did": step != .nothing])
        guard step != .nothing else { return }
        Log.shared.write("network rule for \(rule.network): \(Self.text(rule))")
        switch step {
        case .nothing: break
        case .smart: smart.start(background: true)
        case .connect:
            // Its last login was refused: only the person's own click tries again (a gateway bans after 3).
            guard let c, c.loginFailedAt == nil else { return Log.shared.write("network rule: not connecting, the last login was refused") }
            smart.stop()
            vpn.connect(c)
        case .off:
            smart.stop()
            for id in others { vpn.disconnect(id: id) }
            Task { for m in builtIn { _ = await m.stepAside() } }
        }
    }

    static func text(_ r: NetworkRule) -> String {
        switch r.action {
        case .smartConnect: return "Smart Connect"
        case .connect: return "connect \(r.vpn.flatMap { ConnectionStore.shared.connection(id: $0)?.name } ?? "a deleted VPN")"
        case .vpnOff: return "VPN off"
        }
    }

    func set(_ rule: NetworkRule?, for key: String) {
        rules[key] = rule
        do { try JSONEncoder().encode(rules).write(to: url, options: .atomic) } catch { Log.shared.write("network rules: could not save: \(error)", level: .error) }
    }

    /// A backup's rules, for networks that have none here. Returns how many came in. Never one that turns the VPN off:
    /// the person says yes to that on this Mac, for a network it is on.
    func restore(_ data: Data) -> Int {
        let new = ((try? JSONDecoder().decode([String: NetworkRule].self, from: data)) ?? [:]).filter { rules[$0.key] == nil && $0.value.action != .vpnOff }
        for (k, r) in new { set(r, for: k) }
        return new.count
    }

    /// The network a person means by a name they gave it, its Wi-Fi name, or the name it had when a rule was made.
    func key(named name: String) -> String? {
        let n = name.lowercased(), net = NetworkIdentity.shared
        if let c = net.current, c.name.lowercased() == n { return c.key }
        let found = Set(net.names.filter { $0.value.lowercased() == n }.map(\.key) + rules.filter { $0.value.network.lowercased() == n }.map(\.key))
        return found.count == 1 ? found.first : nil
    }

    func name(_ key: String) -> String {
        let net = NetworkIdentity.shared
        return net.names[key] ?? (net.current?.key == key ? net.current?.name : nil) ?? rules[key]?.network ?? "Network"
    }

    /// For get_settings.
    var described: [[String: Any]] {
        rules.map { ["network": name($0.key), "action": $0.value.action.rawValue, "vpn": $0.value.vpn.flatMap { ConnectionStore.shared.connection(id: $0)?.name } ?? NSNull()] as [String: Any] }
            .sorted { "\($0["network"] ?? "")" < "\($1["network"] ?? "")" }
    }
}
