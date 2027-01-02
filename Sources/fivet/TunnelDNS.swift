import Foundation
import SystemConfiguration

/// A full tunnel's DNS (V2Ray, Outline, WireGuard, OpenVPN) as the Mac's, through a network service of FiveT's own.
///
/// - The tunnel way (helper `dns-set`): that service is the tunnel. It becomes the Mac's main network, so the default
///   route moves from Wi-Fi to the tunnel, and back when the VPN ends.
/// - The network way (`dns-set-lan`): that service names the Wi-Fi or Ethernet card and router the Mac uses anyway. Only
///   the DNS changes. The traffic goes through the tunnel all the same, by the tunnel's own routes, which are more exact
///   than the default one. WireGuard's `wg-quick` and Tunnelblick work like this.
///
/// NetBird ties its connections to the card of the default route and rebuilds them all when that card changes. With the
/// tunnel way every start and end of a VPN did that, and the company's DNS came back about 14 s after the VPN did
/// (report 30, 2026-12-28). So while NetBird is connected FiveT uses the network way, and the tunnel way whenever
/// anything about it is in doubt: names must resolve before NetBird has to be quick.
///
/// Everything but the pure functions runs on `queue`.
final class TunnelDNS: @unchecked Sendable {
    static let shared = TunnelDNS()

    /// Every split-DNS and full-tunnel-DNS helper call (add/remove/dns-set/dns-clear) runs on this one
    /// serial queue, in the order it was dispatched: on the global concurrent queue a quick connect
    /// then disconnect could run the clear before the set finished, leaving a resolver pointed at a
    /// tunnel that is already gone.
    let queue = DispatchQueue(label: "fivet.dns", qos: .utility)

    /// The network card the Mac's main network is on, as the helper prints it: "en0 192.0.2.7 192.0.2.1".
    struct Card: Equatable {
        let interface: String, address: String, router: String
        init?(_ line: String) {
            let p = line.split(separator: " ").map(String.init)
            guard p.count == 3, p[0].hasPrefix("en"), VPNManager.isIPv4(p[1]), VPNManager.isIPv4(p[2]) else { return nil }
            (interface, address, router) = (p[0], p[1], p[2])
        }
    }

    typealias Services = [String: [String: Any]]
    private struct Tunnel { let tag: String, name: String, interface: String, address: String, servers: [String] }

    private var active: (tunnel: Tunnel, card: Card)?   // the VPN whose DNS is set the network way
    private var provenOn: Card?                         // names were looked up that way on this card
    private var blamed = 0                              // times names failed that way and then worked the other way, since the last proof
    private var store: SCDynamicStore?                  // says when a network service changes

    // MARK: Set and clear (on `queue`)

    /// `card`: nil when the tunnel is the Mac's main network.
    func set(tag: String, name: String, interface: String, address: String, servers: [String]) -> (status: Int32, output: String, card: Card?) {
        active = nil
        let t = Tunnel(tag: tag, name: name, interface: interface, address: address, servers: servers)
        guard !VPNManager.netbirdServerIPs.isEmpty else { let r = tunnelWay(t); return (r.status, r.output, nil) }
        let why: String
        switch blamed >= Self.mostBlame ? .failure(Doubt("names failed the network way \(blamed) times")) : networkWay(t) {
        case .success(let card):
            Diag.event("dns.primary", ["name": name, "way": "network", "card": card.interface, "proven": provenOn == card])
            return (0, "", card)
        case .failure(let e): why = e.why
        }
        let r = tunnelWay(t)
        Diag.event("dns.primary", ["name": name, "way": "tunnel", "why": why, "ok": r.status == 0])
        return (r.status, r.output, nil)
    }

    func clear(tag: String) -> (status: Int32, output: String) {
        if active?.tunnel.tag == tag { active = nil }
        return helper(["dns-clear", tag])
    }

    /// One time can be a slow server that answered the last try; after the second FiveT keeps to the tunnel until it starts again.
    private static let mostBlame = 2

    private struct Doubt: Error { let why: String; init(_ why: String) { self.why = why } }

    private func networkWay(_ t: Tunnel) -> Result<Card, Doubt> {
        guard Self.inside(t.servers) else { return .failure(Doubt("the VPN's DNS server has a public address")) }
        guard watch() else { return .failure(Doubt("macOS does not say when the network changes")) }
        let r = helper(["dns-set-lan", t.tag] + t.servers)
        guard r.status == 0, let card = r.output.split(separator: "\n").compactMap({ Card(String($0)) }).last else {
            return .failure(Doubt("helper: \(r.output.trimmed.suffix(80)) (\(r.status))"))
        }
        // macOS takes the service over within milliseconds.
        var tries = 0
        while !Self.inPlace(Self.value("State:/Network/Global/IPv4"), tag: t.tag, card: card) {
            tries += 1
            if tries > 20 { return .failure(Doubt("not the main network after 1 s")) }
            usleep(50_000)
        }
        active = (t, card)
        // The network may have gone between the helper's look and the watch.
        guard Self.has(card, in: Self.services()) else { active = nil; return .failure(Doubt("network changed")) }
        // A name in the Mac's DNS memory would prove nothing.
        if provenOn != card { VPNManager.emptyDNSCache(["name": t.name, "for": "dns.primary"]) }
        return .success(card)
    }

    private func tunnelWay(_ t: Tunnel) -> (status: Int32, output: String) {
        helper(["dns-set", t.tag, t.interface, t.address] + t.servers)
    }

    /// The VPN that is up goes on with the tunnel as the Mac's main network, as FiveT always did.
    private func useTunnel(_ why: String) {
        guard let t = active?.tunnel else { return }
        active = nil
        let r = tunnelWay(t)
        Log.shared.write("[\(t.name)] DNS: the tunnel is the Mac's main network now (\(why))" + (r.status == 0 ? "" : ", which failed (\(r.status)): \(r.output.trimmed)"),
                         level: r.status == 0 ? .info : .error)
        Diag.event("dns.primary", ["name": t.name, "way": "tunnel", "why": why, "ok": r.status == 0])
    }

    private func helper(_ args: [String]) -> (status: Int32, output: String) {
        Setup.run("/usr/bin/sudo", ["-n", Setup.resolverHelperPath] + args)
    }

    // MARK: Proof (from any other thread)

    /// The last VPN that came up needed its DNS set the tunnel way.
    var wasToBlame: Bool { queue.sync { blamed > 0 } }

    /// Does the network way work on this Mac? Shown by `works`, a check that looks names up. Until it has been shown on this
    /// network, a VPN that fails its check gets one more the tunnel way: only when that one passes was the network way to blame.
    /// Returns whether the VPN works. `last`: no other try follows.
    func prove(_ tag: String?, last: Bool, _ works: () -> Bool) -> Bool {
        let ok = works()
        guard let tag else { return ok }
        if ok {
            queue.async { if let a = self.active, a.tunnel.tag == tag { (self.provenOn, self.blamed) = (a.card, 0) } }
            return true
        }
        let doubted = last && queue.sync { () -> Bool in
            guard let a = active, a.tunnel.tag == tag, provenOn != a.card else { return false }
            useTunnel("no answer yet")
            return true
        }
        guard doubted else { return false }
        Thread.sleep(forTimeInterval: 0.5)
        guard works() else { return false }
        queue.async {
            self.blamed += 1
            Log.shared.write("DNS: no answer with Wi-Fi as the Mac's main network, and one with the tunnel (\(self.blamed) of \(Self.mostBlame) before FiveT keeps to the tunnel)")
            Diag.event("dns.primary.blamed", ["count": self.blamed])
        }
        return true
    }

    // MARK: The network changed

    /// With Wi-Fi gone, FiveT's service would still name its card and router: the Mac would think it has a network.
    /// shortcut: the next VPN start goes back to the network way, not the next network; worth it if the daily review
    /// counts many "network changed".
    private func networkMoved() {
        guard let card = active?.card, !Self.has(card, in: Self.services()) else { return }
        useTunnel("network changed")
    }

    private func watch() -> Bool {
        if store != nil { return true }
        var context = SCDynamicStoreContext()   // no pointer: there is one TunnelDNS, and it is never freed
        guard let s = SCDynamicStoreCreate(nil, "FiveT DNS" as CFString, { _, _, _ in TunnelDNS.shared.networkMoved() }, &context),
              SCDynamicStoreSetNotificationKeys(s, nil, [Self.servicePattern] as CFArray),
              SCDynamicStoreSetDispatchQueue(s, queue) else { return false }
        store = s
        return true
    }

    // MARK: What macOS says about the network

    private static let servicePattern = "State:/Network/Service/[^/]+/IPv4"
    /// FiveT's own services: with the network way one names the Wi-Fi card too, and is not a network.
    static func isOwn(_ key: String) -> Bool { key.contains("/app.fivet.") }

    static func allServices() -> Services {
        SCDynamicStoreCopyMultiple(SCDynamicStoreCreate(nil, "FiveT" as CFString, nil, nil), nil, [servicePattern] as CFArray) as? Services ?? [:]
    }
    /// The Mac's network services without FiveT's own.
    static func services() -> Services { allServices().filter { !isOwn($0.key) } }

    private static func value(_ key: String) -> [String: Any] { SCDynamicStoreCopyValue(nil, key as CFString) as? [String: Any] ?? [:] }

    static func has(_ card: Card, in services: Services) -> Bool {
        services.contains { key, s in
            !isOwn(key) && s["InterfaceName"] as? String == card.interface && s["Router"] as? String == card.router
                && (s["Addresses"] as? [String])?.contains(card.address) == true
        }
    }

    /// DNS servers only the tunnel reaches. A public one would answer over Wi-Fi too, so a name that goes around the VPN
    /// would look fine to `prove`.
    static func inside(_ servers: [String]) -> Bool {
        servers.allSatisfy { $0 == V2RayConfig.tunGateway || VPNManager.isPrivateOrLocal($0) }
    }

    static func inPlace(_ global: [String: Any], tag: String, card: Card) -> Bool {
        global["PrimaryService"] as? String == "app.fivet.\(tag)" && global["PrimaryInterface"] as? String == card.interface
            && global["Router"] as? String == card.router
    }

    /// The DNS servers Wi-Fi or Ethernet itself gave, while one of FiveT's services names that card: `scutil --dns` lists the
    /// VPN's servers for the card then. nil: no such service, `scutil --dns` is right.
    static func networkDNS() -> [String]? { networkDNS(allServices(), dns: value) }

    static func networkDNS(_ all: Services, dns: (String) -> [String: Any]) -> [String]? {
        func onCard(_ s: [String: Any]) -> Bool { (s["InterfaceName"] as? String)?.hasPrefix("en") == true }
        guard all.contains(where: { isOwn($0.key) && onCard($0.value) }) else { return nil }
        var servers: [String] = []
        for (key, _) in all.filter({ !isOwn($0.key) && onCard($0.value) }).sorted(by: { $0.key < $1.key }) {
            let id = key.split(separator: "/")[3]
            // Servers typed in by hand (Setup) win over the network's own (State), as in macOS.
            let found = ["Setup", "State"].compactMap { dns("\($0):/Network/Service/\(id)/DNS")["ServerAddresses"] as? [String] }.first { !$0.isEmpty }
            for ip in found ?? [] where VPNManager.isIPAddress(ip) && !ip.contains("%") && !servers.contains(ip) { servers.append(ip) }
        }
        return servers
    }
}
