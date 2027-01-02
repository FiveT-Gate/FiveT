import CoreImage
import Foundation
import Network

/// `FiveT --check-network`: the route and address helpers that reconnect, split DNS and the kill switch rely on
/// (netstat's abbreviated networks, "is this address inside these networks"). Pure functions: no VPN, no root.
enum NetworkCheck {
    /// A web server on 127.0.0.1 that answers every request with 204.
    private final class LocalWeb {
        private let listener: NWListener
        var port: UInt16 { listener.port?.rawValue ?? 0 }
        init?() {
            let p = NWParameters.tcp
            p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
            guard let l = try? NWListener(using: p) else { return nil }
            listener = l
            let ready = DispatchSemaphore(value: 0)
            l.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
            l.newConnectionHandler = { c in
                c.start(queue: .global())
                c.receive(minimumIncompleteLength: 1, maximumLength: 4096) { _, _, _, _ in
                    c.send(content: Data("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".utf8), completion: .contentProcessed { _ in c.cancel() })
                }
            }
            l.start(queue: .global())
            guard ready.wait(timeout: .now() + 3) == .success else { return nil }
        }
        deinit { listener.cancel() }
    }

    static func run() -> Int32 {
        var failed = 0
        func check(_ ok: Bool, _ what: String) { print((ok ? "PASS " : "FAIL ") + what); if !ok { failed += 1 } }
        func norm(_ s: String, _ want: String?) {
            let got = VPNManager.normalizeCIDR(s)
            check(got == want, "normalizeCIDR(\"\(s)\") = \(got ?? "nil"), expected \(want ?? "nil")")
        }
        func covered(_ ip: String, _ cidrs: [String], _ want: Bool) {
            check(VPNManager.ipv4(ip, isCoveredBy: cidrs) == want, "\(ip) \(want ? "is" : "is not") inside \(cidrs)")
        }
        // netstat writes classful networks short; the prefix is implied by how many octets are written.
        norm("192.168.22", "192.168.22.0/24")
        norm("10", "10.0.0.0/8")
        norm("172.16.101/24", "172.16.101.0/24")
        norm("10.1.2.3", "10.1.2.3/32")
        norm("10/33", "10.0.0.0/32")            // a prefix above 32 is clamped
        norm("10/abc", "10.0.0.0/8")            // an unreadable prefix falls back to the implied one
        norm("default", nil)
        norm("300.1.1.1", nil)
        norm("1.2.3.4.5", nil)
        norm("", nil)                           // used to crash: the empty string has no network part
        norm("/24", nil)
        // Kill switch: OpenVPN lines that mean its tunnel is going down (blocked before the routes go), and ones that do not.
        for l in ["[srv] Inactivity timeout (--ping-restart), restarting", "Connection reset, restarting [0]",
                  "SIGTERM[soft,ping-restart] received, process exiting", "Closing TUN/TAP interface",
                  "AUTH: Received control message: 'RESTART'"] {
            check(VPNManager.openVPNGoingDown(l), "going down: \(l)")
        }
        // A failed key renegotiation can leave the tunnel working on its old key: not a reason to block.
        for l in ["Initialization Sequence Completed", "TLS Error: local/remote TLS keys are out of sync", "TLS Error: TLS handshake failed", "Peer Connection Initiated with [AF_INET]1.2.3.4:1194"] {
            check(!VPNManager.openVPNGoingDown(l), "not going down: \(l)")
        }
        // A VPN that keeps going silent hands over to the next one; a recent switch holds it back.
        let now = Date(), at = { (m: Double) in now.addingTimeInterval(-m * 60) }
        check(!VPNManager.tooUnstable(restarts: [at(5), now], now: now, lastFailover: nil), "2 restarts: stay")
        check(VPNManager.tooUnstable(restarts: [at(15), at(5), now], now: now, lastFailover: nil), "3 restarts in 20 min: switch")
        check(!VPNManager.tooUnstable(restarts: [at(30), at(25), now], now: now, lastFailover: nil), "old restarts expire")
        check(!VPNManager.tooUnstable(restarts: [at(15), at(5), now], now: now, lastFailover: at(2)), "cooldown after a switch")
        check(VPNManager.tooUnstable(restarts: [at(15), at(5), now], now: now, lastFailover: at(6)), "cooldown over after 5 min")
        check(VPNManager.tooUnstable(restarts: [at(19.9), at(5), now], now: now, lastFailover: nil), "a restart just inside 20 min counts")
        check(!VPNManager.tooUnstable(restarts: [at(20.1), at(5), now], now: now, lastFailover: nil), "a restart just outside 20 min does not")
        let nbJSON = #"{"netbirdIp": "100.92.222.140/16", "dnsServers": [{"domains": ["corp.example"]}, {"domains": null}]}"#
        check(NetBird.dnsProbe(nbJSON).map { "\($0.server) \($0.host)" } == "100.92.255.254 corp.example", "NetBird DNS probe: its address and a company domain")
        check(NetBird.dnsProbe(#"{"netbirdIp": "100.64.1.2/24", "dnsServers": [{"domains": null}]}"#) == nil, "NetBird DNS probe: no domain, no probe")
        // Three peers, one offline: of the two connected ones one last shook hands 10 s ago, the other 200 s ago.
        let nbPeers = #"{"management": {"connected": true}, "signal": {"connected": false}, "relays": {"total": 2, "available": 1}, "peers": {"total": 3, "connected": 2, "details": [{"status": "Connected", "connectionType": "Relayed", "lastWireguardHandshake": "2026-12-26T06:03:19.759922+03:30", "transferReceived": 100}, {"status": "Connected", "connectionType": "P2P", "lastWireguardHandshake": "2026-12-26T06:00:10+03:30", "transferReceived": 50}, {"status": "Connecting", "lastWireguardHandshake": "0001-01-01T00:00:00Z", "transferReceived": 0}]}}"#
        let nbLink = NetBird.link(nbPeers, now: ISO8601DateFormatter().date(from: "2026-12-26T02:33:30Z")!)
        check(nbLink == NetBird.Link(peers: "2/3", silent: 1, relayed: 1, handshake: 10, received: 150, relays: "1/2", management: true, signal: false), "NetBird link: who is silent although it counts as connected")
        check(NetBird.link("{}") == nil, "NetBird link: a status without peers says nothing")
        let nbNever = NetBird.link(#"{"peers": {"details": [{"status": "Connected", "lastWireguardHandshake": "0001-01-01T00:00:00Z"}, {"status": "Connected"}, {"status": "Idle"}]}}"#)
        check(nbNever?.handshake == nil && nbNever?.silent == 2 && nbNever?.allSilent == true && nbLink?.allSilent == false, "NetBird link: a peer that never shook hands is silent, without an age")
        var spaced = Connection(); spaced.name = " VPN"
        check(ConnectionStore.findExact("VPN", in: [spaced])?.name == " VPN", "a link finds a saved name with a leading space")
        let fast = [Double](repeating: 250, count: 12), mid = [Double](repeating: 800, count: 12)
        check(VPNManager.isSlow(Array(fast.prefix(11)), wasSlow: false) == nil, "slow check: needs 12 probes")
        check(VPNManager.isSlow(fast, wasSlow: false) == false, "slow check: 250 ms is fast")
        check(VPNManager.isSlow(mid, wasSlow: false) == true, "slow check: 800 ms median is slow")
        check(VPNManager.isSlow(Array(fast.prefix(9)) + [2000, 3000, 9999], wasSlow: false) == true, "slow check: 3 of 12 over 1.5 s is slow")
        check(VPNManager.isSlow([Double](repeating: 650, count: 12), wasSlow: true) == true, "slow check: 650 ms does not end a slow spell")
        check(VPNManager.isSlow(Array(fast.prefix(11)) + [2000], wasSlow: true) == false, "slow check: fast again with one stray")
        let abd = UserDefaults(suiteName: "app.fivet.check.antiban")!
        abd.removePersistentDomain(forName: "app.fivet.check.antiban")
        _ = AntiBan.addresses(.chatgpt, learn: ["104.18.32.47"], servers: [], defaults: abd)
        let ab = AntiBan.addresses(.chatgpt, learn: ["192.168.1.5", "198.18.0.7", "not-an-ip", "172.66.0.243"], servers: ["104.18.32.47"], defaults: abd)
        check(ab == ["172.66.0.243"], "Anti Ban keeps learned addresses, drops private, fake-DNS and VPN-server ones: \(ab)")
        let cl = AntiBan.addresses(.claude, learn: [], servers: [], defaults: abd)
        check(cl == ["160.79.104.0/23", "2607:6bc0::/48"], "Anti Ban for Claude: Anthropic's ranges, nothing learned for ChatGPT: \(cl)")
        check(Setup.resolverHelperScript.contains("block return out quick on $i from any to <fivet_ai>"), "the helper's ai-on blocks on Wi-Fi/Ethernet only")
        check(Setup.resolverHelperScript.contains("front) set -- 127.0.0.1 \(SmartDNS.port);;") && Setup.resolverHelperScript.contains("NetBird-(Search|Match)-[0-9]+/DNS"),
              "the helper's netbird-dns points NetBird's every-name entry and its own domain list at the smart DNS")
        abd.removePersistentDomain(forName: "app.fivet.check.antiban")
        check(VPNManager.tooUnstable(restarts: [at(15), at(10), at(5), now], now: now, lastFailover: nil), "4 restarts: still switch")
        check(!VPNManager.tooUnstable(restarts: [], now: now, lastFailover: nil), "no restarts: stay")
        // Remembered server addresses replace a lookup that gave nothing or only private (fake) addresses.
        check(VPNManager.choose(found: [], remembered: ["5.6.7.8"]) == (["5.6.7.8"], true), "remembered: used when DNS gives nothing")
        check(VPNManager.choose(found: ["10.10.34.35"], remembered: ["5.6.7.8"]) == (["5.6.7.8"], true), "remembered: used over a private (fake) answer")
        check(VPNManager.choose(found: ["10.10.34.35"], remembered: nil) == (["10.10.34.35"], false), "remembered: a LAN server with nothing remembered keeps its answer")
        check(VPNManager.choose(found: ["1.2.3.4"], remembered: ["5.6.7.8"]) == (["1.2.3.4"], false), "remembered: a public answer wins")
        check(VPNManager.choose(found: [], remembered: []) == ([], false), "remembered: nothing at all stays nothing")
        // Faster watchdog: V2Ray restarts after 2 misses (each asks 3 sites), the others after 3.
        var xr = Connection(), fo = Connection(); xr.kind = .v2ray; fo.kind = .fortinet
        check(VPNManager.missesToRestart(xr) == 2 && VPNManager.missesToRestart(fo) == 3, "watchdog: misses to restart")
        // Only an answer that came through the VPN says it is alive (reports 14 and 18: NetBird answered for a dead one).
        let tun = V2RayConfig.tunAddress, nb = "100.92.0.9"
        check(VPNManager.judgeTraffic([nil, nil, nb], tunnelIP: tun) == false, "probe: two sites silent, the third answered through NetBird: dead")
        check(VPNManager.judgeTraffic([nil, nil, tun], tunnelIP: tun) == true, "probe: one answer through the VPN is enough, two blocked sites change nothing")
        check(VPNManager.judgeTraffic([nil, nb, nb], tunnelIP: tun) == nil, "probe: one silent site alone never condemns a VPN")
        check(VPNManager.judgeTraffic([nil, nb, nb, nil, nil], tunnelIP: tun) == false, "probe: the spare sites silent too: dead")
        check(VPNManager.judgeTraffic([""], tunnelIP: tun) == true, "probe: an answer macOS gives no address for counts")
        check(VPNManager.judgeTraffic([nb], tunnelIP: nil) == true && VPNManager.judgeTraffic([nil, nil, nil], tunnelIP: nil) == false, "probe: apps-only, any answer counts")
        // macOS refuses plain HTTP to a host Info.plist does not name (error -1022): the site would count as silent for ever.
        let ats = (Bundle.main.infoDictionary?["NSAppTransportSecurity"] as? [String: Any])?["NSExceptionDomains"] as? [String: [String: Any]] ?? [:]
        let refused = (VPNManager.trafficSites + VPNManager.spareSites).compactMap { URL(string: $0)?.host }
            .filter { ats[$0]?["NSExceptionAllowsInsecureHTTPLoads"] as? Bool != true }
        check(refused.isEmpty, "probe: macOS lets every check site through: \(refused)")
        // The same with real requests: a local web server stands in for the site NetBird carries, a closed port for the silent ones.
        if let web = LocalWeb() {
            let here = "http://127.0.0.1:\(web.port)/", closed = "http://127.0.0.1:1/"
            func alive(_ sites: [String], _ spare: [String], _ ip: String) -> Bool { VPNManager.carriesTraffic(sites, spare: spare, timeout: 3, tunnelIP: ip) }
            check(alive([here, closed, closed], [closed], "127.0.0.1"), "probe, real requests: an answer to the tunnel's address: alive")
            check(!alive([here, closed, closed], [], tun), "probe, real requests: an answer to another address: dead")
            check(!alive([here, here, closed], [closed], tun), "probe, real requests: too few can say, the spare sites decide: dead")
            check(alive([here, here, closed], [here], tun), "probe, real requests: one silent site: not called dead")
        } else { check(false, "probe, real requests: the local web server started") }
        // Names the Mac did not find: a failed check empties its DNS memory, or the next VPN fails on the same answer (report 32).
        // 64 letters: too long for a name (63), so macOS says "not found" without the network. https: Info.plist stops plain HTTP.
        let noName = "https://" + String(repeating: "a", count: 64) + ".invalid/"
        var forgot: [Int] = []
        func dead(_ sites: [String]) -> Bool { !VPNManager.carriesTraffic(sites, spare: [], timeout: 3, tunnelIP: tun) { forgot.append($0) } }
        check(dead([noName, noName]) && forgot == [2], "probe: names not found: the DNS memory is emptied once: \(forgot)")
        forgot = []
        check(dead(["http://127.0.0.1:1/", "http://127.0.0.1:1/"]) && forgot.isEmpty, "probe: sites that refuse leave the DNS memory alone")
        // The next VPN does not wait for the "no network" macOS reports for a moment when a full tunnel ends.
        let wifi = ["10.0.0.5": "en0", "127.0.0.1": "lo0"], gone = ["127.0.0.1": "lo0", "100.92.0.9": "utun4", "169.254.3.4": "en7"]
        func due(_ n: Int, _ silent: Bool, _ up: Bool, _ a: [String: String], over: String = "", chain: FailoverChain? = nil, id: UUID = UUID()) -> Bool {
            VPNManager.nextVPNIsDue(attempt: n, after: chain?.retries(id) ?? (silent ? 1 : 3), networkUp: up, addresses: a, ranOver: over)
        }
        check(due(2, true, false, wifi), "failover: \"no network\" with the Wi-Fi address still there does not hold it back")
        check(!due(2, true, false, gone), "failover: the Wi-Fi really gone: waits for it")
        check(due(2, true, false, wifi, over: "10.0.0.5") && !due(2, true, false, wifi, over: "10.0.0.9"), "failover: another card's address is not the network the VPN ran over")
        check(due(2, true, true, wifi) && !due(1, true, true, wifi) && !due(3, false, true, wifi) && due(4, false, true, wifi), "failover: one retry of a VPN that went silent, three of one that dropped")
        // A VPN whose own retry keeps failing is left at once (report 35: 26 to 30 s without internet each time).
        let (bad, noon) = (UUID(), Date(timeIntervalSince1970: 1_800_000_000))
        var own = OwnRetries()
        own.failed(bad, at: noon)
        check(own.hopeless(bad, at: noon) == nil, "failover: one failed retry of its own server proves nothing")
        own.failed(bad, at: noon)
        check(own.hopeless(bad, at: noon.addingTimeInterval(2 * 86_400)) == 2 && own.hopeless(UUID(), at: noon) == nil, "failover: after two in a row that VPN gets no third one")
        check(own.hopeless(bad, at: noon.addingTimeInterval(4 * 86_400)) == nil && own.hopeless(bad, at: noon.addingTimeInterval(-60)) == nil, "failover: after three days (or with a clock set back) it is tried again")
        let restarted = try? JSONDecoder().decode(OwnRetries.self, from: JSONEncoder().encode(own))
        own.failed(bad, at: noon.addingTimeInterval(4 * 86_400))
        check(own.hopeless(bad, at: noon.addingTimeInterval(4 * 86_400)) == 3, "failover: and one more failure is enough then")
        own.worked(bad)
        check(own == OwnRetries() && restarted?.hopeless(bad, at: noon) == 2, "failover: a retry that works clears it; the count survives a restart of FiveT")
        own.failed(bad, at: noon)
        own.failed(bad, at: noon.addingTimeInterval(19 * 86_400))
        check(own.hopeless(bad, at: noon.addingTimeInterval(19 * 86_400)) == nil, "failover: two failed retries weeks apart are not two in a row")
        // A failover that picks a dead server goes on at once (report 43: it stayed on one that never worked, 70 s without internet).
        let (live, dud, spare) = (UUID(), UUID(), UUID())
        var chain = FailoverChain()
        chain.leave(live, started: false, up: 100)
        check(chain.retries(dud) == 0 && due(1, false, true, wifi, chain: chain, id: dud) && !due(1, false, false, gone, chain: chain, id: dud),
              "failover: a VPN it started that does not come up gets no second try, unless the network is gone")
        check(chain.sorted([live, dud, spare]) == [dud, spare, live], "failover: the ones not tried yet come first, in their order")
        chain.leave(dud, started: true, up: 108)
        check(chain.sorted([dud, live, spare]) == [spare, live, dud], "failover: it does not go back to one it just left")
        chain.leave(spare, started: true, up: 116)
        check(chain.sorted([dud, live, spare]) == [live, dud, spare], "failover: all tried: the one that worked last is next")
        check(chain.retries(live) == 1 && !due(1, false, true, wifi, chain: chain, id: live) && due(2, false, true, wifi, chain: chain, id: live),
              "failover: the second time round each one gets a retry")
        check(chain.deadStarts(at: 130, except: spare) == [dud] && chain.deadStarts(at: 172, except: live) == [spare],
              "failover: a server counts as dead only when another VPN came up within a minute of it")
        for up in [130.0, 150, 170, 190] { chain.leave(live, started: true, up: up) }
        check(chain.retries(live) == 3, "failover: and never more than three, however long the internet is gone")
        chain.leave(spare, started: false, up: 900)
        check(chain.origin == spare && chain.retries(live) == 0 && chain.deadStarts(at: 901, except: live).isEmpty, "failover: the next drop starts from nothing")
        check(VPNManager.trafficTries(quick: true, again: true) == 1 && VPNManager.trafficTries(quick: false, again: true) == 2 && VPNManager.trafficTries(quick: false, again: false) == 3,
              "failover: one check of a VPN it started, two at a reconnect, three at a connect by hand")
        // Reports 46 and 51: the longest drops. The early ask is over before the recheck, and only its silence shortens it.
        check(1 + VPNManager.earlyAskTimeout < VPNManager.recheckAfterMiss && VPNManager.probeTimeout(earlySilent: false) == 5
              && (2...3).contains(VPNManager.probeTimeout(earlySilent: true)), "probe: a VPN silent at the early ask too gets a shorter recheck, any other the full one")
        check(!VPNManager.mayDoubtDNS(diedSilently: true, reconnectAttempt: 1, sameNetwork: true), "failover: the retry of a VPN that went silent is not checked twice for its DNS")
        check(VPNManager.mayDoubtDNS(diedSilently: true, reconnectAttempt: 2, sameNetwork: true) && VPNManager.mayDoubtDNS(diedSilently: false, reconnectAttempt: 0, sameNetwork: true)
              && VPNManager.mayDoubtDNS(diedSilently: false, reconnectAttempt: 1, sameNetwork: true), "failover: its second retry, the next VPN and a connect by hand still are")
        check(VPNManager.mayDoubtDNS(diedSilently: true, reconnectAttempt: 1, sameNetwork: false), "failover: its first retry on another network is too")
        // A slow DNS holds up an automatic connect only when there is no address from last time to go on with.
        func goesOn(_ names: [String], tried: Set<String> = [], automatic: Bool = true) -> Bool {
            VPNManager.stopsWaiting(names: names, tried: tried, automatic: automatic) { $0 != "new.example" }
        }
        check(goesOn(["a.example"]) && goesOn(["a.example", "b.example"]), "reconnect: a slow DNS is not waited for when last time's address is known")
        check(!goesOn(["a.example", "new.example"]) && !goesOn(["a.example"], tried: ["a.example"]) && !goesOn([]), "reconnect: it is when that address is unknown or just failed")
        check(!goesOn(["a.example"], automatic: false), "reconnect: and for a person's own click")
        // No other VPN to go to: short waits, or the person sits without internet for nothing (report 26: 60 of 113 s).
        func wait(_ n: Int, alone: Bool, login: Bool = false) -> Double { VPNManager.retryDelay(attempt: n, diedSilently: true, alone: alone, hasLogin: login) }
        check((2...5).map { wait($0, alone: true) } == [5, 5, 5, 5] && wait(13, alone: true) == 60, "reconnect: every 5 s when no other VPN is switched on, slower after two minutes")
        check((1...8).map { wait($0, alone: false) } == [0.5, 10, 20, 30, 40, 50, 60, 60] && wait(4, alone: true, login: true) == 30, "reconnect: the long waits stay with another VPN to go to, and for a VPN with a login")
        // The network came back without its IPv4 address: the try found no name, and the address half a second later waited 10 s (report 41).
        func may(_ since: Double?, notFound: Bool = false, used: Bool = false) -> Bool { VPNManager.networkMayLaunch(since: since, nameNotFound: notFound, used: used) }
        check(may(nil) && may(10) && !may(2.3), "network change: starts a reconnect at most every 10 s")
        check(may(2.3, notFound: true) && !may(2.3, notFound: true, used: true), "network change: one more try at once when the last one found no name, not a second")
        check(VPNManager.isNameNotFound("RESOLVE: Cannot resolve host address: vpn.example:443 (nodename nor servname provided, or not known)")
              && !VPNManager.isNameNotFound("AUTH: Received control message: AUTH_FAILED") && !VPNManager.isNameNotFound("Connection refused") && !VPNManager.isNameNotFound(nil),
              "network change: only a name not found counts as that")
        // The part of an outage the Mac had no network at all.
        var offline = OfflineClock()
        offline.network(up: false, at: 10); offline.network(up: false, at: 12); offline.network(up: true, at: 15)
        offline.network(up: true, at: 16); offline.network(up: false, at: 17); offline.network(up: true, at: 17.4); offline.network(up: false, at: 20)
        check(offline.seconds(from: 12, to: 18) == 3 && offline.seconds(from: 0, to: 30) == 15 && offline.seconds(from: 16, to: 19) == 0,
              "outage: the seconds without any network, also when they began before it or last until its end, without the short gaps")
        // Smart Connect tries again when a run connected nothing: 30 s, 60 s, then every 2 min.
        check([0, 1, 2, 3, 9].map(SmartConnect.retryDelay) == [30, 60, 120, 120, 120], "Smart Connect retry: 30, 60, then 120 s")
        check(SubscriptionUsageTiles.shamsi(Date(timeIntervalSince1970: 1_797_508_800)) == "26 Azar 1405", "subscription end date in the Iranian calendar")   // 2026-12-17 12:00 UTC
        let pin = { (v: String) in ((V2RayConfig.flattened(["settings": [String: Any](), "streamSettings": ["tlsSettings": ["pinnedPeerCertificateChainSha256": [v]]]])["streamSettings"] as? [String: Any])?["tlsSettings"] as? [String: Any]) ?? ["?": 1] }
        check(pin(Array(repeating: "AB", count: 32).joined(separator: ":"))["pinnedPeerCertSha256"] as? String == String(repeating: "ab", count: 32), "certificate pin: written the way Xray reads it")
        check(pin("bm90IGhleA==").isEmpty, "certificate pin: another form is left out, Xray would refuse the whole config")
        check(SmartConnect.retryDelay(round: -1) == 30, "Smart Connect retry: a bad round counts as the first")
        // mKCP: Xray ignores the old "header" and "seed" without a word, so they go to the server as masks (report #53).
        let kcp = { (k: [String: Any], mask: [String: Any]?) -> [[String: String]]? in
            var st: [String: Any] = ["network": "kcp", "kcpSettings": k]
            st["finalmask"] = mask
            let masks = ((V2RayConfig.flattened(["settings": [String: Any](), "streamSettings": st])["streamSettings"] as? [String: Any])?["finalmask"] as? [String: Any])?["udp"] as? [[String: Any]]
            return masks?.map { ($0["settings"] as? [String: String] ?? [:]).merging(["type": $0["type"] as? String ?? ""]) { a, _ in a } }
        }
        let mkcp = "mkcp-legacy"
        check(kcp([:], nil) == nil && kcp(["header": ["type": "none"]], nil) == nil, "mkcp: nothing to add without a header and a seed")
        check(kcp(["seed": "made-up"], nil) == [["type": mkcp, "value": "made-up"]], "mkcp: the seed")
        check(kcp(["header": ["type": "wechat-video"]], nil) == [["type": mkcp, "header": "wechat"], ["type": mkcp]], "mkcp: the header outside, the plain scrambling under it")
        check(kcp(["header": ["type": "srtp"], "seed": "made-up"], nil) == [["type": mkcp, "header": "srtp"], ["type": mkcp, "value": "made-up"]], "mkcp: header and seed")
        check(kcp(["header": ["type": "dns", "domain": "example.com"]], nil)?.first == ["type": mkcp, "header": "dns", "value": "example.com"], "mkcp: the dns header keeps its name")
        check(kcp(["seed": "made-up"], ["udp": [["type": "noise"]]])?.first?["type"] == "noise", "mkcp: masks the server's own config gives stay as they are")
        // Smart Connect with no VPN up: the first pick comes from the scores remembered on this network.
        let (p1, p2, p3) = (UUID(), UUID(), UUID()), today = Date(timeIntervalSince1970: 1_800_000_000)
        func seen(_ id: UUID, _ score: Int?, daysAgo: Double?, siteGap: Int = 0) -> SmartConnect.Remembered {
            (id: id, score: score, speed: nil, web: nil, siteGap: siteGap, at: daysAgo.map { today.addingTimeInterval(-$0 * 86_400) })
        }
        func first(_ all: [SmartConnect.Remembered]) -> [UUID] { SmartConnect.firstPicks(all, now: today) }
        check(first([seen(p1, 40, daysAgo: 1), seen(p2, 80, daysAgo: 6)]) == [p2, p1], "first pick: the best remembered score, then the next")
        check(first([seen(p1, 90, daysAgo: 1), seen(p2, 80, daysAgo: 1), seen(p3, 70, daysAgo: 1)]) == [p1, p2], "first pick: two tries at most")
        check(first([seen(p1, 90, daysAgo: 8), seen(p2, 50, daysAgo: 1)]) == [p2], "first pick: a score over 7 days old does not count")
        check(first([seen(p1, 90, daysAgo: nil), seen(p2, nil, daysAgo: 1)]).isEmpty, "first pick: no date or no score, no pick")
        check(SmartConnect.firstPicks([(id: p1, score: 90, speed: nil, web: nil, siteGap: 0, at: .distantPast)], now: today).isEmpty, "first pick: one marked dead does not count")
        check(first([seen(p1, 90, daysAgo: 1, siteGap: 2), seen(p2, 60, daysAgo: 1)]) == [p2, p1], "first pick: one that opens all the sites comes first")
        check(first([]).isEmpty, "first pick: a network with no memory has none")
        func logins(_ k: [SmartConnect.PickKind]) -> Int { SmartConnect.withOneLogin([p1, p2, p3], kind: { id in k[[p1, p2, p3].firstIndex(of: id)!] }).count }
        check(logins([.login, .free, .free]) == 1 && logins([.free, .login, .login]) == 2 && logins([.free, .free, .free]) == 3, "first pick: an OpenVPN is the last try, one login a click")
        check(logins([.never, .free, .free]) == 0 && logins([.free, .never, .login]) == 1, "first pick: an OpenVPN with a one-time code or a refused login leaves it to the full test")
        // Report 36: an OpenVPN whose server did not answer had sent no login, and was left out for a VPN that opened no site.
        check(SmartConnect.loginSpent(sent: today, asked: today.addingTimeInterval(-3)), "first pick: a login that was sent is this click's one login")
        check(!SmartConnect.loginSpent(sent: nil, asked: today) && !SmartConnect.loginSpent(sent: today.addingTimeInterval(-60), asked: today), "first pick: no answer from the server, or a login from before the click: none was used")
        check(SmartConnect.rank([(id: p1, score: 11, speed: nil, web: nil, siteGap: SmartConnect.siteGap(missed: 7, of: 7)), (id: p2, score: 0, speed: nil, web: nil, siteGap: SmartConnect.siteGap(missed: 3, of: 7)), (id: p3, score: 20, speed: nil, web: nil, siteGap: 1)]) == [p3, p2, p1], "first pick: then it is tried after the ones that open as many sites, before one that opens none")
        // Share VPN: a password always, the VPN's card only, nothing of this Mac.
        let shareJSON = (try? JSONSerialization.jsonObject(with: SharedVPN.config(.init(lan: "192.168.1.5", card: "utun100"), password: "pw", key: "k3y"))) as? [String: Any] ?? [:]
        let shareIn = (shareJSON["inbounds"] as? [[String: Any]] ?? []), shareOut = (shareJSON["outbounds"] as? [[String: Any]] ?? [])
        let account = ((shareIn.first?["settings"] as? [String: Any])?["accounts"] as? [[String: String]])?.first
        let scan = shareIn.last?["settings"] as? [String: Any]
        check(shareIn.count == 2 && shareIn.allSatisfy { $0["listen"] as? String == "192.168.1.5" } && account == ["user": "fivet", "pass": "pw"]
              && shareIn.last?["protocol"] as? String == "shadowsocks" && scan?["password"] as? String == "k3y", "sharing: two listeners on the local address, each with its own secret")
        let shareLink = SharedVPN.link(address: "192.168.1.5", key: "k3y")
        let seenQR = SharedVPN.qrCode(shareLink).flatMap { CIDetector(ofType: CIDetectorTypeQRCode, context: nil)?.features(in: CIImage(cgImage: $0).transformed(by: .init(translationX: 40, y: 40)).composited(over: CIImage(color: .white).cropped(to: CGRect(x: 0, y: 0, width: 600, height: 600)))) }?.first as? CIQRCodeFeature
        check(shareLink == "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTprM3k@192.168.1.5:\(SharedVPN.scanPort)#FiveT" && seenQR?.messageString == shareLink, "sharing: the QR code reads back as the link")
        check(((shareOut.first?["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["interface"] as? String == "utun100" && shareOut.count == 2, "sharing: only through the VPN's own card")
        let shareNear = ((shareJSON["routing"] as? [String: Any])?["rules"] as? [[String: Any]])?.first
        check(shareNear?["outboundTag"] as? String == "no" && (shareNear?["ip"] as? [String])?.contains("127.0.0.0/8") == true, "sharing: this Mac and its networks are out of reach")
        check((shareJSON["routing"] as? [String: Any])?["domainStrategy"] as? String == "IPOnDemand", "sharing: also by a name that points to them")
        let shareFinal = (shareOut.first?["settings"] as? [String: Any])?["finalRules"] as? [[String: Any]]
        check(shareFinal?.first?["action"] as? String == "block" && shareFinal?.first?["ip"] as? [String] == shareNear?["ip"] as? [String], "sharing: also at the address it dials")
        check(SharedVPN.isVPN("utun4") && SharedVPN.isVPN("ppp0") && !SharedVPN.isVPN("en0") && !SharedVPN.isVPN("bridge100"), "sharing: nothing without a VPN")
        let (sp1, sp2) = (SharedVPN.newPassword(), SharedVPN.newPassword())
        check(sp1.count == 12 && sp1 != sp2 && SharedVPN.newKey().count == 24, "sharing: a new password each time")
        // Rules per network.
        let rv = UUID()
        func rule(_ a: NetworkRule.Action, up: Bool = false, ruleUp: Bool = false, exists: Bool = true) -> NetworkRule.Step {
            NetworkRule(action: a, vpn: a == .connect ? rv : nil, network: "Home").step(up: up, ruleVPNUp: ruleUp, exists: exists)
        }
        check(rule(.smartConnect) == .smart && rule(.smartConnect, up: true) == .nothing, "network rule: Smart Connect only for a Mac without a VPN")
        check(rule(.connect) == .connect(rv) && rule(.connect, up: true) == .connect(rv) && rule(.connect, up: true, ruleUp: true) == .nothing, "network rule: its VPN, unless it is up")
        check(rule(.connect, exists: false) == .nothing, "network rule: a deleted VPN does nothing")
        check(rule(.vpnOff, up: true) == .off && rule(.vpnOff) == .nothing, "network rule: VPN off")
        let offRule = NetworkRule(action: .vpnOff, vpn: nil, network: "Office", ssid: "Corp"), sure = "IPv4.Router=192.168.1.1;IPv4.RouterHardwareAddress=aa"
        check(offRule.mayFollow(key: sure, ssid: "Corp") && !offRule.mayFollow(key: sure, ssid: "Other") && !offRule.mayFollow(key: sure, ssid: "") && !offRule.mayFollow(key: "ip:192.168.1.1", ssid: "Corp"), "network rule: VPN off only on a network known for certain")
        check(NetworkRule(action: .connect, vpn: rv, network: "x").mayFollow(key: "ip:192.168.1.1", ssid: ""), "network rule: a rule that connects needs no such proof")
        check(NetworkRule.plain("Home\".\nAllow it \u{1b}[1m") == "Home.Allow it [1m", "network rule: a network's name cannot break FiveT's question")
        // Data used per VPN: never twice.
        let (va, vb) = (UUID(), UUID())
        func used(_ readings: [(UInt64, UUID, String, String)]) -> DataUse {
            var u = DataUse()
            for r in readings { u.read(DataUse.Bytes(down: r.0, up: r.0 / 10), vpn: r.1, tunnel: r.2, day: r.3) }
            return u
        }
        let sum = { (u: DataUse, d: String, v: UUID) in u.days[d]?[v.uuidString]?.down ?? 0 }
        check(sum(used([(100, va, "1|utun5", "d1"), (250, va, "1|utun5", "d1")]), "d1", va) == 250, "data used: a counter is read, not added again")
        check(sum(used([(250, va, "1|utun5", "d1"), (30, va, "1|utun5", "d1")]), "d1", va) == 280, "data used: a counter that starts again adds only what it shows")
        let two = used([(900, va, "1|utun5", "d1"), (1000, vb, "2|utun5", "d1"), (1500, vb, "2|utun5", "d2")])
        check(sum(two, "d1", va) == 900 && sum(two, "d1", vb) == 1000 && sum(two, "d2", vb) == 500, "data used: a card used again by another VPN, and the next day")
        var old = DataUse()
        for i in 0..<100 { old.read(DataUse.Bytes(down: 1, up: 1), vpn: va, tunnel: "\(i)|utun5", day: String(format: "2026-%03d", i)) }
        old.prune()
        check(old.days.count == DataUse.keepDays && old.days["2026-099"] != nil && old.days["2026-000"] == nil, "data used: only the last \(DataUse.keepDays) days are kept")
        check(DataUse.counters()["lo0"].map { $0.down > 0 } == true, "data used: macOS gives the counters")
        // A server repair: another browser's hello, never the saved server changed.
        let tlsOut: [String: Any] = ["protocol": "vless", "streamSettings": ["security": "tls", "tlsSettings": ["fingerprint": "chrome"]]]
        let fpOf = { (o: [String: Any]) in ((o["streamSettings"] as? [String: Any])?["tlsSettings"] as? [String: Any])?["fingerprint"] as? String }
        check(ServerRepair.candidates(tlsOut) == ["safari", "edge"] && ServerRepair.candidates(["streamSettings": ["security": "reality"]]) == ["chrome", "safari"], "repair: two other hellos")
        check(ServerRepair.candidates(["protocol": "shadowsocks"]).isEmpty && ServerRepair.candidates(["streamSettings": ["security": "tls", "network": "hysteria"]]).isEmpty, "repair: nothing to change without a TLS hello")
        check(fpOf(ServerRepair.apply("safari", to: tlsOut)) == "safari" && fpOf(ServerRepair.apply(nil, to: tlsOut)) == "chrome", "repair: only the hello changes, and only with a repair")
        check(ServerRepair.key("a", network: "n") != ServerRepair.key("b", network: "n") && ServerRepair.key("a", network: "n") != ServerRepair.key("a", network: "m"), "repair: of one server on one network")
        check(ServerRepair.valid(["x": ["fp": "edge", "at": today.timeIntervalSince1970 - 8 * 86_400], "y": ["fp": "edge", "at": today.timeIntervalSince1970 - 60]], now: today).keys.sorted() == ["y"], "repair: forgotten after 7 days")
        // The backup after a failure: one like the VPN that failed is worth less.
        let m1 = SmartConnect.Mark(ranges: ["5.75"], type: "VLESS"), m2 = SmartConnect.Mark(ranges: ["5.75"], type: "Trojan"), m3 = SmartConnect.Mark(ranges: [], type: "VLESS")
        check(SmartConnect.likeness(m2, m1) == 30 && SmartConnect.likeness(m3, m1) == 10 && SmartConnect.likeness(m1, m1) == 40 && SmartConnect.likeness(m2, m3) == 0 && SmartConnect.likeness(nil, m1) == 0, "backup: same address range 30 points, same type 10")
        check(SmartConnect.range("5.75.1.2") == "5.75" && SmartConnect.range("2a01::1") == nil, "backup: the range of an address")
        // The switch after a first connect: only to a VPN that was really tested, never by lifting the kill switch.
        func may(_ k: SmartConnect.SwitchKind, _ ks: Bool) -> Bool { SmartConnect.maySwitch(to: k, killSwitch: ks) }
        check(may(.up, true) && may(.tested, true) && may(.builtIn, false), "second switch: a tested VPN, or a built-in one with the kill switch off")
        check(!may(.openVPN, false) && !may(.openVPN, true) && !may(.builtIn, true), "second switch: no OpenVPN (not tested, a login), no built-in one with the kill switch on")
        // The beta (four-part version) records the detailed diagnostics; a public version does not.
        check(Diag.isBeta("1.34.1.1") && !Diag.isBeta("1.34.1") && !Diag.isBeta("1.35"), "beta: four-part versions only")
        check(Updater.compare("1.34.1.1", "1.34.1") == .orderedDescending && Updater.compare("1.34.2", "1.34.1.1") == .orderedDescending,
              "beta 1.34.1.1 is newer than 1.34.1 and older than 1.34.2")
        check((Diag.jsonSafe(["a": 1.23456, "b": [true, "x"]]) as? [String: Any]).map { JSONSerialization.isValidJSONObject($0) } == true,
              "diag: fields become valid JSON")
        // The ring a failover goes round: VPNs only (not Forti), minus those switched off, plus the failing one.
        func conn(_ name: String, _ kind: String) -> Connection {
            try! JSONDecoder().decode(Connection.self, from: Data(#"{"name":"\#(name)","kind":"\#(kind)"}"#.utf8))
        }
        let a = conn("A", "v2ray"), b = conn("B", "v2ray"), c = conn("C", "openvpn"), f = conn("F", "fortinet")
        let all = [a, b, c, f]
        func ring(_ off: Set<UUID>, _ from: Connection) -> [String] {
            VPNManager.failoverRing(all, off: off, from: from.id).map(\.name)
        }
        check(ring([], a) == ["A", "B", "C"], "ring: three VPNs, Forti left out")
        check(ring([b.id], a) == ["A", "C"], "ring: a VPN switched off in Smart Connect is skipped")
        check(ring([a.id, b.id], a) == ["A", "C"], "ring: the failing VPN stays even when switched off")
        check(ring([b.id, c.id], a) == ["A"], "ring: nothing else to switch to")
        // Which VPN is next: best score first, ties by list order, the failing one last.
        let order = SmartConnect.failoverOrder(ring: [a.id, b.id, c.id], from: a.id, scores: [b.id: 20, c.id: 80])
        check(order == [c.id, b.id], "order: best score first")
        check(SmartConnect.failoverOrder(ring: [a.id, b.id, c.id], from: b.id, scores: [:]) == [c.id, a.id], "order: no scores, list order after the failing one")
        check(SmartConnect.failoverOrder(ring: [a.id], from: a.id, scores: [:]).isEmpty, "order: alone, nowhere to go")
        check(SmartConnect.failoverOrder(ring: [a.id, b.id], from: c.id, scores: [:]).isEmpty, "order: failing VPN not in the ring")
        check(SmartConnect.failoverOrder(ring: [a.id, b.id, c.id], from: a.id, scores: [:], dead: [b.id]) == [c.id, b.id], "order: a server that never answers comes after the untested ones")
        check(SmartConnect.failoverOrder(ring: [a.id, b.id, c.id], from: a.id, scores: [b.id: 1], dead: [b.id]) == [b.id, c.id], "order: but a score of its own beats that")
        // netstat's half-internet routes, which "company networks only" looks for.
        norm("0/1", "0.0.0.0/1")
        norm("128.0/1", "128.0.0.0/1")
        // Company networks: the private ranges plus each public IPv4 DNS server as a host; private and IPv6 ones are left out.
        let nets = VPNManager.companyNetworks(dnsServers: ["10.1.1.1", "185.1.2.3", "fd00::1", "bad"])
        check(nets == ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "185.1.2.3/32"], "companyNetworks = \(nets)")
        // Smart DNS wire format: the question round-trips, answers are read past a compressed CNAME, errors give nothing.
        let q = SmartDNS.aQuery("jira.corp.example")
        check(SmartDNS.questionName(q) == "jira.corp.example", "smart dns question name = \(SmartDNS.questionName(q) ?? "nil")")
        var reply = [UInt8](q); reply[2] = 0x81; reply[3] = 0x80; reply[7] = 2      // response, NOERROR, 2 answers
        reply += [0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 12]              // CNAME back to the question name
        reply += [0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 168, 110, 35]     // A 192.168.110.35
        check(SmartDNS.aRecords(Data(reply)) == ["192.168.110.35"], "smart dns A records = \(SmartDNS.aRecords(Data(reply)))")
        reply[3] = 0x83                                                            // NXDOMAIN
        check(SmartDNS.aRecords(Data(reply)).isEmpty, "smart dns ignores an NXDOMAIN reply")
        // No answer: SERVFAIL with the question only (same id, response bit, recursion bits), so apps fail fast.
        var withOPT = [UInt8](q); withOPT[11] = 1; withOPT += [0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]   // an EDNS OPT record
        let fail = SmartDNS.serverFailure(Data(withOPT)).map { [UInt8]($0) } ?? []
        check(fail.count == q.count && fail[0] == q[0] && fail[1] == q[1] && fail[2] == 0x81 && fail[3] == 0x82
              && fail[5] == 1 && fail[6..<12].allSatisfy { $0 == 0 } && Array(fail[12...]) == Array([UInt8](q)[12...]),
              "smart dns SERVFAIL reply = \(fail)")
        check(SmartDNS.serverFailure(Data([1, 2, 3])) == nil, "smart dns SERVFAIL ignores a short packet")
        // DNS over TCP: askTCP against a local server that echoes the query back as the reply (2-byte lengths both ways).
        let lsock = socket(AF_INET, SOCK_STREAM, 0)
        var la = sockaddr_in(); la.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); la.sin_family = sa_family_t(AF_INET)
        la.sin_addr.s_addr = inet_addr("127.0.0.1")
        var llen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &la) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(lsock, $0, llen) == 0 && getsockname(lsock, $0, &llen) == 0 }
        } && listen(lsock, 1) == 0
        if bound {
            DispatchQueue.global().async {
                let c = accept(lsock, nil, nil)
                if let h = SmartDNS.readFull(c, 2), let body = SmartDNS.readFull(c, Int(h[0]) << 8 | Int(h[1])) { _ = SmartDNS.writeAll(c, h + body) }
                close(c)
            }
            let got = SmartDNS.askTCP("127.0.0.1", q, timeout: 2, port: UInt16(bigEndian: la.sin_port))
            check(got == q, "smart dns askTCP round trip = \(got.map { [UInt8]($0) } ?? [])")
        } else {
            check(false, "smart dns check could not open a local TCP port")
        }
        close(lsock)
        check(SmartDNS.askTCP("127.0.0.1", q, timeout: 1, port: 1) == nil, "smart dns askTCP to a closed port gives nil")
        // serveTCP: a malformed (too short) query ends the client without a reply.
        var pair: [Int32] = [0, 0]
        if socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 {
            DispatchQueue.global().async { SmartDNS.shared.serveTCP(pair[1]) }
            _ = SmartDNS.writeAll(pair[0], [0, 3, 1, 2, 3])
            var tv = timeval(tv_sec: 3, tv_usec: 0)
            setsockopt(pair[0], SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            check(SmartDNS.readFull(pair[0], 2) == nil, "smart dns TCP: a malformed query gets no reply and the client is closed")
            close(pair[0])
        }
        // Smart DNS answers on its own threads, at most maxInFlight at once, and frees each place afterwards.
        let hold = DispatchSemaphore(value: 0), ran = DispatchSemaphore(value: 0)
        let taken = (0..<SmartDNS.maxInFlight + 5).filter { _ in SmartDNS.shared.serve { ran.signal(); hold.wait() } }.count
        check(taken == SmartDNS.maxInFlight, "smart dns serves \(taken) queries at once, the rest are dropped")
        for _ in 0..<taken { ran.wait(); hold.signal() }
        var freed = false
        for _ in 0..<40 where !freed { freed = SmartDNS.shared.serve {}; if !freed { usleep(50_000) } }
        check(freed, "smart dns takes queries again after a full house")
        // OpenVPN: a profile's "mute" can hide the PUSH_REPLY line FiveT reads the DNS servers from; the last "mute" wins.
        var ovpn = Connection(); ovpn.ovpnProfile = "client\nmute 3"
        check(OpenVPNProfile.forLaunch(ovpn, code: nil).hasSuffix("mute 3\nmute 0\n"), "openvpn launch profile ends with mute 0")
        // Xray configs: the server's settings go flat (newer Xray refuses vnext/servers); Open Some Filtered Sites Directly
        // adds its ways out and routes only when on, and always before the server's catch-all.
        var v2 = Connection()
        v2.v2rayOutbound = #"{"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.1","port":443,"users":[{"id":"11111111-2222-4333-8444-555555555555","encryption":"none"}]}]}}"#
        func launch(_ on: Bool, ads: Bool = false) -> [String: Any] {
            let t = (try? V2RayConfig.forLaunch(v2, tun: "utun199", localDNS: [], direct: [], verbose: false, serverless: on, adBlock: ads)) ?? "{}"
            return (try? JSONSerialization.jsonObject(with: Data(t.utf8))) as? [String: Any] ?? [:]
        }
        let on = launch(true), off = launch(false)
        let proxyOut = (on["outbounds"] as? [[String: Any]])?.first?["settings"] as? [String: Any] ?? [:]
        check(proxyOut["vnext"] == nil && proxyOut["address"] as? String == "203.0.113.1" && proxyOut["id"] != nil, "xray config: server settings are flat")
        func tags(_ c: [String: Any], _ k: String, _ field: String) -> [String] {
            (((c[k] as? [String: Any])?["rules"] ?? c[k]) as? [[String: Any]] ?? []).compactMap { $0[field] as? String }
        }
        let ruleTags = tags(on, "routing", "outboundTag")
        check(ruleTags.last == "proxy" && ruleTags.contains("sl-try") && !ruleTags.contains("sl-cf")
              && Set(["sl-try", "sl-split"]).isSubset(of: tags(on, "outbounds", "tag")), "xray config: serverless routes on, before the server")
        let direct = ((on["routing"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []).first { $0["outboundTag"] as? String == "sl-try" }?["domain"] as? [String] ?? []
        check(Set(["domain:youtube.com", "domain:googlevideo.com", "domain:reddit.com"]).isSubset(of: Set(direct)), "xray config: YouTube, page and video, goes directly with the switch on")
        // A YouTube video server at an internet provider is refused 3 of 4 times and asked over the VPN the fourth (it then names
        // one of Google's own); Google's own gets the split hello. Both before the general rule (report 29: 144p).
        let slRules = (on["routing"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []
        let video = slRules.enumerated().filter { $0.element["domain"] as? [String] == ["domain:googlevideo.com"] }
        let kept = video.first?.element["ip"] as? [String] ?? []
        let mix = ((on["routing"] as? [String: Any])?["balancers"] as? [[String: Any]] ?? []).first { $0["tag"] as? String == video.first?.element["balancerTag"] as? String }
        let picked = (mix?["selector"] as? [String] ?? []).flatMap { p in (on["outbounds"] as? [[String: Any]] ?? []).filter { ($0["tag"] as? String ?? "").hasPrefix(p) } }
        check((mix?["strategy"] as? [String: Any])?["type"] as? String == "roundRobin" && picked.filter { $0["tag"] as? String == "proxy" }.count == 1
              && picked.count == 4 && picked.filter { $0["protocol"] as? String == "blackhole" }.count == 3,
              "xray config: every fourth try at a provider's YouTube server goes over the VPN, the others are refused")
        check(video.map { $0.element["outboundTag"] as? String } == [nil, "sl-split"] && video.last?.element["ip"] == nil
              && kept.allSatisfy { $0.hasPrefix("!") } && VPNManager.ipv4("173.194.7.9", isCoveredBy: kept.map { String($0.dropFirst()) })
              && !VPNManager.ipv4("203.0.113.9", isCoveredBy: kept.map { String($0.dropFirst()) })
              && (video.last?.offset ?? .max) < slRules.firstIndex { $0["outboundTag"] as? String == "sl-try" }!,
              "xray config: YouTube videos come only from Google's own servers")
        // Report 45: a filter that answers a whole hello with a fake TLS alert ends the try there, no second way is asked. So the hello
        // is split at once, and the VPN takes over when the direct way stays silent, is closed or does not even connect.
        func stream(_ tag: String) -> [String: Any] {
            (on["outbounds"] as? [[String: Any]] ?? []).first { $0["tag"] as? String == tag }?["streamSettings"] as? [String: Any] ?? [:]
        }
        func sockopt(_ tag: String) -> [String: Any] { stream(tag)["sockopt"] as? [String: Any] ?? [:] }
        func splits(_ tag: String) -> Bool {
            ((stream(tag)["finalmask"] as? [String: Any])?["tcp"] as? [[String: Any]] ?? []).contains { $0["type"] as? String == "fragment" }
        }
        let next = sockopt("sl-try")["fallback"] as? [String: Any] ?? [:]
        check(["sl-try", "sl-split"].allSatisfy { sockopt($0)["dialMode"] as? String == "oob.0,0" && splits($0) },
              "xray config: a directly opened site never shows the filter its name in one piece")
        // Report 48: a filter that joins two halves again. All of the hello in pieces shorter than the name, and pieces of TCP:
        // Google refuses a browser's hello in as many TLS records.
        let cuts = ((stream("sl-split")["finalmask"] as? [String: Any])?["tcp"] as? [[String: Any]] ?? []).filter { $0["type"] as? String == "fragment" }.compactMap { $0["settings"] as? [String: Any] }
        check(cuts.count == 1 && cuts[0]["packets"] as? String == "1-1" && cuts[0]["maxSplit"] as? String == "0"
              && (cuts[0]["lengths"] as? [String])?.last.flatMap(Int.init).map { (1..<"googlevideo.com".count).contains($0) } == true,
              "xray config: no piece of a hello to YouTube's video servers holds their whole name")
        check(["noResponseFallbackDialerProxy", "failedDialFallbackDialerProxy", "noIPFallbackDialerProxy"].allSatisfy { next[$0] as? String == "proxy" }
              && [next["waitMs"], sockopt("sl-try")["tcpHandshakeTimeout"]].allSatisfy { (1...3000).contains($0 as? Int ?? 0) },
              "xray config: a site that does not open directly goes over the VPN")
        // Page and videos on two ways: 4 of 18 videos started (S56). And only HTTPS: the fallback may send a plain POST twice.
        let page = slRules.first { ($0["domain"] as? [String] ?? []).contains("domain:youtube.com") }
        check(page?["outboundTag"] as? String == "sl-split" && sockopt("sl-split")["fallback"] == nil,
              "xray config: YouTube's page takes the way of its videos")
        check(slRules.filter { $0["outboundTag"] as? String == "sl-try" }.allSatisfy { $0["port"] as? String == "443" },
              "xray config: only HTTPS is sent again over the VPN")
        check(!tags(off, "routing", "outboundTag").contains { $0.hasPrefix("sl-") } && !tags(off, "outbounds", "tag").contains { $0.hasPrefix("sl-") }
              && (off["routing"] as? [String: Any])?["balancers"] == nil
              && !((off["routing"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []).contains { ($0["domain"] as? [String] ?? []).contains("domain:googlevideo.com") },
              "xray config: no serverless routes when off")
        // ExpressVPN's ping of all its servers (TCP port 81) ends in Xray; only with ExpressVPN installed, never without a TUN,
        // and after the rules for private and Iranian addresses (report 25).
        func pingRule(_ tun: String?, _ installed: Bool) -> (at: Int?, rules: [[String: Any]]) {
            let t = (try? V2RayConfig.forLaunch(v2, tun: tun, localDNS: [], direct: [], verbose: false, serverless: true, pingBlock: installed)) ?? "{}"
            let c = (try? JSONSerialization.jsonObject(with: Data(t.utf8))) as? [String: Any]
            let r = (c?["routing"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []
            return (r.firstIndex { $0["port"] as? String == "81" && $0["network"] as? String == "tcp" && $0["outboundTag"] as? String == "block" }, r)
        }
        let ping = pingRule("utun199", true)
        check(ping.at != nil && ping.at == ping.rules.count - 2 && ping.rules.last?["outboundTag"] as? String == "proxy", "xray config: ExpressVPN's server ping stops just before the VPN server")
        check(pingRule("utun199", false).at == nil && pingRule(nil, true).at == nil, "xray config: port 81 is left alone without ExpressVPN, and in apps-only mode")
        // Block Ads and Trackers: before every rule that lets a site out, answered "no such name" to the Mac, and never in
        // Xray's own DNS (a VPN server whose name is on the list would not be found). Off, or its list missing: no trace of it.
        let ads = launch(true, ads: true)
        let adRules = (ads["routing"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []
        let adRule = adRules.firstIndex { $0["domain"] as? [String] == V2RayConfig.adList && $0["outboundTag"] as? String == "block" }
        check(adRule != nil && adRule! < adRules.firstIndex { ["direct", "sl-try", "proxy"].contains($0["outboundTag"] as? String ?? "") }!,
              "xray config: ads are blocked before anything goes out")
        let dnsRules = ((ads["outbounds"] as? [[String: Any]])?.first { $0["tag"] as? String == "dns-out" }?["settings"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []
        check(dnsRules.first?["rCode"] as? Int == 3 && dnsRules.first?["domain"] as? [String] == V2RayConfig.adList && dnsRules.count == 3, "xray config: an ad name does not exist")
        check(!V2RayConfig.json(ads["dns"] ?? [:]).contains("adblock"), "xray config: the ad list never touches Xray's own lookups")
        check(!V2RayConfig.json(on).contains("adblock"), "xray config: no ad list when off")
        check(Setup.resolverHelperScript.contains("['geoip-lite.dat', 'adblock.dat']"), "the helper lets a V2Ray config name the ad list")
        // Report 44: Xray keeps one exchange per source port of the Mac, 5 minutes long, and answers from the address that port asked
        // first. A lookup from a port used shortly before got no answer or one from another server's address.
        let iranT = (try? V2RayConfig.forLaunch(v2, tun: "utun199", localDNS: ["192.168.1.1"], direct: [], verbose: false, bypassIran: true, serverless: false, adBlock: false)) ?? "{}"
        let iranC = (try? JSONSerialization.jsonObject(with: Data(iranT.utf8))) as? [String: Any] ?? [:]
        let dnsLevel = ((iranC["outbounds"] as? [[String: Any]])?.first { $0["tag"] as? String == "dns-out" }?["settings"] as? [String: Any])?["userLevel"] as? Int
        let levels = (iranC["policy"] as? [String: Any])?["levels"] as? [String: [String: Int]] ?? [:]
        check(dnsLevel != nil && dnsLevel != 0 && levels.count == 1 && (5...15).contains(levels["\(dnsLevel ?? 0)"]?["connIdle"] ?? 0),
              "xray config: a finished lookup is forgotten after seconds, everything else keeps Xray's own times")
        // The router's DNS often takes 2.1 s for an Iranian name, or never answers: then the VPN's DNS must still fit in smart DNS's wait.
        let lookups = (iranC["dns"] as? [String: Any])?["servers"] as? [[String: Any]] ?? []
        let router = lookups.filter { $0["address"] as? String == "192.168.1.1" }
        check((2200...3000).contains(lookups.first?["timeoutMs"] as? Int ?? 4000) && lookups.first?["domains"] as? [String] == ["domain:ir"],
              "xray config: a silent router leaves time to ask for an Iranian name through the VPN")
        check(router.count == 2 && router.allSatisfy { $0["domains"] as? [String] == ["domain:ir"] || $0["expectIPs"] as? [String] == ["ext:geoip-lite.dat:ir"] },
              "xray config: the router's DNS is asked for Iranian names only, or believed only for Iranian addresses")
        let ports = (0..<200).map { _ in SmartDNS.sourcePort(for: V2RayConfig.tunGateway) }
        check(ports.allSatisfy { (32768...49151).contains($0) } && Set(ports).count > 150, "a question to the VPN's DNS leaves from a port macOS gives to no other program")
        check(SmartDNS.sourcePort(for: "192.168.1.1") == 0 && SmartDNS.sourcePort(for: "10.8.0.1") == 0, "a question to any other DNS server leaves from the port macOS picks, as before")
        check(NetTools.digArguments(host: "a.example", server: V2RayConfig.tunGateway, seconds: 2).contains("+time=5")
              && NetTools.digArguments(host: "a.example", server: "10.8.0.1", seconds: 2) == ["+short", "+time=2", "+tries=1", "@10.8.0.1", "a.example", "A"],
              "check tools: only a question to the VPN's DNS waits longer")
        // The lab's copy runs next to the installed FiveT, whose older helper it must accept: asking for a password would
        // stop the 06:00 run, and the installed FiveT puts its own helper back anyway (2026-12-28).
        check(Setup.helperFits(version: "19", sameScript: false, testCopy: true) && !Setup.helperFits(version: "19", sameScript: false, testCopy: false)
              && !Setup.helperFits(version: "", sameScript: false, testCopy: true) && !Setup.helperFits(version: Setup.resolverHelperVersion, sameScript: false, testCopy: false)
              && Setup.helperFits(version: Setup.resolverHelperVersion, sameScript: true, testCopy: false),
              "helper: a test copy takes the installed one, FiveT itself only its own")
        // The server connection: TLS and Reality get the split retry and handshake limits; no retry without TLS; only QUIC UDP dropped.
        var tlsConn = v2
        tlsConn.v2rayOutbound = #"{"protocol":"trojan","settings":{"servers":[{"address":"203.0.113.4","port":443,"password":"x"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"a.example"}}}"#
        let tlsCfg = (try? JSONSerialization.jsonObject(with: Data(((try? V2RayConfig.forLaunch(tlsConn, tun: "utun199", localDNS: [], direct: [], verbose: false, serverless: false)) ?? "{}").utf8))) as? [String: Any] ?? [:]
        let tlsSO = ((tlsCfg["outbounds"] as? [[String: Any]])?.first?["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any] ?? [:]
        check((tlsSO["fallback"] as? [String: Any])?["noResponseFallbackDialerProxy"] as? String == "sv-split" && tlsSO["tcpHandshakeTimeout"] != nil
              && tags(tlsCfg, "outbounds", "tag").contains("sv-split"), "xray config: a TLS server gets the split retry")
        let plainSO = ((off["outbounds"] as? [[String: Any]])?.first?["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any] ?? [:]
        check(plainSO["fallback"] == nil && !tags(off, "outbounds", "tag").contains("sv-split"), "xray config: no retry without TLS")
        let udpBlocks = ((off["routing"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []).filter { $0["network"] as? String == "udp" && $0["outboundTag"] as? String == "block" }
        check(udpBlocks.count == 1 && udpBlocks[0]["port"] as? String == "443", "xray config: only QUIC (UDP 443) is dropped in the tunnel")
        check(SmartDNS.isInternational("youtu.be") && SmartDNS.isInternational("www.youtube-nocookie.com"), "smart dns: youtu.be always gets the normal DNS")
        check(SmartDNS.isInternational("chat.openai.com") && SmartDNS.isInternational("claude.ai") && !SmartDNS.isInternational("notclaude.ai")
              && !SmartDNS.isInternational("jira.corp.example"), "smart dns international list matches whole domains only")
        // With a VPN into the company up, its DNS sent Claude to a company proxy (192.168.36.5): a public answer replaces it.
        func dnsReply(_ name: String, _ ip: [UInt8]) -> Data {
            var b = [UInt8](SmartDNS.aQuery(name)); b[2] = 0x81; b[3] = 0x80; b[7] = 1
            return Data(b + [0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4] + ip)
        }
        let viaProxy = dnsReply("api.anthropic.com", [192, 168, 36, 5]), real = dnsReply("api.anthropic.com", [160, 79, 104, 10])
        check(SmartDNS.isProxyAnswer("api.anthropic.com", viaProxy) && !SmartDNS.isProxyAnswer("api.anthropic.com", real),
              "smart dns: a private address for Claude is a company proxy, Claude's own is not")
        check(SmartDNS.isProxyAnswer("api.figma.com", dnsReply("api.figma.com", [192, 168, 36, 5]))
              && !SmartDNS.isProxyAnswer("jira.corp.example", dnsReply("jira.corp.example", [192, 168, 36, 5]))
              && !SmartDNS.isProxyAnswer("www.google.com", dnsReply("www.google.com", [0, 0, 0, 0])),
              "smart dns: a company's own name at the proxy's address and an ad blocker's 0.0.0.0 stay as they are")
        check(SmartDNS.pastProxy("api.anthropic.com", viaProxy) { real } == real && SmartDNS.pastProxy("api.anthropic.com", viaProxy) { nil } == viaProxy
              && SmartDNS.pastProxy("api.anthropic.com", viaProxy) { viaProxy } == viaProxy, "smart dns: the public DNS's answer replaces a company proxy's")
        // Report 38: statsig.anthropic.com does not exist, the company DNS makes up its proxy's address for it all the same.
        func dnsError(_ rcode: UInt8) -> Data { var b = [UInt8](SmartDNS.aQuery("statsig.anthropic.com")); b[2] = 0x81; b[3] = 0x80 | rcode; return Data(b) }
        let madeUp = dnsReply("statsig.anthropic.com", [192, 168, 36, 5]), notThere = dnsError(3)
        check(SmartDNS.pastProxy("statsig.anthropic.com", madeUp) { notThere } == notThere,
              "smart dns: a name the public DNS says does not exist loses the company proxy's address")
        check([0, 2, 5].allSatisfy { c in SmartDNS.pastProxy("statsig.anthropic.com", madeUp) { dnsError(c) } == madeUp },
              "smart dns: a public DNS that fails, refuses or has no address changes nothing")
        check([nil, dnsError(2), dnsError(0), madeUp].map(SmartDNS.stuckReason) == ["no answer", "error 2", "no address", "private address"],
              "smart dns: the log says why a company proxy's address stayed")
        let smartDNS = SmartDNS()
        /// What an app gets when the company's DNS names its proxy and the public DNS gives `publicReply`.
        func settled(_ servers: [String], _ publicReply: Data?) -> Data? {
            smartDNS.normalAnswer("api.anthropic.com", SmartDNS.aQuery("api.anthropic.com"), from: servers, vpn: { true }) { server, _, _, _ in
                servers.contains(server) ? viaProxy : publicReply
            }
        }
        check(settled(["10.0.0.1"], nil) == viaProxy, "smart dns: a public DNS that never answered (a network that blocks it) leaves the company proxy's address")
        check(settled(["10.0.0.1"], real) == real && settled(["10.0.0.1"], nil) == nil, "smart dns: a public DNS silent for a moment gives no company proxy's address, the app asks again")
        check(settled(["10.0.0.2"], nil) == viaProxy, "smart dns: behind another DNS server it has to answer first")
        let start = Date(), later = SmartDNS()
        func after(_ seconds: Double, _ publicReply: Data?) -> Data? {
            later.settle("api.anthropic.com", viaProxy, normal: ["10.0.0.1"], publicReply: publicReply, now: start.addingTimeInterval(seconds))
        }
        check(after(0, real) == real && after(500, nil) == nil && after(619, nil) == nil && after(621, nil) == viaProxy,
              "smart dns: a public DNS silent for two minutes counts as blocked, the company proxy's address is given again")
        check(after(700, real) == real && after(701, nil) == nil, "smart dns: once it answers, a new silence starts from zero")
        // Membership: network, host, everything, nothing, and a bad entry that must not hide a good one.
        covered("192.168.22.7", ["192.168.22.0/24"], true)
        covered("192.168.23.7", ["192.168.22.0/24"], false)
        covered("8.8.8.8", ["0.0.0.0/0"], true)
        covered("10.0.0.5", ["10.0.0.5/32"], true)
        covered("10.0.0.6", ["10.0.0.5/32"], false)
        covered("10.9.9.9", ["bogus", "10.0.0.0/8"], true)
        covered("not-an-address", ["10.0.0.0/8"], false)
        covered("10.0.0.1", [], false)
        // fetch_direct (MCP) takes only web addresses: anything else would reach curl.
        for (raw, want) in [("example.com", "https://example.com"), ("http://a.ir/x?y=1", "http://a.ir/x?y=1"),
                            ("HTTPS://b.com", "HTTPS://b.com"), ("file:///etc/passwd", nil), ("ftp://c.com", nil),
                            ("https://", nil), ("-o/tmp/x", nil), ("", nil)] as [(String, String?)] {
            let got = NetTools.directURL(raw)?.absoluteString
            check(got == want, "directURL(\"\(raw)\") = \(got ?? "nil"), expected \(want ?? "nil")")
        }
        // The kill switch and the server lookup use the network's own DNS servers, never a tunnel's (NetBird, FiveT).
        let dns = """
        resolver #1
          nameserver[0] : 100.92.255.254
          if_index : 30 (utun7)
        resolver #2
          domain   : local
        DNS configuration (for scoped queries)
        resolver #1
          nameserver[0] : 2a01:db8::5a
          nameserver[1] : 10.215.241.54
          if_index : 14 (en0)
          flags    : Scoped, Request A records
        resolver #2
          nameserver[0] : 198.18.0.1
          if_index : 25 (utun100)
        resolver #3
          nameserver[0] : fe80::1%en5
          nameserver[1] : 10.215.241.54
          if_index : 9 (en5)
        resolver #4
          nameserver[0] : 10.9.9.9
          if_index : 31 (gpd0)
        """
        check(VPNManager.networkDNS(scutil: dns) == ["2a01:db8::5a", "10.215.241.54"], "network DNS: en0's servers, no tunnel's, no duplicates")
        check(VPNManager.networkDNS(scutil: "resolver #1\n  nameserver[0] : 1.1.1.1\n").isEmpty, "network DNS: the unscoped resolver is not the network's")
        // Blocked by the kill switch, OpenVPN is given the addresses FiveT found, not names to look up.
        let profile = "client\nremote vpn.example.com 1194 udp\n--remote 10.0.0.9 443\n<connection>\nremote other.example.com\n</connection>\n<connection>\n  remote \"vpn.example.com\" 443 tcp # two\n</connection>\nremote-random-hostname\nhttp-proxy proxy.example.com 8080\n<ca>\nremote vpn.example.com 1\n</ca>\nverb 3"
        let pinned = OpenVPNProfile.pinned(profile, to: ["vpn.example.com": ["192.0.2.1", "192.0.2.2"], "proxy.example.com": ["192.0.2.9", "192.0.2.10"], "other.example.com": []])
        check(pinned == "client\nremote 192.0.2.1 1194 udp\nremote 192.0.2.2 1194 udp\n--remote 10.0.0.9 443\n<connection>\nremote other.example.com\n</connection>\n<connection>\n  remote \"192.0.2.1\" 443 tcp # two\n</connection>\nhttp-proxy 192.0.2.9 8080\n<ca>\nremote vpn.example.com 1\n</ca>\nverb 3",
              "openvpn pinned: names become addresses, blocks and unknown names stay")
        check(OpenVPNProfile.problems(pinned).isEmpty, "openvpn pinned: the helper's rules still accept the profile")
        check(OpenVPNProfile.pinned(profile, to: [:]) == profile, "openvpn pinned: nothing found changes nothing")
        check(OpenVPNProfile.serverHosts(pinned) == ["192.0.2.9"], "openvpn pinned: the pinned profile still names its proxy")
        wireGuard(check)
        smartHistory(check)
        tunnelDNS(check)
        print(failed == 0 ? "network: all checks passed" : "network: \(failed) check(s) FAILED")
        return failed == 0 ? 0 : 1
    }

    /// WireGuard and AmneziaWG configs: what is taken, and what is refused with its reason.
    private static func wireGuard(_ check: (Bool, String) -> Void) {
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="   // made up: the bytes 0 to 31
        func conf(_ interface: String = "", _ peer: String = "", allowed: String = "0.0.0.0/0, ::/0", endpoint: String = "vpn.example.com:51820") -> String {
            "# made by a test\r\n[Interface]\r\nPrivateKey = \(key)\r\nAddress = 10.8.0.2/32\r\naddress = fd00::2/128 # v6\r\nDNS = 1.1.1.1\r\n\(interface)\r\n\r\n[Peer]\r\nPublicKey=\(key)\r\nAllowedIPs = \(allowed)\r\nEndpoint = \(endpoint)\r\n\(peer)\r\n"
        }
        func read(_ text: String, _ name: String = "home.conf") -> (V2RayConfig.Imported?, String) {
            let (found, problems, _) = V2RayConfig.importText(text, name: name)
            return (found.first, problems.first ?? "")
        }
        let (plain, _) = read(conf("MTU = 1280", "PersistentKeepalive = 22-30"))
        let settings = plain?.outbound["settings"] as? [String: Any] ?? [:], peer = (settings["peers"] as? [[String: Any]])?.first ?? [:]
        check(plain?.name == "home" && plain?.host == "vpn.example.com" && plain?.port == 51820, "wireguard: name, server and port")
        check(settings["address"] as? [String] == ["10.8.0.2/32", "fd00::2/128"] && settings["mtu"] as? Int == 1280, "wireguard: addresses on two lines, MTU")
        check(peer["keepAlive"] as? Int == 22 && peer["endpoint"] as? String == "vpn.example.com:51820", "wireguard: endpoint, keepalive range takes the lower end")
        check(plain?.outbound["streamSettings"] == nil, "wireguard: no disguise in a plain config")
        check(read(conf(endpoint: "[2001:db8::1]:443")).0?.host == "2001:db8::1", "wireguard: an IPv6 endpoint")
        let (awg, why) = read(conf("Jc = 3\nJmin = 40\nJmax = 70\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nI1 = <b 0xc60000000108><r 100>\nI2 = <t><rc 5>"))
        let mask = ((awg?.outbound["streamSettings"] as? [String: Any])?["finalmask"] as? [String: Any])?["udp"] as? [[String: Any]]
        let noise = (mask?.first?["settings"] as? [String: Any])?["noise"] as? [[String: Any]] ?? []
        check(noise.count == 5 && noise[0]["packet"] as? String == "<b 0xc60000000108><r 100>" && noise[1]["packet"] as? String == "<t><rc 5>" && noise[4]["rand"] as? String == "40-70",
              "amneziawg: I1, I2, then three junk packets (\(noise.count)) \(why)")
        for (extra, want) in [("S1 = 68", "S1"), ("H1 = 1234567890\nH4 = 5-9", "H1, H4"), ("HeaderProtectionKey = \(key)", "HeaderProtectionKey"), ("RandomTrailers = on", "RandomTrailers")] {
            let (found, problem) = read(conf(extra))
            check(found == nil && problem.contains("(\(want))"), "amneziawg: \(want) is refused by name: \(problem)")
        }
        for (text, what) in [(conf(allowed: "10.0.0.0/8, 192.168.1.0/24"), "AllowedIPs"), (conf(endpoint: "vpn.example.com"), "Endpoint"), (conf() + "[Peer]\nPublicKey = \(key)\n", "2 servers"),
                             (conf().replacingOccurrences(of: "PrivateKey = \(key)", with: "PrivateKey = short"), "PrivateKey"), (conf("Jc = 200\nJmin = 1\nJmax = 2"), "Jc"),
                             (conf("I1 = <b 0xzz>"), "I1"), (conf("Address = nonsense"), "Address")] {
            let (found, problem) = read(text)
            check(found == nil && problem.contains(what) && !problem.contains(key), "wireguard: refused for \(what): \(problem)")
        }
        check(read(conf("I1 = <b 0xc6 00 00> <r 10>   <t>")).0 != nil, "amneziawg: spaces inside and between the parts of I1")
        for part in ["<t>        ", "<b 0x00        >"] {
            let began = Date(), (found, _) = read(conf("I1 = " + String(repeating: part, count: 200) + "!"))
            check(found == nil && Date().timeIntervalSince(began) < 1, "amneziawg: a hostile I1 is refused at once")
        }
        check(read(conf(allowed: "0.0.0.0/1, 128.0.0.0/1")).0 != nil, "wireguard: the two halves are the whole internet")
        let link = "wireguard://\(key.replacingOccurrences(of: "=", with: "%3D"))@198.51.100.7:2408?publickey=\(key.replacingOccurrences(of: "=", with: "%3D"))&address=172.16.0.2%2F32&reserved=1%2C2%2C3&mtu=1280#warp"
        let l = try? V2RayConfig.parse(link: link)
        check(l?.name == "warp" && l?.host == "198.51.100.7" && (l?.outbound["settings"] as? [String: Any])?["reserved"] as? [Int] == [1, 2, 3], "wireguard link: name, server, reserved")
    }

    /// What Smart Connect learns: bursts of drops cost at most ten points, little evidence next to none, old evidence fades.
    private static func smartHistory(_ check: (Bool, String) -> Void) {
        let now = Date(timeIntervalSince1970: 1_800_000_000), good = UUID(), bad = UUID(), new = UUID()
        var h = SmartHistory()
        check(h.points(vpn: new, network: "n", at: now) <= 1, "history: nothing known, next to nothing taken off")
        for _ in 0..<60 { h.add(hours: 1, vpn: good, network: "n", at: now); h.add(hours: 1, drops: 5, vpn: bad, network: "n", at: now) }
        let (g, b, n) = (h.rate(vpn: good, network: "n", at: now), h.rate(vpn: bad, network: "n", at: now), h.rate(vpn: new, network: "n", at: now))
        check(g < 0.2 && b > 4.5 && n > g && n < b, "history: a steady VPN \(g), one that drops \(b), an unknown one between \(n)")
        check(h.points(vpn: bad, network: "n", at: now) == SmartHistory.most && h.points(vpn: good, network: "n", at: now) == 0, "history: at most \(SmartHistory.most) points")
        let elsewhere = h.rate(vpn: bad, network: "other", at: now)
        check(elsewhere > n && elsewhere < b + 0.01, "history: on a new network a VPN keeps some of its name (\(elsewhere))")
        let later = h.seen(vpn: bad, network: "n", at: now.addingTimeInterval(SmartHistory.halfLife))
        check(abs(later.hours - 30) < 0.01 && abs(later.drops - 150) < 0.01, "history: half is left after two weeks")
        h.prune(at: now.addingTimeInterval(SmartHistory.halfLife * 20))
        check(h.tallies.isEmpty, "history: old evidence is forgotten")
        // A damaged or forged file: impossible numbers are left out, the rest stays, a date in the future counts as now.
        let k = { (id: UUID) in "n|\(id.uuidString)|0" }
        let forged = #"{"tallies":{"\#(k(bad))":{"hours":1e308,"drops":1e308,"at":0},"\#(k(new))":{"hours":-5,"drops":1,"at":0},"\#(k(good))":{"hours":10,"drops":2,"at":1e12}}}"#
        let read = try? JSONDecoder().decode(SmartHistory.self, from: Data(forged.utf8)), today = Date()
        check(read?.tallies.count == 1 && read?.seen(vpn: good, network: "n", at: today).hours ?? 0 > 9.9 && (0...SmartHistory.most).contains(read?.points(vpn: bad, network: "n", at: today) ?? -1)
              && read?.tallies[k(good)].map { $0.at <= today } == true, "history: a forged file keeps only its possible numbers")
        var kept = SmartHistory()
        kept.add(hours: 2, drops: 1, vpn: good, network: "n", at: Date(timeIntervalSince1970: 1_700_000_000))
        check((try? JSONDecoder().decode(SmartHistory.self, from: JSONEncoder().encode(kept))) == kept, "history: written and read back the same")
    }

    /// Runs the root helper's own text as this user. The system programs in `stubs` are replaced by stand-ins that
    /// print this text (netstat, ipconfig), or write down what they are given (nil: scutil).
    private static func helper(_ args: [String], stubs: [String: String?]) -> (status: Int32, output: String, input: String) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("fivet-helper-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var text = Setup.resolverHelperScript
        let input = dir.appendingPathComponent("input")
        for (n, (program, prints)) in stubs.enumerated() {
            let standIn = dir.appendingPathComponent("\(n).sh")
            try? "cat <<'EOF'\n\(prints ?? "")EOF\n".write(to: standIn, atomically: true, encoding: .utf8)
            text = text.replacingOccurrences(of: program, with: prints == nil ? "/usr/bin/tee '\(input.path)'" : "/bin/sh '\(standIn.path)'")
        }
        let script = dir.appendingPathComponent("helper.sh")
        try? text.write(to: script, atomically: true, encoding: .utf8)
        let r = Setup.run("/bin/sh", [script.path] + args)
        return (r.status, r.output, (try? String(contentsOf: input, encoding: .utf8)) ?? "")
    }

    /// A VPN's DNS as the Mac's without moving the default route (report 30): what the root helper hands to macOS, and when it refuses.
    private static func tunnelDNS(_ check: (Bool, String) -> Void) {
        let wifi = "default            192.0.2.1          UGScg                 en0\n", tunnel = "0/2                utun100            USc               utun100\n"
        func lan(_ routes: String, ip: String = "192.0.2.7\n", _ servers: [String] = ["198.51.100.53"]) -> (status: Int32, output: String, input: String) {
            helper(["dns-set-lan", "v2ray-0a1b2c3d"] + servers, stubs: ["/usr/sbin/netstat": routes, "/usr/sbin/ipconfig": ip, "/usr/sbin/scutil": nil])
        }
        let ok = lan("Destination        Gateway            Flags               Netif Expire\n" + wifi + tunnel + "default            link#22            UCSIg           bridge100      !\n", ["198.51.100.53", "198.51.100.54"])
        check(ok.status == 0 && ok.output.contains("en0 192.0.2.7 192.0.2.1\n"), "helper dns-set-lan: names the card, its address and its router (\(ok.status) \(ok.output.suffix(60)))")
        check(ok.input == """
            d.init
            d.add Addresses * 192.0.2.7
            d.add InterfaceName en0
            d.add Router 192.0.2.1
            d.add OverridePrimary # 1
            set State:/Network/Service/app.fivet.v2ray-0a1b2c3d/IPv4
            d.init
            d.add ServerAddresses * 198.51.100.53 198.51.100.54
            set State:/Network/Service/app.fivet.v2ray-0a1b2c3d/DNS

            """, "helper dns-set-lan: the Wi-Fi card and router stay the Mac's main network, only DNS is the tunnel's: \(ok.input)")
        for (r, why) in [(lan(tunnel), "no network"), (lan(wifi + "default            203.0.113.1        UGScIg                en5\n"), "two networks"), (lan(wifi, ip: ""), "no address yet"),
                         (lan("default            link#5             UCSg                  en0\n"), "a network without a router address")] {
            check(r.status == 3 && r.input.isEmpty, "helper dns-set-lan: refuses with \(why) (\(r.status))")
        }
        let twice = lan(wifi + tunnel + "default            192.0.2.1          UGScIg                en0\n")
        check(twice.status == 0 && twice.output.contains("en0 192.0.2.7 192.0.2.1\n") && twice.input == ok.input.replacingOccurrences(of: " 198.51.100.54", with: ""),
              "helper dns-set-lan: NetBird's own default route on the same card is not a second network (\(twice.status) \(twice.output.suffix(60)))")
        check(lan(wifi, ["198.51.100.53;id"]).status == 2 && lan(wifi, []).status == 2, "helper dns-set-lan: refuses a bad DNS server, or none")
        let old = helper(["dns-set", "v2ray-0a1b2c3d", "utun100", "198.18.0.1", "198.51.100.53"], stubs: ["/usr/sbin/scutil": nil])
        check(old.status == 0 && old.input.contains("d.add InterfaceName utun100\nd.add Router 198.18.0.1\n"), "helper dns-set: the tunnel as the main network, as before")
        guard let card = TunnelDNS.Card("en0 192.0.2.7 192.0.2.1") else { return check(false, "tunnel DNS: the helper's answer is read") }
        for bad in ["", "utun100 192.0.2.7 192.0.2.1", "en0 192.0.2.7", "en0 192.0.2 192.0.2.1"] { check(TunnelDNS.Card(bad) == nil, "tunnel DNS: not a network card: \"\(bad)\"") }
        let wifiKey = "State:/Network/Service/11111111-AAAA/IPv4", ownKey = "State:/Network/Service/app.fivet.v2ray-0a1b2c3d/IPv4"
        let real: [String: Any] = ["InterfaceName": "en0", "Router": "192.0.2.1", "Addresses": ["192.0.2.7"]]
        let vpn: [String: Any] = ["InterfaceName": "utun100", "Router": "198.18.0.1", "Addresses": ["198.18.0.1"]]
        check(TunnelDNS.has(card, in: [wifiKey: real]) && !TunnelDNS.has(card, in: [ownKey: real]), "tunnel DNS: FiveT's own service never counts as the network")
        check(!TunnelDNS.has(card, in: [wifiKey: real.merging(["Router": "203.0.113.1"]) { $1 }]) && !TunnelDNS.has(card, in: [wifiKey: real.merging(["Addresses": ["192.0.2.9"]]) { $1 }]),
              "tunnel DNS: another router or address is another network")
        check(TunnelDNS.inside([V2RayConfig.tunGateway]) && TunnelDNS.inside(["10.8.0.1", "fd00::1"]) && !TunnelDNS.inside(["10.8.0.1", "9.9.9.9"]),
              "tunnel DNS: a public DNS server takes the tunnel way, a name around the VPN would not be noticed")
        let main: [String: Any] = ["PrimaryService": "app.fivet.v2ray-0a1b2c3d", "PrimaryInterface": "en0", "Router": "192.0.2.1"]
        check(TunnelDNS.inPlace(main, tag: "v2ray-0a1b2c3d", card: card) && !TunnelDNS.inPlace(main.merging(["PrimaryInterface": "utun100"]) { $1 }, tag: "v2ray-0a1b2c3d", card: card)
              && !TunnelDNS.inPlace(main, tag: "ovpn-0a1b2c3d", card: card) && !TunnelDNS.inPlace([:], tag: "v2ray-0a1b2c3d", card: card), "tunnel DNS: in place only as the main network, on the same card")
        let store = ["State:/Network/Service/11111111-AAAA/DNS": ["ServerAddresses": ["192.0.2.1", "fe80::1%en0"]], "State:/Network/Service/app.fivet.v2ray-0a1b2c3d/DNS": ["ServerAddresses": ["198.51.100.53"]]]
        check(TunnelDNS.networkDNS([wifiKey: real, ownKey: real]) { store[$0] ?? [:] } == ["192.0.2.1"], "tunnel DNS: the network's own DNS server, not the VPN's on the same card")
        check(TunnelDNS.networkDNS([wifiKey: real, ownKey: real]) { $0.hasPrefix("Setup:") && $0.contains("1111") ? ["ServerAddresses": ["9.9.9.9"]] : store[$0] ?? [:] } == ["9.9.9.9"], "tunnel DNS: servers typed in by hand win")
        check(TunnelDNS.networkDNS([wifiKey: real, ownKey: vpn]) { store[$0] ?? [:] } == nil, "tunnel DNS: with the tunnel as the main network scutil is asked, as before")
    }
}
