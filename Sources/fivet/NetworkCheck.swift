import Foundation

/// `FiveT --check-network`: the route and address helpers that reconnect, split DNS and the kill switch rely on
/// (netstat's abbreviated networks, "is this address inside these networks"). Pure functions: no VPN, no root.
enum NetworkCheck {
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
        check(VPNManager.tooUnstable(restarts: [at(15), at(10), at(5), now], now: now, lastFailover: nil), "4 restarts: still switch")
        check(!VPNManager.tooUnstable(restarts: [], now: now, lastFailover: nil), "no restarts: stay")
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
        check(SmartDNS.isInternational("chat.openai.com") && SmartDNS.isInternational("claude.ai") && !SmartDNS.isInternational("notclaude.ai")
              && !SmartDNS.isInternational("jira.corp.example"), "smart dns international list matches whole domains only")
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
}
