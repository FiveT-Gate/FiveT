import Foundation

/// WireGuard and AmneziaWG configs (a .conf file or its text, wireguard:// links) as an Xray outbound: Xray runs
/// WireGuard itself, so the tunnel, kill switch, failover and Smart Connect work as for every other V2Ray server.
/// AmneziaWG is WireGuard in a disguise with two halves. Junk and signature packets (Jc, Jmin, Jmax, I1 to I5) are only
/// sent ahead of the handshake: the server ignores them, and Xray's "noise" sends the same. The rest (S1 to S4, H1 to
/// H4, header protection, random trailers) changes the packets themselves, which Xray cannot do: such a config is
/// refused with the names of those settings, because it would connect to nothing.
extension V2RayConfig {
    static func isWireGuard(_ outboundJSON: String) -> Bool { outboundJSON.contains("\"protocol\":\"wireguard\"") }

    /// Text of a .conf file: an [Interface] section with a private key.
    static func isWireGuardConf(_ text: String) -> Bool {
        let low = text.lowercased()
        return low.contains("[interface]") && low.contains("privatekey")
    }

    /// `name`: the file's name, or where the text came from; only a file's name says something about the server.
    static func wireGuard(conf text: String, name: String) throws -> Imported {
        var interface: [String: String] = [:], peers: [[String: String]] = [], inPeer = false
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = String(raw.prefix { $0 != "#" }).trimmed
            if line.isEmpty || line.hasPrefix(";") { continue }
            if line.hasPrefix("[") {
                inPeer = line.lowercased() == "[peer]"
                if inPeer { peers.append([:]) }
                continue
            }
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = String(line[..<eq]).trimmed.lowercased(), value = String(line[line.index(after: eq)...]).trimmed
            // Address and AllowedIPs may be given on several lines.
            func add(_ d: inout [String: String]) { d[key] = d[key].map { $0 + "," + value } ?? value }
            if inPeer { add(&peers[peers.count - 1]) } else { add(&interface) }
        }
        guard peers.count == 1 else {
            throw Failure(peers.isEmpty ? "The WireGuard config has no [Peer] (its server)." : "The WireGuard config has \(peers.count) servers ([Peer]). FiveT uses configs with one.")
        }
        let file = (name as NSString).pathExtension.lowercased() == "conf" ? (name as NSString).deletingPathExtension : ""
        return try wireGuard(interface, peer: peers[0], name: file, link: "")
    }

    /// wireguard://<private key>@host:port?publickey=…&presharedkey=…&address=…&mtu=…&reserved=…#name (v2rayNG, v2rayN).
    static func wireGuard(user: String, host: String, port: Int, query: [String: String], name: String, link: String) throws -> Imported {
        var q = Dictionary(query.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { a, _ in a })
        q["privatekey"] = user
        let peer = ["publickey": q["publickey"] ?? "", "presharedkey": q["presharedkey"] ?? "", "allowedips": q["allowedips"] ?? "",
                    "persistentkeepalive": q["keepalive"] ?? "", "endpoint": host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"]
        return try wireGuard(q, peer: peer, name: name, link: link)
    }

    private static func wireGuard(_ i: [String: String], peer p: [String: String], name: String, link: String) throws -> Imported {
        let server = serverSideDisguise(i)
        guard server.isEmpty else {
            throw Failure("This AmneziaWG config also disguises the packets themselves (\(server.joined(separator: ", "))), which FiveT cannot do yet. AmneziaWG configs with only Jc, Jmin, Jmax and I1 to I5 work.")
        }
        guard let secret = wireGuardKey(i["privatekey"]) else { throw Failure("The WireGuard config has no valid PrivateKey.") }
        guard let pub = wireGuardKey(p["publickey"]) else { throw Failure("The WireGuard config has no valid PublicKey for its server.") }
        guard let (host, port) = hostPort(p["endpoint"] ?? "") else { throw Failure("The WireGuard config has no Endpoint (its server's address and port).") }
        let addresses = list(i["address"])
        guard !addresses.isEmpty, addresses.allSatisfy(isAddress) else { throw Failure("The WireGuard config has no valid Address.") }
        let allowed = list(p["allowedips"])
        guard allowed.isEmpty || carriesInternet(allowed) else {
            throw Failure("This WireGuard config carries only its own network (AllowedIPs), not the internet. FiveT needs one with AllowedIPs = 0.0.0.0/0.")
        }
        var peer: [String: Any] = ["publicKey": pub, "endpoint": host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"]
        if let psk = p["presharedkey"].nonEmpty {
            guard let k = wireGuardKey(psk) else { throw Failure("The WireGuard config's PresharedKey is not valid.") }
            peer["preSharedKey"] = k
        }
        // AmneziaWG 3 may give a range ("22-30"): its lower end keeps the connection open just as well.
        if let every = Int((p["persistentkeepalive"] ?? "").prefix { $0.isNumber }), (1...65535).contains(every) { peer["keepAlive"] = every }
        var settings: [String: Any] = ["secretKey": secret, "address": addresses, "peers": [peer]]
        if let mtu = Int(i["mtu"] ?? ""), (576...1500).contains(mtu) { settings["mtu"] = mtu }
        if let r = i["reserved"].nonEmpty {
            let bytes = list(r).compactMap { UInt8($0) }.map(Int.init)
            let raw = bytes.count == 3 ? bytes : (Data(base64Encoded: r).map { $0.map(Int.init) } ?? [])
            guard raw.count == 3 else { throw Failure("The WireGuard link's \"reserved\" is not three bytes.") }
            settings["reserved"] = raw
        }
        var out: [String: Any] = ["protocol": "wireguard", "settings": settings]
        let noise = try disguise(i)
        if !noise.isEmpty {
            // Sent once before the first packet, and again after two silent minutes, when WireGuard shakes hands anew.
            out["streamSettings"] = ["finalmask": ["udp": [["type": "noise", "settings": ["reset": "120", "noise": noise] as [String: Any]] as [String: Any]]]]
        }
        return Imported(name: name.trimmed.isEmpty ? host : name.trimmed, link: link, outbound: out, host: host, port: port)
    }

    /// AmneziaWG's packets ahead of the handshake, in its order: I1 to I5, then `Jc` junk packets.
    private static func disguise(_ i: [String: String]) throws -> [[String: Any]] {
        var noise: [[String: Any]] = []
        for n in 1...5 {
            guard let v = i["i\(n)"].nonEmpty else { continue }
            // Every space has one place in the pattern: with two, a config full of them would keep FiveT busy for hours.
            guard v.range(of: #"^(\s*<\s*(b\s+(0[xX])?[0-9a-fA-F]{2}(\s*[0-9a-fA-F]{2})*|(r|rc|rd)\s+[0-9]{1,4}|t|c)\s*>)+$"#, options: .regularExpression) != nil else {
                throw Failure("The AmneziaWG config's I\(n) holds something FiveT cannot send.")
            }
            noise.append(["type": "exp", "packet": v])
        }
        let count = Int(i["jc"] ?? "") ?? 0
        if count != 0 {
            let low = Int(i["jmin"] ?? "") ?? 0, high = Int(i["jmax"] ?? "") ?? 0
            guard (1...128).contains(count), low >= 0, high >= max(low, 1), high <= 1500 else { throw Failure("The AmneziaWG config's Jc, Jmin and Jmax do not fit together.") }
            noise += Array(repeating: ["rand": "\(low)-\(high)"], count: count)
        }
        return noise
    }

    /// The settings the server has to share, where they differ from plain WireGuard's (S 0, H 1 to 4, off).
    private static func serverSideDisguise(_ i: [String: String]) -> [String] {
        let plain = ["s1": "0", "s2": "0", "s3": "0", "s4": "0", "h1": "1", "h2": "2", "h3": "3", "h4": "4"]
        var found = plain.keys.sorted().filter { k in i[k].nonEmpty.map { $0 != plain[k] && $0.lowercased() != "(off)" } ?? false }.map { $0.uppercased() }
        if i["headerprotectionkey"].nonEmpty != nil { found.append("HeaderProtectionKey") }
        if let v = i["randomtrailers"].nonEmpty?.lowercased(), !["false", "off", "0", "no", "(off)"].contains(v) { found.append("RandomTrailers") }
        return found
    }

    private static func list(_ s: String?) -> [String] { (s ?? "").split(separator: ",").map { String($0).trimmed }.filter { !$0.isEmpty } }

    /// A WireGuard key: 32 bytes in base64.
    private static func wireGuardKey(_ s: String?) -> String? {
        guard let s = s?.trimmed, let d = Data(base64Encoded: s), d.count == 32 else { return nil }
        return s
    }

    private static func isAddress(_ s: String) -> Bool {
        let parts = s.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        return parts.count <= 2 && VPNManager.isIPAddress(parts[0]) && (parts.count == 1 || Int(parts[1]).map { (0...128).contains($0) } == true)
    }

    /// 0.0.0.0/0, its halves, or the long list that leaves out only private networks: any that holds public addresses
    /// from all over, the DNS servers FiveT asks among them.
    private static func carriesInternet(_ allowed: [String]) -> Bool {
        let v4 = allowed.filter { !$0.contains(":") }
        return ["1.1.1.1", "8.8.8.8", "52.94.1.1", "104.16.1.1", "142.250.1.1", "185.60.1.1", "203.104.1.1"].allSatisfy { VPNManager.ipv4($0, isCoveredBy: v4) }
    }

    /// "host:port" or "[v6]:port".
    static func hostPort(_ s: String) -> (String, Int)? {
        guard let colon = s.lastIndex(of: ":"), let port = Int(s[s.index(after: colon)...]), (1...65535).contains(port) else { return nil }
        let host = String(s[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[] "))
        return host.isEmpty ? nil : (host, port)
    }
}
