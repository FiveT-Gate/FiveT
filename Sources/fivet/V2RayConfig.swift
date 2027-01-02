import Foundation
import Network

/// V2Ray connections, run by Xray. Share links (vless:// vmess:// trojan:// ss:// hysteria2://),
/// Xray JSON files and subscriptions each become a connection. A
/// connection keeps only its server, as an Xray outbound (`Connection.v2rayOutbound`); the root
/// helper puts it into FiveT's own config (TUN, routing, DNS) at connect time, so nothing an import
/// brings decides what runs as root.
enum V2RayConfig {
    struct Imported {
        var name: String
        /// The share link it came from; empty for a JSON config.
        var link: String = ""
        var outbound: [String: Any]
        var host: String
        var port: Int
        /// The subscription it came from, to refresh it later.
        var subscription: String = ""
        /// The link asks to skip the server's certificate check, which Xray no longer does.
        var insecure = false
        /// An Outline key with a `prefix` (bytes Outline puts in front of the first packet so a firewall
        /// does not see Shadowsocks). Xray does not send it: the server still answers, but a network
        /// that blocks plain Shadowsocks will not let it through.
        var prefix = false
    }

    struct Failure: LocalizedError {
        let message: String
        init(_ m: String) { message = m }
        var errorDescription: String? { message }
    }

    /// The server protocols FiveT runs (the helper accepts the same ones).
    static let protocols: Set<String> = ["vless", "vmess", "trojan", "shadowsocks", "hysteria", "wireguard"]
    static let schemes = ["vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "wireguard", "wg"]

    // MARK: Share links

    static func isLink(_ s: String) -> Bool {
        guard let r = s.range(of: "://") else { return false }
        return schemes.contains(s[..<r.lowerBound].lowercased())
    }

    /// One share link as an Xray outbound.
    static func parse(link raw: String) throws -> Imported {
        var imp = try parseLink(raw)
        let low = raw.lowercased()
        imp.insecure = ["allowinsecure=1", "allowinsecure=true", "insecure=1", "insecure=true", "\"allowinsecure\":\"1\"", "\"allowinsecure\":true"]
            .contains { low.contains($0) } || (low.hasPrefix("vmess://") && (decodeBase64(String(raw.dropFirst(8)).components(separatedBy: "#")[0])?
                .replacingOccurrences(of: " ", with: "").lowercased().contains("\"allowinsecure\":\"1\"") ?? false))
        return imp
    }

    private static func parseLink(_ raw: String) throws -> Imported {
        let s = raw.trimmed
        guard let r = s.range(of: "://") else { throw Failure("Not a V2Ray link.") }
        let scheme = s[..<r.lowerBound].lowercased()
        let body = String(s[r.upperBound...])
        switch scheme {
        case "vmess":
            if let json = decodeBase64(body.components(separatedBy: "#")[0]),
               let obj = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] {
                return try vmessJSON(obj, link: s)
            }
            return try urlStyle(protocol: "vmess", body: body, link: s)
        case "vless": return try urlStyle(protocol: "vless", body: body, link: s)
        case "trojan": return try urlStyle(protocol: "trojan", body: body, link: s)
        case "ss": return try shadowsocks(body, link: s)
        case "hysteria2", "hy2": return try urlStyle(protocol: "hysteria", body: body, link: s)
        case "wireguard", "wg":
            let p = try split(body)
            return try wireGuard(user: p.user, host: p.host, port: p.port, query: p.query, name: p.name, link: s)
        default: throw Failure("\(scheme):// links are not supported.")
        }
    }

    /// The parts of "user@host:port/?query#name", decoded. Done by hand: names are often raw
    /// Persian text or emoji, which URLComponents refuses.
    private struct LinkParts {
        var user = "", host = "", port = 0, name = ""
        var query: [String: String] = [:]
    }

    private static func split(_ body: String) throws -> LinkParts {
        var p = LinkParts()
        var rest = body
        if let h = rest.firstIndex(of: "#") {
            let frag = String(rest[rest.index(after: h)...])
            p.name = (frag.removingPercentEncoding ?? frag).trimmed
            rest = String(rest[..<h])
        }
        if let q = rest.firstIndex(of: "?") {
            for pair in rest[rest.index(after: q)...].split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1).map(String.init)
                guard let k = kv.first, !k.isEmpty else { continue }
                let v = kv.count > 1 ? kv[1] : ""
                p.query[k] = v.removingPercentEncoding ?? v
            }
            rest = String(rest[..<q])
        }
        // The path starts at the first "/" after the "@": an older Shadowsocks link keeps its
        // user part in plain base64, which can hold a "/" itself.
        if let slash = rest[(rest.lastIndex(of: "@") ?? rest.startIndex)...].firstIndex(of: "/") { rest = String(rest[..<slash]) }
        var hostPort = rest
        if let at = rest.lastIndex(of: "@") {
            let u = String(rest[..<at])
            p.user = u.removingPercentEncoding ?? u
            hostPort = String(rest[rest.index(after: at)...])
        }
        if hostPort.hasPrefix("["), let close = hostPort.firstIndex(of: "]") {
            p.host = String(hostPort[hostPort.index(after: hostPort.startIndex)..<close])
            let after = hostPort[hostPort.index(after: close)...]
            if after.hasPrefix(":") { p.port = Int(after.dropFirst()) ?? 0 }
        } else if let colon = hostPort.lastIndex(of: ":") {
            p.host = String(hostPort[..<colon])
            p.port = Int(hostPort[hostPort.index(after: colon)...]) ?? 0
        } else {
            p.host = hostPort
        }
        guard !p.host.isEmpty, (1...65535).contains(p.port) else { throw Failure("The link has no server address and port.") }
        return p
    }

    private static func urlStyle(protocol proto: String, body: String, link: String) throws -> Imported {
        let p = try split(body)
        let q = p.query
        var out: [String: Any] = ["protocol": proto]
        let server: [String: Any] = ["address": p.host, "port": p.port]
        switch proto {
        case "vless":
            guard !p.user.isEmpty else { throw Failure("The VLESS link has no user ID.") }
            var user: [String: Any] = ["id": p.user, "encryption": q["encryption"].nonEmpty ?? "none"]
            if let flow = q["flow"].nonEmpty { user["flow"] = flow }
            out["settings"] = ["vnext": [server.merging(["users": [user]]) { a, _ in a }]]
            let s = try stream(q, network: q["type"] ?? "tcp", security: q["security"] ?? "none")
            // Xray 26.x refuses to start a VLESS outbound with neither TLS/Reality nor VLESS encryption, unless the server is a
            // private IP (checked with `xray run -test`, even for a domain name). Panels list such servers (and a
            // "update the sub" placeholder at 1.1.1.1 the same way): FiveT says so at import, not after a failed connect.
            let literalIP = p.host.contains(":") || p.host.allSatisfy { $0.isNumber || $0 == "." }
            if s["security"] == nil, (user["encryption"] as? String) == "none", !(literalIP && VPNManager.isPrivateOrLocal(p.host)) {
                throw Failure("VLESS without TLS or Reality is not supported (the Xray engine refuses it).")
            }
            out["streamSettings"] = s
        case "vmess":
            guard !p.user.isEmpty else { throw Failure("The VMess link has no user ID.") }
            let user: [String: Any] = ["id": p.user, "security": q["encryption"].nonEmpty ?? "auto"]
            out["settings"] = ["vnext": [server.merging(["users": [user]]) { a, _ in a }]]
            out["streamSettings"] = try stream(q, network: q["type"] ?? "tcp", security: q["security"] ?? "none")
        case "trojan":
            guard !p.user.isEmpty else { throw Failure("The Trojan link has no password.") }
            out["settings"] = ["servers": [server.merging(["password": p.user]) { a, _ in a }]]
            out["streamSettings"] = try stream(q, network: q["type"] ?? "tcp", security: q["security"] ?? "tls")
        default:   // hysteria2: the server in settings, the password in hysteriaSettings, QUIC over TLS (h3)
            out["settings"] = ["version": 2, "address": p.host, "port": p.port]
            var hq = q
            if hq["alpn"].nonEmpty == nil { hq["alpn"] = "h3" }
            var s = try stream(hq, network: "hysteria", security: "tls")
            var hs: [String: Any] = ["version": 2]
            if !p.user.isEmpty { hs["auth"] = p.user }
            s["hysteriaSettings"] = hs
            if let obfs = q["obfs"].nonEmpty {
                guard obfs == "salamander", let pw = q["obfs-password"].nonEmpty else {
                    throw Failure("The Hysteria2 link uses \(obfs) obfuscation, which is not supported.")
                }
                s["finalmask"] = ["udp": [["type": "salamander", "settings": ["password": pw]]]]
            }
            out["streamSettings"] = s
        }
        return Imported(name: p.name, link: link, outbound: out, host: p.host, port: p.port)
    }

    /// vmess://base64(JSON), the v2rayN format: v, ps, add, port, id, aid, scy, net, type, host, path, tls, sni, alpn, fp.
    private static func vmessJSON(_ j: [String: Any], link: String) throws -> Imported {
        func f(_ k: String) -> String {
            if let s = j[k] as? String { return s.trimmed }
            if let n = j[k] as? NSNumber { return n.stringValue }
            return ""
        }
        let host = f("add"), port = Int(f("port")) ?? 0
        guard !host.isEmpty, (1...65535).contains(port), !f("id").isEmpty else { throw Failure("The VMess link is missing its server, port or ID.") }
        var q: [String: String] = ["host": f("host"), "path": f("path"), "sni": f("sni"), "alpn": f("alpn"), "fp": f("fp")]
        let net = f("net").isEmpty ? "tcp" : f("net")
        switch net {
        case "grpc": q["serviceName"] = f("path"); q["mode"] = f("type")
        case "kcp": q["headerType"] = f("type"); q["seed"] = f("path")
        case "xhttp", "splithttp": q["mode"] = f("type")
        default: q["headerType"] = f("type")
        }
        let user: [String: Any] = ["id": f("id"), "alterId": Int(f("aid")) ?? 0, "security": f("scy").isEmpty ? "auto" : f("scy")]
        let out: [String: Any] = [
            "protocol": "vmess",
            "settings": ["vnext": [["address": host, "port": port, "users": [user]]]],
            "streamSettings": try stream(q, network: net, security: f("tls")),
        ]
        return Imported(name: f("ps"), link: link, outbound: out, host: host, port: port)
    }

    /// ss://base64(method:password)@host:port#name (SIP002), or ss://base64(method:password@host:port)#name.
    /// Outline's access keys are this form with "/?outline=1" (and sometimes "&prefix=…") after the port.
    private static func shadowsocks(_ body: String, link: String) throws -> Imported {
        var b = body
        var name = ""
        var prefix = false
        if let h = b.firstIndex(of: "#") {
            let frag = String(b[b.index(after: h)...])
            name = (frag.removingPercentEncoding ?? frag).trimmed
            b = String(b[..<h])
        }
        if let q = b.firstIndex(of: "?") {
            let query = b[b.index(after: q)...]
            if query.contains("plugin=") { throw Failure("Shadowsocks links with a plugin are not supported.") }
            prefix = query.split(separator: "&").contains { $0.hasPrefix("prefix=") && $0.count > "prefix=".count }
            b = String(b[..<q])
        }
        if !b.contains("@"), let decoded = decodeBase64(b) { b = decoded }
        var p = try split(b + (name.isEmpty ? "" : "#" + name))
        var userinfo = p.user
        if !userinfo.contains(":"), let decoded = decodeBase64(userinfo) { userinfo = decoded }
        guard let colon = userinfo.firstIndex(of: ":") else { throw Failure("The Shadowsocks link has no method and password.") }
        let method = String(userinfo[..<colon]), password = String(userinfo[userinfo.index(after: colon)...])
        p.name = name
        let out: [String: Any] = [
            "protocol": "shadowsocks",
            "settings": ["servers": [["address": p.host, "port": p.port, "method": method, "password": password]]],
        ]
        var imp = Imported(name: p.name, link: link, outbound: out, host: p.host, port: p.port)
        imp.prefix = prefix
        return imp
    }

    /// The server an Outline "online config" describes: {"server", "server_port", "password", "method",
    /// optionally "prefix"}, what an ssconf:// (dynamic) key answers with.
    private static func outlineJSON(_ d: [String: Any], name: String) -> Imported? {
        guard let host = (d["server"] as? String)?.trimmed, !host.isEmpty,
              let method = (d["method"] as? String)?.trimmed, !method.isEmpty,
              let password = d["password"] as? String else { return nil }
        let raw = d["server_port"] ?? d["port"]
        guard let port = (raw as? Int) ?? Int((raw as? String) ?? ""), (1...65535).contains(port) else { return nil }
        let out: [String: Any] = [
            "protocol": "shadowsocks",
            "settings": ["servers": [["address": host, "port": port, "method": method, "password": password]]],
        ]
        var imp = Imported(name: name, outbound: out, host: host, port: port)
        imp.prefix = (d["prefix"] as? String)?.isEmpty == false
        return imp
    }

    /// Xray streamSettings from a link's query (Xray's share-link standard).
    private static func stream(_ q: [String: String], network: String, security: String) throws -> [String: Any] {
        var net = network.lowercased()
        if net.isEmpty || net == "raw" { net = "tcp" }
        if net == "splithttp" { net = "xhttp" }
        if net == "h2" { net = "http" }
        if net == "mkcp" { net = "kcp" }
        var s: [String: Any] = ["network": net]
        let path = q["path"] ?? "", host = q["host"] ?? ""
        let hosts = host.split(separator: ",").map { String($0).trimmed }.filter { !$0.isEmpty }
        switch net {
        case "tcp":
            if q["headerType"] == "http" {
                var req: [String: Any] = ["path": [path.isEmpty ? "/" : path]]
                if !hosts.isEmpty { req["headers"] = ["Host": hosts] }
                s["tcpSettings"] = ["header": ["type": "http", "request": req]]
            }
        case "ws", "httpupgrade":
            var w: [String: Any] = ["path": path.isEmpty ? "/" : path]
            if !host.isEmpty { w["host"] = host }
            s[net == "ws" ? "wsSettings" : "httpupgradeSettings"] = w
        case "xhttp":
            var x: [String: Any] = ["path": path.isEmpty ? "/" : path]
            if !host.isEmpty { x["host"] = host }
            if let m = q["mode"].nonEmpty { x["mode"] = m }
            if let e = q["extra"].nonEmpty, let obj = try? JSONSerialization.jsonObject(with: Data(e.utf8)) { x["extra"] = obj }
            s["xhttpSettings"] = x
        case "grpc":
            var g: [String: Any] = ["serviceName": q["serviceName"] ?? path]
            if q["mode"] == "multi" { g["multiMode"] = true }
            if let a = q["authority"].nonEmpty { g["authority"] = a }
            s["grpcSettings"] = g
        case "kcp":
            var k: [String: Any] = [:]
            if let t = q["headerType"].nonEmpty, t != "none" { k["header"] = ["type": t] }
            if let seed = q["seed"].nonEmpty { k["seed"] = seed }
            s["kcpSettings"] = k
        case "http":
            var h: [String: Any] = ["path": path.isEmpty ? "/" : path]
            if !hosts.isEmpty { h["host"] = hosts }
            s["httpSettings"] = h
        case "hysteria":
            break
        default:
            throw Failure("The \(network) transport is not supported.")
        }
        switch security.lowercased() {
        case "", "none":
            break
        case "tls":
            var t: [String: Any] = [:]
            // Without one, the Host the link names (a CDN address given as an IP): Xray would otherwise
            // ask for a certificate for the IP address, and the handshake fails.
            if let sni = q["sni"].nonEmpty ?? q["peer"].nonEmpty ?? hosts.first { t["serverName"] = sni }
            if let fp = q["fp"].nonEmpty { t["fingerprint"] = fp }
            if let alpn = q["alpn"].nonEmpty { t["alpn"] = alpn.split(separator: ",").map { String($0).trimmed } }
            if let pin = q["pinSHA256"].nonEmpty { t["pinnedPeerCertificateChainSha256"] = [pin] }
            s["security"] = "tls"
            s["tlsSettings"] = t
        case "reality":
            guard let pbk = q["pbk"].nonEmpty else { throw Failure("The Reality link has no public key (pbk).") }
            var r: [String: Any] = ["publicKey": pbk, "fingerprint": q["fp"].nonEmpty ?? "chrome"]
            if let sni = q["sni"].nonEmpty { r["serverName"] = sni }
            if let sid = q["sid"] { r["shortId"] = sid }
            if let spx = q["spx"].nonEmpty { r["spiderX"] = spx }
            if let pqv = q["pqv"].nonEmpty { r["mldsa65Verify"] = pqv }
            s["security"] = "reality"
            s["realitySettings"] = r
        default:
            throw Failure("The \(security) security is not supported.")
        }
        return s
    }

    // MARK: JSON configs

    /// An Xray/V2Ray JSON config (its proxy outbounds), one outbound, or a list of either.
    static func importJSON(_ data: Data, name: String) throws -> (configs: [Imported], problems: [String]) {
        guard let obj = try? JSONSerialization.jsonObject(with: data) else { throw Failure("\(name) is not valid JSON.") }
        if let sb = singBox(obj) {
            if sb.configs.isEmpty { throw Failure(sb.problems.first ?? "\(name) holds no server FiveT can use.") }
            return sb
        }
        var found: [Imported] = []
        func walk(_ o: Any, _ label: String) {
            if let list = o as? [Any] {
                for (i, item) in list.enumerated() { walk(item, list.count > 1 ? "\(label) \(i + 1)" : label) }
            } else if let d = o as? [String: Any] {
                let remark = (d["remarks"] as? String)?.trimmed.nonEmpty
                if let outs = d["outbounds"] as? [Any] {
                    let proxies = outs.compactMap { $0 as? [String: Any] }.filter { protocols.contains(($0["protocol"] as? String ?? "").lowercased()) }
                    for (i, ob) in proxies.enumerated() {
                        let base = remark ?? label
                        if let imp = outbound(ob, name: proxies.count > 1 ? "\(base) \(i + 1)" : base) { found.append(imp) }
                    }
                } else if let imp = outbound(d, name: remark ?? label) {
                    found.append(imp)
                } else if let imp = outlineJSON(d, name: (d["name"] as? String)?.trimmed.nonEmpty ?? remark ?? label) {
                    found.append(imp)
                }
            }
        }
        walk(obj, name)
        if found.isEmpty { throw Failure("\(name) holds no VLESS, VMess, Trojan, Shadowsocks (Outline), Hysteria2 or WireGuard server.") }
        return (found, [])
    }

    /// A sing-box config (what panels send to sing-box clients): "outbounds" typed vless, vmess, trojan,
    /// shadowsocks or hysteria2. Each becomes the share link Xray's parser already understands. nil when
    /// `obj` is not one. The selector/urltest groups, direct, and the panel's fake "account info"
    /// servers at 127.0.0.1 are skipped.
    static func singBox(_ obj: Any) -> (configs: [Imported], problems: [String])? {
        guard let outs = (obj as? [String: Any])?["outbounds"] as? [[String: Any]],
              outs.contains(where: { $0["type"] is String && $0["protocol"] == nil }) else { return nil }
        func enc(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")) ?? s }
        func text(_ v: Any?) -> String? { ((v as? [String])?.joined(separator: ",") ?? (v as? String))?.trimmed.nonEmpty }
        var configs: [Imported] = [], problems: [String] = []
        for o in outs {
            guard let type = (o["type"] as? String)?.lowercased(), ["vless", "vmess", "trojan", "shadowsocks", "hysteria2"].contains(type),
                  let host = (o["server"] as? String)?.trimmed, !host.isEmpty, let port = o["server_port"] as? Int else { continue }
            if ["127.0.0.1", "0.0.0.0", "localhost", "::1"].contains(host.lowercased()) { continue }
            let name = (o["tag"] as? String)?.trimmed.nonEmpty ?? host
            if type == "shadowsocks" {
                guard let m = o["method"] as? String, let pw = o["password"] as? String else { continue }
                let out: [String: Any] = ["protocol": "shadowsocks", "settings": ["servers": [["address": host, "port": port, "method": m, "password": pw]]]]
                configs.append(Imported(name: name, outbound: out, host: host, port: port))
                continue
            }
            let tls = o["tls"] as? [String: Any] ?? [:]
            let reality = tls["reality"] as? [String: Any] ?? [:]
            let tlsOn = tls["enabled"] as? Bool == true || type == "hysteria2"
            let realityOn = reality["enabled"] as? Bool == true
            let flow = text(o["flow"])
            if type == "vless", flow != nil, !tlsOn {
                // sing-box cannot carry VLESS encryption (ML-KEM): the entry is a vision flow with no TLS, which no server accepts.
                problems.append("\(name): uses VLESS encryption (ML-KEM), which this file format cannot describe. Import the panel's link list instead.")
                continue
            }
            var q: [String: String] = [:]
            let t = o["transport"] as? [String: Any] ?? [:]
            let net = (t["type"] as? String)?.lowercased() ?? "tcp"
            if type != "hysteria2" { q["type"] = net }
            q["security"] = realityOn ? "reality" : tlsOn ? "tls" : "none"
            if let f = flow { q["flow"] = f }
            if let v = text(tls["server_name"]) { q["sni"] = v }
            if let v = text(tls["alpn"]) { q["alpn"] = v }
            if let v = text((tls["utls"] as? [String: Any])?["fingerprint"]) { q["fp"] = v }
            if tls["insecure"] as? Bool == true { q["allowInsecure"] = "1" }
            if realityOn { q["pbk"] = text(reality["public_key"]) ?? ""; q["sid"] = text(reality["short_id"]) ?? "" }
            if let v = text(t["path"]) { q["path"] = v }
            if let v = text(t["host"]) ?? text((t["headers"] as? [String: Any])?["host"]) ?? text((t["headers"] as? [String: Any])?["Host"]) { q["host"] = v }
            if let v = text(t["service_name"]) { q["serviceName"] = v }
            if let ob = o["obfs"] as? [String: Any], let pw = text(ob["password"]) { q["obfs"] = text(ob["type"]) ?? "salamander"; q["obfs-password"] = pw }
            let secret = enc(text(o["uuid"]) ?? text(o["password"]) ?? "")
            let scheme = type == "hysteria2" ? "hysteria2" : type
            let link = "\(scheme)://\(secret)@\(host.contains(":") ? "[\(host)]" : host):\(port)?"
                + q.sorted { $0.key < $1.key }.map { "\($0.key)=\(enc($0.value))" }.joined(separator: "&") + "#" + enc(name)
            do { configs.append(try parse(link: link)) } catch { problems.append("\(name): \(error.localizedDescription)") }
        }
        return (configs, problems)
    }

    /// One outbound as FiveT keeps it: the proxy part only. Its tag, mux and sockopt are FiveT's to set.
    private static func outbound(_ d: [String: Any], name: String) -> Imported? {
        guard let proto = (d["protocol"] as? String)?.lowercased(), protocols.contains(proto) else { return nil }
        var out: [String: Any] = ["protocol": proto]
        if let s = d["settings"] { out["settings"] = s }
        if var st = d["streamSettings"] as? [String: Any] {
            st["sockopt"] = nil
            if var tls = st["tlsSettings"] as? [String: Any], tls["allowInsecure"] != nil {
                tls["allowInsecure"] = nil
                st["tlsSettings"] = tls
            }
            out["streamSettings"] = st
        }
        let (host, port) = server(of: out)
        guard !host.isEmpty else { return nil }
        return Imported(name: name, outbound: out, host: host, port: port)
    }

    /// Newer Xray (patterniha's 26.12 build first) reads a server's settings flat (address, port and the user's id or
    /// password directly in "settings") and refuses the "vnext"/"servers" lists FiveT saves. Lifts up the first server and
    /// its first user, as written at launch; the saved connection keeps its form. Xray 26.11 reads the flat form too.
    static func flattened(_ out: [String: Any]) -> [String: Any] {
        guard var flat = out["settings"] as? [String: Any] else { return out }
        if var server = (flat.removeValue(forKey: "vnext") as? [[String: Any]])?.first {
            let user = (server.removeValue(forKey: "users") as? [[String: Any]])?.first ?? [:]
            flat.merge(server) { _, b in b }
            flat.merge(user) { _, b in b }
        } else if let server = (flat.removeValue(forKey: "servers") as? [[String: Any]])?.first {
            flat.merge(server) { _, b in b }
        }
        var o = out
        o["settings"] = flat
        if var st = o["streamSettings"] as? [String: Any], var tls = st["tlsSettings"] as? [String: Any],
           let old = tls.removeValue(forKey: "pinnedPeerCertificateChainSha256") {
            // Xray ignores this name now, so a server with a certificate of its own failed. Its successor is one line of hex
            // SHA-256 values and refuses anything else: a pin in another form is left out, as Xray did.
            let pins = ((old as? [String]) ?? []).map { $0.replacingOccurrences(of: ":", with: "").lowercased() }
                .filter { $0.count == 64 && $0.allSatisfy(\.isHexDigit) }
            if !pins.isEmpty, tls["pinnedPeerCertSha256"] == nil { tls["pinnedPeerCertSha256"] = pins.joined(separator: ",") }
            st["tlsSettings"] = tls
            o["streamSettings"] = st
        }
        if var st = o["streamSettings"] as? [String: Any], let masks = kcpMasks(st) {
            st["finalmask"] = masks
            o["streamSettings"] = st
        }
        return o
    }

    /// mKCP's header and seed in the place where Xray reads them now. It ignores the old "header" and "seed" in kcpSettings
    /// without a word, so such a server never answered (report #53). The header is the outer mask, as on the server; a seed
    /// scrambles under it, and without a seed the old plain scrambling stays.
    private static func kcpMasks(_ st: [String: Any]) -> [String: Any]? {
        guard ["kcp", "mkcp"].contains((st["network"] as? String ?? "").lowercased()), st["finalmask"] == nil,
              let kcp = st["kcpSettings"] as? [String: Any] else { return nil }
        let header = kcp["header"] as? [String: Any] ?? [:]
        let type = (header["type"] as? String ?? "none").lowercased(), seed = kcp["seed"] as? String ?? ""
        let hasHeader = !type.isEmpty && type != "none"
        guard hasHeader || !seed.isEmpty else { return nil }
        func mask(_ settings: [String: String]) -> [String: Any] { ["type": "mkcp-legacy", "settings": settings] }
        var udp: [[String: Any]] = []
        if hasHeader {
            var settings = ["header": type == "wechat-video" ? "wechat" : type]
            if let domain = header["domain"] as? String, !domain.isEmpty { settings["value"] = domain }
            udp.append(mask(settings))
        }
        udp.append(mask(seed.isEmpty ? [:] : ["value": seed]))
        return ["udp": udp]
    }

    /// The server an outbound connects to.
    static func server(of out: [String: Any]) -> (String, Int) {
        let settings = out["settings"] as? [String: Any] ?? [:]
        if let peer = (settings["peers"] as? [[String: Any]])?.first { return hostPort(peer["endpoint"] as? String ?? "") ?? ("", 0) }   // WireGuard
        let first = (settings["vnext"] as? [[String: Any]])?.first ?? (settings["servers"] as? [[String: Any]])?.first ?? settings
        let host = (first["address"] as? String)?.trimmed ?? ""
        let port = (first["port"] as? Int) ?? Int(first["port"] as? String ?? "") ?? 0
        return (host, port)
    }

    // MARK: Text: pasted, dropped, or a subscription's body

    /// Every link (or JSON config) in `text`; a subscription body may be all of it in base64.
    /// https:// lines are returned as subscriptions to fetch.
    static func importText(_ text: String, name: String = "Pasted config") -> (configs: [Imported], problems: [String], subscriptions: [URL]) {
        var t = text.trimmed
        if isWireGuardConf(t) {
            do { return ([try wireGuard(conf: t, name: name)], [], []) } catch { return ([], [error.localizedDescription], []) }
        }
        if t.hasPrefix("{") || t.hasPrefix("[") {
            do { let r = try importJSON(Data(t.utf8), name: name); return (r.configs, r.problems, []) } catch { return ([], [error.localizedDescription], []) }
        }
        if !t.contains("://"), let decoded = decodeBase64(t.filter { !$0.isWhitespace }), decoded.contains("://") { t = decoded }
        var configs: [Imported] = [], problems: [String] = [], subs: [URL] = []
        for token in tokens(t) {
            let low = token.lowercased()
            if low.hasPrefix("https://") || low.hasPrefix("http://") {
                if let u = URL(string: token) { subs.append(u) }
            } else if low.hasPrefix("ssconf://") {
                if let u = dynamicKeyURL(token) { subs.append(u) } else { problems.append("\(shortLink(token)): not a valid key address.") }
            } else if isLink(token) {
                do { configs.append(try parse(link: token)) } catch {
                    problems.append("\(shortLink(token)): \(error.localizedDescription)")
                }
            }
        }
        return (configs, problems, subs)
    }

    /// The links in `text`: one per line, or several on a line. A link ends where the next one
    /// starts, not at a space: names after "#" are often typed with spaces, not as %20.
    static func tokens(_ text: String) -> [String] {
        let starts = (schemes + ["https", "http", "ssconf"]).map { $0 + "://" }
        var out: [String] = []
        for line in text.split(whereSeparator: \.isNewline) {
            let l = String(line)
            var cuts: [String.Index] = []
            var i = l.startIndex
            while i < l.endIndex {
                if i == l.startIndex || l[l.index(before: i)].isWhitespace {
                    // Only the 12 characters a scheme can fill (hysteria2://): lowercasing the rest of the
                    // line at every word made a long line quadratic (500 links on one line took 51 s).
                    let head = l[i...].prefix(12).lowercased()
                    if starts.contains(where: { head.hasPrefix($0) }) { cuts.append(i) }
                }
                i = l.index(after: i)
            }
            for (n, c) in cuts.enumerated() {
                let end = n + 1 < cuts.count ? cuts[n + 1] : l.endIndex
                let piece = String(l[c..<end]).trimmed
                // A subscription URL never has a space in it; anything after one is not part of it.
                out.append(piece.lowercased().hasPrefix("http") ? String(piece.prefix { !$0.isWhitespace }) : piece)
            }
        }
        return out
    }

    /// An Outline dynamic key (ssconf://host/path#name) as the https:// address it is fetched from;
    /// the name after "#" stays in the URL's fragment, which a request never sends.
    static func dynamicKeyURL(_ key: String) -> URL? {
        var rest = key.trimmed
        guard let r = rest.range(of: "://") else { return nil }
        rest = String(rest[r.upperBound...])
        var address = rest, name = ""
        if let h = rest.firstIndex(of: "#") {
            address = String(rest[..<h])
            let frag = String(rest[rest.index(after: h)...])
            name = (frag.removingPercentEncoding ?? frag).trimmed
        }
        guard !address.isEmpty, !address.contains(where: \.isWhitespace) else { return nil }
        var c = URLComponents(string: "https://" + address)
        guard c?.host?.isEmpty == false else { return nil }
        if !name.isEmpty { c?.fragment = name }
        return c?.url
    }

    /// No real subscription comes near this; a broken or hostile server must not fill the Mac's memory.
    static let maxSubscriptionBytes = 16 * 1024 * 1024

    /// One download: refused over `maxSubscriptionBytes`, tried once more after a second when the network
    /// dropped it (a timeout, a lost or refused connection), and failed with a plain reason otherwise.
    /// The reason never holds the address: it carries the account's token.
    static func fetchBody(_ session: URLSession, _ req: URLRequest, limit: Int = maxSubscriptionBytes) async throws -> (Data, URLResponse) {
        func once() async throws -> (Data, URLResponse) {
            let (bytes, response) = try await session.bytes(for: req)
            if response.expectedContentLength > Int64(limit) { throw Failure(tooBig) }
            var data = Data()
            for try await byte in bytes {
                data.append(byte)
                if data.count > limit { throw Failure(tooBig) }
            }
            return (data, response)
        }
        do {
            do { return try await once() }
            catch let e as URLError where [.timedOut, .networkConnectionLost, .cannotConnectToHost].contains(e.code) {
                try await Task.sleep(nanoseconds: 1_000_000_000)
                return try await once()
            }
        } catch let e as URLError {
            throw Failure(plainReason(e.code) ?? e.localizedDescription)
        }
    }

    private static let tooBig = "The subscription answer is far too big (over 16 MB). It is not a subscription list."

    /// What a failed download means, in plain words; nil for a code that has no better text than the system's.
    static func plainReason(_ code: URLError.Code) -> String? {
        switch code {
        case .cannotFindHost, .dnsLookupFailed:
            return "The subscription address was not found. It may hold a typo, or this network blocks it."
        case .timedOut:
            return "The subscription server did not answer in time. This network may be blocking it. Try again or switch network."
        case .networkConnectionLost, .cannotConnectToHost:
            return "The connection to the subscription server was cut. This network may be blocking it. Try again or switch network."
        case .secureConnectionFailed, .serverCertificateUntrusted, .serverCertificateHasBadDate,
             .serverCertificateHasUnknownRoot, .serverCertificateNotYetValid, .clientCertificateRejected:
            return "The secure connection to the subscription server failed (its certificate or TLS). A filter on this network may be tampering with it."
        case .notConnectedToInternet:
            return "The Mac is not connected to the internet."
        default:
            return nil
        }
    }

    /// The configs a subscription URL lists now, and the title its server gives it.
    static func fetchSubscription(_ url: URL) async throws -> (title: String?, configs: [Imported], problems: [String], info: SubscriptionUsage?) {
        var req = URLRequest(url: url, timeoutInterval: 20)
        // Panels (Marzban, 3x-ui…) answer in the format of the client they recognise; this one is
        // the plain list of links.
        req.setValue("v2rayN/7.0", forHTTPHeaderField: "User-Agent")
        // Ephemeral: URLSession.shared would keep cookies and a cache on disk for a one-off request.
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }
        // Panels behind Cloudflare answer 502 now and then for a second or two: tried 3 times, as apps like V2Box do.
        var attempt = 0
        var (data, response) = try await fetchBody(session, req)
        while let http = response as? HTTPURLResponse, http.statusCode >= 500, attempt < 2 {
            attempt += 1
            try await Task.sleep(nanoseconds: UInt64(attempt) * 1_500_000_000)
            (data, response) = try await fetchBody(session, req)
        }
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            throw Failure(http.statusCode >= 500
                ? "The subscription server has a problem on its side (it answered \(http.statusCode), 3 times). Try again in a minute."
                : "The subscription server answered \(http.statusCode).")
        }
        var title: String?
        if let raw = (response as? HTTPURLResponse)?.value(forHTTPHeaderField: "profile-title") {
            title = raw.hasPrefix("base64:") ? decodeBase64(String(raw.dropFirst(7))) : raw
        }
        let info = ((response as? HTTPURLResponse)?.value(forHTTPHeaderField: "subscription-userinfo")).flatMap(usage)
        guard let text = String(data: data, encoding: .utf8) else { throw Failure("The subscription is not text.") }
        let fallback = title ?? url.host ?? "Subscription"
        var r = importText(text, name: fallback)
        // Panels (Marzban, 3x-ui) put the account's state in as fake servers at 127.0.0.1 ("12 GB / 20 GB"):
        // nothing to connect to.
        r.configs.removeAll { ["127.0.0.1", "0.0.0.0", "localhost", "::1"].contains($0.host.lowercased()) }
        for i in r.configs.indices { r.configs[i].subscription = url.absoluteString }
        // An Outline dynamic key carries its name in the address, not in what the server answers
        // (whose one server importText names after the fallback).
        if let name = url.fragment?.removingPercentEncoding?.trimmed.nonEmpty {
            for i in r.configs.indices where r.configs[i].name.trimmed.isEmpty || r.configs[i].name == fallback { r.configs[i].name = name }
        }
        if r.configs.isEmpty && r.problems.isEmpty { throw Failure("The subscription lists no configs FiveT can use.") }
        return (title, r.configs, r.problems, info)
    }

    /// The subscription-userinfo header ("upload=0; download=134; total=214; expire=1825514793"); nil
    /// when it holds none of these. total=0 is unlimited traffic, expire=0 an account that never ends.
    static func usage(_ header: String) -> SubscriptionUsage? {
        var v: [String: Double] = [:]
        for part in header.split(separator: ";") {
            let kv = part.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if kv.count == 2, let n = Double(kv[1]) { v[kv[0].lowercased()] = n }
        }
        guard !v.isEmpty else { return nil }
        // The header is the server's word: "inf", "nan" or 1e30 would crash the conversion to a whole
        // number, and an end date ages away would crash the day count in Settings at every open.
        let whole = { (d: Double) -> Int64 in d.isFinite ? Int64(min(max(d, 0), 9e18)) : 0 }
        let end = v["expire"] ?? 0
        return SubscriptionUsage(used: whole((v["upload"] ?? 0) + (v["download"] ?? 0)), total: whole(v["total"] ?? 0),
                                 expire: end > 0 && end < 1e11 ? Date(timeIntervalSince1970: end) : nil)
    }

    // MARK: Connections

    /// A new connection from an import, named apart from the ones in `taken`.
    static func connection(from imp: Imported, taken: [String]) -> Connection {
        var c = Connection()
        c.kind = .v2ray
        var name = imp.name.trimmed.isEmpty ? "\(imp.host)" : imp.name.trimmed
        if taken.contains(name) {
            var n = 2
            while taken.contains("\(name) \(n)") { n += 1 }
            name = "\(name) \(n)"
        }
        c.name = name
        apply(imp, to: &c)
        return c
    }

    /// An import as one server of a subscription connection.
    static func server(from imp: Imported) -> V2RayServer {
        V2RayServer(name: imp.name.trimmed.isEmpty ? imp.host : imp.name.trimmed, link: imp.link,
                    outbound: json(imp.outbound), host: imp.host, port: imp.port)
    }

    /// Makes `s` the subscription server `c` connects to.
    static func use(_ s: V2RayServer, in c: inout Connection) {
        c.v2rayOutbound = s.outbound
        c.v2rayLink = s.link
        c.host = s.host
        c.port = s.port
    }

    static func apply(_ imp: Imported, to c: inout Connection) {
        c.v2rayOutbound = json(imp.outbound)
        c.v2rayLink = imp.link
        c.v2raySubscription = imp.subscription
        c.host = imp.host
        c.port = imp.port
        c.realm = ""
    }

    /// A Shadowsocks server (what Outline's keys are), for labels. The outbound is written with sorted
    /// keys and no spaces (json()), so this is a plain text test, cheap enough for every render.
    static func isShadowsocks(_ outboundJSON: String) -> Bool { outboundJSON.contains("\"protocol\":\"shadowsocks\"") }

    /// The link with `outline=1` in its query (before any #name), which is how kindLabel knows a key
    /// from the Outline app is an Outline key even when its own text does not say so.
    static func markedAsOutline(_ link: String) -> String {
        guard !link.contains("outline=1") else { return link }
        let parts = link.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let head = String(parts[0]), tail = parts.count > 1 ? "#" + parts[1] : ""
        return head + (head.contains("?") ? "&" : "?") + "outline=1" + tail
    }

    /// What the list and the detail title call a connection: Outline for a Shadowsocks server that came
    /// as an Outline key (`outline=1`) or an ssconf:// address, Shadowsocks for any other, Xray for the rest and for a subscription.
    static func kindLabel(_ c: Connection) -> String {
        if isWireGuard(c.v2rayOutbound), !c.isSubscription { return summary(c.v2rayOutbound) }
        guard isShadowsocks(c.v2rayOutbound), !c.isSubscription else { return "Xray" }   // what runs it (Xray-core)
        return c.v2rayLink.contains("outline=1") || !c.v2raySubscription.isEmpty ? "Outline" : "Shadowsocks"
    }

    /// "VLESS · Reality · xhttp", for Settings.
    static func summary(_ outboundJSON: String) -> String {
        // Remembered: a subscription's list asks this for every row at every redraw, and a ping test
        // redraws once per answer (100 servers = 10,000 JSON parses on the main thread).
        if let known = summaries.object(forKey: outboundJSON as NSString) { return known as String }
        let text = makeSummary(outboundJSON)
        summaries.setObject(text as NSString, forKey: outboundJSON as NSString)
        return text
    }

    private static let summaries = NSCache<NSString, NSString>()

    private static func makeSummary(_ outboundJSON: String) -> String {
        guard let o = object(outboundJSON) else { return "" }
        let proto = (o["protocol"] as? String ?? "").lowercased()
        let names = ["vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "shadowsocks": "Shadowsocks", "hysteria": "Hysteria2"]
        var parts = [names[proto] ?? proto]
        let st = o["streamSettings"] as? [String: Any] ?? [:]
        if proto == "wireguard" { return st["finalmask"] == nil ? "WireGuard" : "AmneziaWG" }
        if let sec = st["security"] as? String, sec != "none" { parts.append(sec == "reality" ? "Reality" : sec.uppercased()) }
        if let net = st["network"] as? String, net != "tcp", net != "hysteria" { parts.append(net) }
        return parts.joined(separator: " · ")
    }

    /// How long a TCP connection to the server takes to open, in milliseconds (the name lookup
    /// included, as v2rayN's TCPing); nil when it fails or takes longer than `timeout` seconds.
    /// Hysteria2 runs over UDP, which this cannot test.
    static func tcpPing(host: String, port: Int, timeout: Double = 3) async -> Int? {
        guard let p = NWEndpoint.Port(rawValue: UInt16(clamping: port)), port > 0, !host.isEmpty else { return nil }
        let conn = NWConnection(host: NWEndpoint.Host(host), port: p, using: .tcp)
        let queue = DispatchQueue(label: "fivet.ping")
        let start = DispatchTime.now().uptimeNanoseconds
        return await withCheckedContinuation { (cont: CheckedContinuation<Int?, Never>) in
            var done = false   // touched only on `queue`
            let finish: (Int?) -> Void = { ms in
                guard !done else { return }
                done = true
                conn.stateUpdateHandler = nil
                conn.cancel()
                cont.resume(returning: ms)
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(Int((DispatchTime.now().uptimeNanoseconds - start) / 1_000_000))
                case .failed, .waiting, .cancelled: finish(nil)   // .waiting: refused or no route; it would only retry
                default: break
                }
            }
            conn.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) { finish(nil) }
        }
    }

    static func json(_ o: Any) -> String {
        guard let d = try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys, .withoutEscapingSlashes]) else { return "" }
        return String(decoding: d, as: UTF8.self)
    }

    static func object(_ s: String) -> [String: Any]? {
        (try? JSONSerialization.jsonObject(with: Data(s.utf8))) as? [String: Any]
    }

    // MARK: Running

    /// Xray's end of the TUN ("gateway" 198.18.0.1/30: it is .1, the Mac .2). The Mac's DNS points
    /// at it while connected, and Xray answers those questions itself (its dns outbound): names
    /// are looked up through the server, never by the local network's resolver, which in Iran
    /// answers blocked names with a wrong address.
    static let tunGateway = "198.18.0.1"
    static let tunAddress = "198.18.0.2"
    /// DNS servers Xray asks, through the V2Ray server, over TCP: Xray 26.10 on macOS 27 cannot bind a
    /// UDP socket to the Wi-Fi ("falied to set interface"), so a UDP question to the server's relay
    /// never gets back out of the TUN, while TCP does (measured: 0.4-0.8 s a name, 0.01 s again).
    /// 8.8.8.8 first: 1.1.1.1 can take 2.4 s to say SERVFAIL (bluepigeon.pages.dev, 2026-12-18) where 8.8.8.8 answers
    /// in 0.3 s. Xray's own 4 s each: a question over TCP through a slow tunnel (0.8-1.5 s a round trip) needs more
    /// than 2 s, and 2 s made every name fail (api.anthropic.com, github.com, 2026-12-19 23:02). The first answer
    /// fits Smart DNS's wait (`SmartDNS.normalTimeout`).
    static let remoteDNS: [[String: Any]] = ["tcp://8.8.8.8", "tcp://1.1.1.1"].map { ["address": $0, "timeoutMs": 4000] }

    /// How long the local network's DNS may take for an Iranian name before the VPN's is asked. A router asks its own
    /// server again only after 2 s, so many answers come at 2.1-2.2 s (11 of 60 names, 2026-12-28, and 6 never came):
    /// less throws those away, and Xray's own 4 s left no time for the VPN's answer inside `SmartDNS.normalTimeout`.
    static let iranianDNSWait = 2500
    /// The policy level of the Mac's own lookups, only to give them `lookupIdle`. An unusual number: an imported server
    /// may carry a level of its own (0, 1 and 8 are common), and this must not cut its connections short.
    static let lookupLevel = 53
    /// Seconds without a question after which Xray forgets a lookup (it does so within twice this). Its TUN knows an
    /// exchange by the Mac's port alone, and for 5 minutes the next program with that port got its answer from the DNS
    /// server the last one had asked, which it threw away (report 44).
    static let lookupIdle = 10

    /// The host names (not addresses) the server settings connect to: every "address" in the outbound
    /// (the server, and any other one an XHTTP download setting names). FiveT looks them up before the
    /// tunnel exists and gives Xray the answers (forLaunch's serverIPs).
    static func serverNames(of outboundJSON: String) -> [String] {
        // A real server has one or two (the address, perhaps a second hop). A cap, because an import can
        // hold thousands of "address" fields and each name is a lookup.
        Array(serverAddresses(of: outboundJSON).filter(isHostName).prefix(8))
    }

    /// Every "address" in the outbound, names and IP addresses alike, sorted.
    static func serverAddresses(of outboundJSON: String) -> [String] {
        guard let out = object(outboundJSON) else { return [] }
        var names: Set<String> = []
        func walk(_ v: Any) {
            if let d = v as? [String: Any] {
                for (k, x) in d {
                    if k == "address", let s = x as? String { names.insert(s.trimmed.lowercased()) }
                    else if k == "endpoint", let s = x as? String { if let (h, _) = hostPort(s) { names.insert(h.lowercased()) } }   // WireGuard's server
                    else { walk(x) }
                }
            } else if let list = v as? [Any] {
                list.forEach(walk)
            }
        }
        walk(out)
        return names.sorted()
    }

    /// A DNS name Xray would look up: ASCII letters, digits, "-", "_" and dots, not an IP address (the
    /// helper only accepts ASCII keys, so an internationalised name is left to Xray).
    private static func isHostName(_ s: String) -> Bool {
        guard !s.isEmpty, s.count <= 253, s.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "-_.".contains($0)) }) else { return false }
        var v4 = in_addr(), v6 = in6_addr()
        return inet_pton(AF_INET, s, &v4) != 1 && inet_pton(AF_INET6, s, &v6) != 1
    }

    /// The whole Xray config for `c`: one TUN that takes all of the Mac's traffic, the server, and
    /// routing that sends the local network, `direct` (the Forti gateways) and, when the
    /// connection says so, Iranian sites (.ir names, Iranian addresses) straight out. `localDNS`
    /// answers .ir names then, as it would without the VPN. `serverIPs` are the addresses the Mac's own
    /// DNS gave the server's name before the tunnel existed: with the Mac's DNS pointing into the
    /// tunnel, Xray can only look the name up through the server, which it cannot reach without the
    /// answer, so a server given by name never connected. The helper checks the config again as root.
    /// The port of the local SOCKS proxy in apps-only mode (`tun` nil). Free and unpredictable, chosen once
    /// per FiveT launch: the same for every run of that launch, so an app started through it finds the
    /// proxy again after a reconnect, and a program on the Mac cannot sit on a well-known port first.
    /// VPNManager still checks, before it says "connected", that the listener is its own Xray.
    static let appProxyPort: Int = freePort()

    /// A TCP port on 127.0.0.1 that is free right now.
    static func freePort() -> Int {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return Int.random(in: 20000..<60000) }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")   // port 0: macOS picks a free one
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, len) == 0 && getsockname(fd, $0, &len) == 0 }
        }
        return bound ? Int(UInt16(bigEndian: addr.sin_port)) : Int.random(in: 20000..<60000)
    }

    /// Smart Connect's background check: nothing but a local SOCKS proxy on `port` that sends everything to `c`'s
    /// server. No tunnel and no routes, so the Mac's own connection (and a VPN that is up) stays as it is.
    /// `interface` (the Wi-Fi or Ethernet card) keeps the check off a VPN that is up, so it measures the server itself.
    /// `serverIPs` (while the kill switch blocks): the server's name is answered from these, the addresses the
    /// block lets through, instead of a lookup of Xray's own that the block may slow down or answer differently.
    static func forProbe(_ c: Connection, port: Int, interface: String?, serverIPs: [String: [String]] = [:], fingerprint: String? = nil) throws -> String {
        guard var proxy = object(c.v2rayOutbound).map(flattened).map({ ServerRepair.apply(fingerprint, to: $0) }),
              let proto = proxy["protocol"] as? String, protocols.contains(proto.lowercased()) else {
            throw Failure("its server settings are missing")
        }
        proxy["mux"] = nil
        var st = proxy["streamSettings"] as? [String: Any] ?? [:]
        let known = serverIPs.filter { !$0.value.isEmpty }
        var sockopt: [String: Any] = interface.map { ["interface": $0] } ?? [:]
        if !known.isEmpty { sockopt["domainStrategy"] = "UseIP" }   // the server's name goes to the hosts below
        st["sockopt"] = sockopt.isEmpty ? nil : sockopt
        if var tls = st["tlsSettings"] as? [String: Any] { tls["allowInsecure"] = nil; st["tlsSettings"] = tls }
        proxy["streamSettings"] = st
        let split = hardenServerDial(&proxy, probe: true, addresses: known.values.map(\.count).max() ?? 0, interface: interface)
        var config: [String: Any] = [
            "log": ["loglevel": "warning"],
            "inbounds": [["protocol": "socks", "listen": "127.0.0.1", "port": port, "settings": ["auth": "noauth", "udp": false] as [String: Any]] as [String: Any]],
            "outbounds": [proxy] + (split.map { [$0] } ?? []),
        ]
        if !known.isEmpty {
            config["dns"] = ["hosts": Dictionary(known.map { ("full:" + $0.key.lowercased(), $0.value as Any) }, uniquingKeysWith: { a, _ in a })] as [String: Any]
        }
        return json(config)
    }

    /// "Open Some Filtered Sites Directly" (patterniha's Serverless for Iran, its oob variant): sites Iran blocks by name but
    /// that still serve an Iranian address go out over the Mac's own internet instead of the server. Their DNS still
    /// comes through the VPN (the real address), and the TLS hello leaves in pieces so the filter cannot read the name.
    /// Tested 2026-12-21 on an Iranian line: every site below opened 3 of 3 times. Needs patterniha's Xray build.
    /// YouTube is here by the maintainer's choice (2026-12-24); its videos need `googleNetworks`.
    static let serverlessDomains = [
        "youtube.com", "youtu.be", "youtube-nocookie.com", "ytimg.com", "googlevideo.com", "ggpht.com",
        "facebook.com", "facebook.net", "fbcdn.net", "fb.com",
        "reddit.com", "redd.it", "redditmedia.com", "redditstatic.com",
        "soundcloud.com", "sndcdn.com", "vimeo.com", "vimeocdn.com",
        "pinterest.com", "pinimg.com",
    ]
    /// Google's own addresses that serve YouTube videos (from gstatic.com/ipranges/goog.json, 2026-12-25). YouTube names two
    /// servers per video: a near one, often at a local internet provider, and one of these. Measured 2026-12-25 on an Iranian
    /// line: the filter freezes the provider's after 16 to 112 KB, whatever the hello looks like, and the player waits 5 s and
    /// falls to 144p; Google's own came whole 12 of 12 times. Refused at once, the near one makes the player take the other.
    /// For a video that has no server in here (0 of 47 sampled), every fourth try goes to the near one over the VPN: asked from
    /// abroad it does not send the video but names one of Google's own. The player asks 4 times in 0.1 s, so one of them goes there.
    /// All tries over the VPN would cost every video 1 to 11 s at the start.
    static let googleNetworks = [
        "64.15.112.0/20", "64.233.160.0/19", "66.102.0.0/20", "72.14.192.0/18", "74.125.0.0/16", "108.177.0.0/17",
        "142.250.0.0/15", "172.217.0.0/16", "172.253.0.0/16", "173.194.0.0/16", "192.178.0.0/15", "208.65.152.0/22",
        "208.117.224.0/19", "209.85.128.0/17", "216.58.192.0/19", "216.239.32.0/19",
        "2001:4860::/32", "2404:6800::/32", "2607:f8b0::/32", "2800:3f0::/32", "2a00:1450::/32", "2c0f:fb50::/32",
    ]
    /// The ways out for `serverlessDomains`, both with the hello in pieces, out of band. "sl-try" goes over the VPN when the site
    /// has no address, does not connect in 2 s, stays silent for 2 s or hangs up without a word. "sl-split" never does: it is for YouTube,
    /// whose page and videos must take the same way (S56). Never the whole hello first: some filters answer it with a fake TLS alert,
    /// and any answer, that one too, ends the fallback (report 45, 2026-12-30).
    /// The three "sl-no" refuse: `serverlessMix` takes them in turn with the VPN.
    static func serverlessOutbounds() -> [[String: Any]] {
        // ForceIP: in apps-only mode the site comes as a name, which Xray's DNS (through the VPN) answers, never the filtered local one.
        let ip: [String: Any] = ["tcpUserTimeout": 4000, "domainStrategy": "ForceIP"]
        let orVPN = noResponseFallback("proxy").merging(["failedDialFallbackDialerProxy": "proxy", "noIPFallbackDialerProxy": "proxy"]) { a, _ in a }
        return [masked("sl-try", splits: true, sockopt: ip.merging(["tcpHandshakeTimeout": 2000, "fallback": orVPN]) { a, _ in a }),
                masked("sl-split", splits: true, fine: true, sockopt: ip)]
            + (1...3).map { ["protocol": "blackhole", "tag": "sl-no\($0)"] }
    }
    /// A selector is the start of a tag: "proxy" is the VPN server alone.
    static let serverlessMix: [String: Any] = ["tag": "sl-near", "selector": ["proxy", "sl-no"], "strategy": ["type": "roundRobin"]]

    /// A direct way out whose writes are merged and, with `splits`, whose first packet (the TLS hello) leaves in
    /// pieces with an out-of-band byte (patterniha's oob method), so the filter cannot read the name in it.
    /// `fine` cuts the whole hello, 14 bytes at a time: never "googlevideo.com" (15) in one piece. Report 48, measured 2026-12-31
    /// on a line whose filter puts the two halves together again: 0 of 6 connections and 0 of 3 videos with one cut, 40 of 40
    /// and 3 of 3 with this. Pieces of TCP, not of TLS (packets "tlshello"): Google refuses a browser's hello in 10-byte TLS records.
    static func masked(_ tag: String, splits: Bool, fine: Bool = false, sockopt: [String: Any], redirect: String? = nil) -> [String: Any] {
        let merge: [String: Any] = ["type": "merge", "settings": ["times": 100, "delayMs": 30, "maxBytes": 16384] as [String: Any]]
        let pieces: [String: Any] = fine ? ["lengths": ["43", "14"], "delays": ["1"], "maxSplit": "0"] : ["lengths": ["43"], "delays": ["30"], "maxSplit": "2"]
        let split: [String: Any] = ["type": "fragment", "settings": pieces.merging(["packets": "1-1"]) { a, _ in a }]
        var so = sockopt
        if splits { so["dialMode"] = "oob.0,0" }
        var o: [String: Any] = ["protocol": "freedom", "tag": tag,
                                "streamSettings": ["finalmask": ["tcp": splits ? [merge, split] : [merge]], "sockopt": so] as [String: Any]]
        if let redirect { o["settings"] = ["redirect": redirect] }
        return o
    }

    /// When nothing answers a new connection for 2 s, or it ends before the first byte, it is dialled again through `via`, its first bytes resent.
    static func noResponseFallback(_ via: String) -> [String: Any] {
        ["noResponseFallbackDialerProxy": via, "maxBufferSize": 16384, "waitMs": 2000, "passPrimaryConnAddress": true]
    }

    /// The connection to the V2Ray server, in the tunnel and in Smart Connect's checks alike (patterniha's Xray): a dead
    /// server fails within seconds instead of hanging (TCP and TLS handshake limits, tcpUserTimeout); a server name with
    /// several known addresses races them and keeps the first that finishes TLS; and a TLS or Reality server the filter
    /// silently drops is dialled again after 2 s with its hello split ("sv-split"). Not for servers without TLS: they
    /// answer nothing until the site does, so a slow site would look like a block and its request be sent twice. Not for
    /// UDP transports (Hysteria2, mKCP). Returns the "sv-split" way out the fallback needs, or nil.
    static func hardenServerDial(_ proxy: inout [String: Any], probe: Bool, addresses: Int, interface: String? = nil) -> [String: Any]? {
        var st = proxy["streamSettings"] as? [String: Any] ?? [:]
        let net = (st["network"] as? String ?? "tcp").lowercased()
        if (proxy["protocol"] as? String)?.lowercased() == "wireguard" {
            // Its server's name is answered by Xray's hosts (the addresses FiveT found) only with this set. IPv4 first: with
            // plain UseIP Xray draws one of all the addresses, and an IPv6 one goes nowhere on most networks.
            st["sockopt"] = (st["sockopt"] as? [String: Any] ?? [:]).merging(["domainStrategy": "UseIPv4v6"]) { _, b in b }
            proxy["streamSettings"] = st
            return nil
        }
        guard (proxy["protocol"] as? String)?.lowercased() != "hysteria", !["hysteria", "kcp", "mkcp", "quic"].contains(net) else { return nil }
        var so = st["sockopt"] as? [String: Any] ?? [:]
        so["tcpHandshakeTimeout"] = probe ? 4000 : 6000
        so["tcpUserTimeout"] = 10000
        if addresses > 1 {   // only with the addresses in Xray's hosts: a lookup through the tunnel itself would never answer
            so["domainStrategy"] = "UseIP"
            so["happyEyeballs"] = ["tryDelayMs": 250, "maxConcurrentTry": 4, "successDefinition": "tlshandshakecomplete"] as [String: Any]
        }
        let sec = (st["security"] as? String ?? "none").lowercased()
        if sec == "tls", var tls = st["tlsSettings"] as? [String: Any] {
            tls["tlsHandshakeTimeout"] = probe ? 5000 : 8000
            st["tlsSettings"] = tls
        }
        let retry = sec == "tls" || sec == "reality"
        if retry { so["fallback"] = noResponseFallback("sv-split") }
        st["sockopt"] = so
        proxy["streamSettings"] = st
        guard retry else { return nil }
        var splitOpt: [String: Any] = ["tcpUserTimeout": 10000]
        if let interface { splitOpt["interface"] = interface }
        return masked("sv-split", splits: true, sockopt: splitOpt)
    }

    /// Block Ads and Trackers: every name on FiveT's list (Tools/adblock.py), and the names under it.
    static let adList = ["ext:adblock.dat:ads"]

    static func serverlessRules() -> [[String: Any]] {
        let video = ["domain:googlevideo.com"]
        return [
            // "!" = in none of them. In apps-only mode the site comes as a name, so this one never matches there.
            ["network": "tcp", "domain": video, "ip": googleNetworks.map { "!" + $0 }, "balancerTag": "sl-near"],
            // The filter always resets a whole hello with this name: split from the start saves the first try.
            ["network": "tcp", "domain": video, "outboundTag": "sl-split"],
            // HTTPS only: "sl-try" may send the first bytes twice, which a TLS hello survives and a plain POST does not.
            ["network": "tcp", "port": "443", "domain": ["domain:youtube.com", "domain:youtu.be", "domain:youtube-nocookie.com"], "outboundTag": "sl-split"],
            ["network": "tcp", "port": "443", "domain": serverlessDomains.map { "domain:" + $0 }, "outboundTag": "sl-try"],
        ]
    }

    static func forLaunch(_ c: Connection, tun: String?, localDNS: [String], direct: [String],
                          serverIPs: [String: [String]] = [:], verbose: Bool,
                          bypassIran: Bool = ConnectionStore.shared.bypassIran,
                          serverless: Bool = ConnectionStore.shared.serverlessSites,
                          adBlock: Bool = ConnectionStore.shared.adBlock, fingerprint: String? = nil,
                          pingBlock: Bool = ExpressVPNCLI.appPath != nil) throws -> String {
        guard var proxy = object(c.v2rayOutbound).map(flattened).map({ ServerRepair.apply(fingerprint, to: $0) }),
              let proto = proxy["protocol"] as? String, protocols.contains(proto.lowercased()) else {
            throw Failure("its server settings are missing")
        }
        proxy["tag"] = "proxy"
        proxy["mux"] = nil
        if var st = proxy["streamSettings"] as? [String: Any] {
            st["sockopt"] = nil   // the TUN's autoOutboundsInterface keeps every outbound off the tunnel
            if var tls = st["tlsSettings"] as? [String: Any] {
                tls["allowInsecure"] = nil   // refused by Xray since 2026
                st["tlsSettings"] = tls
            }
            proxy["streamSettings"] = st
        }
        let serverSplit = hardenServerDial(&proxy, probe: false, addresses: serverIPs.values.map(\.count).max() ?? 0)
        var rules: [[String: Any]] = tun == nil ? [] : [
            // The Mac's DNS questions (it asks tunGateway) are answered by Xray's DNS.
            ["inboundTag": ["tun"], "network": "udp", "port": "53", "outboundTag": "dns-out"],
            // QUIC (UDP 443) is dropped: browsers fall back to TCP, which beats QUIC carried inside a TCP tunnel.
            // Other UDP (calls, games) goes on since patterniha's Xray (2026-12-21: its IPv6 sockets no longer get
            // IP_BOUND_IF, so the UDP socket binds to the Wi-Fi; a test TUN for 1.0.0.1 answered UDP DNS, no loop).
            // Before it, all UDP was dropped: Xray could not bind a UDP socket to the Wi-Fi ("falied to set
            // interface"), so what it sent on would go straight back into the TUN and loop.
            ["inboundTag": ["tun"], "network": "udp", "port": "443", "outboundTag": "block"],
        ]
        // Ads: before every way out, Iranian sites' and directly opened ones included. This catches what did not ask the Mac's DNS
        // (an app with its own, apps-only mode); the DNS answer below ("no such name") stops the rest before it connects.
        if adBlock { rules.append(["domain": adList, "outboundTag": "block"]) }
        rules.append(["ip": ["ext:geoip-lite.dat:private"], "outboundTag": "direct"])
        if !direct.isEmpty { rules.append(["ip": direct, "outboundTag": "direct"]) }
        var servers: [Any] = []
        // Chosen domains go direct whatever the Iranian switch says; their names are resolved through the VPN.
        let custom = ConnectionStore.shared.bypassDomains.map { "domain:" + $0 }
        if !custom.isEmpty { rules.append(["domain": custom, "outboundTag": "direct"]) }
        if bypassIran {
            rules.append(["domain": ["domain:ir"], "outboundTag": "direct"])
            rules.append(["ip": ["ext:geoip-lite.dat:ir"], "outboundTag": "direct"])
            if let local = localDNS.first {
                // Only .ir names are asked of the local DNS; a custom domain is looked up through the VPN (a local resolver in Iran may filter it) and only its traffic goes direct.
                servers.append(["address": local, "domains": ["domain:ir"], "skipFallback": true, "timeoutMs": iranianDNSWait])
            }
        }
        servers += remoteDNS
        // Last: a name the world's DNS does not know (some Iranian sites' .com and .io names only exist
        // on Iranian resolvers: varzesh3.com, telewebion.com, virgool.io) is asked of the local one,
        // whose answer counts only when it is an Iranian address, so a filter's fake answer never does.
        if bypassIran, let local = localDNS.first {
            servers.append(["address": local, "expectIPs": ["ext:geoip-lite.dat:ir"]])
        }
        // The server's own name, answered from what the Mac found: no lookup through a server that is
        // not reachable yet. A name with only IPv6 addresses needs Xray to ask for them.
        var dns: [String: Any] = ["tag": "dns-internal", "queryStrategy": "UseIPv4", "servers": servers]
        let known = serverIPs.filter { !$0.value.isEmpty }
        if !known.isEmpty {
            dns["hosts"] = Dictionary(known.map { ("full:" + $0.key.lowercased(), $0.value as Any) }, uniquingKeysWith: { a, _ in a })
            if known.values.contains(where: { $0.allSatisfy { $0.contains(":") } }) { dns["queryStrategy"] = "UseIP" }
        }
        if serverless { rules += serverlessRules() }
        // ExpressVPN's background service measures all its servers at once, on TCP port 81: thousands of connections through
        // this VPN every 11 minutes, and each time the VPN stopped answering (report 25). They end here, sent nowhere. It
        // learns nothing less: the TUN itself accepts every connection. By port and not by "process": finding the process
        // costs Xray 11 ms a connection. Last before the server, so port 81 at home or in Iran still opens.
        if tun != nil, pingBlock { rules.append(["inboundTag": ["tun"], "network": "tcp", "port": "81", "outboundTag": "block"]) }
        rules.append(["network": "tcp,udp", "outboundTag": "proxy"])
        // Apps-only: no TUN and no routes, just a SOCKS proxy on this Mac that the chosen apps are started with.
        let appInbound: [String: Any] = [
            "tag": "app", "protocol": "socks", "listen": "127.0.0.1", "port": appProxyPort,
            "settings": ["auth": "noauth", "udp": false] as [String: Any],
            "sniffing": ["enabled": true, "destOverride": ["http", "tls"], "routeOnly": true] as [String: Any],
        ]
        let config: [String: Any] = [
            "log": ["loglevel": verbose ? "info" : "warning"],
            "inbounds": tun == nil ? [appInbound] : [[
                "tag": "tun",
                "protocol": "tun",
                "settings": [
                    "name": tun ?? "",
                    "mtu": 1500,
                    "gateway": ["\(tunGateway)/30"],
                    // Xray adds the routes itself and binds its own connections to the Wi-Fi or
                    // Ethernet, re-picked when it changes. Quarters, not halves: the Mac's default
                    // route stays, and another VPN that takes everything with two halves (NordVPN,
                    // OpenVPN's def1) neither blocks these routes nor wins over them.
                    "autoSystemRoutingTable": ["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2",
                                               "::/2", "4000::/2", "8000::/2", "c000::/2"],
                    "autoOutboundsInterface": "auto",
                ] as [String: Any],
                "sniffing": ["enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true] as [String: Any],
            ] as [String: Any]],
            "outbounds": [
                proxy,
                ["protocol": "freedom", "tag": "direct"],
                ["protocol": "blackhole", "tag": "block"],
            ] + (serverSplit.map { [$0] } ?? []) + (serverless ? serverlessOutbounds() : []) + [
                // A and AAAA go to Xray's DNS; every other type (HTTPS, TXT…) is answered at once with no
                // records and no error (NOERROR, empty: what a resolver says for a name that has no record
                // of that type, so a browser's HTTPS lookup falls back to plain A/AAAA without a fuss).
                // Replaces nonIPQuery "reject", which Xray 26.10 warns it will remove and which answered
                // REFUSED (rCode 5): put 5 here to get that behaviour back.
                // An ad name gets "no such name" (3) here, not in "dns" below: Xray's own lookups go there too, and a VPN
                // server whose name is on the list would never be found.
                ["protocol": "dns", "tag": "dns-out", "settings": ["userLevel": lookupLevel, "rules": (adBlock ? [["action": "return", "rCode": 3, "domain": adList]] : []) + [
                    ["action": "hijack", "qType": "1,28"],
                    ["action": "return", "rCode": 0],
                ]] as [String: Any]] as [String: Any],
            ],
            "policy": ["levels": ["\(lookupLevel)": ["connIdle": lookupIdle]]],
            "dns": dns,
            "routing": (["domainStrategy": "AsIs", "rules": rules] as [String: Any])
                .merging(serverless ? ["balancers": [serverlessMix]] : [:]) { a, _ in a },
        ]
        return json(config)
    }

    // MARK: Helpers

    /// Base64, standard or URL-safe, with or without padding.
    static func decodeBase64(_ s: String) -> String? {
        var t = s.trimmed.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard !t.isEmpty, t.allSatisfy({ $0.isLetter || $0.isNumber || "+/=".contains($0) }) else { return nil }
        while t.count % 4 != 0 { t += "=" }
        guard let d = Data(base64Encoded: t) else { return nil }
        return String(data: d, encoding: .utf8)
    }

    /// A link for a message: its scheme and server, never its ID or password.
    static func shortLink(_ s: String) -> String {
        guard let r = s.range(of: "://") else { return "a line" }
        let scheme = s[..<r.lowerBound]
        if let at = s.lastIndex(of: "@") {
            let hp = s[s.index(after: at)...].prefix { $0 != "?" && $0 != "#" && $0 != "/" }
            return "\(scheme)://…@\(hp)"
        }
        return "a \(scheme):// link"
    }
}

extension Optional where Wrapped == String {
    /// The string, unless it is nil or blank.
    var nonEmpty: String? { self?.trimmed.isEmpty == false ? self : nil }
}

extension String {
    var nonEmpty: String? { trimmed.isEmpty ? nil : self }
}
