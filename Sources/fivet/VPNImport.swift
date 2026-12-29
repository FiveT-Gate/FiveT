import Foundation

/// Adding connections to the VPN tab, however they arrive: OpenVPN profiles, V2Ray links, Outline
/// keys (ss://, ssconf://), Xray JSON files, subscriptions (fetched), the saved servers of Outline,
/// and whatever is dropped or pasted. Each import returns what it added and one line per
/// thing worth saying, for the alert.
@MainActor
enum VPNImport {
    struct Outcome {
        var added: [Connection] = []
        var lines: [String] = []
        /// macOS kept FiveT from reading the Outline app's data: Settings then offers to ask for it.
        var needsOutlineAccess = false
        mutating func merge(_ o: Outcome) { added += o.added; lines += o.lines; needsOutlineAccess = needsOutlineAccess || o.needsOutlineAccess }
        var message: String { lines.isEmpty ? "Nothing to import." : lines.joined(separator: "\n\n") }
    }

    /// An import that added nothing, for the beta's log. The reason and the host only: an address carries the account's token.
    private static func failed(_ reason: String, host: String? = nil) { Diag.event("import.failed", ["host": host ?? "", "reason": reason]) }

    // MARK: V2Ray

    /// The configs as new connections; one already here (the same server, ID and transport) is skipped.
    static func addV2Ray(_ imps: [V2RayConfig.Imported], from source: String) -> Outcome {
        let store = ConnectionStore.shared
        var out = Outcome()
        var already = 0, insecure = 0, prefixed: [String] = []
        for imp in imps {
            let outbound = V2RayConfig.json(imp.outbound)
            if store.connections.contains(where: { $0.isV2Ray && $0.v2rayOutbound == outbound }) {
                already += 1
                continue
            }
            let c = store.add(V2RayConfig.connection(from: imp, taken: store.connections.map(\.name)))
            out.added.append(c)
            if imp.insecure { insecure += 1 }
            if imp.prefix { prefixed.append(c.name) }
        }
        if !out.added.isEmpty {
            let names = out.added.prefix(5).map(\.name).joined(separator: ", ") + (out.added.count > 5 ? ", …" : "")
            out.lines.append("Added \(out.added.count) \(out.added.count == 1 ? "server" : "servers"): \(names).")
            Log.shared.write("\(out.added.count) V2Ray connection(s) imported from \(source)")
        }
        if already > 0 { out.lines.append("\(already) \(already == 1 ? "was" : "were") already here.") }
        if insecure > 0 {
            out.lines.append("\(insecure == 1 ? "One link asks" : "\(insecure) links ask") to skip checking the server's certificate, which Xray no longer allows. If \(insecure == 1 ? "it does" : "they do") not connect, ask your provider for a config with a valid certificate or Reality.")
        }
        if !prefixed.isEmpty {
            out.lines.append("\(prefixed.count == 1 ? "\(prefixed[0]) uses" : "\(prefixed.count) of these use") Outline's prefix (a disguise for the first bytes of the connection), which FiveT does not send. \(prefixed.count == 1 ? "It connects" : "They connect") on networks that allow Shadowsocks; on one that blocks it, use the Outline app.")
        }
        return out
    }

    /// Links, a subscription body, or a JSON config, as text; https:// lines are fetched as subscriptions.
    static func addText(_ text: String, from source: String) async -> Outcome {
        let parsed = V2RayConfig.importText(text, name: source)
        var out = addV2Ray(parsed.configs, from: source)
        out.lines += parsed.problems.prefix(5).map { "Skipped \($0)" }
        if parsed.problems.count > 5 { out.lines.append("…and \(parsed.problems.count - 5) more that could not be read.") }
        if parsed.configs.isEmpty && parsed.subscriptions.isEmpty && !parsed.problems.isEmpty { failed("none of \(parsed.problems.count) links or configs could be read") }
        for url in parsed.subscriptions { out.merge(await addSubscription(url)) }
        if parsed.configs.isEmpty && parsed.problems.isEmpty && parsed.subscriptions.isEmpty {
            failed("no link, config or subscription address in the text")
            out.lines.append("No WireGuard config, V2Ray links (vless://, vmess://, trojan://, ss://, hysteria2://, wireguard://), Outline keys (ss://, ssconf://) or subscription address found.")
        }
        return out
    }

    /// A subscription: one connection named after it that holds every server it lists (one with a
    /// single server, an Outline dynamic key say, stays a plain connection). A subscription that is
    /// here already is updated instead.
    static func addSubscription(_ url: URL) async -> Outcome {
        let store = ConnectionStore.shared
        if let same = store.connections.first(where: { $0.isSubscription && $0.v2raySubscription == url.absoluteString }) {
            var out = await updateSubscription(id: same.id)
            if let line = out.lines.first, line.hasPrefix("Could not") { failed(line, host: url.host) }
            out.lines.insert("\(same.name) is already here, so it was updated.", at: 0)
            return out
        }
        do {
            let sub = try await V2RayConfig.fetchSubscription(url)
            if sub.configs.isEmpty { failed("none of \(sub.problems.count) servers in the subscription could be read", host: url.host) }
            if sub.configs.count > 1 {
                var first = sub.configs[0]   // the server in use until another is chosen; the row is named after the subscription
                first.name = sub.title?.trimmed.nonEmpty ?? url.host ?? "Subscription"
                var c = V2RayConfig.connection(from: first, taken: store.connections.map(\.name))
                c.v2rayServers = sub.configs.map(V2RayConfig.server)
                c.v2raySubscriptionUsage = sub.info
                c = store.add(c)
                Log.shared.write("[\(c.name)] subscription \(url.host ?? "") imported: \(sub.configs.count) servers")
                var out = Outcome(added: [c], lines: ["Added \(c.name): \(sub.configs.count) servers. Choose one in its details, or test their ping there."])
                if !sub.problems.isEmpty { out.lines.append("\(sub.problems.count) could not be read.") }
                return out
            }
            var out = addV2Ray(sub.configs, from: "subscription \(url.host ?? "")")
            out.lines.insert("Subscription \(sub.title ?? url.host ?? url.absoluteString): \(sub.configs.count) \(sub.configs.count == 1 ? "server" : "servers").", at: 0)
            if !sub.problems.isEmpty { out.lines.append("\(sub.problems.count) could not be read.") }
            return out
        } catch {
            failed(error.localizedDescription, host: url.host)
            return Outcome(lines: ["Subscription \(url.host ?? url.absoluteString): \(error.localizedDescription)"])
        }
    }

    /// Update: fetches subscription connection `id`'s list again and replaces its servers. The one in use
    /// stays chosen while it is listed (else the first); its name and settings stay as they are.
    static func updateSubscription(id: UUID) async -> Outcome {
        let store = ConnectionStore.shared
        guard let c = store.connection(id: id), let url = URL(string: c.v2raySubscription) else {
            return Outcome(lines: ["The subscription address is not valid."])
        }
        do {
            let sub = try await V2RayConfig.fetchSubscription(url)
            // An answer FiveT can read nothing of says nothing about which servers are gone.
            guard !sub.configs.isEmpty else {
                return Outcome(lines: ["Could not update the subscription: none of the servers it lists now could be read. Nothing was changed."])
            }
            let servers = sub.configs.map(V2RayConfig.server)
            let old = Set(c.v2rayServers.map(\.key)), new = Set(servers.map(\.key))
            var kept = true
            store.mutate(id: id) { conn in
                let name = conn.currentServer?.name   // read before the list is replaced
                conn.v2rayServers = servers
                conn.v2raySubscriptionUsage = sub.info
                // The same server (by its settings, else by its name: panels change ports and keys, which
                // is why one updates) stays chosen; a renamed one is taken as is.
                if let same = servers.first(where: { $0.outbound == conn.v2rayOutbound }) ?? servers.first(where: { $0.key == conn.v2rayLink })
                    ?? servers.first(where: { $0.name == name }) {
                    V2RayConfig.use(same, in: &conn)
                } else {
                    kept = false
                    V2RayConfig.use(servers[0], in: &conn)
                }
            }
            var line = "\(c.name): \(servers.count) servers now; \(new.subtracting(old).count) new, \(old.subtracting(new).count) removed."
            if !kept { line += " The server in use is no longer listed: \(servers[0].name) is chosen instead" + (VPNManager.shared.status(for: id) != nil ? ", from the next connect." : ".") }
            Log.shared.write("[\(c.name)] subscription \(url.host ?? "") updated: \(servers.count) listed")
            return Outcome(lines: [line])
        } catch {
            Log.shared.write("[\(c.name)] subscription \(url.host ?? "") update failed: \(error.localizedDescription)", level: .error)
            return Outcome(lines: ["Could not update the subscription: \(error.localizedDescription)"])
        }
    }

    /// Fetches the subscription again: new servers are added, ones it no longer lists are removed
    /// (unless connected), and the ones still listed stay as they are (with their settings).
    static func refresh(subscription address: String) async -> Outcome {
        guard let url = URL(string: address) else { return Outcome(lines: ["The subscription address is not valid."]) }
        let store = ConnectionStore.shared
        do {
            let sub = try await V2RayConfig.fetchSubscription(url)
            // An answer FiveT can read nothing of says nothing about which servers are gone.
            guard !sub.configs.isEmpty else {
                return Outcome(lines: ["Could not refresh the subscription: none of the \(sub.problems.count) servers it lists now could be read. Nothing was changed."])
            }
            let listed = Set(sub.configs.map { V2RayConfig.json($0.outbound) })
            let gone = store.connections.filter {
                $0.isV2Ray && !$0.isSubscription && $0.v2raySubscription == address && !listed.contains($0.v2rayOutbound)
                    && VPNManager.shared.status(for: $0.id) == nil
            }
            for c in gone { store.remove(id: c.id) }
            // Looked up in a set: asking every saved connection about every listed server took seconds
            // for a subscription of a thousand.
            let saved = Set(store.connections.filter(\.isV2Ray).map(\.v2rayOutbound))
            let fresh = sub.configs.filter { !saved.contains(V2RayConfig.json($0.outbound)) }
            var out = addV2Ray(fresh, from: "subscription \(url.host ?? "")")
            out.lines = ["Subscription \(sub.title ?? url.host ?? address): \(sub.configs.count) servers now; \(out.added.count) new, \(gone.count) removed."]
            Log.shared.write("subscription \(url.host ?? "") refreshed: \(sub.configs.count) listed, \(out.added.count) new, \(gone.count) removed")
            return out
        } catch {
            return Outcome(lines: ["Could not refresh the subscription: \(error.localizedDescription)"])
        }
    }

    /// The servers saved in the Outline app on this Mac.
    static func addOutline(folders: [URL]? = nil) async -> Outcome {
        do { return await addOutline(try OutlineApp.savedServers(in: folders), from: "Outline") } catch {
            failed("Outline's saved servers could not be read")
            var out = Outcome(lines: [error.localizedDescription])
            out.needsOutlineAccess = (error as? OutlineApp.Failure)?.denied == true
            return out
        }
    }

    /// Outline's saved servers under the names they have there. An ss:// key is one server; an
    /// ssconf:// (or https://) key is fetched, and remembered so Refresh can ask it again.
    static func addOutline(_ entries: [OutlineApp.Entry], from source: String) async -> Outcome {
        var imps: [V2RayConfig.Imported] = []
        var skipped: [String] = []
        for e in entries {
            let label = e.name.nonEmpty ?? "a server"
            let low = e.key.lowercased()
            do {
                if low.hasPrefix("ss://") {
                    var imp = try V2RayConfig.parse(link: e.key)
                    if let n = e.name.nonEmpty { imp.name = n }
                    imp.link = V2RayConfig.markedAsOutline(imp.link)   // it came from Outline: the list says so
                    imps.append(imp)
                } else if low.hasPrefix("ssconf://") || low.hasPrefix("https://") {
                    guard let url = V2RayConfig.dynamicKeyURL(e.key) else { throw V2RayConfig.Failure("its key address is not valid.") }
                    var configs = try await V2RayConfig.fetchSubscription(url).configs
                    if configs.count == 1, let n = e.name.nonEmpty { configs[0].name = n }
                    imps += configs
                } else {
                    skipped.append("\(label): this kind of key is not supported (FiveT reads ss:// and ssconf:// keys).")
                }
            } catch {
                skipped.append("\(label): \(error.localizedDescription)")
            }
        }
        if imps.isEmpty && !skipped.isEmpty { failed("none of \(skipped.count) Outline keys could be read") }
        var out = addV2Ray(imps, from: source)
        out.lines += skipped.prefix(5).map { "Skipped \($0)" }
        if skipped.count > 5 { out.lines.append("…and \(skipped.count - 5) more that could not be read.") }
        if entries.isEmpty { out.lines.append("Outline has no saved servers.") }
        return out
    }

    // MARK: OpenVPN

    /// OpenVPN profiles: each becomes a connection (its certificates and keys inside it). A profile
    /// that is already here is skipped; what FiveT left out of a profile is listed. `names`: the name
    /// each file has in the app it came from, by the file's name without ".ovpn" (OpenVPN Connect).
    static func addOpenVPN(_ urls: [URL], from source: String, names: [String: String] = [:]) -> Outcome {
        let store = ConnectionStore.shared
        var out = Outcome()
        for url in urls {
            do {
                var imp = try OpenVPNProfile.importProfile(at: url)
                // OpenVPN Connect saves its copies under a number: the name its user sees (or gave) is
                // the one to keep, over the profile's own comments and over its server's name.
                if let name = names[url.deletingPathExtension().lastPathComponent] { imp.name = name }
                if let same = store.connections.first(where: { $0.isOpenVPN && $0.ovpnProfile == imp.text }) {
                    out.lines.append("\(same.name) is already here.")
                    continue
                }
                let c = store.add(OpenVPNProfile.connection(from: imp, taken: store.connections.map(\.name)))
                out.added.append(c)
                var line = "Added \(c.name) (\(c.host):\(c.port))."
                if !imp.dropped.isEmpty { line += " Left out: \(imp.dropped.joined(separator: "; "))." }
                if OpenVPNProfile.needsLogin(imp.text) && c.password.isEmpty { line += " Enter its username and password." }
                if c.otpMode == .separate && c.totpSecret.isEmpty { line += " Its server asks for a one-time code: enter the secret." }
                out.lines.append(line)
                Log.shared.write("[\(c.name)] OpenVPN profile imported from \(source) (\(c.host):\(c.port))")
            } catch {
                failed("an OpenVPN profile could not be read")
                out.lines.append("\(url.lastPathComponent): \(error.localizedDescription)")
            }
        }
        if urls.isEmpty { out.lines.append("No OpenVPN profiles found.") }
        return out
    }

    // MARK: Files, by what they hold

    /// Dropped or chosen files: an OpenVPN profile, an Xray JSON config, or text with V2Ray links.
    static func addFiles(_ urls: [URL]) async -> Outcome {
        var out = Outcome()
        for url in urls {
            if isOpenVPNProfile(url) {
                out.merge(addOpenVPN([url], from: "a file"))
                continue
            }
            // The size is asked before the file is read: a 200 MB file dropped by mistake used to be read
            // whole (5 s and +600 MB on the main thread) and only then refused.
            guard (fileSize(url) ?? Int.max) < 4_000_000, let data = try? Data(contentsOf: url), data.count < 4_000_000,
                  let text = String(data: data, encoding: .utf8) else {
                failed("a file is too big or not text")
                out.lines.append("\(url.lastPathComponent): not a VPN config FiveT can read.")
                continue
            }
            out.merge(await addText(text, from: url.lastPathComponent))
        }
        return out
    }

    /// A file's size in bytes without reading it; nil when it cannot be told.
    private static func fileSize(_ url: URL) -> Int? { try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize }

    /// .ovpn, or a .conf/.txt that reads like one ("client" / "remote" lines).
    static func isOpenVPNProfile(_ url: URL) -> Bool {
        let ext = url.pathExtension.lowercased()
        if ext == "ovpn" { return true }
        guard ["conf", "txt", ""].contains(ext), (fileSize(url) ?? Int.max) < 4_000_000,
              let text = try? String(contentsOf: url, encoding: .utf8) else { return false }
        let lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        // Not a list of V2Ray links or subscription addresses; a web address in a comment is fine.
        return lines.contains { $0.hasPrefix("remote ") }
            && !lines.contains { V2RayConfig.isLink($0) || $0.lowercased().hasPrefix("http") || $0.lowercased().hasPrefix("ssconf://") }
    }
}
