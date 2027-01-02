import Foundation

#if !DISTRIBUTION
/// `FiveT --check-mcp`: test builds only. Talks to the MCP server the way an assistant does, over a socket pair, with
/// the connections and the log in a throwaway folder. Never starts a tunnel and never opens a dialog. Prints PASS/FAIL lines.
enum MCPCheck {
    private static let store = #"""
        {"version":3,"adBlock":true,"serverlessSites":false,"sharePassword":"share-secret-1","shareKey":"share-secret-2","connections":[
          {"id":"00000000-0000-0000-0000-000000000001","name":"Germany","kind":"v2ray","host":"192.0.2.1","v2rayOutbound":"{\"protocol\":\"wireguard\"}"},
          {"id":"00000000-0000-0000-0000-000000000002","name":"France","kind":"v2ray","host":"192.0.2.2","v2rayOutbound":"{\"protocol\":\"vless\"}"},
          {"id":"00000000-0000-0000-0000-000000000003","name":"Knight","kind":"v2ray","host":"one.hidden.example","v2rayOutbound":"{\"protocol\":\"vless\",\"id\":\"hidden-1\"}","v2rayServers":[
            {"name":"Berlin","link":"vless://hidden-1@one.hidden.example:443","outbound":"{\"protocol\":\"vless\",\"id\":\"hidden-1\"}","host":"one.hidden.example","port":443},
            {"name":"Berlin again","link":"vless://hidden-1@one.hidden.example:443#2","outbound":"{\"protocol\":\"vless\",\"id\":\"hidden-1\"}","host":"one.hidden.example","port":443},
            {"name":"198.51.100.7","link":"vless://hidden-2@198.51.100.7:443","outbound":"{\"protocol\":\"vless\",\"id\":\"hidden-2\"}","host":"198.51.100.7","port":443},
            {"name":"TWO.hidden.example","link":"vless://hidden-3@two.hidden.example:443","outbound":"{\"protocol\":\"vless\",\"id\":\"hidden-3\"}","host":"two.hidden.example","port":443},
            {"name":"Tunnel","link":"","outbound":"{\"protocol\":\"wireguard\"}","host":"192.0.2.9","port":51820}]}]}
        """#

    static func run() -> Never {
        unsetenv("FIVET_SOCKET")
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("fivet-check-mcp-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? Data(store.utf8).write(to: dir.appendingPathComponent("connections.json"))
        setenv("FIVET_DATA_DIR", dir.path, 1)
        setenv("FIVET_LOG_DIR", dir.appendingPathComponent("log").path, 1)
        guard ConnectionStore.shared.directory.path == dir.path else { print("FAIL: not in the throwaway folder, stopped"); exit(2) }
        Thread.detachNewThread {   // the server hops onto the main thread, which has to be free
            let failed = checks() + socketChecks(dir.path)
            try? FileManager.default.removeItem(at: dir)
            print(failed == 0 ? "mcp: all checks passed" : "mcp: \(failed) check(s) FAILED")
            exit(failed == 0 ? 0 : 1)
        }
        while true { RunLoop.main.run(mode: .default, before: .distantFuture) }
    }

    private static func checks() -> Int {
        var failed = 0
        func check(_ ok: Bool, _ what: String) { print((ok ? "PASS " : "FAIL ") + what); if !ok { failed += 1 } }

        var ends: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0 else { print("FAIL: no socket pair"); return 1 }
        var wait = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(ends[0], SOL_SOCKET, SO_RCVTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))
        let session = MCPClientSession(fd: ends[1]), writer = LineWriter(fd: ends[0])
        Thread.detachNewThread { MCPServer.shared.serve(session) }
        var reader = LineReader(fd: ends[0]), lastID = 0
        func read() -> [String: Any] { reader.nextLine().flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:] }
        func ask(_ method: String, _ params: [String: Any] = [:]) -> [String: Any] {
            lastID += 1
            writer.send(["jsonrpc": "2.0", "id": lastID, "method": method, "params": params])
            while true {
                let r = read()
                if r.isEmpty || r["id"] as? Int == lastID { return r }
            }
        }
        func ok(_ r: [String: Any]) -> [String: Any] { r["result"] as? [String: Any] ?? [:] }
        func error(_ r: [String: Any]) -> [String: Any] { r["error"] as? [String: Any] ?? [:] }
        func tool(_ name: String, _ args: [String: Any] = [:]) -> [String: Any] { ask("tools/call", ["name": name, "arguments": args]) }
        func payload(_ r: [String: Any]) -> [String: Any] { ok(r)["structuredContent"] as? [String: Any] ?? [:] }

        // The versions that start with `initialize`.
        for v in ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"] {
            let r = ok(ask("initialize", ["protocolVersion": v, "capabilities": [:] as [String: Any], "clientInfo": ["name": "check"]]))
            check(r["protocolVersion"] as? String == v && r["serverInfo"] != nil && r["resultType"] == nil, "initialize with \(v) gets \(v)")
        }
        check(ok(ask("initialize", ["protocolVersion": "1999-01-01"]))["protocolVersion"] as? String == "2025-11-25", "initialize with an unknown version gets the newest one of that kind")
        check(ask("ping")["result"] != nil, "ping is answered after initialize")
        let oldList = ok(ask("tools/list"))
        check((oldList["tools"] as? [Any])?.isEmpty == false && oldList["ttlMs"] == nil, "tools/list without a version in the request: as before")

        // 2026-07-28: no handshake, each request names its version.
        let p = "io.modelcontextprotocol/"
        func modern(_ more: [String: Any] = [:], version: String = "2026-07-28", capabilities: Bool = true) -> [String: Any] {
            var meta: [String: Any] = [p + "protocolVersion": version, p + "clientInfo": ["name": "check", "version": "1"]]
            if capabilities { meta[p + "clientCapabilities"] = [:] as [String: Any] }
            return more.merging(["_meta": meta]) { $1 }
        }
        func signed(_ r: [String: Any]) -> Bool {
            r["resultType"] as? String == "complete" && ((r["_meta"] as? [String: Any])?[p + "serverInfo"] as? [String: Any])?["name"] as? String == "fivet"
        }
        let found = ok(ask("server/discover", modern()))
        check(signed(found) && (found["supportedVersions"] as? [String])?.first == "2026-07-28" && (found["supportedVersions"] as? [String])?.contains("2025-11-25") == true
              && (found["capabilities"] as? [String: Any])?["tools"] != nil && found["instructions"] is String && found["ttlMs"] is Int && found["cacheScope"] is String,
              "server/discover: versions, tools, instructions, how long to keep it")
        let list = ok(ask("tools/list", modern()))
        check(signed(list) && list["ttlMs"] is Int && list["cacheScope"] is String && (list["tools"] as? [Any])?.count == (oldList["tools"] as? [Any])?.count, "tools/list in 2026-07-28: the same tools, how long to keep them")
        check(signed(ok(ask("tools/call", modern(["name": "get_settings"])))), "tools/call in 2026-07-28")
        let refused = error(ask("tools/list", modern(version: "2099-01-01"))), data = refused["data"] as? [String: Any]
        check(refused["code"] as? Int == -32022 && data?["requested"] as? String == "2099-01-01" && (data?["supported"] as? [String])?.contains("2026-07-28") == true, "a version FiveT does not speak: refused, with the ones it does")
        check(error(ask("tools/list", modern(capabilities: false)))["code"] as? Int == -32602, "2026-07-28 without the client's capabilities: refused")
        check(error(ask("server/discover"))["code"] as? Int == -32602, "server/discover without a version: refused")
        check(error(ask("ping", modern()))["code"] as? Int == -32601 && error(ask("initialize", modern()))["code"] as? Int == -32601, "ping and initialize do not exist in 2026-07-28")

        // Errors: the assistant can correct a wrong argument, so it is the tool's answer.
        let wrong = ok(tool("set_settings", ["kill_switch": "maybe"]))
        check(wrong["isError"] as? Bool == true && (payload(["result": wrong])["message"] as? String)?.contains("kill_switch") == true, "a wrong argument is the tool's own answer")
        check(error(tool("no_such_tool"))["code"] as? Int == -32602, "an unknown tool is a protocol error")

        // A cancelled request gets no answer, the next one does. The main thread is held until the cancel is in.
        let held = DispatchSemaphore(value: 0)
        DispatchQueue.main.async { held.wait() }
        writer.send(["jsonrpc": "2.0", "id": "gone", "method": "tools/call", "params": ["name": "get_settings"]])
        writer.send(["jsonrpc": "2.0", "method": "notifications/cancelled", "params": ["requestId": "gone"]])
        Thread.sleep(forTimeInterval: 0.3)
        held.signal()
        Thread.sleep(forTimeInterval: 0.3)
        writer.send(["jsonrpc": "2.0", "id": "next", "method": "ping"])
        check(read()["id"] as? String == "next", "a cancelled request gets no answer")

        // The tools say what the app can do.
        let tools = (oldList["tools"] as? [[String: Any]] ?? [])
        let can = Set(((tools.first { $0["name"] as? String == "set_settings" }?["inputSchema"] as? [String: Any])?["properties"] as? [String: Any] ?? [:]).keys)
        let reply = ok(tool("get_settings")), now = payload(["result": reply])
        for key in ["kill_switch", "anti_ban_claude", "anti_ban_chatgpt", "bypass_iranian_websites", "block_ads_and_trackers", "open_filtered_sites_directly", "detailed_log",
                    "smart_connect_vpns", "show_name_in_menu_bar", "direct_proxy", "bypass_domains"] {
            check(can.contains(key) && now[key] != nil, "\(key): shown by get_settings, taken by set_settings")
        }
        check(now["share_vpn"] as? String == "off" && !can.contains("share_vpn"), "share_vpn: shown, only the user switches it")
        check(!"\(reply)".contains("share-secret"), "the sharing password and key are in no reply")
        check(MCPServer.instructions.contains("WireGuard"), "the instructions name WireGuard")
        let kinds = (payload(tool("list_connections"))["connections"] as? [[String: Any]] ?? []).reduce(into: [String: String]()) { $0[$1["name"] as? String ?? ""] = $1["type"] as? String }
        check(kinds["Germany"] == "wireguard" && kinds["France"] == "v2ray", "list_connections tells WireGuard from V2Ray")

        // Changes that ask nothing.
        func smart() -> [String: Bool] { payload(tool("get_settings"))["smart_connect_vpns"] as? [String: Bool] ?? [:] }
        check(smart()["Germany"] == true && smart()["France"] == true, "smart_connect_vpns: both VPNs take part")
        let off = payload(tool("set_settings", ["smart_connect_vpns": ["germany": false]]))
        check(off["changed"] as? [String] == ["smart_connect_vpns"] && smart()["Germany"] == false && smart()["France"] == true, "smart_connect_vpns: one taken out by name, the other stays")
        let unknown = ok(tool("set_settings", ["smart_connect_vpns": ["Atlantis": false, "France": false]]))
        check(unknown["isError"] as? Bool == true && (payload(["result": unknown])["message"] as? String)?.contains("'France'") == true && smart()["France"] == true, "smart_connect_vpns: an unknown name changes nothing and lists the names")
        check(ok(tool("set_settings", ["smart_connect_vpns": ["France": "no"]]))["isError"] as? Bool == true, "smart_connect_vpns: only true or false")
        let log = payload(tool("set_settings", ["detailed_log": true]))
        check(log["changed"] as? [String] == ["detailed_log"] && log["detailed_log"] as? Bool == true, "detailed_log: switched on without a question")

        // What opens FiveT's dialog first. Only asked here, never set: a dialog would wait for a click.
        let lowers = [("kill_switch", false), ("anti_ban_claude", false), ("anti_ban_chatgpt", false), ("block_ads_and_trackers", false),
                      ("bypass_iranian_websites", true), ("open_filtered_sites_directly", true), ("direct_proxy", true)]
        for (key, on) in lowers { check(MCPTools.whatItLowers(key, on) != nil && MCPTools.whatItLowers(key, !on) == nil, "\(key) \(on ? "on" : "off") asks the user, \(on ? "off" : "on") does not") }
        MCPTools.onMain { ConnectionStore.shared.verbosePackets = true }
        check(MCPTools.onMain { MCPTools.whatItLowers("detailed_log", true) } != nil, "detailed_log on asks the user when packet traces are on (the log then names the sites)")

        // Side lines. Nothing here reaches the network: the servers are made up and the lines are `sleep`.
        let names = Set(tools.compactMap { $0["name"] as? String })
        check(names.isSuperset(of: ["list_servers", "open_side_lines", "list_side_lines", "close_side_lines"]) && MCPServer.instructions.contains("open_side_lines"), "side lines: the four tools are listed")
        let listed = ok(tool("list_servers", ["connection": "knight"])), servers = payload(["result": listed])["servers"] as? [[String: Any]] ?? []
        let ids = servers.compactMap { $0["id"] as? String }
        check(servers.count == 3 && Set(ids).count == 3 && ids.allSatisfy { $0.count == 16 } && servers.first?["name"] as? String == "Berlin" && servers.first?["last_test"] is NSNull,
              "list_servers: each server once, without WireGuard, with an id, its name and no test yet")
        let shown = "\(listed)".lowercased()
        check(!["hidden", "198.51", "192.0.2", "vless"].contains { shown.contains($0) }, "list_servers: no address, link, key or protocol, not even as a name")
        check(payload(tool("list_servers", ["connection": "France"]))["count"] as? Int == 1, "list_servers: a single server counts as one")
        for (args, word) in [(["connection": "Atlantis"], "Knight"), (["connection": "Germany"], "Germany"), ([:], "connection")] as [([String: Any], String)] {
            let r = ok(tool("list_servers", args))
            check(r["isError"] as? Bool == true && (payload(["result": r])["message"] as? String)?.contains(word) == true, "list_servers \(args): refused with the reason")
        }
        let one = ids.first ?? ""
        for (args, word) in [(["count": 0], "count"), (["count": 11], "count"), (["count": "many"], "count"), (["minutes": 0], "minutes"), (["minutes": 1441], "minutes"),
                             (["count": 1, "server_ids": [one]], "not both"), (["server_ids": [String]()], "server_ids"), (["server_ids": one], "server_ids"),
                             (["server_ids": [one, one]], "server_ids"), (["exclude": one], "exclude")] as [([String: Any], String)] {
            let r = ok(tool("open_side_lines", args.merging(["connection": "Knight"]) { a, _ in a }))
            check(r["isError"] as? Bool == true && (payload(["result": r])["message"] as? String)?.contains(word) == true, "open_side_lines \(args.keys.sorted()) wrong: refused, naming it")
        }
        let none = ok(tool("open_side_lines", ["connection": "Knight", "server_ids": ["0000000000000000"]]))
        check(none["isError"] as? Bool == true && payload(tool("list_side_lines"))["count"] as? Int == 0, "open_side_lines: an id that does not exist opens nothing")
        check(SideLines.refusal(blocking: true, card: "en0", free: 10, wanted: 1) != nil && SideLines.refusal(blocking: false, card: nil, free: 10, wanted: 1) != nil
              && SideLines.refusal(blocking: false, card: "en0", free: 2, wanted: 3) != nil && SideLines.refusal(blocking: false, card: "en0", free: 3, wanted: 3) == nil,
              "side lines: refused while the kill switch blocks, without Wi-Fi or Ethernet, and above \(SideLines.most)")

        func main<T>(_ body: @MainActor () -> T) -> T { MCPTools.onMain { MainActor.assumeIsolated(body) } }
        func line(_ seconds: Double = 60) -> (id: String, process: Process, watcher: SideLines.Watcher?) {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/bin/sleep"); p.arguments = ["100"]
            try? p.run()
            let w = SideLines.watch(p.processIdentifier), s = SideLines.Server(id: "00", name: "Test", server: V2RayServer(name: "Test", outbound: "", host: "", port: 0))
            return (main { SideLines.shared.keep(SmartConnect.Side(process: p, port: 9), w, server: s, connection: "Knight", seconds: seconds).id }, p, w)
        }
        func soon(_ ok: () -> Bool) -> Bool { for _ in 0..<40 { if ok() { return true }; Thread.sleep(forTimeInterval: 0.05) }; return ok() }
        func still(_ p: Process) -> Bool {
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.size)
            return proc_pidinfo(p.processIdentifier, PROC_PIDTBSDINFO, 0, &info, size) == size && info.pbi_status == UInt32(SSTOP)
        }
        func open() -> Int { main { SideLines.shared.lines.count } }
        let a = line(), b = line(), short = line(0.4)
        check(soon { !short.process.isRunning && open() == 2 } && short.watcher?.process.isRunning == false && a.process.isRunning, "a side line ends at its time limit, the others stay")
        main { SideLines.shared.pause(true) }
        check(soon { still(a.process) && still(b.process) }, "the kill switch blocks: every side line is held still")
        let held2 = payload(tool("list_side_lines"))["lines"] as? [[String: Any]] ?? []
        check(held2.count == 2 && held2.allSatisfy { $0["paused"] as? Bool == true && $0["answers"] as? Bool == false && $0["proxy"] as? String == "http://127.0.0.1:9" }, "list_side_lines: paused")
        let closed = payload(tool("close_side_lines", ["lines": [a.id, "nope"]]))
        check(closed["closed"] as? [String] == [a.id] && closed["not_open"] as? [String] == ["nope"] && closed["still_open"] as? Int == 1 && soon { !a.process.isRunning }, "close_side_lines: one by id, also while it is held still")
        main { SideLines.shared.pause(false) }
        check(soon { !still(b.process) } && b.process.isRunning, "the block ends: the side line goes on")
        kill(b.process.processIdentifier, SIGKILL)
        check(soon { open() == 0 && b.watcher?.process.isRunning == false }, "a side line whose Xray died is taken off the list")
        let c = line()
        try? c.watcher?.pipe.fileHandleForWriting.close()   // what macOS does when FiveT crashes
        check(soon { !c.process.isRunning && open() == 0 }, "FiveT crashes: the side line's Xray ends too")
        _ = line(); let last = line()
        check((payload(tool("close_side_lines"))["closed"] as? [String])?.count == 2 && open() == 0 && soon { !last.process.isRunning }, "close_side_lines without ids closes all")
        return failed
    }

    /// Report 42: an old build started next to FiveT took its socket, and FiveT never took it back.
    private static func socketChecks(_ dataDir: String) -> Int {
        var failed = 0
        func check(_ ok: Bool, _ what: String) { print((ok ? "PASS " : "FAIL ") + what); if !ok { failed += 1 } }
        check(MCPPaths.socketPath == dataDir + "/mcp.sock", "a copy with its own data folder keeps its socket there")
        let folder = "/tmp/fivet-mcp-\(getpid())", path = folder + "/s"   // a socket path has room for 104 bytes only
        guard mkdir(folder, 0o700) == 0 else { print("FAIL: no socket folder"); return failed + 1 }
        defer { try? FileManager.default.removeItem(atPath: folder) }
        setenv("FIVET_SOCKET", path, 1)
        guard MCPPaths.socketPath == path else { print("FAIL: not the throwaway socket, stopped"); return failed + 1 }
        let server = MCPServer.shared
        func file() -> ino_t { var st = stat(); return lstat(path, &st) == 0 ? st.st_ino : 0 }
        /// Whether FiveT itself answers at the path (the copies below accept and stay silent).
        func answers() -> Bool {
            let fd = MCPSocket.connect(to: path)
            guard fd >= 0 else { return false }
            defer { close(fd) }
            var wait = timeval(tv_sec: 0, tv_usec: 500_000)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))
            LineWriter(fd: fd).send(["jsonrpc": "2.0", "id": 1, "method": "ping"])
            var reader = LineReader(fd: fd)
            return reader.nextLine() != nil
        }
        func within(_ seconds: Double, _ ok: () -> Bool) -> Bool {
            let end = Date().addingTimeInterval(seconds)
            while Date() < end { if ok() { return true }; Thread.sleep(forTimeInterval: 0.1) }
            return ok()
        }
        /// What an old build does when it starts: removes the file, whoever's it is, and makes its own.
        func otherCopy() -> Int32 {
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            guard var addr = MCPPaths.address(for: path) else { return -1 }
            unlink(path)
            let bound = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
            }
            return bound == 0 && listen(fd, 8) == 0 ? fd : -1
        }

        MCPTools.onMain { server.isInstalledApp = true; server.start() }
        check(answers(), "socket: FiveT answers")
        let early = MCPSocket.connect(to: path)
        var other = otherCopy()
        check(other >= 0 && !answers(), "socket: another copy took it")
        check(within(4, answers), "socket: taken back from another copy")
        LineWriter(fd: early).send(["jsonrpc": "2.0", "id": 1, "method": "ping"])
        var wait = timeval(tv_sec: 2, tv_usec: 0)
        setsockopt(early, SOL_SOCKET, SO_RCVTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))
        var reader = LineReader(fd: early)
        check(reader.nextLine() != nil, "socket: an assistant connected before that is still served")
        close(early)
        unlink(path); close(other)   // an old build quits
        check(within(4, answers), "socket: made again after another copy removed it")

        MCPTools.onMain { server.retakes = Array(repeating: Date(), count: MCPServer.maxRetakes) }
        other = otherCopy()
        let theirs = file()
        Thread.sleep(forTimeInterval: 2.5)
        check(file() == theirs && !MCPTools.onMain { server.isListening }, "socket: left to the other copy after \(MCPServer.maxRetakes) times in an hour, and FiveT says so")
        close(other); unlink(path)
        check(within(4, answers), "socket: after that limit too, a free path is taken")
        // The folder is replaced by a new one: the old watcher does not see what happens there.
        rename(folder, folder + ".old"); usleep(200_000); mkdir(folder, 0o700)
        check(within(4, answers), "socket: made again in a new folder")
        try? FileManager.default.removeItem(atPath: folder + ".old")
        unlink(path)
        check(within(4, answers), "socket: and that new folder is watched")
        other = otherCopy()
        let theirs2 = file()
        MCPTools.onMain { server.stop() }
        check(file() == theirs2, "socket: stopping leaves another copy's file alone")

        MCPTools.onMain { server.retakes = []; server.isInstalledApp = false; server.start() }
        Thread.sleep(forTimeInterval: 1.5)
        check(file() == theirs2 && !MCPTools.onMain { server.isListening }, "socket: a copy that is not the installed app leaves it to the one that answers")
        close(other); unlink(path)
        check(within(4, answers), "socket: and takes it when that one is gone")
        MCPTools.onMain { server.stop() }
        check(file() == 0, "socket: stopping removes FiveT's own file")
        return failed
    }
}
#endif
