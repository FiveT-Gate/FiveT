import CryptoKit
import Foundation

/// Side lines: local proxies for one program, opened only by the MCP tools. Each is an Xray of its own that sends what
/// it gets to one V2Ray or Outline server over the Wi-Fi or Ethernet card, next to whatever VPN the Mac is on. No tunnel,
/// no routes, no DNS and no saved setting, so the rest of the Mac stays as it is. docs/TECHNICAL.md, "Side lines".
@MainActor
final class SideLines {
    static let shared = SideLines()

    nonisolated static let most = 10
    nonisolated static let maxMinutes = 1440
    /// No new servers are tried after this many seconds, so a reply comes within about a minute.
    private static let tryFor: TimeInterval = 45

    struct Refused: Error { let why: String }

    /// What a caller may see of a server is `id` and `name`, never where it is.
    struct Server: Sendable {
        let id: String
        let name: String
        let server: V2RayServer
    }

    /// Kills an Xray when FiveT is gone, also after a crash: a shell that waits for the end of `pipe`, which only FiveT holds open.
    struct Watcher {
        let process: Process
        let pipe: Pipe
    }

    struct Line {
        let id: String
        let connection: String
        let server: Server
        let side: SmartConnect.Side
        let watcher: Watcher?
        let opened: Date
        let closes: Date
        let limit: Task<Void, Never>
    }

    struct Failed { let id: String; let name: String?; let why: String }

    private(set) var lines: [String: Line] = [:]
    /// The kill switch blocks: the lines are held still, so they are no way around it.
    private(set) var paused = false
    /// Servers being tried now, and lines promised to a request that is still trying: two requests at once share the limit.
    private var trying: Set<String> = []
    private var reserved = 0

    // MARK: Servers

    /// WireGuard is left out: one key is one tunnel, so a second one would cut the first.
    nonisolated static func servers(of c: Connection) -> [Server] {
        guard c.isV2Ray else { return [] }
        let all = c.isSubscription ? c.v2rayServers
            : [V2RayServer(name: c.name, link: c.v2rayLink, outbound: c.v2rayOutbound, host: c.host, port: c.port)]
        var seen: Set<String> = []
        return all.compactMap { s in
            let id = SHA256.hash(data: Data(s.outbound.utf8)).prefix(8).map { String(format: "%02x", $0) }.joined()
            guard !V2RayConfig.isWireGuard(s.outbound), seen.insert(id).inserted else { return nil }
            // A server without a name is called after its address (V2RayConfig.server).
            let address = s.name.range(of: s.host, options: .caseInsensitive) != nil
                || s.name.range(of: #"\d{1,3}(\.\d{1,3}){3}"#, options: .regularExpression) != nil
            return Server(id: id, name: address || s.name.trimmed.isEmpty ? "Server \(id.prefix(4))" : s.name.trimmed, server: s)
        }
    }

    /// The likely ones first: answered the last test, not tested, failed it. A second server at one address comes after
    /// all others, because it comes out at the same place.
    private func candidates(_ c: Connection, without: Set<String>) -> [Server] {
        let tests = SubscriptionTests.shared.state(c.id)
        let used = Set(lines.values.map(\.server.id)).union(trying).union(without)
        var hosts = Set(lines.values.map { $0.server.server.host.lowercased() })
        let ranked = Self.servers(of: c).filter { !used.contains($0.id) }.enumerated().map { i, s -> (rank: Int, at: Int, server: Server) in
            let answered = tests.quality[s.server.key].map { $0.failure == nil } ?? tests.pings[s.server.key].map { $0 >= 0 }
            let again = !hosts.insert(s.server.host.lowercased()).inserted
            return ((again ? 3 : 0) + (answered == true ? 0 : answered == nil ? 1 : 2), i, s)
        }
        return ranked.sorted { ($0.rank, $0.at) < ($1.rank, $1.at) }.map(\.server)
    }

    // MARK: Opening

    /// Why no line can be opened now, or nil. Without a card the line would leave through the VPN that is up.
    nonisolated static func refusal(blocking: Bool, card: String?, free: Int, wanted: Int) -> String? {
        if blocking { return "The kill switch is blocking the internet: no side line is opened until the VPN is back." }
        if card == nil { return "The Mac is on no Wi-Fi or Ethernet network now." }
        if wanted > free { return "At most \(most) side lines at once: \(max(free, 0)) more can be opened now, \(wanted) were asked for." }
        return nil
    }

    /// Opens a line through each of `ids`, or through `count` servers that answer now, leaving out `exclude`.
    func open(_ c: Connection, count: Int, ids: [String]?, exclude: Set<String>, seconds: Double) async throws -> (opened: [Line], failed: [Failed]) {
        let wanted = ids?.count ?? count
        let card = NetworkIdentity.physicalInterface()
        let why = Self.refusal(blocking: VPNManager.shared.killSwitchActive, card: card, free: Self.most - lines.count - reserved, wanted: wanted)
        guard let card, why == nil else { throw Refused(why: why ?? "") }
        reserved += wanted
        var opened: [Line] = [], failed: [Failed] = []
        defer { reserved -= wanted - opened.count }   // one that opened left the promise when it joined `lines`
        var queue: [Server] = []
        if let ids {
            let all = Self.servers(of: c)
            for id in ids {
                guard let s = all.first(where: { $0.id == id }) else { failed.append(Failed(id: id, name: nil, why: "no such server in this connection")); continue }
                if trying.contains(id) || lines.values.contains(where: { $0.server.id == id }) {
                    failed.append(Failed(id: id, name: s.name, why: "a side line through it is open already"))
                } else { queue.append(s) }
            }
        } else { queue = candidates(c, without: exclude) }

        let until = Date().addingTimeInterval(Self.tryFor)
        while opened.count < wanted, !queue.isEmpty, Date() < until, !VPNManager.shared.killSwitchActive {
            let left = wanted - opened.count
            let batch = Array(queue.prefix(ids == nil ? min(Self.most, max(left, 4)) : left))   // a few spare ones: many servers of a list are dead
            queue.removeFirst(batch.count)
            trying.formUnion(batch.map(\.id))
            var answers: [(server: Server, side: SmartConnect.Side?, watcher: Watcher?, ms: Double)] = []
            await withTaskGroup(of: (Server, SmartConnect.Side?, Watcher?, Double).self) { group in
                for s in batch { group.addTask { await self.attempt(s, c, over: card) } }
                for await a in group { answers.append(a) }
            }
            trying.subtract(batch.map(\.id))
            for a in answers.sorted(by: { $0.ms < $1.ms }) {
                guard let side = a.side else { failed.append(Failed(id: a.server.id, name: a.server.name, why: "no answer")); continue }
                guard opened.count < wanted, !VPNManager.shared.killSwitchActive else { end(side, a.watcher); continue }
                reserved -= 1
                opened.append(keep(side, a.watcher, server: a.server, connection: c.name, seconds: seconds))
            }
        }
        Diag.event("line.open", ["name": c.name, "wanted": wanted, "opened": opened.map(\.server.name), "noAnswer": failed.count, "minutes": Int(seconds / 60)])
        if opened.isEmpty, VPNManager.shared.killSwitchActive { throw Refused(why: Self.refusal(blocking: true, card: nil, free: 0, wanted: 0) ?? "") }
        return (opened, failed)
    }

    /// A side Xray through `s` that loads a web page, or nothing.
    private func attempt(_ s: Server, _ c: Connection, over card: String) async -> (Server, SmartConnect.Side?, Watcher?, Double) {
        var one = c
        V2RayConfig.use(s.server, in: &one)
        guard let side = await SmartConnect.shared.startSide(one, interface: card).side else { return (s, nil, nil, .infinity) }
        let watcher = Self.watch(side.process.processIdentifier)
        let ms = await WindscribeCLI.webResponse(socksPort: side.port)
        guard watcher != nil, ms < WindscribeCLI.webFailedMs, side.process.isRunning else { end(side, watcher); return (s, nil, nil, .infinity) }
        return (s, side, watcher, ms)
    }

    nonisolated static func watch(_ pid: Int32) -> Watcher? {
        let p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", "read _; kill -9 \"$0\"", "\(pid)"]
        p.standardInput = pipe
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        _ = fcntl(pipe.fileHandleForWriting.fileDescriptor, F_SETFD, FD_CLOEXEC)   // another child of FiveT must not hold it open
        return (try? p.run()) == nil ? nil : Watcher(process: p, pipe: pipe)
    }

    @discardableResult
    func keep(_ side: SmartConnect.Side, _ watcher: Watcher?, server: Server, connection: String, seconds: Double) -> Line {
        let id = String(format: "%08x", UInt32.random(in: .min ... .max))
        let limit = Task { [weak self] in
            try? await Task.sleep(until: .now + .seconds(seconds), clock: .continuous)   // counts the Mac's sleep too
            if !Task.isCancelled { self?.close(id, "time limit") }
        }
        let line = Line(id: id, connection: connection, server: server, side: side, watcher: watcher, opened: Date(),
                        closes: Date().addingTimeInterval(seconds), limit: limit)
        lines[id] = line
        side.process.terminationHandler = { [weak self] _ in Task { @MainActor in self?.close(id, "lost") } }
        if !side.process.isRunning { Task { self.close(id, "lost") } }   // ended before the handler was there
        Log.shared.write("[\(connection)] side line \(id) opened through \(server.name), for \(Int(seconds / 60)) min")
        return line
    }

    // MARK: Closing, pausing

    /// `why`: asked, time limit, lost (its Xray ended by itself), quit.
    @discardableResult
    func close(_ id: String, _ why: String) -> Bool {
        guard let l = lines.removeValue(forKey: id) else { return false }
        l.limit.cancel()
        end(l.side, l.watcher)
        Log.shared.write("[\(l.connection)] side line \(id) through \(l.server.name) closed (\(why))")
        Diag.event("line.close", ["name": l.connection, "server": l.server.name, "why": why, "minutes": Int(Date().timeIntervalSince(l.opened) / 60)])
        return true
    }

    private func end(_ side: SmartConnect.Side, _ watcher: Watcher?) {
        // The watcher first: later its number could belong to another process.
        if let w = watcher?.process, w.isRunning { kill(w.processIdentifier, SIGKILL) }
        if side.process.isRunning { kill(side.process.processIdentifier, SIGKILL) }   // a paused one does not hear SIGTERM
        SmartConnect.shared.stopSide(side)
    }

    /// The kill switch began or stopped blocking. The block lets the dropped VPN's own server through, which a line may
    /// use too, so each line's Xray is stopped where it stands and goes on afterwards.
    func pause(_ on: Bool) {
        paused = on
        for l in lines.values where l.side.process.isRunning { kill(l.side.process.processIdentifier, on ? SIGSTOP : SIGCONT) }
        guard !lines.isEmpty else { return }
        Log.shared.write("\(lines.count) side line(s) \(on ? "paused: the kill switch is blocking" : "go on")")
        Diag.event("line.pause", ["on": on, "lines": lines.count])
    }

    func stopForQuit() { lines.keys.forEach { close($0, "quit") } }

    /// Every open line, and whether a page loads through it now.
    func check() async -> [(line: Line, answers: Bool)] {
        let now = lines.values.sorted { $0.opened < $1.opened }, held = paused
        var ok: Set<String> = []
        if !held {
            await withTaskGroup(of: String?.self) { group in
                for l in now {
                    let id = l.id, port = l.side.port
                    group.addTask { await WindscribeCLI.webResponse(socksPort: port, tries: 1, maxSeconds: 8) < WindscribeCLI.webFailedMs ? id : nil }
                }
                for await id in group { if let id { ok.insert(id) } }
            }
        }
        return now.filter { lines[$0.id] != nil }.map { ($0, ok.contains($0.id)) }
    }
}

// MARK: - MCP tools

extension MCPTools {
    static let sideLineTools: [[String: Any]] = [
        tool("list_servers",
             "The servers of one V2Ray or Outline connection (a subscription has many): a stable id, the name and the last test FiveT has of it (Settings → VPN, Test Ping or Quality; null when none). Never an address, link or key. WireGuard servers are left out. Use the ids with open_side_lines.",
             properties: ["connection": ["type": "string", "description": "Connection name as shown by list_connections (case-insensitive; the id also works)."]],
             required: ["connection"], readOnly: true),
        tool("open_side_lines",
             "Opens side lines: local HTTP (also SOCKS5) proxies on 127.0.0.1 for a script, each through a different server of one V2Ray or Outline connection, next to the VPN that is up. Only what is sent to a proxy uses it: the Mac's VPN, routes, DNS, Forti connections and NetBird stay as they are, and nothing is asked. Give \"count\" (FiveT picks servers that answer now, leaving out \"exclude\") or \"server_ids\". Each line has loaded a web page before it is returned; servers that failed are listed in \"failed\" and the others still open. At most 10 lines at once. A line closes at its time limit, by close_side_lines, when its Xray ends, and when FiveT quits or is updated: then open a new one. It is tied to the Wi-Fi or Ethernet card it was opened on. Refused while the kill switch blocks the internet; lines that are open then are paused until the block ends. Two servers can come out at the same address. Takes 3-60 s. Calling it again opens more lines.",
             properties: [
                "connection": ["type": "string", "description": "Connection name as shown by list_connections (case-insensitive; the id also works)."],
                "count": ["type": "integer", "minimum": 1, "maximum": SideLines.most, "default": 1, "description": "How many lines. Not together with server_ids."],
                "server_ids": ["type": "array", "items": ["type": "string"], "minItems": 1, "maxItems": SideLines.most, "description": "Exactly these servers, by id from list_servers."],
                "exclude": ["type": "array", "items": ["type": "string"], "description": "With count: server ids not to use, e.g. ones a site has blocked."],
                "minutes": ["type": "integer", "minimum": 1, "maximum": SideLines.maxMinutes, "default": 60, "description": "Each line closes by itself after this many minutes."],
             ],
             required: ["connection"], idempotent: false),
        tool("list_side_lines",
             "The side lines that are open: id, server, proxy address, closing time, whether a web page loads through it now (\"answers\"), and \"paused\" while the kill switch blocks the internet.",
             readOnly: true),
        tool("close_side_lines",
             "Closes side lines: the ones in \"lines\", or all of them without it.",
             properties: ["lines": ["type": "array", "items": ["type": "string"], "description": "Line ids from open_side_lines or list_side_lines. Omit to close all."]]),
    ]

    /// nil: not one of these tools.
    static func sideLines(_ name: String, _ args: [String: Any]) throws -> [String: Any]? {
        switch name {
        case "list_servers":
            let (c, servers) = try sideLineConnection(args)
            return result(onMain { MainActor.assumeIsolated {
                let tests = SubscriptionTests.shared.state(c.id)
                return ["connection": c.name, "count": servers.count, "servers": servers.map { s -> [String: Any] in
                    let ping = tests.pings[s.server.key], quality = tests.quality[s.server.key]
                    var last: [String: Any] = [:]
                    if let ping { last["answered"] = ping >= 0; if ping >= 0 { last["ping_ms"] = ping } }
                    if let quality { last["answered"] = quality.failure == nil; last["score"] = quality.score; last["mbit_per_s"] = quality.speed }
                    return ["id": s.id, "name": s.name, "last_test": last.isEmpty ? NSNull() : last,
                            "line": SideLines.shared.lines.values.first { $0.server.id == s.id }?.id ?? NSNull()]
                }]
            } })

        case "open_side_lines":
            let ids = try texts(args["server_ids"], "server_ids"), exclude = try texts(args["exclude"], "exclude") ?? []
            if ids != nil, args["count"] != nil { throw RPCError(-32602, "Give 'count' or 'server_ids', not both") }
            if let ids, ids.isEmpty || ids.count > SideLines.most || Set(ids).count != ids.count { throw RPCError(-32602, "'server_ids' takes 1 to \(SideLines.most) different ids") }
            let count = try whole(args["count"], "count", 1...SideLines.most, 1), minutes = try whole(args["minutes"], "minutes", 1...SideLines.maxMinutes, 60)
            let (c, _) = try sideLineConnection(args)
            let out = waitFor { try await SideLines.shared.open(c, count: count, ids: ids, exclude: Set(exclude), seconds: Double(minutes) * 60) }
            switch out {
            case .failure(let e):
                return result(["outcome": "refused", "message": (e as? SideLines.Refused)?.why ?? "The side lines could not be opened."], isError: true)
            case .success(let r):
                let wanted = ids?.count ?? count
                var d: [String: Any] = ["outcome": r.opened.isEmpty ? "failed" : r.opened.count < wanted ? "some_opened" : "opened", "connection": c.name,
                                        "opened": r.opened.map(shown), "failed": r.failed.map { ["server_id": $0.id, "server": $0.name ?? NSNull(), "reason": $0.why] as [String: Any] }]
                if r.opened.count < wanted { d["message"] = "\(r.opened.count) of \(wanted) side lines opened: no other server answered in time." }
                return result(d, isError: r.opened.isEmpty)
            }

        case "list_side_lines":
            guard case .success(let all) = waitFor({ await SideLines.shared.check() }) else { return nil }
            let paused = onMain { MainActor.assumeIsolated { SideLines.shared.paused } }
            return result(["count": all.count, "lines": all.map { shown($0.line).merging(["answers": $0.answers, "paused": paused, "connection": $0.line.connection]) { $1 } }])

        case "close_side_lines":
            let ids = try texts(args["lines"], "lines")
            let (closed, left) = onMain { MainActor.assumeIsolated {
                ((ids ?? Array(SideLines.shared.lines.keys)).filter { SideLines.shared.close($0, "asked") }, SideLines.shared.lines.count)
            } }
            return result(["closed": closed, "not_open": (ids ?? []).filter { !closed.contains($0) }, "still_open": left])

        default:
            return nil
        }
    }

    private static func shown(_ l: SideLines.Line) -> [String: Any] {
        ["line": l.id, "server_id": l.server.id, "server": l.server.name, "proxy": "http://127.0.0.1:\(l.side.port)", "closes": MCPJSON.iso.string(from: l.closes)]
    }

    private static func sideLineConnection(_ args: [String: Any]) throws -> (Connection, [SideLines.Server]) {
        let conns = onMain { ConnectionStore.shared.connections }
        guard let raw = args["connection"] as? String, let c = ConnectionStore.find(raw, in: conns) else {
            throw RPCError(-32602, "'connection' must be one of: " + conns.filter(\.isV2Ray).map { "'\($0.name)'" }.joined(separator: ", "))
        }
        let servers = SideLines.servers(of: c)
        guard !servers.isEmpty else { throw RPCError(-32602, "'\(c.name)' has no V2Ray or Outline server: side lines work only through those") }
        return (c, servers)
    }

    private static func texts(_ v: Any?, _ name: String) throws -> [String]? {
        guard let v else { return nil }
        guard let list = v as? [String] else { throw RPCError(-32602, "'\(name)' must be a list of ids") }
        return list
    }

    private static func whole(_ v: Any?, _ name: String, _ range: ClosedRange<Int>, _ usual: Int) throws -> Int {
        guard let v else { return usual }
        guard let n = intArg(v), range.contains(n) else { throw RPCError(-32602, "'\(name)' must be \(range.lowerBound) to \(range.upperBound)") }
        return n
    }

    private final class Box<T>: @unchecked Sendable { var out: Result<T, Error>? }

    /// Runs async work on the main actor from an assistant's own thread.
    private static func waitFor<T>(_ body: @escaping @MainActor () async throws -> T) -> Result<T, Error> {
        let box = Box<T>(), done = DispatchSemaphore(value: 0)
        Task { @MainActor in
            do { box.out = .success(try await body()) } catch { box.out = .failure(error) }
            done.signal()
        }
        done.wait()
        return box.out ?? .failure(CancellationError())
    }
}
