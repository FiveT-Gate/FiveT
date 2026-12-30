import Foundation
import SystemConfiguration

/// Smart DNS for Forti connections, which carry only the company's networks.
///
/// pppd makes the company's DNS answer every name on the Mac. That breaks the internet (one company DNS filters
/// YouTube, another sends AI sites to a company proxy), but only the company's DNS knows its internal names, and
/// companies add new domains without telling anyone. So the helper points pppd's DNS entry at this forwarder
/// (`dns-forward`), which asks the company's DNS first for each name and uses its answer only when that answer is
/// an address the Forti tunnel carries (inside its routes). Everything else gets the normal DNS's answer: the
/// VPN's when one is up, else the network's. Names of well-known international services always go to the normal
/// DNS, because a company DNS may hand those out as a company proxy inside its own routes.
final class SmartDNS {
    static let shared = SmartDNS()
    /// Not 53: that needs root on macOS (and another program may hold it). pppd's entry carries the port.
    static let port: UInt16 = 5354

    struct Company {
        let name: String; let servers: [String]; let routes: [String]
        /// Addresses inside the routes that the company's DNS gives public sites (a company proxy), from `canaries`.
        var proxies: Set<String> = []
    }

    /// Public sites a company DNS is known to send to its own proxy: what it answers for these, inside its
    /// routes, is a proxy, not a company server. Asked once per connect.
    static let canaries = ["www.figma.com", "web.telegram.org", "api.mobbin.com", "chatgpt.com", "claude.ai",
                           "www.datadoghq.com", "developer.apple.com", "www.docker.com"]
    /// The page Iran's filter answers blocked names with (10.10.34.34-36): never a company server.
    static let filterPage = ["10.10.34.0/24"]

    /// Domains that always get the normal DNS's answer (and their subdomains).
    /// shortcut: a fixed list of the services company DNS servers are known to proxy; make it updatable if more appear.
    static let international: [String] = [
        "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "anthropic.com", "claude.ai", "claude.com",
        "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com",
        "ytimg.com", "ggpht.com", "gemini.google.com", "x.ai", "grok.com", "perplexity.ai", "deepseek.com",
        "github.com", "githubusercontent.com", "githubcopilot.com", "copilot.microsoft.com", "cursor.com", "cursor.sh",
    ]

    private let lock = NSLock()
    private var companies: [String: Company] = [:]        // by connection id
    private var decisions: [String: (company: String?, until: Date)] = [:]
    private var fd: Int32 = -1
    private var source: DispatchSourceRead?
    private var tcpSource: DispatchSourceRead?
    /// For the hourly summary in the log (the review before a release reads it from the journal).
    private var stats = (total: 0, company: 0, normal: 0, none: 0)
    private var companyNames = Set<String>(), failedNames = Set<String>()
    private var timer: DispatchSourceTimer?
    /// Queries being answered now. Each waits on the network for seconds while a tunnel has stalled (after sleep),
    /// so they run on threads of their own, never on GCD's shared pool: about 64 waiting there stopped every
    /// background job in the app (no name resolved, connects skipped their setup) until FiveT was restarted
    /// (a user's office, 2026-12-15).
    private var inFlight = 0
    static let maxInFlight = 48
    /// The wait for the normal DNS. With a V2Ray VPN up that is Xray, which may first wait `iranianDNSWait` for the local
    /// DNS (an Iranian name) and then ask through the VPN: at 2 s such a name came back as a server failure.
    static let normalTimeout = 4.5

    /// Runs `work` on its own thread; false (nothing run) when `maxInFlight` are busy: the client asks again.
    func serve(_ work: @escaping () -> Void) -> Bool {
        lock.lock(); let ok = inFlight < Self.maxInFlight; if ok { inFlight += 1 }; lock.unlock()
        guard ok else { return false }
        Thread.detachNewThread { [self] in
            work()
            lock.lock(); inFlight -= 1; lock.unlock()
        }
        return true
    }

    /// Adds, replaces or (nil) removes one Forti's company DNS. The forwarder runs while FiveT does (an idle
    /// socket): if FiveT ever restarts with a tunnel still pointing here, names keep resolving the normal way.
    func set(_ id: String, _ c: Company?) {
        lock.lock(); let had = companies[id] != nil; companies[id] = c; decisions.removeAll(); let none = companies.isEmpty; lock.unlock()
        if had && none { summarize() }   // the last smart Forti went down: what it did, before the counts mix with the next
        start()
        if let c { DispatchQueue.global(qos: .utility).async { [weak self] in self?.learnProxies(id, c) } }
    }

    /// Asks the company's DNS for the `canaries`: any answer inside its routes is a company proxy.
    private func learnProxies(_ id: String, _ c: Company) {
        var found = Set<String>()
        let l = NSLock()
        DispatchQueue.concurrentPerform(iterations: Self.canaries.count) { i in
            guard let r = Self.first(c.servers, Self.aQuery(Self.canaries[i]), timeout: 1) else { return }
            let inside = Self.aRecords(r).filter { VPNManager.ipv4($0, isCoveredBy: c.routes) }
            l.lock(); found.formUnion(inside); l.unlock()
        }
        guard !found.isEmpty else { return }
        lock.lock()
        let current = companies[id]?.servers == c.servers
        if current { companies[id]?.proxies = found; decisions.removeAll() }
        lock.unlock()
        if current {
            Log.shared.write("[\(c.name)] smart dns: the company DNS sends public sites to \(found.sorted().joined(separator: ", ")) (a company proxy); those answers are used only while no other VPN is up")
        }
    }

    /// One log line with what the forwarder did since the last one, then the counts start over.
    func summarize() {
        lock.lock()
        let st = stats, comp = companyNames.sorted(), failed = failedNames.sorted()
        stats = (0, 0, 0, 0); companyNames = []; failedNames = []
        lock.unlock()
        guard st.total > 0 else { return }
        lock.lock(); let company = Set(companies.values.flatMap(\.servers)); lock.unlock()
        let normal = Self.normalServers(excluding: company)
        Log.shared.write("smart dns: \(st.total) names, \(st.company) from a company DNS, \(st.normal) from the normal DNS (\(normal.isEmpty ? "none" : normal.joined(separator: ", "))), \(st.none) unanswered"
                         + (comp.isEmpty ? "" : "; company names: " + comp.prefix(40).joined(separator: " "))
                         + (failed.isEmpty ? "" : "; unanswered: " + failed.prefix(40).joined(separator: " ")))
    }

    private func record(_ name: String, company: Bool?) {
        lock.lock()
        stats.total += 1
        switch company {
        case true?: stats.company += 1; if companyNames.count < 200 { companyNames.insert(name) }
        case false?: stats.normal += 1
        case nil: stats.none += 1; if failedNames.count < 200 { failedNames.insert(name) }
        }
        lock.unlock()
    }

    func start() {
        lock.lock(); defer { lock.unlock() }
        guard fd < 0 else { return }
        let s = socket(AF_INET, SOCK_DGRAM, 0)
        guard s >= 0 else { return }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = Self.port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        guard ok == 0 else {
            Log.shared.write("smart dns: cannot listen on 127.0.0.1:\(Self.port) (\(String(cString: strerror(errno))))", level: .error)
            close(s); return
        }
        fd = s
        let src = DispatchSource.makeReadSource(fileDescriptor: s, queue: DispatchQueue(label: "app.fivet.smartdns"))
        src.setEventHandler { [weak self] in self?.receive() }
        src.resume()
        source = src
        startTCP()
        let t = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        t.schedule(deadline: .now() + 3600, repeating: 3600, leeway: .seconds(60))
        t.setEventHandler { [weak self] in self?.summarize() }
        t.resume()
        timer = t
    }

    private func receive() {
        var buf = [UInt8](repeating: 0, count: 4096)
        var from = sockaddr_storage()
        var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let n = withUnsafeMutablePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &len) } }
        guard n > 12 else { return }
        let query = Data(buf[0..<n])
        let s = fd
        _ = serve { [self] in
            guard let reply = answer(query) ?? Self.serverFailure(query) else { return }
            var to = from
            _ = reply.withUnsafeBytes { r in
                withUnsafeMutablePointer(to: &to) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(s, r.baseAddress, reply.count, 0, $0, len) } }
            }
        }
    }

    /// DNS over TCP on the same address and port: macOS asks again over TCP when an answer came back truncated
    /// (too big for UDP), and found no listener before, so such names did not resolve at all.
    private func startTCP() {
        let s = socket(AF_INET, SOCK_STREAM, 0)
        guard s >= 0 else { return }
        var one: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = Self.port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        guard ok == 0, listen(s, 16) == 0 else {
            Log.shared.write("smart dns: cannot listen for TCP on 127.0.0.1:\(Self.port) (\(String(cString: strerror(errno)))); very large answers will not resolve", level: .error)
            close(s); return
        }
        let src = DispatchSource.makeReadSource(fileDescriptor: s, queue: DispatchQueue(label: "app.fivet.smartdns.tcp"))
        src.setEventHandler { [weak self] in
            let c = accept(s, nil, nil)
            guard c >= 0 else { return }
            if self?.serve({ self?.serveTCP(c) }) != true { close(c) }
        }
        src.resume()
        tcpSource = src
    }

    /// One TCP client: each query is a 2-byte length then the message, and so is each reply. Closes the socket.
    func serveTCP(_ c: Int32) {
        defer { close(c) }
        var tv = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var one: Int32 = 1
        setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        while let head = Self.readFull(c, 2) {
            let n = Int(head[0]) << 8 | Int(head[1])
            guard n > 12, let q = Self.readFull(c, n) else { return }
            let query = Data(q)
            guard let reply = answer(query, tcp: true) ?? Self.serverFailure(query), reply.count <= 0xFFFF,
                  Self.writeAll(c, [UInt8(reply.count >> 8), UInt8(reply.count & 0xFF)] + [UInt8](reply)) else { return }
        }
    }

    /// Exactly `n` bytes from a stream socket, or nil when it closes, fails or times out first.
    static func readFull(_ fd: Int32, _ n: Int) -> [UInt8]? {
        var buf = [UInt8](repeating: 0, count: n)
        var got = 0
        while got < n {
            let r = buf.withUnsafeMutableBytes { recv(fd, $0.baseAddress! + got, n - got, 0) }
            guard r > 0 else { return nil }
            got += r
        }
        return buf
    }

    static func writeAll(_ fd: Int32, _ bytes: [UInt8]) -> Bool {
        var sent = 0
        while sent < bytes.count {
            let r = bytes.withUnsafeBytes { send(fd, $0.baseAddress! + sent, bytes.count - sent, 0) }
            guard r > 0 else { return false }
            sent += r
        }
        return true
    }

    // MARK: Deciding

    /// The reply for one query: from the company DNS that knows the name as one of its own, else the normal DNS.
    /// `tcp`: the client asked over TCP, so a truncated answer is fetched whole (over TCP) before it goes back.
    func answer(_ query: Data, tcp: Bool = false) -> Data? {
        guard let name = Self.questionName(query) else { return nil }
        lock.lock(); let comps = Array(companies.values); lock.unlock()
        let normal = Self.normalServers(excluding: Set(comps.flatMap(\.servers)))
        // Ask the normal DNS at once, so a name that is not the company's costs no extra wait.
        var normalReply: Data?
        let group = DispatchGroup()
        group.enter()
        Thread.detachNewThread { [self] in   // not GCD's pool: see `inFlight`
            normalReply = normalAnswer(name, query, from: normal, tcp: tcp)
            group.leave()
        }
        // A name on NetBird's own list: NetBird's answer as before; the normal DNS's only when NetBird's DNS does not
        // answer (2026-12-21: youtu.be failed for a minute after FiveT restarted, NetBird's DNS silent, the VPN fine).
        if !Self.isInternational(name), let nb = comps.first(where: { $0.name == "NetBird" }), isNetBirdMatch(name) {
            if let r = Self.first(nb.servers, query, timeout: 1.5, tcp: tcp), r.count >= 4, ![2, 5].contains(r[3] & 0x0F) {
                record(name, company: true); return r
            }
            note("smartdns.fallback", name)
        }
        if let c = decide(name, comps), let r = Self.first(c.servers, query, timeout: 1.5, tcp: tcp) { record(name, company: true); return r }
        group.wait()
        record(name, company: normalReply == nil ? nil : false)
        return normalReply
    }

    /// The normal DNS's reply. That DNS can be a company's too (an OpenVPN into the company names the same server), so a
    /// company proxy's address for a public service is checked with the public DNS. `vpn` and `ask` are replaced by the checks.
    func normalAnswer(_ name: String, _ query: Data, from servers: [String], tcp: Bool = false, vpn: () -> Bool = SmartDNS.vpnIsPrimary,
                      ask: (String, Data, Double, Bool) -> Data? = SmartDNS.ask(_:_:timeout:tcp:)) -> Data? {
        func first(_ list: [String], _ timeout: Double) -> Data? {
            for server in list { if let r = ask(server, query, timeout, tcp) { return r } }
            return nil
        }
        guard let r = first(servers, Self.normalTimeout) else { return nil }
        guard Self.isProxyAnswer(name, r), vpn() else { return r }
        let found = first(Self.publicDNS, 2)
        let reply = settle(name, r, normal: servers, publicReply: found)
        if reply == nil { note("smartdns.proxy.withheld", name) }
        else if reply == r { note("smartdns.proxy.stuck", name, why: Self.stuckReason(found)) }
        else { note("smartdns.proxy", name) }
        return reply
    }

    /// Asked through the VPN when the VPN's own DNS answers a public site with a company proxy.
    static let publicDNS = ["1.1.1.1", "8.8.8.8"]

    /// Whether `reply` sends a public service to a company proxy (or the filter's page): a private address for one of
    /// the services above. Only those: the same address can be the real server of a company's own names.
    /// 0.0.0.0 and 127.x are an ad blocker's answer and stay.
    static func isProxyAnswer(_ name: String, _ reply: Data) -> Bool {
        let n = "." + name.lowercased()
        guard isInternational(name) || canaries.contains(where: { n.hasSuffix("." + $0.split(separator: ".").suffix(2).joined(separator: ".")) }) else { return false }
        return aRecords(reply).contains { VPNManager.isPrivateOrLocal($0) && !$0.hasPrefix("0.") && !$0.hasPrefix("127.") }
    }

    /// `other`'s answer when it has a public address for `name` or says the name does not exist, else `reply` as it was.
    /// 2026-12-27 (report 38): a company DNS gave its proxy's address for statsig.anthropic.com, a name that does not exist.
    static func pastProxy(_ name: String, _ reply: Data, other: () -> Data?) -> Data {
        guard let r = other() else { return reply }
        if rcode(r) == 3 { return r }
        let found = aRecords(r)
        return found.isEmpty || found.contains(where: VPNManager.isPrivateOrLocal) ? reply : r
    }

    private var publicAnsweredFor: [String]?   // the normal DNS servers in use when the public DNS last answered
    private var silentSince: Date?             // its first missing answer after that
    static let holdBack = 120.0
    /// What the app gets instead of a company proxy's address `reply`; nil = "server failure", so it asks again. Report 38:
    /// the public DNS was silent for some seconds while the VPN's line was bad, and the app kept the proxy's address. When it
    /// never answered behind these DNS servers, or stays silent for `holdBack` seconds, the network blocks it: the proxy may be
    /// the only way out, so its address stays.
    func settle(_ name: String, _ reply: Data, normal: [String], publicReply: Data?, now: Date = Date()) -> Data? {
        lock.lock()
        if publicReply != nil { publicAnsweredFor = normal; silentSince = nil }
        else if silentSince == nil || publicAnsweredFor != normal { silentSince = now }
        let hold = publicReply == nil && publicAnsweredFor == normal && now.timeIntervalSince(silentSince ?? now) < Self.holdBack
        lock.unlock()
        if hold { return nil }
        return Self.pastProxy(name, reply) { publicReply }
    }

    private static func rcode(_ reply: Data) -> UInt8 { reply.count >= 4 ? reply[reply.startIndex + 3] & 0x0F : 2 }

    /// Why the public DNS's reply could not replace a company proxy's address (for the Diag line).
    static func stuckReason(_ reply: Data?) -> String {
        guard let reply else { return "no answer" }
        if rcode(reply) != 0 { return "error \(rcode(reply))" }
        return aRecords(reply).isEmpty ? "no address" : "private address"
    }

    private var noted: [String: (names: [String], why: [String: Int], since: Date)] = [:]   // by event, since it was last written
    /// One Diag event of each kind per 5 minutes, with how many names it was about (and the first 5): NetBird's DNS did
    /// not answer ("smartdns.fallback"), a company proxy's answer was replaced ("smartdns.proxy"), held back (".withheld") or could not be (".stuck").
    /// `seconds`: how long ago the first of them was, more than 300 when the Mac slept. `why`: how often each reason, if any.
    private func note(_ event: String, _ name: String, why: String? = nil) {
        lock.lock(); defer { lock.unlock() }
        noted[event, default: ([], [:], Date())].names.append(name)
        if let why { noted[event]?.why[why, default: 0] += 1 }
        guard noted[event]?.names.count == 1 else { return }
        DispatchQueue.global().asyncAfter(deadline: .now() + 300) { [self] in
            lock.lock(); let n = noted.removeValue(forKey: event); lock.unlock()
            guard let n else { return }
            var fields: [String: Any] = ["count": n.names.count, "names": Array(n.names.prefix(5)), "seconds": Int(Date().timeIntervalSince(n.since))]
            if !n.why.isEmpty { fields["why"] = n.why }
            Diag.event(event, fields)
        }
    }

    /// The company whose DNS answers `name` with an address inside its own routes, or nil. Cached a minute.
    private func decide(_ name: String, _ comps: [Company]) -> Company? {
        guard !comps.isEmpty, !Self.isInternational(name) else { return nil }
        // With another VPN carrying the Mac's traffic, a public site goes through it, not the company's proxy.
        let vpnUp = Self.vpnIsPrimary()
        let key = vpnUp ? name + "|vpn" : name
        lock.lock()
        if let d = decisions[key], d.until > Date() { lock.unlock(); return comps.first { $0.name == d.company } }
        lock.unlock()
        var found: Company?
        let probe = Self.aQuery(name)
        for c in comps {
            // tcp: a big company answer comes back truncated over UDP, often with no records at all.
            guard let r = Self.first(c.servers, probe, timeout: 0.8, tcp: true) else { continue }
            let own = Self.aRecords(r).filter {
                VPNManager.ipv4($0, isCoveredBy: c.routes) && !VPNManager.ipv4($0, isCoveredBy: Self.filterPage)
                    && !(vpnUp && c.proxies.contains($0))
            }
            if !own.isEmpty { found = c; break }
        }
        lock.lock(); decisions[key] = (found?.name, Date().addingTimeInterval(60)); lock.unlock()
        return found
    }

    /// The domains NetBird's own entries send to its DNS (company domains and public sites the company lists), read
    /// again every 30 s: NetBird rewrites them now and then. Fronting changes only their server, so the list stays readable.
    private var netbirdMatch: (domains: [String], until: Date) = ([], .distantPast)
    func isNetBirdMatch(_ name: String) -> Bool {
        lock.lock()
        if netbirdMatch.until < Date() {
            let keys = SCDynamicStoreCopyKeyList(nil, "State:/Network/Service/NetBird-Match-[0-9]+/DNS" as CFString) as? [String] ?? []
            let domains = keys.flatMap { (SCDynamicStoreCopyValue(nil, $0 as CFString) as? [String: Any])?["SupplementalMatchDomains"] as? [String] ?? [] }
            netbirdMatch = (domains.map { $0.lowercased() }, Date().addingTimeInterval(30))
        }
        let domains = netbirdMatch.domains
        lock.unlock()
        let n = name.lowercased()
        return domains.contains { n == $0 || n.hasSuffix("." + $0) }
    }

    /// Whether NetBird's DNS entries (for every name, and its own domain list) point at this forwarder; nil when NetBird has none.
    static func netbirdEntryPointsHere() -> Bool? {
        let keys = SCDynamicStoreCopyKeyList(nil, "State:/Network/Service/NetBird-(Search|Match)-[0-9]+/DNS" as CFString) as? [String] ?? []
        guard !keys.isEmpty else { return nil }
        return keys.allSatisfy { k in
            let d = SCDynamicStoreCopyValue(nil, k as CFString) as? [String: Any]
            return (d?["ServerAddresses"] as? [String]) == ["127.0.0.1"] && (d?["ServerPort"] as? Int) == Int(port)
        }
    }

    /// True when a VPN answers the Mac's names: its tunnel (utun) is the primary network, FiveT's or another app's, or FiveT
    /// set a tunnel's DNS and left Wi-Fi the main network (TunnelDNS).
    static func vpnIsPrimary() -> Bool {
        let g = SCDynamicStoreCopyValue(nil, "State:/Network/Global/IPv4" as CFString) as? [String: Any]
        return (g?["PrimaryInterface"] as? String)?.hasPrefix("utun") == true || (g?["PrimaryService"] as? String)?.hasPrefix("app.fivet.") == true
    }

    static func isInternational(_ name: String) -> Bool {
        let n = name.lowercased()
        return international.contains { n == $0 || n.hasSuffix("." + $0) }
    }

    /// The DNS servers of the Mac's primary service (the VPN's when one carries everything, else the network's).
    static func normalServers(excluding company: Set<String>) -> [String] {
        func dns(_ key: String) -> [String] {
            (SCDynamicStoreCopyValue(nil, key as CFString) as? [String: Any])?["ServerAddresses"] as? [String] ?? []
        }
        guard let g = SCDynamicStoreCopyValue(nil, "State:/Network/Global/IPv4" as CFString) as? [String: Any],
              let svc = g["PrimaryService"] as? String else { return [] }
        let found = dns("State:/Network/Service/\(svc)/DNS") + dns("Setup:/Network/Service/\(svc)/DNS")
        let usable = found.filter { $0 != "127.0.0.1" && $0.contains(".") }
        let rest = usable.filter { !company.contains($0) }
        // On the company's own network (or a VPN into it) the Mac's DNS is the company's: then it is the normal
        // DNS too. Leaving it out left no DNS at all, and nearly every name went unanswered (a user's office, 2026-12-12).
        return rest.isEmpty ? usable : rest
    }

    // MARK: Wire format (only what deciding needs)

    /// The first server's reply, trying them in order. A plain loop: `lazy.compactMap { ask }.first` asks
    /// twice (once to find the answer, once to read it) and traps when the second ask times out.
    static func first(_ servers: [String], _ packet: Data, timeout: Double, tcp: Bool = false) -> Data? {
        for server in servers { if let r = ask(server, packet, timeout: timeout, tcp: tcp) { return r } }
        return nil
    }

    /// The port a question leaves from; 0 = macOS picks. To the VPN's DNS (Xray) one of 32768-49151, which macOS gives to
    /// no program by itself and which are as many as its own range, so no easier to guess. Xray's TUN knows a UDP exchange
    /// by this port alone: from one another program had just used, 1 question in 200 got no answer (report 44; 400 of
    /// 400 were answered from these).
    static func sourcePort(for server: String) -> UInt16 { server == V2RayConfig.tunGateway ? .random(in: 32768...49151) : 0 }

    /// One UDP exchange with `server`:53.
    static func ask(_ server: String, _ packet: Data, timeout: Double, tcp: Bool = false) -> Data? {
        let s = socket(AF_INET, SOCK_DGRAM, 0)
        guard s >= 0 else { return nil }
        defer { close(s) }
        var tv = timeval(tv_sec: Int(timeout), tv_usec: Int32((timeout - Double(Int(timeout))) * 1_000_000))
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(53).bigEndian
        guard inet_pton(AF_INET, server, &addr.sin_addr) == 1 else { return nil }
        let port = sourcePort(for: server)
        if port != 0 {
            var from = sockaddr_in()
            from.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            from.sin_family = sa_family_t(AF_INET)
            from.sin_port = port.bigEndian
            // Refused (the port is taken): macOS picks one when the question is sent.
            _ = withUnsafePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        }
        let sent = packet.withUnsafeBytes { p in
            withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(s, p.baseAddress, packet.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        }
        guard sent == packet.count else { return nil }
        var buf = [UInt8](repeating: 0, count: 4096)
        let n = recv(s, &buf, buf.count, 0)
        guard n >= 12, buf[0] == packet[packet.startIndex], buf[1] == packet[packet.startIndex + 1] else { return nil }
        // Truncated: a UDP client gets it as it is (and asks again over TCP); a TCP client gets the whole answer.
        if tcp, buf[2] & 0x02 != 0, let whole = askTCP(server, packet, timeout: timeout + 1) { return whole }
        return Data(buf[0..<n])
    }

    /// One DNS exchange over TCP with `server`:`port`, the connect included in `timeout`.
    static func askTCP(_ server: String, _ packet: Data, timeout: Double, port: UInt16 = 53) -> Data? {
        let s = socket(AF_INET, SOCK_STREAM, 0)
        guard s >= 0 else { return nil }
        defer { close(s) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, server, &addr.sin_addr) == 1 else { return nil }
        var one: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        // Not blocking while connecting: a server that never answers would hold the thread for over a minute.
        let flags = fcntl(s, F_GETFL, 0)
        _ = fcntl(s, F_SETFL, flags | O_NONBLOCK)
        let r = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        if r != 0 {
            guard errno == EINPROGRESS else { return nil }
            var p = pollfd(fd: s, events: Int16(POLLOUT), revents: 0)
            guard poll(&p, 1, Int32(timeout * 1000)) == 1 else { return nil }
            var err: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &len) == 0, err == 0 else { return nil }
        }
        _ = fcntl(s, F_SETFL, flags)
        var tv = timeval(tv_sec: Int(timeout), tv_usec: Int32((timeout - Double(Int(timeout))) * 1_000_000))
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        guard packet.count <= 0xFFFF, writeAll(s, [UInt8(packet.count >> 8), UInt8(packet.count & 0xFF)] + [UInt8](packet)),
              let head = readFull(s, 2) else { return nil }
        let n = Int(head[0]) << 8 | Int(head[1])
        guard n >= 12, let body = readFull(s, n), body[0] == packet[packet.startIndex], body[1] == packet[packet.startIndex + 1] else { return nil }
        return Data(body)
    }

    /// The first question's name ("jira.example.com"), or nil for a malformed packet.
    static func questionName(_ p: Data) -> String? {
        let b = [UInt8](p)
        guard b.count > 12, b[4] == 0, b[5] >= 1 else { return nil }
        var i = 12, labels: [String] = []
        while i < b.count {
            let len = Int(b[i])
            if len == 0 { return labels.isEmpty ? nil : labels.joined(separator: ".").lowercased() }
            guard len < 64, i + 1 + len <= b.count else { return nil }
            labels.append(String(decoding: b[(i + 1)...(i + len)], as: UTF8.self))
            i += 1 + len
        }
        return nil
    }

    /// A "server failure" reply to `query` (its first question only): the asking app gives up at once instead of
    /// waiting out its own timeout for an answer that is not coming.
    static func serverFailure(_ query: Data) -> Data? {
        var b = [UInt8](query)
        guard b.count > 12, b[4] == 0, b[5] >= 1 else { return nil }
        var i = 12
        while i < b.count, b[i] != 0 {
            guard b[i] < 64 else { return nil }
            i += 1 + Int(b[i])
        }
        guard i + 5 <= b.count else { return nil }
        b = Array(b[0..<(i + 5)])
        b[2] = 0x80 | (b[2] & 0x79)   // a response; opcode and "recursion desired" as asked
        b[3] = 0x80 | 2               // recursion available, SERVFAIL
        b[5] = 1
        for k in 6..<12 { b[k] = 0 }
        return Data(b)
    }

    /// A query for `name`'s IPv4 addresses.
    static func aQuery(_ name: String) -> Data {
        var b: [UInt8] = [UInt8.random(in: 0...255), UInt8.random(in: 0...255), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in name.split(separator: ".") { let u = Array(label.utf8.prefix(63)); b.append(UInt8(u.count)); b += u }
        b += [0, 0, 1, 0, 1]
        return Data(b)
    }

    /// The IPv4 addresses in a reply's answer section (CNAMEs followed by the server are skipped over).
    static func aRecords(_ p: Data) -> [String] {
        let b = [UInt8](p)
        guard b.count >= 12, b[3] & 0x0F == 0 else { return [] }   // rcode NOERROR only
        let qd = Int(b[4]) << 8 | Int(b[5]), an = Int(b[6]) << 8 | Int(b[7])
        var i = 12
        func skipName() -> Bool {
            while i < b.count {
                let l = b[i]
                if l & 0xC0 == 0xC0 { i += 2; return i <= b.count }
                if l == 0 { i += 1; return true }
                i += 1 + Int(l)
            }
            return false
        }
        for _ in 0..<qd { guard skipName() else { return [] }; i += 4 }
        var out: [String] = []
        for _ in 0..<an {
            guard skipName(), i + 10 <= b.count else { break }
            let type = Int(b[i]) << 8 | Int(b[i + 1]), rdlen = Int(b[i + 8]) << 8 | Int(b[i + 9])
            i += 10
            guard i + rdlen <= b.count else { break }
            if type == 1 && rdlen == 4 { out.append("\(b[i]).\(b[i + 1]).\(b[i + 2]).\(b[i + 3])") }
            i += rdlen
        }
        return out
    }
}
