import Foundation
import SystemConfiguration

/// Smart DNS for Forti connections with "Use Forti only for company networks" on.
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
        "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "googlevideo.com",
        "ytimg.com", "ggpht.com", "gemini.google.com", "x.ai", "grok.com", "perplexity.ai", "deepseek.com",
        "github.com", "githubusercontent.com", "githubcopilot.com", "copilot.microsoft.com", "cursor.com", "cursor.sh",
    ]

    private let lock = NSLock()
    private var companies: [String: Company] = [:]        // by connection id
    private var decisions: [String: (company: String?, until: Date)] = [:]
    private var fd: Int32 = -1
    private var source: DispatchSourceRead?
    /// For the hourly summary in the log (the review before a release reads it from the journal).
    private var stats = (total: 0, company: 0, normal: 0, none: 0)
    private var companyNames = Set<String>(), failedNames = Set<String>()
    private var timer: DispatchSourceTimer?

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
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self, let reply = self.answer(query) ?? Self.serverFailure(query) else { return }
            var to = from
            _ = reply.withUnsafeBytes { r in
                withUnsafeMutablePointer(to: &to) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(s, r.baseAddress, reply.count, 0, $0, len) } }
            }
        }
    }

    // MARK: Deciding

    /// The reply for one query: from the company DNS that knows the name as one of its own, else the normal DNS.
    func answer(_ query: Data) -> Data? {
        guard let name = Self.questionName(query) else { return nil }
        lock.lock(); let comps = Array(companies.values); lock.unlock()
        let normal = Self.normalServers(excluding: Set(comps.flatMap(\.servers)))
        // Ask the normal DNS at once, so a name that is not the company's costs no extra wait.
        var normalReply: Data?
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            for server in normal { if let r = Self.ask(server, query, timeout: 2) { normalReply = r; break } }
            group.leave()
        }
        if let c = decide(name, comps), let r = Self.first(c.servers, query, timeout: 1.5) { record(name, company: true); return r }
        group.wait()
        record(name, company: normalReply == nil ? nil : false)
        return normalReply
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
            guard let r = Self.first(c.servers, probe, timeout: 0.8) else { continue }
            let own = Self.aRecords(r).filter {
                VPNManager.ipv4($0, isCoveredBy: c.routes) && !VPNManager.ipv4($0, isCoveredBy: Self.filterPage)
                    && !(vpnUp && c.proxies.contains($0))
            }
            if !own.isEmpty { found = c; break }
        }
        lock.lock(); decisions[key] = (found?.name, Date().addingTimeInterval(60)); lock.unlock()
        return found
    }

    /// True when a VPN's tunnel (utun) is the Mac's primary network: FiveT's V2Ray, Outline or OpenVPN, or another app's VPN.
    static func vpnIsPrimary() -> Bool {
        let g = SCDynamicStoreCopyValue(nil, "State:/Network/Global/IPv4" as CFString) as? [String: Any]
        return (g?["PrimaryInterface"] as? String)?.hasPrefix("utun") == true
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
    static func first(_ servers: [String], _ packet: Data, timeout: Double) -> Data? {
        for server in servers { if let r = ask(server, packet, timeout: timeout) { return r } }
        return nil
    }

    /// One UDP exchange with `server`:53.
    static func ask(_ server: String, _ packet: Data, timeout: Double) -> Data? {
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
        let sent = packet.withUnsafeBytes { p in
            withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(s, p.baseAddress, packet.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        }
        guard sent == packet.count else { return nil }
        var buf = [UInt8](repeating: 0, count: 4096)
        // shortcut: UDP only; a truncated answer goes back truncated and the client's TCP retry finds no listener.
        let n = recv(s, &buf, buf.count, 0)
        guard n >= 12, buf[0] == packet[packet.startIndex], buf[1] == packet[packet.startIndex + 1] else { return nil }
        return Data(buf[0..<n])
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
