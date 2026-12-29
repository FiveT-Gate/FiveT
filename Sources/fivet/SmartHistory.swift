import Foundation

/// What Smart Connect learns about the networks this Mac uses: how long each VPN was up and how often it dropped, by
/// network and part of the day. Only numbers, kept in FiveT's folder and never sent anywhere.
///
/// It learns but does not choose yet. Replayed over six days of the maintainer's diagnostics (2026-12-17 to 23, 64 hours
/// of internet VPNs), a pick by history was right 6 times and wrong 7: a coin flip. `Tools/beta-review.py` repeats that
/// replay every day; the hidden switch `smartHistoryActs` lets it choose, once the replay says it helps.
struct SmartHistory: Codable, Equatable {
    struct Tally: Codable, Equatable {
        var hours = 0.0, drops = 0.0
        var at = Date.distantPast
    }

    /// By "network|VPN id|part of the day".
    private(set) var tallies: [String: Tally] = [:]

    /// Hours of evidence that weigh as much as what is assumed without any. Replayed with 1, 3, 8 and 20: the lower
    /// ones predicted worse than taking all VPNs for equal, because drops come in bursts.
    static let caution = 20.0
    /// Old evidence counts half after this long: servers and filters change.
    static let halfLife: TimeInterval = 14 * 86_400
    /// The most points history takes off a score: as many as Smart Connect ignores between two VPNs anyway.
    static let most = 10

    /// Night, morning, afternoon or evening: 0 to 3.
    static func part(_ d: Date) -> Int { Calendar.current.component(.hour, from: d) / 6 }

    private static func aged(_ t: Tally, _ now: Date) -> Tally {
        let left = pow(0.5, max(0, now.timeIntervalSince(t.at)) / halfLife)
        return Tally(hours: t.hours * left, drops: t.drops * left, at: now)
    }

    mutating func add(hours: Double = 0, drops: Double = 0, vpn: UUID, network: String, at now: Date) {
        let k = "\(network)|\(vpn.uuidString)|\(Self.part(now))"
        var t = Self.aged(tallies[k] ?? Tally(), now)
        t.hours += hours
        t.drops += drops
        tallies[k] = t
    }

    /// Forgets what has faded to nothing, so the file stays small.
    mutating func prune(at now: Date) {
        tallies = tallies.filter { let t = Self.aged($0.value, now); return t.hours > 0.05 || t.drops > 0.05 }
    }

    private func sum(_ now: Date, _ wanted: (String) -> Bool) -> Tally {
        tallies.reduce(into: Tally()) { s, e in
            guard wanted(e.key) else { return }
            let t = Self.aged(e.value, now)
            s.hours += t.hours
            s.drops += t.drops
        }
    }

    /// What was seen of a VPN on a network, at any time of the day.
    func seen(vpn: UUID, network: String, at now: Date) -> Tally { sum(now) { $0.hasPrefix("\(network)|\(vpn.uuidString)|") } }

    /// The drops an hour to expect. Starts from all VPNs together and moves to this VPN, then to it on this network, then
    /// to it at this time of the day, each step only as far as its hours of evidence allow.
    func rate(vpn: UUID, network: String, at now: Date) -> Double {
        let all = sum(now) { _ in true }
        var r = (all.drops + 0.5) / (all.hours + 1)
        let here = "\(network)|\(vpn.uuidString)|"
        for s in [sum(now) { $0.contains("|\(vpn.uuidString)|") }, sum(now) { $0.hasPrefix(here) }, sum(now) { $0 == here + "\(Self.part(now))" }] {
            r = (s.drops + Self.caution * r) / (s.hours + Self.caution)
        }
        return r
    }

    /// Points off its score: 2 for each drop an hour.
    func points(vpn: UUID, network: String, at now: Date) -> Int { min(Self.most, Int((2 * rate(vpn: vpn, network: network, at: now)).rounded())) }
}

extension SmartHistory {
    /// From FiveT's file or a backup: only numbers that can be true. A damaged one would otherwise crash FiveT at every
    /// Smart Connect run (an Int of infinity), and a date in the future would never fade.
    init(from decoder: Decoder) throws {
        let now = Date()
        tallies = try decoder.container(keyedBy: CodingKeys.self).decode([String: Tally].self, forKey: .tallies)
            .filter { (0...100_000).contains($0.value.hours) && (0...100_000).contains($0.value.drops) }
            .mapValues { Tally(hours: $0.hours, drops: $0.drops, at: min($0.at, now)) }
    }
}

/// VPNs whose own retry after a drop is a waste: each time it failed and the next VPN had to take over. Replayed over
/// four days of the maintainer's diagnostics (2026-12-24 to 27): two failures in a row predicted the next one 17 times
/// out of 17 for one VPN, and never marked the one whose retry does work. With one failure it was wrong once.
struct OwnRetries: Codable, Equatable {
    struct Fails: Codable, Equatable { var count: Int, at: Date }

    /// By VPN id.
    private(set) var fails: [String: Fails] = [:]

    static let hopelessAfter = 2
    /// After this long the server gets a chance again; one more failure then is enough.
    static let forgetAfter: TimeInterval = 3 * 86_400

    @discardableResult
    mutating func failed(_ vpn: UUID, at now: Date) -> Int {
        // A single failure is forgotten after `forgetAfter`: two weeks apart are not two in a row.
        let before = fails[vpn.uuidString].flatMap { $0.count >= Self.hopelessAfter || now.timeIntervalSince($0.at) < Self.forgetAfter ? $0.count : nil }
        let n = (before ?? 0) + 1
        fails[vpn.uuidString] = Fails(count: n, at: now)
        return n
    }

    mutating func worked(_ vpn: UUID) { fails[vpn.uuidString] = nil }

    /// How often it failed in a row, when that is enough to skip the next retry.
    func hopeless(_ vpn: UUID, at now: Date) -> Int? {
        guard let f = fails[vpn.uuidString], f.count >= Self.hopelessAfter, (0..<Self.forgetAfter).contains(now.timeIntervalSince(f.at)) else { return nil }
        return f.count
    }
}

/// One failover, from the drop until a VPN is up: which VPNs it left. It used to stay with the first one it picked for four
/// tries, about 85 s, also when that server had never worked (2026-12-28 11:42: 70 s without internet).
struct FailoverChain {
    /// The VPN that dropped: the last one that carried traffic.
    private(set) var origin: UUID?
    private var left: [UUID: Int] = [:]
    /// The VPNs it started that did not come up, and when it left them (uptime).
    private var noStart: [UUID: TimeInterval] = [:]

    /// `started`: the failover had started this VPN itself, so this is the same chain.
    mutating func leave(_ vpn: UUID, started: Bool, up: TimeInterval) {
        if !started || origin == nil { self = FailoverChain(); origin = vpn } else { noStart[vpn] = up }
        left[vpn, default: 0] += 1
    }

    /// Retries before the next VPN gets its turn: none the first time, one the second, up to the usual three, so a long
    /// time without internet does not become a quick circle through all servers.
    func retries(_ vpn: UUID) -> Int { min(left[vpn] ?? 0, 3) }

    func startedInVain(_ vpn: UUID) -> Bool { noStart[vpn] != nil }

    /// `order` with the VPNs left least often first; equally often: the one that worked last, then `order`.
    func sorted(_ order: [UUID]) -> [UUID] {
        order.enumerated().sorted { a, b in
            let (la, lb) = (left[a.element] ?? 0, left[b.element] ?? 0)
            if la != lb { return la < lb }
            if (a.element == origin) != (b.element == origin) { return a.element == origin }
            return a.offset < b.offset
        }.map(\.element)
    }

    /// The VPNs that did not come up although another one (`up`) did within a minute: it was that server, not the line.
    func deadStarts(at now: TimeInterval, except up: UUID) -> Set<UUID> {
        Set(noStart.filter { $0.key != up && now - $0.value < 60 }.keys)
    }
}

/// Fills the history while VPNs are up, and answers Smart Connect.
@MainActor
final class SmartLearner {
    static let shared = SmartLearner()
    /// Hidden switch, off: history chooses too, not only watches.
    static var acts: Bool { UserDefaults.standard.bool(forKey: "smartHistoryActs") }

    private var url: URL { ConnectionStore.shared.directory.appendingPathComponent("smart-history.json") }
    private lazy var history: SmartHistory = (try? JSONDecoder().decode(SmartHistory.self, from: Data(contentsOf: url))) ?? SmartHistory()
    private var retriesURL: URL { ConnectionStore.shared.directory.appendingPathComponent("own-retries.json") }
    private(set) lazy var retries: OwnRetries = (try? JSONDecoder().decode(OwnRetries.self, from: Data(contentsOf: retriesURL))) ?? OwnRetries()
    private var startsURL: URL { ConnectionStore.shared.directory.appendingPathComponent("own-starts.json") }
    private(set) lazy var starts: OwnRetries = (try? JSONDecoder().decode(OwnRetries.self, from: Data(contentsOf: startsURL))) ?? OwnRetries()
    /// The last probe a VPN answered: on which network, and the uptime then (time asleep does not count in it).
    private var last: (vpn: UUID, network: String, up: TimeInterval)?
    private var savedAt = ProcessInfo.processInfo.systemUptime

    /// The longest gap between two answers that still counts as "up all the while": probes are 10 s apart.
    nonisolated static let longestGap: TimeInterval = 60

    private func sinceAnswer(_ vpn: UUID, _ network: String) -> TimeInterval? {
        guard let l = last, l.vpn == vpn, l.network == network else { return nil }
        let gap = ProcessInfo.processInfo.systemUptime - l.up
        return gap <= Self.longestGap ? gap : nil
    }

    /// The VPN answered a probe.
    func alive(_ vpn: UUID) {
        guard let network = NetworkIdentity.shared.current?.key else { return }
        if let gap = sinceAnswer(vpn, network) { history.add(hours: gap / 3600, vpn: vpn, network: network, at: Date()) }
        last = (vpn, network, ProcessInfo.processInfo.systemUptime)
        if ProcessInfo.processInfo.systemUptime - savedAt > 600 { save() }
    }

    /// The VPN fell silent or its program ended. Counts only when it answered just before on this same network: a drop
    /// after a sleep or a change of network says nothing about the VPN.
    func dropped(_ vpn: UUID) {
        guard let network = NetworkIdentity.shared.current?.key, sinceAnswer(vpn, network) != nil else { return }
        last = nil
        history.add(drops: 1, vpn: vpn, network: network, at: Date())
        save()
    }

    func networkChanged() { last = nil }

    /// A VPN found dead retried its own server once: that worked, or another VPN had to take over.
    func ownRetry(_ vpn: UUID, worked: Bool) { count(\.retries, in: retriesURL, "retry.failed", vpn, worked) }

    /// A connect to this VPN's server worked, or it did not although another VPN came up. After two in a row the failover
    /// takes it last (it stays a choice).
    func ownStart(_ vpn: UUID, worked: Bool) { count(\.starts, in: startsURL, "start.failed", vpn, worked) }

    private func count(_ memory: ReferenceWritableKeyPath<SmartLearner, OwnRetries>, in file: URL, _ event: String, _ vpn: UUID, _ worked: Bool) {
        let before = self[keyPath: memory]
        if worked { self[keyPath: memory].worked(vpn) } else {
            let n = self[keyPath: memory].failed(vpn, at: Date())
            Diag.event(event, ["name": ConnectionStore.shared.connection(id: vpn)?.name ?? "", "count": n])
        }
        if self[keyPath: memory] != before, let data = try? JSONEncoder().encode(self[keyPath: memory]) { try? data.write(to: file, options: .atomic) }
    }

    /// The points history would take off each VPN's score on this network now.
    func points(_ ids: [UUID]) -> [UUID: Int] {
        guard let network = NetworkIdentity.shared.current?.key else { return [:] }
        return Dictionary(ids.map { ($0, history.points(vpn: $0, network: network, at: Date())) }, uniquingKeysWith: { a, _ in a })
    }

    /// Logs what was chosen and what history would have chosen, for the daily review.
    func compare(_ what: String, chosen: UUID?, byHistory: UUID?, points: [UUID: Int]) {
        guard Diag.enabled, let chosen, let byHistory else { return }
        func name(_ id: UUID) -> String { ConnectionStore.shared.connection(id: id)?.name ?? WindscribeMax.service(for: id)?.backend.title ?? "?" }
        Diag.event("smart.learn", ["at": what, "chosen": name(chosen), "byHistory": name(byHistory), "acts": Self.acts,
                                   "points": Dictionary(points.map { (name($0.key), $0.value) }, uniquingKeysWith: { a, _ in a })])
    }

    /// A .fivet backup's history: taken only when this Mac has none. True: taken.
    func restore(_ data: Data) -> Bool {
        guard history.tallies.isEmpty, let h = try? JSONDecoder().decode(SmartHistory.self, from: data), !h.tallies.isEmpty else { return false }
        history = h
        save()
        return true
    }

    func save() {
        savedAt = ProcessInfo.processInfo.systemUptime
        history.prune(at: Date())
        guard !history.tallies.isEmpty, let data = try? JSONEncoder().encode(history) else { return }
        do { try data.write(to: url, options: .atomic) } catch { Log.shared.write("Smart Connect history: could not save: \(error)", level: .error) }
    }
}
