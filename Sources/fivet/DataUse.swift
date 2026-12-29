import Foundation

/// How much each VPN carried, by day: only totals, no sites and no times, kept in FiveT's folder. It shows nowhere in
/// the app (the user's choice, 2026-12-24); an assistant reads it with `get_data_usage`. Read from macOS's counters of
/// the tunnel's own network card, so a VPN used for chosen apps only (no card) and Windscribe, Express and NetBird
/// (not FiveT's tunnels) are not in it.
struct DataUse: Codable, Equatable {
    struct Bytes: Codable, Equatable { var down: UInt64 = 0, up: UInt64 = 0 }

    /// Day ("2026-12-24"), then VPN id.
    private(set) var days: [String: [String: Bytes]] = [:]
    /// The last reading of each tunnel, by its program and card: a card number is used again by the next tunnel.
    private var last: [String: Bytes] = [:]
    private enum CodingKeys: String, CodingKey { case days }

    static let keepDays = 90

    /// One reading. A counter lower than the last one started again (a new card, or macOS's 4 GB limit): what it shows
    /// now is new. So nothing counts twice; at most what came between two readings is missed.
    mutating func read(_ now: Bytes, vpn: UUID, tunnel: String, day: String) {
        let old = last[tunnel] ?? Bytes()
        last[tunnel] = now
        var b = days[day]?[vpn.uuidString] ?? Bytes()
        b.down &+= now.down >= old.down ? now.down - old.down : now.down
        b.up &+= now.up >= old.up ? now.up - old.up : now.up
        days[day, default: [:]][vpn.uuidString] = b
    }

    mutating func keepTunnels(_ live: Set<String>) { last = last.filter { live.contains($0.key) } }

    mutating func prune() { for d in days.keys.sorted().dropLast(Self.keepDays) { days[d] = nil } }

    static func day(_ d: Date) -> String {
        let c = Calendar(identifier: .gregorian).dateComponents([.year, .month, .day], from: d)
        return String(format: "%04d-%02d-%02d", c.year ?? 0, c.month ?? 0, c.day ?? 0)
    }

    /// macOS's counters of every network card.
    static func counters() -> [String: Bytes] {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0], size = 0
        guard sysctl(&mib, 6, nil, &size, nil, 0) == 0, size > 0 else { return [:] }
        size += 4096   // a card may appear between the two calls
        var buf = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 6, &buf, &size, nil, 0) == 0 else { return [:] }
        var out: [String: Bytes] = [:]
        buf.withUnsafeBytes { raw in
            var at = 0
            while at + MemoryLayout<if_msghdr>.size <= size {
                let h = raw.loadUnaligned(fromByteOffset: at, as: if_msghdr.self)
                guard h.ifm_msglen > 0 else { break }
                if Int32(h.ifm_type) == RTM_IFINFO2, at + MemoryLayout<if_msghdr2>.size <= size {
                    let m = raw.loadUnaligned(fromByteOffset: at, as: if_msghdr2.self)
                    var name = [CChar](repeating: 0, count: Int(IFNAMSIZ))
                    if if_indextoname(UInt32(m.ifm_index), &name) != nil { out[String(cString: name)] = Bytes(down: m.ifm_data.ifi_ibytes, up: m.ifm_data.ifi_obytes) }
                }
                at += Int(h.ifm_msglen)
            }
        }
        return out
    }
}

/// Reads the counters while VPNs are up and keeps the totals.
@MainActor
final class DataUseStore {
    static let shared = DataUseStore()
    private var url: URL { ConnectionStore.shared.directory.appendingPathComponent("data-use.json") }
    private(set) lazy var use: DataUse = (try? JSONDecoder().decode(DataUse.self, from: Data(contentsOf: url))) ?? DataUse()
    private var savedAt = ProcessInfo.processInfo.systemUptime

    func read(_ tunnels: [(vpn: UUID, pid: Int32, card: String)]) {
        guard !tunnels.isEmpty else { return }
        let now = DataUse.counters(), day = DataUse.day(Date())
        use.keepTunnels(Set(tunnels.map { "\($0.pid)|\($0.card)" }))
        for t in tunnels { if let b = now[t.card] { use.read(b, vpn: t.vpn, tunnel: "\(t.pid)|\(t.card)", day: day) } }
        if ProcessInfo.processInfo.systemUptime - savedAt > 600 { save() }
    }

    func save() {
        savedAt = ProcessInfo.processInfo.systemUptime
        use.prune()
        guard !use.days.isEmpty else { return }
        do { try JSONEncoder().encode(use).write(to: url, options: .atomic) } catch { Log.shared.write("data used per VPN: could not save: \(error)", level: .error) }
        let today = use.days[DataUse.day(Date())] ?? [:]
        Diag.event("data.use", ["day": DataUse.day(Date()), "mb": Dictionary(today.map { (Self.name($0.key), Int(($0.value.down + $0.value.up) / 1_000_000)) }, uniquingKeysWith: +)])
    }

    static func name(_ id: String) -> String { UUID(uuidString: id).flatMap { ConnectionStore.shared.connection(id: $0)?.name } ?? "a deleted VPN" }

    /// For `get_data_usage`: the newest day first, the biggest user of each day first.
    func report(days n: Int) -> [String: Any] {
        func row(_ name: String, _ b: DataUse.Bytes) -> [String: Any] {
            ["name": name, "downloaded_mb": Int((Double(b.down) / 1e6).rounded()), "uploaded_mb": Int((Double(b.up) / 1e6).rounded())]
        }
        func rows(_ use: [String: DataUse.Bytes]) -> [[String: Any]] {
            use.sorted { ($0.value.down + $0.value.up, $1.key) > ($1.value.down + $1.value.up, $0.key) }.map { row(Self.name($0.key), $0.value) }
        }
        let first = DataUse.day(Calendar.current.date(byAdding: .day, value: 1 - n, to: Date()) ?? Date())
        let chosen = use.days.filter { $0.key >= first }
        var total: [String: DataUse.Bytes] = [:]
        for d in chosen.values { for (id, b) in d { total[id, default: DataUse.Bytes()].down += b.down; total[id, default: DataUse.Bytes()].up += b.up } }
        return ["days": chosen.sorted { $0.key > $1.key }.map { ["date": $0.key, "vpns": rows($0.value)] as [String: Any] }, "total": rows(total),
                "note": "1 MB = 1,000,000 bytes. Not counted: a VPN used for chosen apps only, Windscribe, Express, NetBird, and anything before this FiveT version."]
    }
}
