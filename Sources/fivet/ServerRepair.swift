import Foundation
import CryptoKit

/// A V2Ray server that stopped answering is often not dead: the filter knows the way its TLS hello looks. FiveT tries the
/// same server with another browser's hello and remembers, for this network, the one a page came through. The saved
/// server is never changed; nothing is shown (the user's choice, 2026-12-24). The split hello is Xray's own second try
/// already (V2RayConfig.hardenServerDial), so it is no variant here.
enum ServerRepair {
    /// The browsers whose hello is tried, the most common one first. Two at most, never the one the server has now.
    nonisolated static func candidates(_ outbound: [String: Any]) -> [String] {
        guard let st = outbound["streamSettings"] as? [String: Any], let key = tlsKey(st) else { return [] }
        guard !["hysteria", "kcp", "mkcp", "quic"].contains((st["network"] as? String ?? "tcp").lowercased()) else { return [] }
        let now = ((st[key] as? [String: Any])?["fingerprint"] as? String ?? "").lowercased()
        return Array(["chrome", "safari", "edge"].filter { $0 != now }.prefix(2))
    }

    private nonisolated static func tlsKey(_ st: [String: Any]) -> String? {
        switch (st["security"] as? String)?.lowercased() {
        case "tls": return "tlsSettings"
        case "reality": return "realitySettings"
        default: return nil
        }
    }

    nonisolated static func apply(_ fingerprint: String?, to outbound: [String: Any]) -> [String: Any] {
        guard let fingerprint, var st = outbound["streamSettings"] as? [String: Any], let key = tlsKey(st) else { return outbound }
        var tls = st[key] as? [String: Any] ?? [:]
        tls["fingerprint"] = fingerprint
        st[key] = tls
        var out = outbound
        out["streamSettings"] = st
        return out
    }

    // MARK: What worked

    private static let store = "serverRepairs"
    /// After this the server is used as it was saved again: the filter changes too.
    static let keepFor: TimeInterval = 7 * 86_400

    /// The server as it is now, on one network: an updated subscription entry starts clean.
    nonisolated static func key(_ outbound: String, network: String) -> String {
        network + "|" + SHA256.hash(data: Data(outbound.utf8)).prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    nonisolated static func valid(_ kept: [String: [String: Any]], now: Date) -> [String: [String: Any]] {
        kept.filter { now.timeIntervalSince1970 - ($0.value["at"] as? Double ?? 0) < keepFor }
    }

    @MainActor private static var network: String { NetworkIdentity.shared.current?.key ?? "" }
    private static var kept: [String: [String: Any]] { UserDefaults.standard.dictionary(forKey: store) as? [String: [String: Any]] ?? [:] }

    @MainActor static func fingerprint(for c: Connection) -> String? {
        valid(kept, now: Date())[key(c.v2rayOutbound, network: network)]?["fp"] as? String
    }

    /// nil: forgets it (the repaired server does not answer either).
    @MainActor static func keep(_ fingerprint: String?, for c: Connection) {
        var all = valid(kept, now: Date())
        all[key(c.v2rayOutbound, network: network)] = fingerprint.map { ["fp": $0, "at": Date().timeIntervalSince1970] }
        UserDefaults.standard.set(all, forKey: store)
    }

    @MainActor private static var tried: [String: Date] = [:]
    /// True once per server, network and hour: more tries only draw attention to the server.
    @MainActor static func mayTry(_ c: Connection, now: Date = Date()) -> Bool {
        let k = key(c.v2rayOutbound, network: network)
        if let t = tried[k], now.timeIntervalSince(t) < 3600 { return false }
        tried[k] = now
        return true
    }
}
