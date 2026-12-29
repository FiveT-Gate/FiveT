import Foundation

/// What a person wants a VPN for ("youtube", "call", "gaming", "chatbot"). Smart Connect run for a goal judges every
/// VPN with the tests that matter for that job, not one score for all:
/// - site verdicts: each site of the goal is fetched for real. A refusal (403, 451, a wrong answer from an API, no
///   answer) is "blocked"; a Cloudflare challenge is "open" (a browser solves it). The page time of the open ones counts.
/// - exit: which country the VPN comes out in (the AI services refuse some), through Cloudflare's trace page.
/// - rtt / jitter / loss: a series of requests on ONE kept connection, so the handshake is not in it: the time of
///   each answer is about one round trip. A lost request counts as loss.
/// - bloat: the same series while a download runs. A line that is quick when idle and slow when busy ruins a call.
/// - sustained: three downloads one after the other; the worst of them says whether it stalls.
/// - down / up: speed over several streams at once where the job does that (a download manager, a backup).
/// The MCP tool `smart_connect` takes one goal.
struct SmartGoal: Equatable {
    var name: String
    /// Sites that must open through the VPN: "host" or "host/path". A VPN that cannot open one is ranked after the ones that can.
    var sites: [String] = []
    /// The status codes that mean "open" for a site that is not an ordinary page (an API that answers 401 without a key).
    var ok: [String: [Int]] = [:]
    var w = Weights()
    /// Speed is on a log scale from 1 Mbit/s up to these.
    var topDown = 100.0, topUp = 100.0
    /// Seconds of each speed test, streams at once, requests in the round-trip series.
    var seconds = 2, streams = 1, samples = 10
    /// How many VPNs get the slow tests (the best by open sites and page time).
    var tested = 3
    /// Download for the speed test instead of Cloudflare's (the CDN the job really uses).
    var downloadURL: String?
    /// Exits (ISO country codes) the job's services refuse: such a VPN counts as blocked.
    var refusedExits: Set<String> = []

    /// How much each measurement counts toward the score (0: not measured at all).
    struct Weights: Equatable {
        var page = 0.0, site = 0.0, rtt = 0.0, jitter = 0.0, loss = 0.0, bloat = 0.0, down = 0.0, sustained = 0.0, up = 0.0
    }

    var isGeneral: Bool { name == "general" }
    /// Where every speed test stops unless its caller says otherwise, so new test code is economical by itself.
    /// ./build.sh checks it and each goal's total (Tools/traffic-gate.py).
    static let testCap = 4_000_000
    /// The most one stream of one speed test may move. The general goal: `testCap`, which on a real 20 Mbit/s tunnel scored
    /// within 1 point of 45 of the 25 MB it replaced (2026-12-23). A goal: what its top speed moves in the time, as a
    /// faster line scores no more.
    func testBytes(up: Bool) -> Int {
        if isGeneral { return Self.testCap }
        let all = (up ? topUp : topDown) * Double(seconds) / 8 * 1_000_000
        return min(25_000_000, max(1_000_000, Int(all / Double(max(1, streams)))))
    }
    /// The most this goal's tests move through one VPN, in bytes: keep it in step with SmartConnect.deepen.
    var worstBytes: Int {
        if isGeneral { return testBytes(up: false) }
        let down = testBytes(up: false) * max(1, streams)
        return (w.bloat > 0 ? WindscribeCLI.loadBytes : 0) + (w.sustained > 0 ? 3 * down : w.down > 0 ? down : 0)
            + (w.up > 0 ? testBytes(up: true) * max(1, streams) : 0)
    }
    var wantsSeries: Bool { w.rtt + w.jitter + w.loss + w.bloat > 0 }

    private static let aiRefused: Set<String> = ["IR", "CN", "RU", "BY", "KP", "CU", "SY"]

    static let general = SmartGoal(name: "general", sites: SmartConnect.requiredSites, tested: 2)
    static let call = SmartGoal(name: "call", sites: ["meet.google.com", "zoom.us", "teams.microsoft.com", "web.whatsapp.com"],
                                w: .init(site: 10, rtt: 20, jitter: 20, loss: 15, bloat: 20, up: 15), topUp: 10, seconds: 3, samples: 12)
    static let gaming = SmartGoal(name: "gaming", sites: ["store.steampowered.com", "store.epicgames.com", "battle.net"],
                                  w: .init(site: 10, rtt: 30, jitter: 25, loss: 20, bloat: 15), samples: 16)
    static let video = SmartGoal(name: "video", sites: ["www.youtube.com/generate_204", "i.ytimg.com/vi/dQw4w9WgXcQ/mqdefault.jpg"],
                                 ok: ["www.youtube.com/generate_204": [204]],
                                 w: .init(site: 15, rtt: 10, down: 15, sustained: 60), topDown: 30, seconds: 2)
    static let streaming = SmartGoal(name: "streaming", sites: ["www.netflix.com", "www.disneyplus.com", "open.spotify.com", "www.twitch.tv"],
                                     w: .init(site: 20, rtt: 10, bloat: 10, down: 15, sustained: 45), topDown: 30, seconds: 2)
    static let download = SmartGoal(name: "download", w: .init(page: 5, down: 75, sustained: 20), topDown: 200, seconds: 3, streams: 4)
    static let upload = SmartGoal(name: "upload", w: .init(rtt: 10, bloat: 15, down: 10, up: 65), seconds: 3, streams: 3)
    static let chatbot = SmartGoal(name: "chatbot",
                                   sites: ["chatgpt.com", "claude.ai", "gemini.google.com", "api.openai.com/v1/models", "api.anthropic.com/v1/models"],
                                   ok: ["api.openai.com/v1/models": [401], "api.anthropic.com/v1/models": [401]],
                                   w: .init(site: 45, rtt: 10, jitter: 20, loss: 25), refusedExits: aiRefused)
    static let dev = SmartGoal(name: "dev", sites: ["github.com", "api.github.com/zen", "registry.npmjs.org/left-pad", "pypi.org/simple/pip/", "registry-1.docker.io/v2/"],
                               ok: ["registry-1.docker.io/v2/": [401]], w: .init(site: 30, rtt: 10, jitter: 10, loss: 10, down: 40), topDown: 100, seconds: 3,
                               downloadURL: "https://registry.npmjs.org/@swc/core-darwin-arm64/-/core-darwin-arm64-1.7.0.tgz")
    static let work = SmartGoal(name: "work", sites: ["drive.google.com", "www.office.com", "slack.com/api/api.test"],
                                w: .init(site: 35, rtt: 15, jitter: 15, loss: 10, bloat: 10, up: 15), topUp: 20, seconds: 2)
    static let social = SmartGoal(name: "social", sites: ["telegram.org", "instagram.com", "x.com", "www.whatsapp.com", "www.facebook.com"],
                                  w: .init(site: 45, rtt: 15, jitter: 10, loss: 10, down: 20), topDown: 20)
    /// Specific goals first, then general: a phrase with a word of two goals ("whatsapp call") takes the first.
    static let all = [call, gaming, video, streaming, download, upload, chatbot, dev, work, social, general]

    /// Words a person (or the assistant they talk to) may use for each goal.
    private static let words: [String: [String]] = [
        "call": ["call", "zoom", "meet", "teams", "voip", "skype", "meeting", "voice"],
        "gaming": ["game", "gaming", "gamer", "steam", "playstation", "xbox", "fortnite", "valorant", "ping"],
        "video": ["video", "youtube", "watch", "movie"],
        "streaming": ["stream", "netflix", "twitch", "disney", "spotify", "music"],
        "download": ["download", "torrent", "file", "large", "update"],
        "upload": ["upload", "backup", "send", "publish", "sync"],
        "chatbot": ["chat", "bot", "gpt", "claude", "gemini", "ai", "llm", "assistant"],
        "dev": ["dev", "developer", "code", "coding", "github", "npm", "pip", "docker", "git", "api"],
        "work": ["work", "office", "slack", "email", "mail", "drive", "remote", "workspace", "docs"],
        "social": ["social", "telegram", "instagram", "whatsapp", "twitter", "facebook", "tiktok", "messenger", "message"],
        "general": ["general", "best", "fastest", "browse", "browsing", "any", "default"],
    ]

    /// The goal for `text` (a name or a few words; the first goal with a matching word wins, general last).
    static func match(_ text: String) -> SmartGoal? {
        let tokens = text.lowercased().split { !$0.isLetter && !$0.isNumber }.map(String.init)
        return all.first { g in words[g.name]?.contains { w in tokens.contains { $0 == w || (w.count >= 4 && $0.contains(w)) } } == true }
    }

    /// `extra` are sites the person named ("netflix.com"): they join the goal's own.
    func adding(_ extra: [String]) -> SmartGoal {
        var g = self
        g.sites += extra.filter { !sites.contains($0) }
        // The general goal with other sites is no longer the general one: its scores must not be kept as such.
        if isGeneral && !extra.isEmpty { g.name = "custom" }
        return g
    }

    /// A goal made only of the person's own sites, weighed like the general one.
    static func custom(_ sites: [String]) -> SmartGoal {
        var g = general
        g.name = "custom"
        g.sites = sites
        return g
    }

    /// The name a site is shown by: the host.
    static func host(_ site: String) -> String { String(site.split(separator: "/", maxSplits: 1).first ?? "") }

    /// 0-100 from what was measured; what was not measured is left out and the rest count more (as in the general score).
    func score(_ m: SmartConnect.Measure) -> Int? {
        if isGeneral { return WindscribeResult.score(ping: nil, loss: nil, jitter: nil, web: m.web, speed: m.speed) }
        func line(_ v: Double, good: Double, bad: Double) -> Double { min(1, max(0, (bad - v) / (bad - good))) }
        func log(_ v: Double, top: Double) -> Double { min(1, max(0, Foundation.log10(max(v, 0.01)) / Foundation.log10(top))) }
        var parts: [(Double, Double)] = []
        func add(_ weight: Double, _ v: Double?, _ value: (Double) -> Double) { if weight > 0, let v { parts.append((weight, value(v))) } }
        add(w.page, m.web) { line($0, good: 200, bad: 2000) }
        add(w.site, m.siteMs) { line($0, good: 300, bad: 3000) }
        add(w.rtt, m.rtt) { line($0, good: 30, bad: 300) }
        add(w.jitter, m.jitter) { line($0, good: 5, bad: 100) }
        add(w.loss, m.loss) { line($0, good: 0, bad: 10) }
        add(w.bloat, m.bloat) { line($0, good: 0, bad: 400) }
        add(w.down, m.speed) { log($0, top: topDown) }
        add(w.sustained, m.sustained) { log($0, top: topDown) }
        add(w.up, m.upload) { log($0, top: topUp) }
        let total = parts.reduce(0) { $0 + $1.0 }
        guard total > 0 else { return nil }
        return Int((parts.reduce(0) { $0 + $1.0 * $1.1 } / total * 100).rounded())
    }

    /// The tests this goal runs, in words (returned by the MCP tool so the person can be told how the VPNs were judged).
    var methods: [String] {
        if isGeneral { return ["a web page and the sites of the general list", "a short download"] }
        var m: [String] = []
        if !sites.isEmpty { m.append("\(sites.count) site checks (a refusal or a wrong answer counts as blocked, a Cloudflare challenge as open)") }
        if !refusedExits.isEmpty { m.append("exit country (\(refusedExits.sorted().joined(separator: ", ")) are refused by the service)") }
        if w.page > 0 { m.append("web page time") }
        if wantsSeries { m.append("\(samples) requests on one kept connection: round trip, jitter, loss") }
        if w.bloat > 0 { m.append("round trip again while a download runs (bufferbloat)") }
        if w.sustained > 0 { m.append("3 downloads in a row, the worst one counts (stalls)") }
        if w.down > 0 { m.append("download speed" + (streams > 1 ? " over \(streams) streams" : "") + (downloadURL != nil ? " from the npm CDN" : "")) }
        if w.up > 0 { m.append("upload speed" + (streams > 1 ? " over \(streams) streams" : "")) }
        return m
    }

    /// A site entry ("host" or "host/path") that is safe to hand to curl.
    static func validEntry(_ s: String) -> Bool {
        s.count <= 160 && s.range(of: "^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(/[A-Za-z0-9._~/-]*)?$", options: .regularExpression) != nil
    }

    /// A site name that is safe to hand to curl: letters, digits, dots and dashes only.
    static func validSite(_ s: String) -> Bool {
        !s.isEmpty && s.count <= 100 && s.range(of: "^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$", options: .regularExpression) != nil
    }
}
