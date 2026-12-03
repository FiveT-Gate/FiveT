import Foundation

/// What a person wants a VPN for ("youtube", "call", "gaming", "chatbot"). Smart Connect run for a goal opens that
/// goal's sites first, then weighs what was measured the way the goal needs it: a chatbot needs its sites open and a
/// quick answer, a download needs speed, an upload needs the upload speed, a call or a game needs a steady line
/// (little jitter, no lost requests). The MCP tool `smart_connect` takes one.
struct SmartGoal: Equatable {
    var name: String
    /// Sites that must open through the VPN. A VPN that cannot open one is ranked after the ones that can.
    var sites: [String] = []
    /// Weights of the score: page answer time, download speed, upload speed, steadiness (jitter and lost requests).
    var web = 0.0, down = 0.0, up = 0.0, stab = 0.0
    /// Speed is on a log scale from 1 Mbit/s up to these.
    var topDown = 100.0, topUp = 100.0
    /// Seconds of each speed test, and how many VPNs get the slow tests (the best by open sites and page time).
    var seconds = 2, tested = 3

    var isGeneral: Bool { name == "general" }
    var measuresUpload: Bool { up > 0 }
    var measuresStability: Bool { stab > 0 }

    static let general = SmartGoal(name: "general", sites: SmartConnect.requiredSites, web: 20, down: 45, tested: 2)
    static let call = SmartGoal(name: "call", sites: ["meet.google.com", "zoom.us", "teams.microsoft.com", "web.whatsapp.com"],
                                web: 20, down: 10, up: 25, stab: 45, topDown: 20, topUp: 10)
    static let gaming = SmartGoal(name: "gaming", sites: ["steampowered.com", "store.epicgames.com", "battle.net"], web: 35, down: 10, stab: 55, topDown: 50)
    static let video = SmartGoal(name: "video", sites: ["youtube.com", "i.ytimg.com"], web: 15, down: 80, stab: 5, topDown: 30, seconds: 3)
    static let streaming = SmartGoal(name: "streaming", sites: ["netflix.com", "disneyplus.com", "spotify.com", "twitch.tv"], web: 15, down: 75, stab: 10, topDown: 30, seconds: 3)
    static let download = SmartGoal(name: "download", web: 5, down: 95, topDown: 200, seconds: 4)
    static let upload = SmartGoal(name: "upload", web: 10, down: 15, up: 75, seconds: 4)
    static let chatbot = SmartGoal(name: "chatbot", sites: ["chatgpt.com", "claude.ai", "gemini.google.com", "api.openai.com", "api.anthropic.com"],
                                   web: 70, down: 15, stab: 15, topDown: 20)
    static let dev = SmartGoal(name: "dev", sites: ["github.com", "registry.npmjs.org", "pypi.org", "hub.docker.com"], web: 30, down: 55, stab: 15, topDown: 100, seconds: 3)
    static let work = SmartGoal(name: "work", sites: ["drive.google.com", "office.com", "slack.com", "github.com"], web: 40, down: 20, up: 15, stab: 25, topDown: 50, topUp: 20)
    static let social = SmartGoal(name: "social", sites: ["telegram.org", "instagram.com", "x.com", "whatsapp.com", "facebook.com"], web: 50, down: 35, stab: 15, topDown: 20)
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

    /// 0-100 from what was measured; what was not measured is left out and the rest count more (as in the general score).
    func score(web wMs: Double?, speed: Double?, upload: Double? = nil, jitter: Double? = nil, loss: Double? = nil) -> Int? {
        if isGeneral { return WindscribeResult.score(ping: nil, loss: nil, jitter: nil, web: wMs, speed: speed) }
        func line(_ v: Double, good: Double, bad: Double) -> Double { min(1, max(0, (bad - v) / (bad - good))) }
        func log(_ v: Double, top: Double) -> Double { min(1, max(0, Foundation.log10(max(v, 0.01)) / Foundation.log10(top))) }
        var parts: [(Double, Double)] = []
        if let wMs { parts.append((web, line(wMs, good: 200, bad: 2000))) }
        if let speed, down > 0 { parts.append((down, log(speed, top: topDown))) }
        if let upload, up > 0 { parts.append((up, log(upload, top: topUp))) }
        // Steadiness: the jitter (ms) and the share of requests that got no answer (%) count half each.
        if stab > 0, jitter != nil || loss != nil {
            let j = jitter.map { line($0, good: 20, bad: 300) } ?? 0
            let l = loss.map { line($0, good: 0, bad: 30) } ?? 1
            parts.append((stab, (j + l) / 2))
        }
        let total = parts.reduce(0) { $0 + $1.0 }
        guard total > 0 else { return nil }
        return Int((parts.reduce(0) { $0 + $1.0 * $1.1 } / total * 100).rounded())
    }

    /// A site name that is safe to hand to curl: letters, digits, dots and dashes only.
    static func validSite(_ s: String) -> Bool {
        !s.isEmpty && s.count <= 100 && s.range(of: "^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$", options: .regularExpression) != nil
    }
}
