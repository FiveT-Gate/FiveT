import Foundation

/// Anti Ban (Settings → General): AI services reach the internet only through a VPN. Their addresses are blocked on the
/// Mac's Wi-Fi and Ethernet (helper `ai-on`), so with no VPN up they cannot connect at all and the services never see
/// the Mac's own address; through a VPN's tunnel they work as before. Per service: Claude (and Claude Code, on for
/// everyone) and ChatGPT (and Codex, off). The block stays when FiveT quits (a restart of the Mac lifts it, and FiveT
/// sets it again at launch).
enum AntiBan {
    enum Service: String, CaseIterable {
        case claude, chatgpt
        var isOn: Bool { self == .claude ? ConnectionStore.shared.antiBanClaude : ConnectionStore.shared.antiBanChatGPT }
    }

    /// Anthropic's own networks (claude.ai, api.anthropic.com, Claude Code): no other site uses them.
    static let ranges: [Service: [String]] = [.claude: ["160.79.104.0/23", "2607:6bc0::/48"], .chatgpt: []]
    /// Looked up and blocked by address, as the services move. OpenAI's are Cloudflare's shared addresses.
    /// shortcut: while no VPN is up, another site on one of those Cloudflare addresses is blocked too; blocking by app
    /// instead needs a Network Extension (a paid Apple developer account).
    static let hosts: [Service: [String]] = [
        .claude: ["claude.ai", "claude.com", "anthropic.com", "api.anthropic.com", "statsig.anthropic.com"],
        .chatgpt: ["chatgpt.com", "chat.openai.com", "openai.com", "api.openai.com", "auth.openai.com", "platform.openai.com",
                   "ab.chatgpt.com", "ios.chat.openai.com", "cdn.oaistatic.com", "files.oaiusercontent.com"],
    ]
    private static let maxLearned = 256
    private static let queue = DispatchQueue(label: "app.fivet.antiban")
    private static var timer: Timer?

    /// Main thread. Sets the block by the settings, and again every 10 minutes while one is on (addresses change).
    /// Call it again when a VPN's server addresses are known: they are never blocked, even when one is a
    /// Cloudflare address an AI service also uses.
    static func apply() {
        // The block is one system-wide table: a test copy with its own settings would replace the real app's.
        guard !ConnectionStore.testCopy else { return }
        let on = Service.allCases.filter(\.isOn)
        let servers = Set(VPNManager.shared.vpnServerIPs)
        timer?.invalidate(); timer = nil
        if !on.isEmpty { timer = Timer.scheduledTimer(withTimeInterval: 600, repeats: false) { _ in apply() } }
        queue.async {
            guard !on.isEmpty else {
                if helper(["ai-off"]) { Diag.event("antiban", ["on": false, "services": [String]()]) }
                return
            }
            var list: [String] = []
            for s in on { for a in addresses(s, learn: lookUp(hosts[s] ?? []), servers: servers) where !list.contains(a) { list.append(a) } }
            // No address known (ChatGPT alone, with DNS down): the helper refuses an empty list and would keep the old block.
            guard !list.isEmpty else {
                if helper(["ai-off"]) { Diag.event("antiban", ["on": false, "services": on.map(\.rawValue), "why": "no addresses"]) }
                return
            }
            if helper(["ai-on"] + list) {
                Diag.event("antiban", ["on": true, "services": on.map(\.rawValue), "addresses": list.count])
                Log.shared.write("anti ban: \(on.map(\.rawValue).joined(separator: ", ")) blocked outside a VPN (\(list.count) addresses)", level: .debug)
            }
        }
    }

    /// The addresses now, looked up side by side (a slow DNS must not hold up the others).
    private static func lookUp(_ names: [String]) -> [String] {
        var found = [[String]](repeating: [], count: names.count)
        let lock = NSLock()
        DispatchQueue.concurrentPerform(iterations: names.count) { i in
            let r = NetTools.systemResolve(host: names[i]).addresses
            lock.lock(); found[i] = r; lock.unlock()
        }
        return found.flatMap { $0 }
    }

    /// The service's ranges, then every address seen for it so far (newest first, kept between launches), less the VPN
    /// servers'. Private, local and V2Ray fake-DNS (198.18.0.0/15) answers are not the service's addresses.
    static func addresses(_ s: Service, learn new: [String], servers: Set<String>, defaults: UserDefaults = .standard) -> [String] {
        let key = "antiBanAddresses." + s.rawValue
        let fresh = new.filter { VPNManager.isIPAddress($0) && !VPNManager.isPrivateOrLocal($0) && !$0.hasPrefix("198.18.") && !$0.hasPrefix("198.19.") }
        var learned = defaults.stringArray(forKey: key) ?? []
        learned = Array((fresh + learned.filter { !fresh.contains($0) }).prefix(maxLearned))
        defaults.set(learned, forKey: key)
        return (ranges[s] ?? []) + learned.filter { !servers.contains($0) }
    }

    @discardableResult
    private static func helper(_ args: [String]) -> Bool {
        let r = Setup.run("/usr/bin/sudo", ["-n", Setup.resolverHelperPath] + args)
        if r.status != 0 {
            Diag.event("antiban.fail", ["args": args.prefix(1), "status": Int(r.status), "output": r.output.trimmed])
            Log.shared.write("anti ban: the helper could not \(args[0] == "ai-on" ? "block" : "unblock") the AI services (\(r.status)): \(r.output.trimmed)", level: .error)
        }
        return r.status == 0
    }
}
