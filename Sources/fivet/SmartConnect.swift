import Foundation
import Combine
import CryptoKit

/// Smart Connect: scores every VPN the person left switched on (My VPNs and the built-in services) without touching
/// the Mac's connection, then connects the best one, each the way it is set to connect (a saved connection as it is;
/// a built-in service with the place and protocol of its panel). The score is a web page and a download, like the
/// scans of Windscribe. It is quick: a score under 15 minutes old is used as it is, and otherwise one fast round
/// (a page and the sites the person needs, all VPNs at once) and a 2 s download for the best two. While a VPN is up,
/// a quiet re-check keeps the scores fresh; it never connects or disconnects anything. Forti is not part of it: that
/// is the company's network.
@MainActor
final class SmartConnect: ObservableObject {
    static let shared = SmartConnect()
    /// The tag of its row in the VPN tab's list (never a saved connection).
    static let rowID = UUID(uuidString: "57D1B5C0-0000-4000-8000-00000000AAA3")!

    /// One VPN in the list: a saved connection or a built-in service, by the id the rest of the app knows it by.
    struct Entry: Identifiable, Equatable {
        let id: UUID
        let name: String
        let builtIn: Bool
        /// Why it cannot take part ("Not installed"); nil when it can.
        let unavailable: String?
    }

    /// What one VPN did in the last run.
    struct Measure: Equatable, Codable {
        var score: Int?
        /// Mbit/s of the download.
        var speed: Double?
        /// Mbit/s of the upload (only a run for the goal "upload" measures it).
        var upload: Double?
        /// Goal tests: round trip (middle and 95th percentile, ms) and jitter on one kept connection, the % of requests
        /// that got no answer, ms the round trip rose under a download (bufferbloat), Mbit/s of the worst of three
        /// downloads, ms of the open sites' pages, and where the VPN comes out (country, Cloudflare data centre).
        var rtt: Double?
        var rttP95: Double?
        var jitter: Double?
        var loss: Double?
        var bloat: Double?
        var sustained: Double?
        var siteMs: Double?
        var exitCountry: String?
        var exitColo: String?
        /// ms until a web page began to answer.
        var web: Double?
        var failure: String?
        /// Where the score comes from when it was not measured just now ("From its scan").
        var note: String?
        /// When it was measured (nil: before this was kept, so it counts as old).
        var at: Date?
        /// The sites from the person's list that did not open through this VPN (nil: not tried).
        var sitesFailed: [String]?
        /// The site list that `sitesFailed` is of: a changed list makes a kept score count as old.
        var sitesTested: [String]?
    }

    /// Sites a VPN has to open, checked in the first, quick round. Fixed, not a setting, and not shown to the user.
    /// A VPN that cannot open one is tried after the ones that can; a new list makes kept scores count as old.
    nonisolated static let requiredSites = ["youtube.com", "x.com", "instagram.com", "telegram.org", "chatgpt.com", "whatsapp.com", "claude.ai"]

    /// A score this young is used without a new check.
    static let freshFor: TimeInterval = 15 * 60
    /// The VPN that is up stays unless another one scores at least this many points more.
    static let margin = 10
    /// The quiet re-check while a VPN is up.
    static let rescoreEvery: TimeInterval = 10 * 60
    /// Side Xrays that run at the same time in the first round.
    private static let sideLimit = 4

    @Published private(set) var running = false
    @Published private(set) var step = ""
    /// The VPN being tried now.
    @Published private(set) var testing: UUID?
    @Published private(set) var results: [UUID: Measure] = [:]
    @Published private(set) var winner: UUID?
    /// The outcome of the last run, or why one did not start.
    @Published private(set) var notice: String?
    @Published private(set) var noticeIsError = false
    /// The VPN the notice says is connected; the header stops saying so once it is down (disconnected by hand).
    @Published private(set) var noticeConnection: UUID?
    /// What the run is for (the MCP tool `smart_connect` sets one; the menu and the tab always run `general`).
    private(set) var goal = SmartGoal.general
    /// Only ranks the VPNs for the goal: nothing is connected or disconnected.
    private var rankOnly = false
    /// How the last run ended: connected, kept, ranked, stopped or failed.
    private(set) var outcomeName = ""

    private var task: Task<Void, Never>?
    /// This run has started connecting something: from then on the VPN from before may be down, or going down.
    private var changed = false
    /// The kill switch was already blocking the internet when this run began: it still does when the run finds nothing.
    private var blockedAtStart = false
    /// The side Xrays of the background checks that run now (Smart Connect's, and a subscription's Quality tests).
    private var probing: Set<Process> = []

    /// FiveT quits: a side Xray must not be left running behind it.
    func stopForQuit() { probing.forEach { $0.terminate() } }
    private var store: ConnectionStore { .shared }
    private var vpn: VPNManager { .shared }

    // MARK: The list

    /// My VPNs (OpenVPN, V2Ray, Outline), then the built-in services.
    var entries: [Entry] {
        let saved = store.connections.filter(\.isOtherVPN).map { Entry(id: $0.id, name: $0.name, builtIn: false, unavailable: nil) }
        let built = WindscribeMax.all.map { m -> Entry in
            let why: String?
            switch m.backend.installState() {
            case .notInstalled: why = "Not installed"
            case .noCLI: why = "Needs its command line"
            case .ready: why = m.status?.isLoggedIn == false ? "Signed out" : nil
            }
            return Entry(id: m.rowID, name: m.backend.title, builtIn: true, unavailable: why)
        }
        let nb = NetBird.shared
        let netbird = Entry(id: NetBird.rowID, name: "NetBird", builtIn: true,
                            unavailable: !nb.installed ? "Not installed" : nb.state?.needsLogin == true ? "Signed out" : nil)
        return saved + built + [netbird]
    }

    func isOn(_ e: Entry) -> Bool { e.unavailable == nil && !store.smartOff.contains(e.id) }

    func setOn(_ on: Bool, _ e: Entry) {
        if on { store.smartOff.remove(e.id) } else { store.smartOff.insert(e.id) }
        objectWillChange.send()
    }

    // MARK: Running

    /// Starts a run (after the helper is set up, on a Mac that is not yet).
    func start(goal: SmartGoal = .general, rankOnly: Bool = false) {
        guard !running else { return }
        notice = nil   // a caller that waits (the MCP tool) knows the run is over when this is set again
        self.goal = goal
        self.rankOnly = rankOnly
        guard !WindscribeMax.scanActive else { return tell("A scan of Windscribe or Express is running. Stop it first.", error: true) }
        guard entries.contains(where: isOn) else { return tell("Switch on at least one VPN.", error: true) }
        SetupFlow.shared.whenReady({ [weak self] in self?.begin() },
                                   failed: { [weak self] in self?.tell("FiveT is not set up yet. Open Settings → General.", error: true) })
    }

    func stop() {
        guard running else { return }
        step = "Stopping…"
        task?.cancel()
    }

    /// Asks the built-in services for their state now. What FiveT last heard may be old: they are only asked
    /// while their panel is in front, and their own apps connect and disconnect them too.
    private func refreshBuiltIn() async {
        for m in WindscribeMax.all { await m.refresh() }
        await NetBird.shared.refresh()
    }

    /// A subscription's server list may be old: it is fetched again before its servers are checked. A failed
    /// update changes nothing, and the check goes on with the servers saved.
    private func updateSubscriptions(_ list: [Entry]) async {
        // The kill switch is blocking: the subscription's panel cannot be reached, and each try would wait 20 s.
        if vpn.killSwitchActive { return }
        for e in list where !e.builtIn {
            if Task.isCancelled { return }
            guard let c = store.connection(id: e.id), !c.v2raySubscription.isEmpty else { continue }
            step = "Updating \(e.name)…"
            let out = await VPNImport.updateSubscription(id: e.id)
            if out.lines.first?.hasPrefix("Could not") != true { forget(e.id) }   // its servers changed: old scores say nothing
        }
    }

    private func begin() {
        guard !running, entries.contains(where: isOn) else { return }
        running = true
        results = [:]
        winner = nil
        notice = nil
        noticeConnection = nil
        changed = false
        outcomeName = ""
        blockedAtStart = vpn.killSwitchActive
        task = Task {
            await self.refreshBuiltIn()
            let list = self.entries.filter(self.isOn)
            await self.updateSubscriptions(list)
            let before = self.upNow()
            let outcome = await self.run(list)
            let cancelled = Task.isCancelled
            // A cancelled task's own commands are cut short, so putting things back runs in a task of its own.
            await Task { @MainActor in
                switch outcome {
                case .connected(let name, let m):
                    self.outcomeName = "connected"
                    self.tell("Connected to \(name)" + (m.score.map { ": score \($0)" } ?? "") + (m.speed.map { String(format: " · %.0f Mbit/s", $0) } ?? "") + ".", connection: self.winner)
                case .ranked(let name):
                    self.outcomeName = "ranked"
                    self.tell("Best for \(self.goal.name): \(name). Nothing changed.", connection: nil)
                case .kept(let name):
                    self.outcomeName = "kept"
                    self.tell("\(name) is already the best one. Nothing changed.", connection: self.winner)
                case .untouched:
                    self.outcomeName = "stopped"
                    self.tell("Stopped. Nothing changed.")
                case .nothing:
                    self.outcomeName = "failed"
                    await self.putBack(before)
                    // Said only when it is true: the VPN from before may not have come back up.
                    let back = before.map { self.isUp($0) ? " Back to \($0.name)." : " \($0.name) did not come back up either." } ?? ""
                    // Said too: a block that stays (see putBack) is why nothing loads, and the menu's Unblock Internet ends it.
                    let blocked = self.vpn.killSwitchActive ? " The kill switch is blocking the internet." : ""
                    let none = list.isEmpty ? "Switch on at least one VPN." : "None of the \(list.count) VPNs could be \(self.rankOnly ? "checked" : "connected")."
                    self.tell((cancelled ? "Stopped." : none) + back + blocked, error: !cancelled)
                }
            }.value
            self.running = false
            self.testing = nil
            self.step = ""
            self.task = nil
        }
    }

    /// `untouched`: stopped during the check, before anything was connected or disconnected.
    private enum Outcome { case connected(String, Measure), kept(String), ranked(String), untouched, nothing }

    /// First the check, in the background: every VPN gets a score while the Mac's connection stays as it is. Only
    /// then the one change: the best VPN is connected (the next best if it does not come up, and so on).
    private func run(_ list: [Entry]) async -> Outcome {
        measuredNow = []
        await openProbes(list)
        await gather(list)
        vpn.allowThroughBlock([])   // the check is over: only the VPN being connected passes a block again
        probeIPs = [:]
        testing = nil
        if Task.isCancelled { return .untouched }
        // Best score first (a VPN that opens all of the person's sites before one that does not); then the ones
        // nothing is known about yet, in the list's order. A VPN whose check failed is out.
        let scored = results.filter { $0.value.failure == nil }.map { (id: $0.key, score: $0.value.score, speed: $0.value.speed, web: $0.value.web, siteFails: $0.value.sitesFailed?.count ?? 0) }
        var order: [Entry] = Self.rank(scored).compactMap { id in list.first { $0.id == id } }
        order += list.filter { e in results[e.id]?.failure == nil && !order.contains(e) }
        await refreshBuiltIn()   // the check took a while: "already the best" must be true now
        if rankOnly {
            winner = order.first?.id
            return order.first.map { .ranked($0.name) } ?? .nothing
        }
        // The VPN that is up stays when the best one is not clearly better: no switch for a few points.
        if let up = upNow(), let first = order.first, first.id != up.id, let m = results[up.id], m.failure == nil,
           Self.keeps(upScore: m.score, upSiteFails: m.sitesFailed?.count ?? 0,
                      bestScore: results[first.id]?.score, bestSiteFails: results[first.id]?.sitesFailed?.count ?? 0) {
            winner = up.id
            return .kept(up.name)
        }
        for e in order {
            if Task.isCancelled { return .nothing }
            winner = e.id
            if isUp(e) { return .kept(e.name) }
            // A score from before may be of a server that has died since: a quick look before the connect.
            if !e.builtIn, !measuredNow.contains(e.id), let c = store.connection(id: e.id), c.isV2Ray, !vpn.killSwitchActive {
                step = "Checking \(e.name)…"
                let (m, side) = await quick(c, goal: SmartGoal.custom([]))
                if let side { stopSide(side) }
                if Task.isCancelled { return .untouched }
                if let f = m.failure {
                    results[e.id] = Measure(failure: f)
                    forget(e.id)
                    continue
                }
            }
            step = "Connecting to \(e.name)…"
            changed = true
            var (ok, failure) = await connect(e)
            // Up is not enough: a tunnel that carries no web page is a no, and the next one gets its turn. It is
            // left as it is: the next connect switches away from it (blocked in between, with the kill switch on).
            if ok, !Task.isCancelled {
                step = "Checking \(e.name)…"
                if splitOnly(e.id) { (ok, failure) = (false, "Carries only its own network, not the internet") }
                else if !(await carries(e)) { (ok, failure) = (false, "Connected, but no traffic comes through") }
            }
            if Task.isCancelled { return .nothing }
            if ok {
                if goal.isGeneral { Task { await self.learn(e) } }   // its score as it is now, for the next time (an old one may be of another day)
                return .connected(e.name, results[e.id] ?? Measure())
            }
            results[e.id] = Measure(failure: failure ?? "Did not connect")
        }
        winner = nil
        return .nothing
    }

    /// The best score; the same score: the faster download, then the quicker web page. nil: no VPN has a score.
    nonisolated static func pick(_ all: [(id: UUID, score: Int?, speed: Double?, web: Double?)]) -> UUID? {
        rank(all.map { ($0.id, $0.score, $0.speed, $0.web, 0) }).first
    }

    /// Every VPN that has a score, best first: the ones that opened all of the person's sites (`siteFails` 0) come
    /// before the others, then the higher score, the faster download, the quicker web page.
    nonisolated static func rank(_ all: [(id: UUID, score: Int?, speed: Double?, web: Double?, siteFails: Int)]) -> [UUID] {
        all.filter { $0.score != nil }.sorted { a, b in
            if (a.siteFails == 0) != (b.siteFails == 0) { return a.siteFails == 0 }
            if a.score != b.score { return a.score! > b.score! }
            if (a.speed ?? 0) != (b.speed ?? 0) { return (a.speed ?? 0) > (b.speed ?? 0) }
            return (a.web ?? .infinity) < (b.web ?? .infinity)
        }.map(\.id)
    }

    /// True: the VPN that is up stays. It has a score and the best one is not `margin` points above it, or it opens
    /// at least as many of the person's sites as the best one and scores higher.
    nonisolated static func keeps(upScore: Int?, upSiteFails: Int, bestScore: Int?, bestSiteFails: Int) -> Bool {
        guard let u = upScore, let b = bestScore, upSiteFails <= bestSiteFails else { return false }
        return b < u + margin
    }

    /// The VPNs a failover can go to, best score first: scored ones by score, the others after them in the ring's
    /// order from `current` on. `current` itself is left out.
    nonisolated static func failoverOrder(ring: [UUID], from current: UUID, scores: [UUID: Int]) -> [UUID] {
        guard let i = ring.firstIndex(of: current) else { return [] }
        let after = (1..<max(ring.count, 1)).map { ring[(i + $0) % ring.count] }
        return after.enumerated().sorted { a, b in
            let (sa, sb) = (scores[a.element] ?? -1, scores[b.element] ?? -1)
            return sa != sb ? sa > sb : a.offset < b.offset
        }.map(\.element)
    }

    // MARK: One VPN, checked in the background

    /// How a VPN gets its score without changing the Mac's connection.
    private enum Plan { case done(Measure), tunnel, probe(Connection) }

    /// - the VPN that is up now: measured through its tunnel;
    /// - V2Ray and Outline: a second Xray, a local proxy only, straight to the server over the Wi-Fi or Ethernet;
    /// - Windscribe and Express: the best route of their last scan on this network;
    /// - OpenVPN: what Smart Connect measured the last time it was up on this network (it cannot be tried without its tunnel).
    /// `cache`: a score under `freshFor` old counts as measured now.
    private func plan(_ e: Entry, cache: Bool) -> Plan {
        let k = key(e)
        func fresh() -> Measure? {
            guard cache, let m = remembered[k], let at = m.at, Date().timeIntervalSince(at) < Self.freshFor,
                  m.sitesTested == goal.sites else { return nil }
            return m
        }
        if isUp(e), e.builtIn || vpn.appProxyPort(for: e.id) == nil {
            // Its traffic to the internet does not go through it: the measurement would be of the bare network.
            if splitOnly(e.id) { return .done(Measure(failure: "Carries only its own network, not the internet")) }
            if !e.builtIn, let m = fresh() { return .done(m) }
            return .tunnel
        }
        // shortcut: NetBird has no scan to read, so it is only scored while it is up. Upgrade: remember that score.
        if e.id == NetBird.rowID { return .done(Measure(note: "Not tested yet")) }
        if e.builtIn {
            guard let s = WindscribeMax.service(for: e.id) else { return .done(Measure(failure: "Not found")) }
            // The score of the route Connect will take: the best scanned one, or the place and protocol chosen in its panel.
            let chosen = s.target == WindscribeMax.scanned ? s.best.first
                : s.best.first { $0.city == s.target && (s.proto.isEmpty || ($0.proto == s.proto && (s.port == 0 || $0.port == s.port))) }
            guard let r = chosen else { return .done(Measure(note: s.target == WindscribeMax.scanned ? "Not scanned yet" : "Its chosen place was not scanned")) }
            // The same formula as the others (web page and speed, no ping), when the scan measured them.
            let score = r.web == nil && r.speed == nil ? r.score : WindscribeResult.score(ping: nil, loss: nil, jitter: nil, web: r.web, speed: r.speed)
            return .done(Measure(score: score, speed: r.speed, web: r.web, note: "From its scan"))
        }
        guard let c = store.connection(id: e.id) else { return .done(Measure(failure: "Not found")) }
        guard c.isV2Ray else { return .done(remembered[k] ?? Measure(note: "Not tested yet")) }
        if let m = fresh() { return .done(m) }
        return .probe(c)
    }

    /// A server that did not answer its check while the kill switch blocks is not written off: the block may be
    /// why (a name the Mac's resolver cannot look up through it). It stays in the choice and is tried by connecting.
    private func blockedMiss(_ m: Measure) -> Measure {
        m.failure != nil && vpn.killSwitchActive ? Measure(note: "Not tested: the kill switch is blocking") : m
    }

    /// While the kill switch blocks, the V2Ray and Outline servers this run checks beside the tunnel are let
    /// through the block, until the check is over (see run).
    private func openProbes(_ list: [Entry]) async {
        guard vpn.killSwitchActive else { return }
        let outbounds = list.filter { !$0.builtIn }.compactMap { store.connection(id: $0.id) }.filter(\.isV2Ray).map(\.v2rayOutbound)
        let given = outbounds.flatMap { V2RayConfig.serverAddresses(of: $0) }.filter { VPNManager.isIPAddress($0) }
        let names = outbounds.flatMap { V2RayConfig.serverNames(of: $0) }
        probeIPs = await Task.detached { VPNManager.lookUp(names, askNetwork: true) }.value
        vpn.allowThroughBlock(given + probeIPs.values.flatMap { $0 })
    }
    /// The addresses openProbes found for the servers' names: a side Xray uses these, the ones the block lets through.
    private var probeIPs: [String: [String]] = [:]

    /// The slow, thorough check of one VPN (a page and a 4 s download, one VPN after the other).
    /// Used by `--check-windscribe smart`, and by Smart Connect when the hidden switch `smartClassic` is on.
    private func check(_ e: Entry) async -> Measure {
        let k = key(e)   // now: a measurement belongs to the network it began on
        switch plan(e, cache: false) {
        case .done(let m): return m
        case .tunnel:
            let m = await measure(socksPort: nil)
            if !e.builtIn { remember(m, for: e, key: k) }
            return m
        case .probe(let c):
            let m = blockedMiss(await probe(c))
            remember(m, for: e, key: k)
            return m
        }
    }

    /// The check alone, for `--check-windscribe smart`: every VPN that is on, nothing connected.
    func checkAll() async -> [(name: String, result: Measure)] {
        var out: [(String, Measure)] = []
        for e in entries.filter(isOn) { out.append((e.name, await check(e))) }
        return out
    }

    /// The VPNs measured in this run (the others have a score from before, or none).
    private var measuredNow: Set<UUID> = []

    /// Fills `results`, quickly. A score under `freshFor` old is used as it is. For the rest, one fast round (a web
    /// page and the person's sites, every VPN at once), then a 2 s download for the best two only: downloads at the
    /// same time would share the Mac's line and measure nothing.
    private func gather(_ list: [Entry]) async {
        if goal.isGeneral, UserDefaults.standard.bool(forKey: "smartClassic") {
            for (i, e) in list.enumerated() {
                if Task.isCancelled { return }
                step = "Checking \(e.name) (\(i + 1) of \(list.count))…"
                testing = e.id
                results[e.id] = await check(e)
                measuredNow.insert(e.id)
            }
            return
        }
        var jobs: [(entry: Entry, connection: Connection?)] = []
        for e in list {
            switch plan(e, cache: goal.isGeneral) {   // a score for another goal says nothing about this one
            case .done(let m): results[e.id] = m
            case .tunnel: jobs.append((e, nil))
            case .probe(let c): jobs.append((e, c))
            }
        }
        guard !jobs.isEmpty else { return }
        step = "Checking \(jobs.count) VPN\(jobs.count == 1 ? "" : "s")…"
        let g = goal
        // The network and profile each measurement belongs to are those from before the probes began.
        let keys = Dictionary(uniqueKeysWithValues: jobs.map { ($0.entry.id, key($0.entry)) })
        let tunnelIDs = Set(jobs.filter { $0.connection == nil }.map(\.entry.id))
        var round: [UUID: (m: Measure, side: Side?)] = [:]
        defer { round.values.forEach { if let side = $0.side { stopSide(side) } } }
        for start in stride(from: 0, to: jobs.count, by: Self.sideLimit) {
            if Task.isCancelled { return }
            let got = await withTaskGroup(of: (UUID, Measure, Side?).self) { group -> [(UUID, Measure, Side?)] in
                for j in jobs[start..<min(start + Self.sideLimit, jobs.count)] {
                    group.addTask { let r = await self.quick(j.connection, goal: g); return (j.entry.id, r.0, r.1) }
                }
                var all: [(UUID, Measure, Side?)] = []
                for await r in group { all.append(r) }
                return all
            }
            for (id, m, side) in got { round[id] = (m, side) }
        }
        if Task.isCancelled { return }
        var alive: [(entry: Entry, m: Measure)] = []
        for j in jobs {
            guard let r = round[j.entry.id] else { continue }
            if r.m.failure != nil { results[j.entry.id] = j.connection == nil ? r.m : blockedMiss(r.m) } else { alive.append((j.entry, r.m)) }
        }
        // The ones that open the most of the person's sites, then the quickest page, get the download.
        alive.sort { a, b in
            let (fa, fb) = (a.m.sitesFailed?.count ?? 0, b.m.sitesFailed?.count ?? 0)
            return fa != fb ? fa < fb : (a.m.web ?? .infinity) < (b.m.web ?? .infinity)
        }
        for (i, a) in alive.enumerated() {
            let e = a.entry
            // The VPN that is up always gets its download: without a score it could be left for any other one.
            guard i < goal.tested || tunnelIDs.contains(e.id), !Task.isCancelled else {
                results[e.id] = { var m = a.m; m.note = "Not measured: slower to answer"; return m }()
                continue
            }
            step = "Measuring \(e.name)…"
            testing = e.id
            let k = keys[e.id] ?? key(e)
            let port = round[e.id]?.side?.port
            let m = await Self.deepen(a.m, goal: goal, port: port)
            if Task.isCancelled { return }
            results[e.id] = m
            measuredNow.insert(e.id)
            // Only the general score is kept: the others are for one goal and must not be taken for the next run's.
            if !e.builtIn, goal.isGeneral { remember(m, for: e, key: k) }
        }
        // The ones that were not given a download were measured too: the quick look is as fresh as it gets.
        for a in alive { measuredNow.insert(a.entry.id) }
        testing = nil
    }

    /// The first round for one VPN: a web page (twice at most, 2 s each) and the person's sites at the same time.
    /// `connection` nil: through the Mac's route (the VPN that is up); else through a side Xray, returned so the
    /// download can use it (the caller stops it).
    private func quick(_ connection: Connection?, goal: SmartGoal) async -> (Measure, Side?) {
        let sites = goal.sites
        var side: Side?
        if let c = connection {
            let started = await startSide(c)
            guard let s = started.side else { return (Measure(failure: started.failure ?? "Xray could not start"), nil) }
            side = s
        }
        let port = side?.port
        async let checked = Self.checkSites(goal, socksPort: port)
        var web = await WindscribeCLI.webResponse(socksPort: port, tries: 1, maxSeconds: 2)
        // One more try before a server is written off: a single missed page would take a good VPN out of the choice.
        if web >= WindscribeCLI.webFailedMs, !Task.isCancelled { web = await WindscribeCLI.webResponse(socksPort: port, tries: 1, maxSeconds: 3) }
        let c = await checked
        let failed = c.failed
        // The test page is down but the person's sites answer: the VPN works. A slow page time keeps its score low.
        if web >= WindscribeCLI.webFailedMs, !sites.isEmpty, failed.count < sites.count { web = 2000 }
        if web >= WindscribeCLI.webFailedMs {
            if let side { stopSide(side) }
            return (Measure(failure: connection == nil ? "No traffic comes through" : "Its server does not answer"), nil)
        }
        Log.shared.write("Smart Connect: quick check, web \(Int(web)) ms" + (c.exit.map { ", exit \($0.country)" } ?? "")
                         + (failed.isEmpty ? "" : ", not open: " + failed.joined(separator: ", ")))
        return (Measure(siteMs: c.ms, exitCountry: c.exit?.country, exitColo: c.exit?.colo, web: web, note: c.note, at: Date(),
                        sitesFailed: failed, sitesTested: sites), side)
    }

    /// What the site round found: the sites that are blocked (in the list's order), ms of the open sites' pages (the
    /// middle one), the exit, and a note when the exit alone rules the VPN out.
    private struct SiteCheck {
        var failed: [String] = []
        var ms: Double?
        var exit: (country: String, colo: String)?
        var note: String?
    }

    /// The general goal only asks whether a site answers (HEAD). The others fetch each site for real and judge the
    /// answer (see `WindscribeCLI.site`), and look up the exit: a refused exit blocks every site of the goal.
    private nonisolated static func checkSites(_ goal: SmartGoal, socksPort: Int?) async -> SiteCheck {
        let sites = goal.sites
        if goal.isGeneral {
            let closed = await withTaskGroup(of: (Int, Bool).self) { group -> [Int] in
                for (i, s) in sites.enumerated() { group.addTask { (i, await WindscribeCLI.opens(s, socksPort: socksPort)) } }
                var closed: [Int] = []
                for await (i, ok) in group where !ok { closed.append(i) }
                return closed.sorted()
            }
            return SiteCheck(failed: closed.map { sites[$0] })
        }
        async let exit = WindscribeCLI.exit(socksPort: socksPort)
        let found = await withTaskGroup(of: (Int, WindscribeCLI.SiteResult).self) { group -> [(Int, WindscribeCLI.SiteResult)] in
            for (i, s) in sites.enumerated() { group.addTask { (i, await WindscribeCLI.site(s, ok: goal.ok[s], socksPort: socksPort)) } }
            var all: [(Int, WindscribeCLI.SiteResult)] = []
            for await r in group { all.append(r) }
            return all.sorted { $0.0 < $1.0 }
        }
        var c = SiteCheck()
        c.exit = await exit
        let times = found.compactMap(\.1.ms).sorted()
        c.ms = times.isEmpty ? nil : times[times.count / 2]
        c.failed = found.filter { !$0.1.open }.map { SmartGoal.host(sites[$0.0]) }
        if let e = c.exit, goal.refusedExits.contains(e.country) {
            c.failed = sites.map(SmartGoal.host)
            c.note = "Comes out in \(e.country), which the service refuses"
        }
        return c
    }

    /// The slow tests of one VPN, the ones the goal weighs (see `SmartGoal.methods`), one after the other so they
    /// do not share the line. The general goal keeps its short download.
    private nonisolated static func deepen(_ first: Measure, goal: SmartGoal, port: Int?) async -> Measure {
        var m = first
        if goal.isGeneral {
            m.speed = await WindscribeCLI.downloadSpeed(socksPort: port, seconds: goal.seconds)
        } else {
            if goal.wantsSeries {
                let r = await WindscribeCLI.rtt(socksPort: port, count: goal.samples)
                m.rtt = r.median; m.rttP95 = r.p95; m.jitter = r.jitter; m.loss = r.loss
                if goal.w.bloat > 0, !Task.isCancelled {
                    let busy = await WindscribeCLI.loadedRTT(socksPort: port)
                    // No answer at all while the download ran: the line is full, the worst case.
                    m.bloat = busy.median.map { max(0, $0 - (r.median ?? $0)) } ?? 400
                }
            }
            if goal.w.sustained > 0, !Task.isCancelled {
                let s = await WindscribeCLI.sustained(socksPort: port, seconds: goal.seconds, streams: goal.streams, url: goal.downloadURL)
                m.sustained = s.min
                m.speed = s.median
            } else if goal.w.down > 0, !Task.isCancelled {
                m.speed = await WindscribeCLI.downloadSpeed(socksPort: port, seconds: goal.seconds, streams: goal.streams, url: goal.downloadURL)
            }
            if goal.w.up > 0, !Task.isCancelled { m.upload = await WindscribeCLI.uploadSpeed(socksPort: port, seconds: goal.seconds, streams: goal.streams) }
        }
        m.score = goal.score(m)
        return m
    }

    /// Times a web page, then a download, through the Mac's route or a local proxy.
    private func measure(socksPort: Int?) async -> Measure {
        let web = await WindscribeCLI.webResponse(socksPort: socksPort)
        if web >= WindscribeCLI.webFailedMs { return Measure(failure: "No traffic comes through") }   // no page: no need to wait for a download
        if Task.isCancelled { return Measure() }
        let speed = await WindscribeCLI.downloadSpeed(socksPort: socksPort)
        // Ping is left out: some tunnels (V2Ray, Outline) do not carry it, and one formula has to fit them all.
        return Measure(score: WindscribeResult.score(ping: nil, loss: nil, jitter: nil, web: web, speed: speed), speed: speed, web: web)
    }

    /// A side Xray: a local SOCKS proxy to one V2Ray or Outline server, over the Wi-Fi or Ethernet.
    private final class Side: @unchecked Sendable {
        let process: Process
        let port: Int
        init(process: Process, port: Int) { self.process = process; self.port = port }
    }

    private func startSide(_ c: Connection) async -> (side: Side?, failure: String?) {
        let port = V2RayConfig.freePort()
        guard let config = try? V2RayConfig.forProbe(c, port: port, interface: NetworkIdentity.physicalInterface(), serverIPs: probeIPs) else {
            return (nil, "Its server settings are missing")
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: Setup.bundledXrayPath)
        p.arguments = ["run", "-c", "stdin:"]
        p.environment = ["PATH": "/usr/bin:/bin", "XRAY_LOCATION_ASSET": (Setup.bundledXrayGeoPath as NSString).deletingLastPathComponent]
        let input = Pipe()
        p.standardInput = input
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return (nil, "Xray could not start") }
        probing.insert(p)
        // An Xray that ended at once must not take FiveT down with it (SIGPIPE, or an exception from the write).
        let w = input.fileHandleForWriting
        _ = fcntl(w.fileDescriptor, F_SETNOSIGPIPE, 1)
        try? w.write(contentsOf: Data(config.utf8))
        try? w.close()
        // Xray needs a moment to listen; the proxy has to be this Xray, not another program on the port.
        var listening = false
        for _ in 0..<20 where !listening && !Task.isCancelled {
            try? await Task.sleep(nanoseconds: 150_000_000)
            let pid = p.processIdentifier
            listening = await Task.detached { VPNManager.listenerPID(port: port) == pid }.value
        }
        guard listening else { p.terminate(); probing.remove(p); return (nil, "Xray did not start") }
        return (Side(process: p, port: port), nil)
    }

    private func stopSide(_ side: Side) { side.process.terminate(); probing.remove(side.process) }

    /// A V2Ray or Outline server measured through a side Xray (a local proxy only), the thorough way. Also the
    /// Quality test of a subscription's servers in Settings.
    func probe(_ c: Connection) async -> Measure {
        let started = await startSide(c)
        guard let side = started.side else { return Measure(failure: started.failure) }
        defer { stopSide(side) }
        var m = await measure(socksPort: side.port)
        // One more try before a server is written off: a single missed page would take a good VPN out of the choice.
        if m.failure != nil, !Task.isCancelled { m = await measure(socksPort: side.port) }
        Log.shared.write("Smart Connect: \(c.name) checked in the background: " + (m.failure ?? "score \(m.score ?? 0), web \(Int(m.web ?? 0)) ms, \(String(format: "%.1f", m.speed ?? 0)) Mbit/s"))
        return m.failure == nil ? m : Measure(failure: "Its server does not answer")
    }

    // MARK: Quiet re-check while a VPN is up

    private var timer: Timer?
    private var rescoring = false

    /// Starts the re-check timer (once, at launch).
    func startBackground() {
        guard timer == nil else { return }
        let t = Timer(timeInterval: Self.rescoreEvery, repeats: true) { [weak self] _ in
            Task { @MainActor in await self?.rescore() }
        }
        t.tolerance = 60
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }

    /// While a VPN is up: a web page again for every V2Ray, Outline and OpenVPN that has a score, so the scores are
    /// fresh when Connect is pressed. A small request each (no download: it would cost data on a hotspot). It
    /// never connects, disconnects or switches anything; a VPN that no longer answers just loses its fresh score.
    func rescore() async {
        guard !running, !rescoring, !WindscribeMax.scanActive, !vpn.killSwitchActive, NetworkIdentity.shared.current != nil, upNow() != nil else { return }
        rescoring = true
        defer { rescoring = false }
        for e in entries where isOn(e) && !e.builtIn {
            if running || Task.isCancelled { return }
            let k = key(e)
            guard let old = remembered[k], let speed = old.speed, let c = store.connection(id: e.id) else { continue }
            var web: Double
            if isUp(e), vpn.appProxyPort(for: e.id) == nil {
                if splitOnly(e.id) { continue }
                web = await WindscribeCLI.webResponse(socksPort: nil, tries: 1, maxSeconds: 3)
            } else if c.isV2Ray {
                guard let side = await startSide(c).side else { stale(k); continue }
                web = await WindscribeCLI.webResponse(socksPort: side.port, tries: 1, maxSeconds: 3)
                stopSide(side)
            } else { continue }
            if running || Task.isCancelled || key(e) != k || upNow() == nil { return }   // a run began, the Mac changed network, or the VPN went down
            if web >= WindscribeCLI.webFailedMs { stale(k); continue }
            var m = old
            m.web = web
            m.score = WindscribeResult.score(ping: nil, loss: nil, jitter: nil, web: web, speed: speed)
            m.at = Date()
            remembered[k] = m
            saveRemembered()
        }
    }

    /// Its score is now too old to be used without a new check.
    private func stale(_ k: String) {
        guard var m = remembered[k] else { return }
        m.at = .distantPast
        remembered[k] = m
        saveRemembered()
    }

    /// Scores kept on this network, for the failover: the best of the others is next.
    func scores() -> [UUID: Int] {
        var out: [UUID: Int] = [:]
        // A score the re-check marked old (the VPN did not answer) does not count.
        for e in entries where !e.builtIn { if let m = remembered[key(e)], m.at != .distantPast, let s = m.score { out[e.id] = s } }
        return out
    }

    /// A VPN that just failed must not look good to the failover: its kept score goes (on this network).
    func forget(_ id: UUID) {
        let prefix = "\(NetworkIdentity.shared.current?.key ?? "")|\(id.uuidString)"
        remembered = remembered.filter { !$0.key.hasPrefix(prefix) }
        saveRemembered()
    }

    /// The VPN that fails over takes: the best score of the others, else the next in the ring. Callable from any thread.
    nonisolated static func failoverNext(ring: [UUID], from current: UUID) -> UUID? {
        func read() -> UUID? {
            MainActor.assumeIsolated {
                let order = failoverOrder(ring: ring, from: current, scores: shared.scores())
                shared.forget(current)
                return order.first
            }
        }
        return Thread.isMainThread ? read() : DispatchQueue.main.sync(execute: read)
    }

    /// Measures a VPN that Smart Connect has just connected without a score, so the next run knows it.
    private func learn(_ e: Entry) async {
        try? await Task.sleep(nanoseconds: 3_000_000_000)   // a fresh tunnel is slow for a moment
        guard isUp(e), e.builtIn || vpn.appProxyPort(for: e.id) == nil, !splitOnly(e.id) else { return }
        let k = key(e)
        var m = await measure(socksPort: nil)
        guard m.failure == nil, isUp(e) else { return }
        // This measurement skips the sites: what the quick round found about them stays.
        let before = results[e.id] ?? remembered[k]
        m.sitesFailed = before?.sitesFailed
        m.sitesTested = before?.sitesTested
        if !running { results[e.id] = m }   // a new run has its own results
        if !e.builtIn { remember(m, for: e, key: k) }
    }

    /// Does a web page come through the VPN that has just come up? Twice: a fresh tunnel is slow for a moment.
    private func carries(_ e: Entry) async -> Bool {
        for i in 0..<2 {
            if i > 0 { try? await Task.sleep(nanoseconds: 2_000_000_000) }
            if Task.isCancelled { return false }
            if await WindscribeCLI.webResponse(socksPort: vpn.appProxyPort(for: e.id)) < WindscribeCLI.webFailedMs { return true }
        }
        // The test page may be the one thing that is blocked: one of the person's sites opening is enough.
        let port = vpn.appProxyPort(for: e.id)
        for site in Self.requiredSites where !Task.isCancelled {
            if await WindscribeCLI.opens(site, socksPort: port) { return true }
        }
        return false
    }

    /// An OpenVPN that is up and carries only its own network: nothing measured over the internet says anything about it.
    private func splitOnly(_ id: UUID) -> Bool {
        guard store.connection(id: id)?.isOpenVPN == true, let n = vpn.status(for: id)?.network else { return false }
        return !n.fullTunnel
    }

    // MARK: What was measured before

    /// The last measurement of each saved VPN on each network ("network key|VPN id"), kept in FiveT's folder.
    private lazy var remembered: [String: Measure] = (try? JSONDecoder().decode([String: Measure].self, from: Data(contentsOf: rememberedURL))) ?? [:]
    private var rememberedURL: URL { store.directory.appendingPathComponent("smart-connect.json") }
    /// An OpenVPN's key ends in a mark of its profile: an edited profile is another server, and the old score is not its.
    private func key(_ e: Entry) -> String {
        let profile = store.connection(id: e.id)?.ovpnProfile ?? ""
        let mark = profile.isEmpty ? "" : "|" + SHA256.hash(data: Data(profile.utf8)).prefix(6).map { String(format: "%02x", $0) }.joined()
        return "\(NetworkIdentity.shared.current?.key ?? "")|\(e.id.uuidString)\(mark)"
    }

    /// `key`: the key from before the measurement. Another one now (the Mac changed network meanwhile, or the
    /// profile was edited): the measurement is of neither, and is not kept.
    private func remember(_ m: Measure, for e: Entry, key k: String) {
        guard m.score != nil, key(e) == k else { return }
        var kept = m
        kept.note = "Measured earlier"
        kept.at = Date()
        let unmarked = k.components(separatedBy: "|").prefix(2).joined(separator: "|")
        remembered = remembered.filter { !$0.key.hasPrefix(unmarked) }   // the scores of its earlier profiles
        remembered[k] = kept
        saveRemembered()
    }

    private func saveRemembered() {
        if let data = try? JSONEncoder().encode(remembered) { try? data.write(to: rememberedURL, options: .atomic) }
    }

    /// Connects `e` the way it is set to connect and waits until it is up or has failed.
    private func connect(_ e: Entry) async -> (ok: Bool, failure: String?) {
        if e.id == NetBird.rowID {
            vpn.releaseKillSwitch()   // same reason as below
            _ = vpn.stopOtherVPNs()
            for m in WindscribeMax.all { _ = await m.stepAside() }
            let nb = NetBird.shared
            nb.connect()
            let began = Date()
            // Up to 2 minutes: NetBird may need its SSO login typed by FiveT first.
            while Date().timeIntervalSince(began) < 120 {
                try? await Task.sleep(nanoseconds: 500_000_000)
                if Task.isCancelled { nb.cancel(); return (false, nil) }
                if nb.connected { return (true, nil) }
                if nb.busy == nil, Date().timeIntervalSince(began) > 2 { break }
            }
            return (nb.connected, nb.connected ? nil : (nb.notice?.text ?? "Did not connect"))
        }
        if e.builtIn {
            guard let m = WindscribeMax.service(for: e.id) else { return (false, "Not found") }
            // shortcut: the kill switch covers FiveT's own VPNs; its block knows no address of this service, which
            // could never connect through it. So it is lifted here, and only here. Upgrade: let the service's servers through.
            vpn.releaseKillSwitch()
            let up = await withTaskCancellationHandler { await m.connectAndWait() } onCancel: { Task { @MainActor in m.stopConnect() } }
            return (up, up ? nil : (m.notice?.text ?? "Did not connect"))
        }
        guard let c = store.connection(id: e.id) else { return (false, "Not found") }
        vpn.connect(c, byUser: true)
        let began = Date()
        while Date().timeIntervalSince(began) < 60 {
            try? await Task.sleep(nanoseconds: 500_000_000)
            if Task.isCancelled { return (false, nil) }
            guard let s = vpn.status(for: c.id) else {
                if Date().timeIntervalSince(began) > 5 { return (false, "Did not connect") }   // it gave up and left
                continue
            }
            if s.phase == .connected { return (true, nil) }
            // The tunnel failed and is only waiting to try again: that is a no here, not a reason to wait.
            // keepBlock: nobody asked for this stop, so a kill switch that is blocking goes on blocking.
            if s.waitingToRetry || s.waitingForNetwork { vpn.disconnect(id: c.id, keepBlock: true); return (false, s.detail ?? "Did not connect") }
        }
        vpn.disconnect(id: c.id, keepBlock: true)
        return (false, "Did not connect in time")
    }

    private func isUp(_ e: Entry) -> Bool { isUp(e.id) }

    func isUp(_ id: UUID) -> Bool {
        if id == NetBird.rowID { return NetBird.shared.connected }
        return WindscribeMax.service(for: id).map { $0.connected } ?? (vpn.status(for: id)?.phase == .connected)
    }

    // MARK: Putting things back

    /// The VPN (not Forti) that is up now: it is the one to come back to when a run finds nothing better.
    private func upNow() -> Entry? { entries.first(where: isUp) }

    private func putBack(_ before: Entry?) async {
        // Nothing was connected (every check failed, or stopped before the first try): leave things as they are.
        // Not judged by "is it still up": a built-in service that is stepping aside still says connected for a moment.
        guard changed else { return }
        // The block stays while a saved VPN is on its way back, and when it was there before the run. Otherwise the
        // run began on an open internet, or goes back to a built-in service, and must not end blocked.
        vpn.stopOtherVPNs(keepBlock: blockedAtStart || before?.builtIn == false)
        for m in WindscribeMax.all { _ = await m.stepAside() }
        if before?.id != NetBird.rowID, NetBird.shared.connected { NetBird.shared.disconnect() }
        guard let before else { return }
        step = "Back to \(before.name)…"
        _ = await connect(before)
    }

    private func tell(_ text: String, error: Bool = false, connection: UUID? = nil) {
        notice = text
        noticeIsError = error
        noticeConnection = connection
        if error { vpn.report("Smart Connect: " + text) }   // the menu shows it too, for a run started there
    }
}
