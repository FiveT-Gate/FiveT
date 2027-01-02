import Foundation
import Combine
import CryptoKit

/// Smart Connect: scores every VPN the person left switched on (My VPNs and the built-in services) without touching
/// the Mac's connection, then connects the best one, each the way it is set to connect (a saved connection as it is;
/// a built-in service with the place and protocol of its panel). The score is a web page and a download, like the
/// scans of Windscribe. It is quick: a score under 15 minutes old is used as it is, and otherwise one fast round
/// (a page and the sites the person needs, all VPNs at once) and a download (2 s, 4 MB at most) for the best two. While a VPN is up,
/// a quiet re-check keeps the scores fresh; it never connects or disconnects anything. With no VPN up, on a network it
/// has scores of, it connects the best remembered VPN first and tests the others after (knowledge/connect-first.md). Forti is not part of it: that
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
        /// Why it cannot take part ("Signed out"); nil when it can.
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
        /// How far it is from opening them all; what ranks VPNs before their score does.
        var siteGap: Int { SmartConnect.siteGap(missed: sitesFailed?.count ?? 0, of: sitesTested?.count) }
    }

    /// Sites a VPN has to open, checked in the first, quick round. Fixed, not a setting, and not shown to the user.
    /// A VPN that cannot open one is tried after the ones that can; a new list makes kept scores count as old.
    /// youtu.be is there for youtube.com: a line that cuts YouTube by name let youtube.com through on one of its eight
    /// addresses, so one try each said "open" (report 39, 2026-12-27). youtu.be never got through.
    nonisolated static let requiredSites = ["youtube.com", "youtu.be", "x.com", "instagram.com", "telegram.org", "chatgpt.com", "whatsapp.com", "claude.ai"]

    /// The note of a kept score: for assistants, not shown in the list (user decision 2026-12-24).
    static let earlier = "Measured earlier"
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
    /// Started by a retry, with nobody at the Mac: its connects ask no questions (a login limit, a certificate).
    private var background = false
    /// How the last run ended: connected, kept, ranked, stopped or failed.
    private(set) var outcomeName = ""

    private var task: Task<Void, Never>?
    /// The VPNs are being tested after a first connect from memory. Not a run: a VPN that ends still fails over.
    private(set) var looking = false
    private var lookTask: Task<Void, Never>?
    /// This run has started connecting something: from then on the VPN from before may be down, or going down.
    private var changed = false
    /// The kill switch was already blocking the internet when this run began: it still does when the run finds nothing.
    private var blockedAtStart = false
    /// The side Xrays that run now (Smart Connect's checks, a subscription's Quality tests, SideLines).
    private var probing: Set<Process> = []

    /// FiveT quits: a side Xray must not be left running behind it.
    func stopForQuit() { probing.forEach { $0.terminate() } }
    private var store: ConnectionStore { .shared }
    private var vpn: VPNManager { .shared }

    // MARK: The list

    /// The VPNs Smart Connect tests and picks from: My VPNs (OpenVPN, V2Ray, Outline), then the built-in services.
    /// Not Forti or NetBird (see `keptEntries`): FiveT cannot tell whether they carry the internet or only a company
    /// network, so their "score" was the bare line's, and a run that found no VPN ended on NetBird with the kill switch lifted.
    var entries: [Entry] {
        let saved = store.connections.filter(\.isOtherVPN).map { Entry(id: $0.id, name: $0.name, builtIn: false, unavailable: nil) }
        // A service whose app is not on this Mac is not listed at all (user decision 2026-12-20).
        let built = WindscribeMax.all.compactMap { m -> Entry? in
            let why: String?
            switch m.backend.installState() {
            case .notInstalled: return nil
            case .noCLI: why = "Needs its command line"
            case .ready: why = m.status?.isLoggedIn == false ? "Signed out" : nil
            }
            return Entry(id: m.rowID, name: m.backend.title, builtIn: true, unavailable: why)
        }
        return saved + built
    }

    /// Kept connected (user decision 2026-12-17): the Forti connections and NetBird switched on here are brought up
    /// next to the VPN a run picks. They are never tested or picked, so no extra logins and no kill-switch hole.
    var keptEntries: [Entry] {
        let forti = store.connections.filter { !$0.isOtherVPN }.map { Entry(id: $0.id, name: $0.name, builtIn: false, unavailable: nil) }
        let nb = NetBird.shared
        guard nb.installed else { return forti }
        return forti + [Entry(id: NetBird.rowID, name: "NetBird", builtIn: true, unavailable: nb.state?.needsLogin == true ? "Signed out" : nil)]
    }

    func isOn(_ e: Entry) -> Bool { e.unavailable == nil && !store.smartOff.contains(e.id) }

    /// Brings up the kept connections that are switched on and not up. `connect` does nothing for one that is
    /// connecting or up; a background run asks no questions (a login limit then just fails, see LoginGuard).
    private func bringUpKept() {
        for e in keptEntries where isOn(e) {
            if e.id == NetBird.rowID {
                let nb = NetBird.shared
                if nb.busy == nil, nb.state?.connected != true, nb.state?.connecting != true { nb.connect() }
            } else if let c = store.connection(id: e.id) {
                // Its last login was refused: only the user's own click tries again (the gateway bans after 3).
                if let at = c.loginFailedAt {
                    Diag.event("smart.kept.skip", ["name": c.name, "loginFailedAt": Log.formatter.string(from: at)])
                    continue
                }
                vpn.connect(c, byUser: !background)
            }
        }
    }

    func setOn(_ on: Bool, _ e: Entry) {
        if on { store.smartOff.remove(e.id) } else { store.smartOff.insert(e.id) }
        objectWillChange.send()
    }

    // MARK: Running

    /// Starts a run (after the helper is set up, on a Mac that is not yet).
    func start(goal: SmartGoal = .general, rankOnly: Bool = false, background: Bool = false, from: String = #fileID) {
        guard !running else { return }
        endLook()
        startedFrom = from
        self.background = background
        notice = nil   // a caller that waits (the MCP tool) knows the run is over when this is set again
        self.goal = goal
        self.rankOnly = rankOnly
        guard !WindscribeMax.scanActive else { return tell("A scan of Windscribe or Express is running. Stop it first.", error: true) }
        guard entries.contains(where: isOn) else { return tell("Switch on at least one VPN.", error: true) }
        SetupFlow.shared.whenReady({ [weak self] in self?.begin() },
                                   failed: { [weak self] in self?.tell("FiveT is not set up yet. Open Settings → General.", error: true) })
    }

    func stop(from: String = #fileID, line: Int = #line) {
        Diag.event("smart.stop", ["from": "\(from):\(line)", "running": running, "retryPending": retryPending])
        cancelRetry()
        guard running else { return }
        step = "Stopping…"
        task?.cancel()
    }

    /// The person disconnected a VPN, or everything, while a run was on: it ends, and does not bring back the VPN from before.
    func stopForUser(from: String = #fileID, line: Int = #line) {
        dropped = running
        stop(from: from, line: line)
    }
    private var dropped = false

    /// Asks the built-in services for their state now. What FiveT last heard may be old: they are only asked
    /// while their panel is in front, and their own apps connect and disconnect them too.
    private func refreshBuiltIn() async {
        await withTaskGroup(of: Void.self) { group in   // at once: a click waits for this
            for m in WindscribeMax.all { group.addTask { await m.refresh() } }
            group.addTask { await NetBird.shared.refresh() }   // for the kept list: up already, or signed out
        }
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
            _ = await VPNImport.updateSubscription(id: e.id)
            // Another server is in use now: the old score says nothing. The same one keeps its score: forgetting it
            // at every run made each click check the subscription from nothing, and left the failover without a score.
            if store.connection(id: e.id)?.v2rayOutbound != c.v2rayOutbound { forget(e.id) }
        }
    }

    /// The file that asked for the run (the menu, the Smart Connect panel, MCP, the background check): for the beta's log.
    private var startedFrom = ""

    /// `second`: the VPN of a first connect, now that the others were tested (see `look`): only the choice is left, and a
    /// switch away from it if one is due.
    private func begin(second: UUID? = nil) {
        guard !running, entries.contains(where: isOn) else { return }
        retryTimer?.invalidate(); retryTimer = nil
        repairTask?.cancel(); repairTask = nil
        running = true
        if second != nil { (startedFrom, background) = (#fileID, true) } else { results = [:]; winner = nil; firstLogin = nil }   // nobody asked for the switch: no questions
        let began = Date()
        dropped = false
        notice = nil
        noticeConnection = nil
        changed = false
        outcomeName = ""
        blockedAtStart = vpn.killSwitchActive
        Diag.event("smart.start", ["goal": goal.name, "rankOnly": rankOnly, "blocked": blockedAtStart, "retryRound": retryRound,
                                     "background": background, "second": second != nil, "from": startedFrom])
        task = Task {
            await self.refreshBuiltIn()
            if self.vpn.killSwitchActive { self.blockedAtStart = true }   // a VPN dropped just now: that block is not this run's to lift
            let list = self.entries.filter(self.isOn)
            let first = second != nil ? nil : await self.connectFirst(list, began: began)
            if first == nil, second == nil { await self.updateSubscriptions(list) }
            let before = first == nil ? self.upNow() : nil
            var outcome: Outcome
            if let first { outcome = first } else { outcome = await self.run(list, tested: second) }
            // The test found no VPN that answers, the one that is up included, and nothing was changed: it carried a
            // page a moment ago, so it stays, and the watchdog judges it.
            if second != nil, !self.changed, case .nothing = outcome, let before { self.winner = before.id; outcome = .kept(before.name) }
            let result = outcome, cancelled = Task.isCancelled
            // A cancelled task's own commands are cut short, so putting things back runs in a task of its own.
            await Task { @MainActor in
                switch result {
                case .connected(let name, _) where first != nil:
                    self.outcomeName = "connected"
                    self.tell("Connected to \(name).", connection: self.winner)   // its score is from an earlier day
                case .connected(let name, let m):
                    self.outcomeName = "connected"
                    self.tell((second != nil && second != self.winner ? "Switched to \(name), which tested better" : "Connected to \(name)") + (m.score.map { ": score \($0)" } ?? "") + (m.speed.map { String(format: " · %.0f Mbit/s", $0) } ?? "") + ".", connection: self.winner)
                case .ranked(let name):
                    self.outcomeName = "ranked"
                    self.tell("Best for \(self.goal.name): \(name). Nothing changed.", connection: nil)
                case .kept(let name) where second != nil:
                    self.outcomeName = "connected"
                    self.tell("Connected to \(name)" + (self.winner.flatMap { self.results[$0]?.score }.map { ": score \($0)" } ?? "") + ".", connection: self.winner)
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
                    let back = self.dropped ? "" : before.map { self.isUp($0) ? " Back to \($0.name)." : " \($0.name) did not come back up either." } ?? ""
                    // Said too: a block that stays (see putBack) is why nothing loads, and the menu's Unblock Internet ends it.
                    let blocked = self.vpn.killSwitchActive ? " The kill switch is blocking the internet." : ""
                    let none = list.isEmpty ? "Switch on at least one VPN." : "None of the \(list.count) VPNs could be \(self.rankOnly ? "checked" : "connected")."
                    let ended = cancelled || self.dropped   // `dropped` may be from while the VPN from before was coming back
                    let again = ended ? "" : self.scheduleRetry()
                    self.tell((ended ? "Stopped." : none) + back + blocked + again, error: !ended)
                }
                if !self.rankOnly && !cancelled && second == nil { self.bringUpKept() }
                if self.outcomeName != "failed" { self.retryRound = 0 }
                Diag.event("smart.end", ["outcome": self.outcomeName, "first": first != nil, "second": second != nil, "switched": second != nil && self.outcomeName == "connected" && self.winner != second, "winner": self.winner.flatMap { id in list.first { $0.id == id }?.name } ?? "",
                                         "notice": self.notice ?? "",
                                         // Sites that opened, of those tried: does it still pick one that opens fewer than half while another opens more?
                                         "sites": Self.byName(self.results.compactMap { id, m in
                                             m.failure != nil ? nil : m.sitesTested.map { (list.first { $0.id == id }?.name ?? id.uuidString, [$0.count - (m.sitesFailed?.count ?? 0), $0.count]) } }),
                                         // Which ones did not (only the built-in list: sites the person names stay out of Diag).
                                         "closed": Self.byName(self.results.compactMap { id, m in
                                             let closed = (m.failure == nil ? m.sitesFailed ?? [] : []).filter(Self.requiredSites.contains)
                                             return closed.isEmpty ? nil : (list.first { $0.id == id }?.name ?? id.uuidString, closed) }),
                                         "results": Self.byName(self.results.map { id, m in
                                             (list.first { $0.id == id }?.name ?? id.uuidString,
                                              m.failure ?? "score \(m.score ?? -1) web \(Int(m.web ?? -1)) ms") })])
            }.value
            self.running = false
            self.testing = nil
            self.step = ""
            self.task = nil
            if let first, case .connected = first, !cancelled, let id = self.winner { self.look(after: id) }
            else if !cancelled, self.outcomeName == "connected" || self.outcomeName == "kept" { self.repairSoon(self.results.filter { $0.value.failure != nil }.map(\.key)) }
        }
    }

    // MARK: Connect first, test after

    /// One VPN's score remembered on this network, as the first pick reads it.
    typealias Remembered = (id: UUID, score: Int?, speed: Double?, web: Double?, siteGap: Int, at: Date?)

    /// The VPNs to try before any test: the best remembered ones, two at most (one of the two was a good choice in 34 of
    /// 35 replayed runs). A score over 7 days old, or marked old because its VPN did not answer, does not count.
    nonisolated static func firstPicks(_ all: [Remembered], now: Date) -> [UUID] {
        let known = all.filter { m in m.at.map { now.timeIntervalSince($0) < 7 * 86_400 } ?? false }
        return Array(rank(known.map { ($0.id, $0.score, $0.speed, $0.web, $0.siteGap) }).prefix(2))
    }

    /// An OpenVPN connect is a login, so it is a first pick only when that needs nobody (no one-time code) and the
    /// server took the last one, and only once per click: it ends the list.
    nonisolated static func withOneLogin(_ picks: [UUID], kind: (UUID) -> PickKind) -> [UUID] {
        var out: [UUID] = []
        for id in picks {
            switch kind(id) {
            case .free: out.append(id)
            case .login: return out + [id]
            case .never: return out   // it ranks here: today's full run decides, as before
            }
        }
        return out
    }
    enum PickKind { case free, login, never }

    private func pickKind(_ id: UUID) -> PickKind {
        guard let c = store.connection(id: id) else { return .never }
        if c.isV2Ray { return .free }
        return c.isOpenVPN && !c.usesTOTP && c.loginFailedAt == nil && c.lastError == nil ? .login : .never
    }
    /// The OpenVPN that was a first pick of this click and did not work.
    private var firstLogin: (id: UUID, asked: Date, failure: String)?

    /// Did that try use up the click's one login? Not when its server never answered: no password was sent then, and it
    /// stays a choice. It was taken out all the same, and a VPN that opened none of the sites won (2026-12-26 14:46).
    nonisolated static func loginSpent(sent: Date?, asked: Date) -> Bool { sent.map { $0 >= asked } ?? false }
    private func loginSpent(_ f: (id: UUID, asked: Date, failure: String)) -> Bool { Self.loginSpent(sent: vpn.loginSentAt[f.id], asked: f.asked) }

    /// With no VPN up, on a network with remembered scores: connects the best one without testing any. nil: not
    /// possible or none worked, nothing is up, and the run tests them all first.
    private func connectFirst(_ list: [Entry], began: Date) async -> Outcome? {
        let off = UserDefaults.standard.bool(forKey: "smartTestFirst") || UserDefaults.standard.bool(forKey: "smartClassic")
        guard goal.isGeneral, !rankOnly, !off, retryRound == 0, upNow() == nil, NetworkIdentity.shared.current != nil else { return nil }
        if Task.isCancelled { return .untouched }
        let points = SmartLearner.acts ? SmartLearner.shared.points(list.map(\.id)) : [:]
        let picks = Self.withOneLogin(Self.firstPicks(list.filter { !$0.builtIn }.compactMap { e in
            remembered[key(e)].map { m in (e.id, m.score.map { max(0, $0 - (points[e.id] ?? 0)) }, m.speed, m.web, m.siteGap, m.at) }
        }, now: Date()), kind: pickKind)
        for (i, id) in picks.enumerated() {
            guard let e = list.first(where: { $0.id == id }) else { continue }
            let k = key(e), m = remembered[k] ?? Measure()
            (winner, testing, changed) = (id, id, true)
            step = "Connecting to \(e.name)…"
            let login = store.connection(id: id)?.isOpenVPN == true
            let asked = Date()
            var (ok, failure) = await connect(e, within: login ? 20 : 8)   // the slowest tenth of the V2Ray connects took 5.6 s
            if ok, !Task.isCancelled {
                step = "Checking \(e.name)…"
                if splitOnly(id) { (ok, failure) = (false, "Carries only its own network, not the internet") }
                else if !(await answers(e)) { (ok, failure) = (false, "Connected, but no traffic comes through") }
            }
            if login, !ok { firstLogin = (id, asked, failure ?? "Did not connect") }
            if Task.isCancelled { return .nothing }
            Diag.event("smart.first", ["name": e.name, "login": login, "sent": login && Self.loginSpent(sent: vpn.loginSentAt[id], asked: asked), "ok": ok, "try": i + 1, "seconds": Date().timeIntervalSince(began), "score": m.score ?? -1,
                                       "hoursOld": m.at.map { Date().timeIntervalSince($0) / 3600 } ?? -1, "failure": failure ?? ""])
            if ok {
                results[id] = m
                return .connected(e.name, m)
            }
            stale(k)   // the full test that follows must not take its old score for a fresh one
        }
        (winner, testing) = (nil, nil)
        guard changed else { return nil }
        // As it was before the click: nothing up, and the internet blocked only if it was.
        vpn.stopOtherVPNs(keepBlock: blockedAtStart)
        if !blockedAtStart { vpn.releaseKillSwitch() }   // a pick that ended by itself left no session to release it
        for _ in 0..<12 where !Task.isCancelled && picks.contains(where: { vpn.status(for: $0) != nil }) { try? await Task.sleep(nanoseconds: 250_000_000) }
        changed = false
        return nil
    }

    /// Does a web page come through the VPN picked from memory? Two short tries: `carries` may take half a minute,
    /// and here a wrong no costs only the full test.
    private func answers(_ e: Entry) async -> Bool {
        for i in 0..<2 {
            if i > 0 { try? await Task.sleep(nanoseconds: 1_000_000_000) }
            if Task.isCancelled { return false }
            if await WindscribeCLI.webResponse(socksPort: vpn.appProxyPort(for: e.id), tries: 1, maxSeconds: 3) < WindscribeCLI.webFailedMs { return true }
        }
        return false
    }

    /// Tests the VPNs now that `id` is up, then lets a run choose (it switches only to a clearly better one). No switch
    /// when the person or FiveT changed the VPN meanwhile, on another network, or after a minute: they are working by then.
    private func look(after id: UUID) {
        looking = true
        let network = NetworkIdentity.shared.current?.key, began = Date()
        lookTask = Task {
            try? await Task.sleep(nanoseconds: 3_000_000_000)   // a fresh tunnel is slow for a moment
            let list = self.entries.filter(self.isOn)
            if !Task.isCancelled { await self.updateSubscriptions(list) }
            if !Task.isCancelled {
                self.measuredNow = []
                await self.gather(list)
            }
            if Task.isCancelled { return }   // endLook has cleaned up, and a new run may own the state by now
            self.endLook()
            let seconds = Date().timeIntervalSince(began)
            let choose = !self.running && self.isUp(id) && NetworkIdentity.shared.current?.key == network && seconds < 60 && !WindscribeMax.scanActive
            Diag.event("smart.second", ["seconds": seconds, "tested": self.measuredNow.count, "choose": choose])
            if choose { self.begin(second: id) }
        }
    }

    private func endLook() {
        guard looking else { return }
        lookTask?.cancel()
        (lookTask, looking, testing, step) = (nil, false, nil, "")
    }

    /// `untouched`: stopped during the check, before anything was connected or disconnected.
    private enum Outcome { case connected(String, Measure), kept(String), ranked(String), untouched, nothing }

    /// First the check, in the background: every VPN gets a score while the Mac's connection stays as it is. Only
    /// then the one change: the best VPN is connected (the next best if it does not come up, and so on).
    /// `tested`: the check was done already, with this VPN up (see `look`).
    private func run(_ list: [Entry], tested: UUID?) async -> Outcome {
        if tested == nil {
            measuredNow = []
            await openProbes(list)
            await gather(list)
            // Nothing answered: worth the wait for a repair now, while a block still lets the servers through.
            if !Task.isCancelled, !results.values.contains(where: { $0.failure == nil }) {
                step = "Trying again another way…"
                let fixed = await repair(list.filter { !$0.builtIn }.map(\.id))
                if !fixed.isEmpty, !Task.isCancelled { await gather(list.filter { fixed.contains($0.id) }) }
            }
        }
        vpn.allowThroughBlock([])   // the check is over: only the VPN being connected passes a block again
        probeIPs = [:]
        testing = nil
        if Task.isCancelled { return .untouched }
        // Best score first (a VPN that opens all of the person's sites before one that does not); then the ones
        // nothing is known about yet, in the list's order. A VPN whose check failed is out.
        // Logged in without success: not a second time. No answer from its server: it may have been a moment, so it stays,
        // as the last of those that open as many sites.
        if let f = firstLogin, loginSpent(f) { results[f.id] = Measure(failure: f.failure) }
        let points = SmartLearner.shared.points(list.map(\.id)), acts = SmartLearner.acts
        func score(_ id: UUID, history: Bool) -> Int? { results[id]?.score.map { id == firstLogin?.id ? 0 : max(0, $0 - (history ? points[id] ?? 0 : 0)) } }
        func ranked(history: Bool) -> [UUID] {
            Self.rank(results.filter { $0.value.failure == nil }.map { (id: $0.key, score: score($0.key, history: history), speed: $0.value.speed, web: $0.value.web, siteGap: $0.value.siteGap) })
        }
        let byScore = ranked(history: false), byHistory = ranked(history: true)
        SmartLearner.shared.compare("smart connect", chosen: (acts ? byHistory : byScore).first, byHistory: byHistory.first, points: points)
        var order: [Entry] = (acts ? byHistory : byScore).compactMap { id in list.first { $0.id == id } }
        order += list.filter { e in results[e.id]?.failure == nil && !order.contains(e) }
        if let tested {
            order = order.filter { e in
                Self.maySwitch(to: e.id == tested ? .up : e.builtIn ? .builtIn : store.connection(id: e.id)?.isV2Ray == true ? .tested : .openVPN, killSwitch: store.killSwitch)
            }
        }
        await refreshBuiltIn()   // the check took a while: "already the best" must be true now
        if rankOnly {
            winner = order.first?.id
            return order.first.map { .ranked($0.name) } ?? .nothing
        }
        // The VPN that is up stays when the best one is not clearly better: no switch for a few points.
        if let up = upNow(), let first = order.first, first.id != up.id, let m = results[up.id], m.failure == nil,
           Self.keeps(upScore: score(up.id, history: acts), upSiteGap: m.siteGap,
                      bestScore: score(first.id, history: acts), bestSiteGap: results[first.id]?.siteGap ?? 0) {
            winner = up.id
            return .kept(up.name)
        }
        for e in order {
            if Task.isCancelled { return changed ? .nothing : .untouched }
            // The person disconnected or picked another VPN since the test: theirs stays.
            if let tested, !changed, !isUp(tested) { return .untouched }
            winner = e.id
            if isUp(e) { return .kept(e.name) }
            // A score from before may be of a server that has died since: a quick look before the connect.
            if !e.builtIn, !measuredNow.contains(e.id), let c = store.connection(id: e.id), c.isV2Ray, !vpn.killSwitchActive {
                step = "Checking \(e.name)…"
                let (m, side) = await quick(c, goal: SmartGoal.custom([]))
                if let side { stopSide(side) }
                // After a connect that failed, the VPN from before is down: `.nothing` puts it back.
                if Task.isCancelled { return changed ? .nothing : .untouched }
                if let f = m.failure {
                    results[e.id] = Measure(failure: f)
                    forget(e.id)
                    continue
                }
            }
            if let tested, !changed, !isUp(tested) { return .untouched }   // again: the look before took a moment
            step = "Connecting to \(e.name)…"
            changed = true
            var (ok, failure) = await connect(e, within: e.id == firstLogin?.id ? 20 : 60)
            // Up is not enough: a tunnel that carries no web page is a no, and the next one gets its turn. It is
            // left as it is: the next connect switches away from it (blocked in between, with the kill switch on).
            if ok, !Task.isCancelled {
                step = "Checking \(e.name)…"
                if splitOnly(e.id) { (ok, failure) = (false, "Carries only its own network, not the internet") }
                else if !(await carries(e)) { (ok, failure) = (false, "Connected, but no traffic comes through") }
            }
            if Task.isCancelled { return .nothing }
            if ok {
                if goal.isGeneral, tested == nil { Task { await self.learn(e) } }   // its score as it is now, for the next time (an old one may be of another day)
                return .connected(e.name, results[e.id] ?? Measure())
            }
            results[e.id] = Measure(failure: failure ?? "Did not connect")
        }
        winner = nil
        return .nothing
    }

    /// The kinds of VPN a second switch meets, and which it may take: nobody asked for it, so no VPN that was not really
    /// tested (an OpenVPN has only an old score, and connecting is a login) and none that needs the kill switch lifted.
    enum SwitchKind { case up, tested, builtIn, openVPN }
    nonisolated static func maySwitch(to kind: SwitchKind, killSwitch: Bool) -> Bool {
        switch kind {
        case .up, .tested: return true
        case .builtIn: return !killSwitch
        case .openVPN: return false
        }
    }

    /// The best score; the same score: the faster download, then the quicker web page. nil: no VPN has a score.
    nonisolated static func pick(_ all: [(id: UUID, score: Int?, speed: Double?, web: Double?)]) -> UUID? {
        rank(all.map { ($0.id, $0.score, $0.speed, $0.web, 0) }).first
    }

    /// For the log. Two VPNs may have the same name (`Dictionary(uniqueKeysWithValues:)` ends the app then): the second is "name (2)".
    nonisolated static func byName<V>(_ all: [(String, V)]) -> [String: V] {
        var out: [String: V] = [:]
        for (name, v) in all {
            var key = name, n = 2
            while out[key] != nil { key = "\(name) (\(n))"; n += 1 }
            out[key] = v
        }
        return out
    }

    /// 0: every site opened, 1: some did not, 2: more than half did not. Steps and not the count: one slow answer must
    /// not decide between two VPNs that both miss some. Before 2026-12-24 there was no 2, and a VPN that opened none
    /// of the sites could win by its score over one that opened five.
    nonisolated static func siteGap(missed: Int, of tested: Int?) -> Int {
        missed == 0 ? 0 : missed * 2 > tested ?? .max ? 2 : 1
    }

    /// Every VPN that has a score, best first: the smaller `siteGap`, then the higher score, the faster download, the
    /// quicker web page.
    nonisolated static func rank(_ all: [(id: UUID, score: Int?, speed: Double?, web: Double?, siteGap: Int)]) -> [UUID] {
        all.filter { $0.score != nil }.sorted { a, b in
            if a.siteGap != b.siteGap { return a.siteGap < b.siteGap }
            if a.score != b.score { return a.score! > b.score! }
            if (a.speed ?? 0) != (b.speed ?? 0) { return (a.speed ?? 0) > (b.speed ?? 0) }
            return (a.web ?? .infinity) < (b.web ?? .infinity)
        }.map(\.id)
    }

    /// True: the VPN that is up stays. It has a score, its `siteGap` is no bigger than the best one's, and the best one
    /// is not `margin` points above it.
    nonisolated static func keeps(upScore: Int?, upSiteGap: Int, bestScore: Int?, bestSiteGap: Int) -> Bool {
        guard let u = upScore, let b = bestScore, upSiteGap <= bestSiteGap else { return false }
        return b < u + margin
    }

    /// The VPNs a failover can go to, best score first: scored ones by score, the others after them in the ring's
    /// order from `current` on, and last the `dead` ones, whose server did not answer the last times. `current` itself is left out.
    nonisolated static func failoverOrder(ring: [UUID], from current: UUID, scores: [UUID: Int], dead: Set<UUID> = []) -> [UUID] {
        guard let i = ring.firstIndex(of: current) else { return [] }
        let after = (1..<max(ring.count, 1)).map { ring[(i + $0) % ring.count] }
        return after.enumerated().sorted { a, b in
            let (sa, sb) = (scores[a.element] ?? (dead.contains(a.element) ? -2 : -1), scores[b.element] ?? (dead.contains(b.element) ? -2 : -1))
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
        probeIPs = await Task.detached { VPNManager.withRemembered(VPNManager.lookUp(names, askNetwork: true), names: names).found }.value
        vpn.allowThroughBlock(given + probeIPs.values.flatMap { $0 })
    }
    /// The addresses openProbes found for the servers' names: a side Xray uses these, the ones the block lets through.
    private var probeIPs: [String: [String]] = [:]

    /// The slow, thorough check of one VPN (a page and a short download, one VPN after the other).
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

    private static let noAnswer = "Its server does not answer"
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
        // Silent while another one answered: a failover takes that server last too.
        if !alive.isEmpty, !vpn.killSwitchActive {
            for j in jobs where j.connection != nil { SmartLearner.shared.ownStart(j.entry.id, worked: results[j.entry.id]?.failure != Self.noAnswer) }
        }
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
        // The VPN that is up: NetBird can carry the test page and the sites around it, and a dead VPN then looked like the
        // best one (2026-12-22 14:43). Asked twice, as the page below is.
        if connection == nil, let up = upNow(), store.connection(id: up.id)?.isV2Ray == true, vpn.appProxyPort(for: up.id) == nil {
            guard await Task.detached(operation: { VPNManager.v2rayCarriesTraffic(timeout: 3) || VPNManager.v2rayCarriesTraffic(timeout: 3) }).value else {
                return (Measure(failure: "No traffic comes through"), nil)
            }
            vpn.answered(up.id)
        }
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
            return (Measure(failure: connection == nil ? "No traffic comes through" : Self.noAnswer), nil)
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
            m.speed = await WindscribeCLI.downloadSpeed(socksPort: port, seconds: goal.seconds, maxBytes: goal.testBytes(up: false))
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
                let s = await WindscribeCLI.sustained(socksPort: port, seconds: goal.seconds, streams: goal.streams, maxBytes: goal.testBytes(up: false), url: goal.downloadURL)
                m.sustained = s.min
                m.speed = s.median
            } else if goal.w.down > 0, !Task.isCancelled {
                m.speed = await WindscribeCLI.downloadSpeed(socksPort: port, seconds: goal.seconds, streams: goal.streams, maxBytes: goal.testBytes(up: false), url: goal.downloadURL)
            }
            if goal.w.up > 0, !Task.isCancelled { m.upload = await WindscribeCLI.uploadSpeed(socksPort: port, seconds: goal.seconds, streams: goal.streams, maxBytes: goal.testBytes(up: true)) }
        }
        m.score = goal.score(m)
        return m
    }

    /// Times a web page, then a download, through the Mac's route or a local proxy.
    private func measure(socksPort: Int?) async -> Measure {
        let web = await WindscribeCLI.webResponse(socksPort: socksPort)
        if web >= WindscribeCLI.webFailedMs { return Measure(failure: "No traffic comes through") }   // no page: no need to wait for a download
        if Task.isCancelled { return Measure() }
        let speed = await WindscribeCLI.downloadSpeed(socksPort: socksPort)   // 4 s: a slow server gets time to begin
        // Ping is left out: some tunnels (V2Ray, Outline) do not carry it, and one formula has to fit them all.
        return Measure(score: WindscribeResult.score(ping: nil, loss: nil, jitter: nil, web: web, speed: speed), speed: speed, web: web)
    }

    /// A side Xray: a local SOCKS proxy to one V2Ray or Outline server, over the Wi-Fi or Ethernet.
    final class Side: @unchecked Sendable {
        let process: Process
        let port: Int
        init(process: Process, port: Int) { self.process = process; self.port = port }
    }

    /// The card the side Xrays leave by. Tools/qa-smart-connect.py runs its test servers on 127.0.0.1, which a probe
    /// bound to the Wi-Fi card cannot reach: `FIVET_QA_LOOPBACK=1` (test builds only) leaves the probe unbound.
    private static func probeInterface() -> String? {
        #if !DISTRIBUTION
        if ProcessInfo.processInfo.environment["FIVET_QA_LOOPBACK"] == "1" { return nil }
        #endif
        return NetworkIdentity.physicalInterface()
    }

    // MARK: Repair (ServerRepair)

    private var repairTask: Task<Void, Never>?

    /// Tries the servers that did not answer with other hellos, once the Mac is online again through another VPN.
    func repairSoon(_ ids: [UUID]) {
        guard !ids.isEmpty else { return }
        repairTask?.cancel()
        repairTask = Task {
            try? await Task.sleep(nanoseconds: 20_000_000_000)   // the new VPN first: its own checks use the line
            guard !Task.isCancelled, !self.running, !self.looking, !self.vpn.killSwitchActive else { return }
            _ = await self.repair(ids)
        }
    }

    /// The servers that answered with another hello, which FiveT uses from now on. Three servers at most, a page each.
    private func repair(_ ids: [UUID]) async -> Set<UUID> {
        var fixed: Set<UUID> = []
        let list = ids.compactMap { store.connection(id: $0) }.filter { $0.isV2Ray && !isUp($0.id) }
        for c in list.prefix(3) where !Task.isCancelled {
            if ServerRepair.fingerprint(for: c) != nil { ServerRepair.keep(nil, for: c); continue }   // the repair failed too: next time as saved
            guard let out = V2RayConfig.object(c.v2rayOutbound), ServerRepair.mayTry(c) else { continue }
            let tries = ServerRepair.candidates(out)
            var worked: String?
            for fp in tries where worked == nil && !Task.isCancelled {
                guard let side = await startSide(c, fingerprint: fp).side else { continue }
                if await WindscribeCLI.webResponse(socksPort: side.port, tries: 1, maxSeconds: 6) < WindscribeCLI.webFailedMs { worked = fp }
                stopSide(side)
            }
            if Task.isCancelled { break }
            if let worked { ServerRepair.keep(worked, for: c); fixed.insert(c.id) }
            Diag.event("server.repair", ["name": c.name, "tried": tries, "worked": worked ?? ""])
            if let worked { Log.shared.write("[\(c.name)] its server did not answer; it does with the \(worked) handshake, used on this network from now on") }
        }
        return fixed
    }

    /// `interface`: the card, when the caller has to be sure of it (SideLines: without one the line would leave through the VPN).
    func startSide(_ c: Connection, fingerprint: String? = nil, interface: String? = nil) async -> (side: Side?, failure: String?) {
        let port = V2RayConfig.freePort()
        guard let config = try? V2RayConfig.forProbe(c, port: port, interface: interface ?? Self.probeInterface(), serverIPs: probeIPs,
                                                      fingerprint: fingerprint ?? ServerRepair.fingerprint(for: c)) else {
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

    func stopSide(_ side: Side) { side.process.terminate(); probing.remove(side.process) }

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
        return m.failure == nil ? m : Measure(failure: Self.noAnswer)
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
        guard !running, !looking, !rescoring, !WindscribeMax.scanActive, !vpn.killSwitchActive, NetworkIdentity.shared.current != nil, upNow() != nil else { return }
        rescoring = true
        let began = Date()
        var sides = 0, checked = 0
        Diag.event("rescore.start", ["vpns": entries.filter { isOn($0) && !$0.builtIn }.count])
        defer {
            rescoring = false
            Diag.event("rescore.end", ["seconds": Date().timeIntervalSince(began), "sides": sides, "checked": checked])
        }
        for e in entries where isOn(e) && !e.builtIn {
            if running || looking || Task.isCancelled { return }
            let k = key(e)
            guard let old = remembered[k], let speed = old.speed, let c = store.connection(id: e.id) else { continue }
            var web: Double
            if isUp(e), vpn.appProxyPort(for: e.id) == nil {
                if splitOnly(e.id) { continue }
                web = await WindscribeCLI.webResponse(socksPort: nil, tries: 1, maxSeconds: 3)
            } else if c.isV2Ray {
                sides += 1
                guard let side = await startSide(c).side else { stale(k); continue }
                web = await WindscribeCLI.webResponse(socksPort: side.port, tries: 1, maxSeconds: 3)
                stopSide(side)
            } else { continue }
            if running || looking || Task.isCancelled || key(e) != k || upNow() == nil { return }   // a run began, the Mac changed network, or the VPN went down
            if web >= WindscribeCLI.webFailedMs { stale(k); continue }
            var m = old
            m.web = web
            m.score = WindscribeResult.score(ping: nil, loss: nil, jitter: nil, web: web, speed: speed)
            m.at = Date()
            remembered[k] = m
            saveRemembered()
            checked += 1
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

    /// What tells one VPN's server from another's to a filter: the address ranges (/16) it is in, and how it speaks.
    struct Mark: Equatable { var ranges: Set<String>, type: String }

    private nonisolated static func mark(_ c: Connection) -> Mark {
        let hosts = c.isOpenVPN ? OpenVPNProfile.serverHosts(c.ovpnProfile) : V2RayConfig.serverAddresses(of: c.v2rayOutbound)
        // Names from what was found at the last connects: no lookup now, while the VPN is down.
        let ips = hosts.flatMap { VPNManager.isIPAddress($0) ? [$0] : VPNManager.rememberedAddresses($0) ?? [] }
        return Mark(ranges: Set(ips.compactMap(range)), type: c.isOpenVPN ? "OpenVPN" : V2RayConfig.summary(c.v2rayOutbound))
    }

    nonisolated static func range(_ ip: String) -> String? {
        let p = ip.split(separator: ".")
        return p.count == 4 ? p.prefix(2).joined(separator: ".") : nil
    }

    /// Points a VPN loses for being like the one that failed.
    nonisolated static func likeness(_ a: Mark?, _ b: Mark?) -> Int {
        guard let a, let b else { return 0 }
        return (a.ranges.isDisjoint(with: b.ranges) ? 0 : 30) + (!a.type.isEmpty && a.type == b.type ? 10 : 0)
    }

    /// The VPN a failover takes: one `chain` has not tried yet, of those the best score, else the next in the ring. Callable from any thread.
    nonisolated static func failoverNext(ring: [UUID], from current: UUID, chain: FailoverChain) -> UUID? {
        func read() -> UUID? {
            MainActor.assumeIsolated {
                // One like the VPN that failed is worth less: the filter blocks whole address ranges, and types, at once.
                let marks = Dictionary(uniqueKeysWithValues: ring.compactMap { id in ConnectionStore.shared.connection(id: id).map { (id, mark($0)) } })
                let points = SmartLearner.shared.points(ring)
                let plain = shared.scores()
                let scores = Dictionary(uniqueKeysWithValues: plain.map { id, s in (id, max(0, s - likeness(marks[id], marks[current]))) })
                let dead = Set(ring.filter { SmartLearner.shared.starts.hopeless($0, at: Date()) != nil })
                func first(_ scores: [UUID: Int]) -> UUID? { chain.sorted(failoverOrder(ring: ring, from: current, scores: scores, dead: dead)).first }
                let without = first(plain)
                let byScore = first(scores)
                let byHistory = first(Dictionary(uniqueKeysWithValues: scores.map { ($0.key, max(0, $0.value - (points[$0.key] ?? 0))) }))
                let next = SmartLearner.acts ? byHistory : byScore
                SmartLearner.shared.compare("failover", chosen: next, byHistory: byHistory, points: points)
                if !SmartLearner.acts, next != without { Diag.event("failover.unlike", ["to": next.flatMap { ConnectionStore.shared.connection(id: $0)?.name } ?? "", "insteadOf": without.flatMap { ConnectionStore.shared.connection(id: $0)?.name } ?? ""]) }
                // One quick try is no proof against it: its score waits for the next quiet check instead of being lost.
                if chain.startedInVain(current), let e = shared.entries.first(where: { $0.id == current }) { shared.stale(shared.key(e)) } else { shared.forget(current) }
                return next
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
        kept.note = Self.earlier
        kept.at = Date()
        let unmarked = k.components(separatedBy: "|").prefix(2).joined(separator: "|")
        remembered = remembered.filter { !$0.key.hasPrefix(unmarked) }   // the scores of its earlier profiles
        remembered[k] = kept
        saveRemembered()
    }

    /// A .fivet backup's measurements: added where this Mac has none (its own are newer). Returns how many.
    func restoreRemembered(_ data: Data) -> Int {
        guard let m = try? JSONDecoder().decode([String: Measure].self, from: data) else { return 0 }
        let new = m.filter { remembered[$0.key] == nil }
        guard !new.isEmpty else { return 0 }
        remembered.merge(new) { mine, _ in mine }
        saveRemembered()
        return new.count
    }

    private func saveRemembered() {
        if let data = try? JSONEncoder().encode(remembered) { try? data.write(to: rememberedURL, options: .atomic) }
    }

    /// Connects `e` the way it is set to connect and waits until it is up or has failed.
    private func connect(_ e: Entry, within limit: TimeInterval = 60) async -> (ok: Bool, failure: String?) {
        if e.builtIn {
            guard let m = WindscribeMax.service(for: e.id) else { return (false, "Not found") }
            // shortcut: the kill switch covers FiveT's own VPNs; its block knows no address of this service, which
            // could never connect through it. So it is lifted here, and only here. Upgrade: let the service's servers through.
            vpn.releaseKillSwitch()
            let up = await withTaskCancellationHandler { await m.connectAndWait() } onCancel: { Task { @MainActor in m.stopConnect() } }
            return (up, up ? nil : (m.notice?.text ?? "Did not connect"))
        }
        guard let c = store.connection(id: e.id) else { return (false, "Not found") }
        vpn.connect(c, byUser: !background)
        let began = Date()
        while Date().timeIntervalSince(began) < limit {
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
        return WindscribeMax.service(for: id).map { $0.connected } ?? (vpn.status(for: id)?.phase == .connected)
    }

    // MARK: Putting things back

    /// The VPN (not Forti) that is up now: it is the one to come back to when a run finds nothing better.
    private func upNow() -> Entry? { entries.first(where: isUp) }

    private func putBack(_ before: Entry?) async {
        // Nothing was connected (every check failed, or stopped before the first try): leave things as they are.
        // Not judged by "is it still up": a built-in service that is stepping aside still says connected for a moment.
        guard changed else { return }
        // The person disconnected meanwhile: what this run was connecting goes too, and nothing comes back.
        let before = dropped ? nil : before
        let block = !dropped && (blockedAtStart || before?.builtIn == false)
        // The block stays while a saved VPN is on its way back, and when it was there before the run. Otherwise the
        // run began on an open internet, or goes back to a built-in service, and must not end blocked.
        vpn.stopOtherVPNs(keepBlock: block)
        if !block { vpn.releaseKillSwitch() }   // a VPN that ended by itself left no session to release it
        for m in WindscribeMax.all { _ = await m.stepAside() }
        guard let before, !dropped else { return }
        step = "Back to \(before.name)…"
        _ = await connect(before)
    }

    // MARK: Trying again when nothing could be connected

    /// A run that connected nothing while no VPN is up tries again by itself: a network whose DNS is down for a
    /// while (2026-12-17: 20 min) left the Mac with no VPN until the person clicked again. 30 s, 60 s, then every
    /// 2 min; at once after a network change or a wake (retrySoon). Ends with any VPN up, Stop, or a Disconnect.
    private var retryTimer: Timer? { didSet { if retryPending != (retryTimer != nil) { retryPending = retryTimer != nil } } }
    /// A try is waiting: the menu and the tab offer Stop for it.
    @Published private(set) var retryPending = false
    private(set) var retryRound = 0

    nonisolated static func retryDelay(round: Int) -> TimeInterval { [30, 60, 120][min(max(round, 0), 2)] }

    /// Arms the next try and returns what the notice adds; "" when no retry is due (a goal run, ranking only, a VPN is up).
    private func scheduleRetry() -> String {
        guard goal.isGeneral, !rankOnly, upNow() == nil else { retryRound = 0; return "" }
        let delay = Self.retryDelay(round: retryRound)
        retryRound += 1
        armRetry(after: delay)
        return " Trying again in \(Int(delay)) s."
    }

    private func armRetry(after delay: TimeInterval) {
        retryTimer?.invalidate()
        let t = Timer(timeInterval: delay, repeats: false) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.retryTimer = nil
                guard !self.running, self.upNow() == nil else { self.retryRound = 0; return }   // something is up: done
                // FiveT is reconnecting a VPN by itself (its retries, a failover): let that finish first, or a run
                // would switch away from it halfway.
                if self.vpn.sessions.contains(where: { s in s.phase == .connecting && s.connectionID.flatMap { self.store.connection(id: $0) }?.isOtherVPN == true }) {
                    self.armRetry(after: delay); return
                }
                // Never the setup's password prompt from a timer: the person's next click does that.
                guard !self.vpn.needsSetup else { self.armRetry(after: Self.retryDelay(round: 2)); return }
                Log.shared.write("Smart Connect: trying again (round \(self.retryRound + 1))")
                self.start(background: true)
            }
        }
        RunLoop.main.add(t, forMode: .common)
        retryTimer = t
        Diag.event("smart.retry", ["in": delay, "round": retryRound])
    }

    /// The network came back or changed, or the Mac woke: a waiting retry goes in a few seconds, not at its timer.
    func retrySoon() {
        guard retryTimer != nil, !running else { return }
        armRetry(after: 3)
    }


    /// The person disconnected or stopped Smart Connect: no more tries, and no switch from the test after a first connect.
    func cancelRetry() {
        endLook()
        guard retryTimer != nil || retryRound > 0 else { return }
        retryTimer?.invalidate(); retryTimer = nil
        retryRound = 0
        Diag.event("smart.retry.cancel")
        vpn.clearDiagClocks("Smart Connect stopped")
    }

    private func tell(_ text: String, error: Bool = false, connection: UUID? = nil) {
        notice = text
        noticeIsError = error
        noticeConnection = connection
        if error { vpn.report("Smart Connect: " + text) }   // the menu shows it too, for a run started there
    }
}
