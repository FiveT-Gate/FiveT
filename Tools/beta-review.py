#!/usr/bin/env python3
"""Review of a beta period before a release: what FiveT's journal and crash reports say since a date.

  python3 Tools/beta-review.py [--since 2026-12-04]      (default: the last 7 days; "2026-12-17 15:31" starts at a time,
                                                         e.g. when the beta under review was installed)

Reads ~/Library/Logs/fivet/journal/fivet.log(.1) (events only, kept for weeks) and FiveT crash reports, and writes
build/beta-review/<today>.md: launches and versions, crashes, connects and failures per connection, failed logins,
smart DNS (take-overs, hourly summaries, company names, unanswered names), company-networks lines, reconnects and
every distinct error. No AI involved; Claude reads the report and decides whether the release is safe.

With the beta's detailed diagnostics (~/Library/Logs/fivet/diag/*.jsonl, see Sources/fivet/Diag.swift) it also scores
Smart Connect against the targets of knowledge/smart-connect-reliability.md (felt outage p95 <= 15 s and max <= 30 s,
back within 10 s of a wake, no dead end over 2 min) and ends with PASS or FAIL; exit status 1 on FAIL.
  python3 Tools/beta-review.py --self-check     the scoring on made-up events
  python3 Tools/beta-review.py --xray-gate <version>     may this Xray go public? release.sh asks; exits 1 when a KPI is not met
"""
import importlib.util
import collections, datetime as dt, glob, json, os, re, sys

LOGDIR = os.path.expanduser("~/Library/Logs/fivet/journal")
DIAGDIR = os.path.expanduser("~/Library/Logs/fivet/diag")
STATE = os.path.expanduser("~/.config/fivet/review.json")   # for Tools/status-panel.py
# The targets (knowledge/smart-connect-reliability.md, section 2).
OUTAGE_P95, OUTAGE_MAX, WAKE_P95, DEAD_END = 15.0, 30.0, 10.0, 120.0
# Since 2026-12-19: blocked after the screen comes on (macOS said "awake" 15 s late), and NetBird's DNS down at a time.
SCREEN_P95, NETBIRD_MAX = 10.0, 30.0
# Since 2026-12-19 evening: real sites (Claude's API, GitHub, Google, company sites) answer this % of the checks.
AVAIL_MIN = 98.0
XRAY_PROBE_MIN, XRAY_SITE_MIN = 99.0, 95.0
XRAY_WORSE = 0.5     # points of answered checks below the Xray before it that count as worse, not chance
NETBIRD_UNSEEN = 15.0   # a gap starts up to 30 s before the check that sees it: half of that, added to each (netbird_dns_down)
XRAY_FORK_SINCE = "2026-12-21 02:31:00"   # patterniha's Xray in the betas; its 7 days without a crash count from here
HISTORY_MIN, HISTORY_RIGHT = 20, 0.65   # judged choices and share right before history may choose (knowledge/smart-learning.md)
SHADOW_REAL = 0.3   # share of bad site checks during a slow spell that makes it real
# Hours with a VPN up that a verdict needs (since 2026-12-23): on a single log line every target "passed", so a beta of
# 20 minutes could go public. 8 h is one working day of real use; with less the answer is NOT ENOUGH DATA, never PASS.
MIN_USE_H = 8.0
# A site that one route blocks for good (Facebook over the company VPN) is that route's rule, not a FiveT fault: at least
# this many checks, answering less than this share, on this many days. Listed in the report, left out of the numbers.
KNOWN_CHECKS, KNOWN_OK, KNOWN_DAYS = 200, 0.3, 2


def diag_events(since, folder=DIAGDIR):
    out = []
    for f in sorted(glob.glob(os.path.join(folder, "diag-*.jsonl"))):
        if os.path.basename(f)[5:15] < since[:10]:
            continue
        for raw in open(f, errors="replace"):
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            if e.get("t", "")[:len(since)] >= since.replace(" ", "T"):
                out.append(e)
    return sorted(out, key=lambda e: e.get("t", ""))


def speed_tests(events):
    """What the speed tests cost in data (since 1.34.3.4, when Smart Connect's went from 25 MB at most to 4 MB)."""
    t = [float(e.get("mb", 0)) for e in events if e["k"] == "speedtest"]
    return [f"- speed tests: {len(t)}, {sum(t):.0f} MB of data, {sum(t) / len(t):.1f} MB each, largest {max(t):.1f} MB"] if t else []


def pct(values, p):
    if not values:
        return None
    v = sorted(values)
    return v[min(len(v) - 1, int(round(p / 100 * (len(v) - 1))))]


def when(t):
    return dt.datetime.fromisoformat(t)


def screen_on_times(since):
    """When the display came on, from macOS's power log ("Display is turned on"), as aware datetimes."""
    try:
        import subprocess
        out = subprocess.run(["/usr/bin/pmset", "-g", "log"], capture_output=True, text=True, timeout=60).stdout
    except Exception:
        return []
    found = []
    for line in out.splitlines():
        if "Display is turned on" not in line:
            continue
        try:
            t = dt.datetime.strptime(line[:25], "%Y-%m-%d %H:%M:%S %z")
        except ValueError:
            continue
        if t.strftime("%Y-%m-%d %H:%M") >= since[:16]:
            found.append(t)
    return found


def blocked_after_screen(events, screens):
    """Seconds the kill switch still blocked after each screen-on that found it blocking (one per minute)."""
    ks = sorted((when(e["t"]), e["k"]) for e in events if e["k"] in ("ks.on", "ks.off"))
    out, last = [], None
    for d in sorted(screens):
        if last and (d - last).total_seconds() < 60:
            continue
        before = [k for t, k in ks if t <= d]
        if not before or before[-1] != "ks.on":
            continue
        last = d
        off = next((t for t, k in ks if t > d and k == "ks.off"), None)
        end = off or max(when(e["t"]) for e in events)
        out.append(((end - d).total_seconds(), d, off is not None))
    return out


def netbird_dns_down(events):
    """Periods NetBird's DNS servers did not answer while NetBird was up ("0/2" until all answer, or NetBird goes). With
    "recheck" the end is known to 3 s and the unseen start is added; before it the 30 s tick made any gap read as 30 s."""
    out, start = [], None
    for e in events:
        if e["k"] != "netbird.dns":
            continue
        a = str(e.get("available", ""))
        ok_now, total = (a.split("/") + [""])[:2]
        if "/" in a and ok_now != total:
            start = start or e
        elif start:
            unseen = NETBIRD_UNSEEN if start.get("recheck") else 0.0
            out.append(((when(e["t"]) - when(start["t"])).total_seconds() + unseen, start["t"]))
            start = None
    return out


def wake_seconds(events):
    """Seconds from a wake to the tunnel back, counted from when the Mac had a network again: joining Wi-Fi after a
    wake (25 s on 2026-12-21) is not FiveT's to speed up."""
    out, wake, net = [], None, None
    for e in events:
        if e["k"] == "wake":
            if wake is None or e["t"] != wake["t"]:
                wake, net = e, (e["t"] if e.get("networkUp", True) else None)
        elif e["k"] == "network" and e.get("online") and wake is not None and net is None:
            net = e["t"]
        elif e["k"] == "wake.recovered":
            s = float(e["seconds"])
            if wake is not None and net is not None:
                s = max(0.0, s - max(0.0, (when(net) - when(wake["t"])).total_seconds()))
            out.append(s)
            wake = net = None
    return out


def measure(events, screens=(), open_counts=True):
    """The target checks [(name, passed, value)] (value None: nothing of it happened) and what they were computed from. `open_counts`: an outage still open
    at the last event is a dead end (False for a beta that was replaced while one was open: the install ended it)."""
    # One that ran through a sleep (wall time far past awake time) was not felt: older betas did not cancel it.
    slept = [e for e in events if e["k"] == "outage" and float(e.get("seconds", 0)) - float(e.get("awakeSeconds", 0)) > 60]
    outages = [e for e in events if e["k"] == "outage" and e not in slept]
    # Without any network no VPN can connect, so that part of an outage is not felt (user decision 2026-12-28; the limits stay). The app logs
    # it since 1.35.0.33; for older betas it comes from the network events, without the gaps under 1 s, as in the app (OfflineClock).
    awake = lambda e: float(e.get("awakeSeconds", e.get("seconds", 0)))
    gone, since, last, without = [], None, 0.0, {}
    offline = lambda a, b: sum(max(0.0, min(t, b) - max(f, a)) for f, t in gone + ([(since, b)] if since is not None else []))
    for e in events:
        now = float(e.get("up", last))
        if now < last - 60:   # the Mac started again: the uptime counts from 0
            gone, since = [], None
        last = now
        if e["k"] == "network" and not e.get("online"):
            since = now if since is None else since
        elif e["k"] == "network" and since is not None:
            gone, since = gone + [(since, now)] * (now - since >= 1), None
        elif e["k"] == "outage":
            without[id(e)] = float(e["offlineSeconds"]) if "offlineSeconds" in e else offline(now - awake(e), now)
    secs = [max(0.0, awake(e) - without[id(e)]) for e in outages]
    wakes = wake_seconds(events)
    # A dead end: an outage that started and had not ended DEAD_END seconds later, while awake.
    open_now, dead = {}, []
    for e in events:
        if e["k"] == "outage.start":
            open_now.setdefault("vpn", e)
        elif e["k"] in ("outage", "outage.cancel", "gave.up"):
            open_now.pop("vpn", None)
    if "vpn" in open_now and open_counts:
        begun = float(open_now["vpn"].get("up", 0))
        if since is None or last - begun - offline(begun, last) > DEAD_END:   # no network now: only the time with one counts
            dead.append(open_now["vpn"])
    dead += [e for e, s in zip(outages, secs) if s > DEAD_END]
    dead += [e for e in events if e["k"] == "gave.up"]   # FiveT stopped trying while the VPN was down
    p95, mx, wp95 = pct(secs, 95), (max(secs) if secs else None), pct(wakes, 95)
    checks = [
        ("felt outage p95 <= %gs" % OUTAGE_P95, p95 is None or p95 <= OUTAGE_P95, p95),
        ("felt outage max <= %gs" % OUTAGE_MAX, mx is None or mx <= OUTAGE_MAX, mx),
        ("back within %gs of a wake (p95)" % WAKE_P95, wp95 is None or wp95 <= WAKE_P95, wp95),
        ("no dead end over %gs" % DEAD_END, not dead, len(dead)),
    ]
    blocked = blocked_after_screen(events, screens) if events else []
    bsecs = [b[0] for b in blocked]
    bp95 = pct(bsecs, 95)
    nb = netbird_dns_down(events)
    nbmax = max((n[0] for n in nb), default=None)
    checks += [
        ("blocked at most %gs after the screen comes on (p95)" % SCREEN_P95, bp95 is None or bp95 <= SCREEN_P95, bp95),
        ("NetBird DNS down at most %gs at a time" % NETBIRD_MAX, nbmax is None or nbmax <= NETBIRD_MAX, nbmax),
    ]
    return dict(slept=slept, outages=outages, secs=secs, offline=[without[id(e)] for e in outages], wakes=wakes, p95=p95, mx=mx, wp95=wp95, blocked=blocked, nb=nb, checks=checks)


def worst_outages(secs, outages):
    return sorted(zip(secs, outages), key=lambda x: -x[0])[:10]


def outage_line(s, o):
    return f"- **{s:.1f}s** at {o['t'][:19]}: {o.get('cause')} on {o.get('from')}, ended by {o.get('how')} on {o.get('to')}"


def timelines(events):
    """The worst outages with every event around them. Its own file: it was 232 of the report's 273 KB (2026-12-23)."""
    m, R = measure(events), []
    for s, o in worst_outages(m["secs"], m["outages"]):
        R += [outage_line(s, o)]
        start = float(o.get("up", 0)) - float(o.get("awakeSeconds", s)) - 5   # all of it, the time without a network too
        for e in events:
            if start <= float(e.get("up", -1)) <= float(o.get("up", 0)) + 2 and e["k"] not in ("outage",):
                extra = {k: v for k, v in e.items() if k not in ("t", "up", "k")}
                R.append(f"  - {e['t'][11:23]} {e['k']} {json.dumps(extra, ensure_ascii=False)[:180]}")
    return R


def own_test(e):
    """A probe.around line of `FiveT --check-network` run with a beta: its test server is on the Mac itself, never a tunnel."""
    return set(e.get("from") or []) == {"127.0.0.1"}


def around_the_vpn(events):
    """Since 1.34.3.9: dead VPNs the check used to miss because NetBird answered it, and failovers that no longer wait."""
    n = collections.Counter(e.get("verdict") for e in events if e["k"] == "probe.around" and not own_test(e))
    moved = [e for e in events if e["k"] == "failover" and "networkUp" in e and not e.get("byUser")]
    R = []
    if n:
        R.append(f"- checks another tunnel answered while the VPN was silent: {n['dead']} (missed before 1.34.3.9), could not tell: {n['unknown']} (target 0)")
    if moved:
        R.append(f"- failovers that did not wait for a false \"no network\": {sum(not e['networkUp'] for e in moved)} of {len(moved)}")
    return R


def names_not_found(events):
    """Report 32: VPN checks that failed on names the Mac did not find. FiveT empties the DNS memory, so the next VPN is really asked."""
    bad = [e for e in events if e["k"] == "dns.flush" and "noNames" in e]
    if not bad:
        return []
    ups = [when(e["t"]) for e in events if e["k"] == "up"]
    back = sum(any(0 <= (u - when(e["t"])).total_seconds() <= 30 for u in ups) for e in bad)
    return [f"- VPN checks that failed on names not found: {len(bad)}, a VPN was up within 30 s of {back} (DNS memory not emptied: {sum(not e.get('ok') for e in bad)}, target 0)"]


def quicker_drops(events):
    """Report 35, the long drops: a VPN whose own retry kept failing is left at once, and a reconnect does not wait for a slow DNS."""
    ups, R = [when(e["t"]) for e in events if e["k"] == "up"], []
    wait = lambda e: next((s for s in ((u - when(e["t"])).total_seconds() for u in ups) if 0 <= s <= 30), None)
    skips = [wait(e) for e in events if e["k"] == "retry.skip"]
    if skips:
        ok = [s for s in skips if s is not None]
        R.append(f"- drops that skipped an own retry that kept failing: {len(skips)}" + (f", the next VPN up after {pct(ok, 50):.0f} s (median)" if ok else "")
                 + f", none up within 30 s: {len(skips) - len(ok)} (target 0)")
    cuts = [wait(e) for e in events if e["k"] == "lookup.cut"]
    if cuts:
        R.append(f"- server lookups not waited for after 2 s: {len(cuts)}, a VPN was up within 15 s of {sum(s is not None and s <= 15 for s in cuts)}")
    return R


def dead_servers(events):
    """Report 43, since the beta after 1.35.0.33: a VPN a failover started gets one quick try, then the next one; one that never answers is taken last."""
    R, ups = [], [(when(e["t"]), e.get("name")) for e in events if e["k"] == "up"]
    steps = [e for e in events if e["k"] == "failover" and "started" in e]
    on = [(b, (when(b["t"]) - when(a["t"])).total_seconds()) for a, b in zip(steps, steps[1:]) if b["started"]]
    if on:
        near = lambda e, most, name=None: any(0 <= (u - when(e["t"])).total_seconds() <= most and n == (name or n) for u, n in ups)
        R.append(f"- failovers that went on from a VPN that did not start: {len(on)}, after {pct([s for _, s in on], 50):.0f} s (median), at most {max(s for _, s in on):.0f} s; "
                 f"a VPN up within 30 s of {sum(near(e, 30) for e, _ in on)}, the one left worked within 2 min in {sum(near(e, 120, e['from']) for e, _ in on)} (left too soon, or the line was bad)")
    dead = collections.Counter(e.get("name") for e in events if e["k"] == "start.failed")
    if dead:
        R.append("- a failover started it, no answer, another VPN worked (2 in a row: taken last for 3 days): " + ", ".join(f"{v}x {k}" for k, v in dead.most_common()))
    return R


def without_network(events):
    """What part of the outages the Mac had no network at all (`measure` leaves it out), and since 1.35.0.33 network changes within 10 s of a try the last one started (report 41: the IPv4 address came after the first try)."""
    R, m = [], measure(events)
    outages = m["outages"]
    off = [(o, o + s) for o, s in zip(m["offline"], m["secs"]) if o >= 0.5]
    if off:
        most = max(off)
        R.append(f"- without any network during {len(off)} of {len(outages)} outages: {sum(o for o, _ in off):.0f} s in all, "
                 f"at most {most[0]:.0f} of {most[1]:.0f} s (not counted in the outage seconds)")
    ups = [(when(e["t"]), e.get("name")) for e in events if e["k"] == "up"]
    soon = lambda e: any(n == e.get("name") and 0 <= (u - when(e["t"])).total_seconds() <= 10 for u, n in ups)
    early = [e for e in events if e["k"] == "network.early"]
    if early:
        again = [e for e in early if e.get("nameNotFound") and not e.get("used")]
        ok = sum(map(soon, again))
        R.append(f"- network changes within 10 s of a try: {len(again)} tried again at once (the name was not found before), {ok} of them up within 10 s; "
                 f"{len(early) - len(again)} held back")
    trying = [e for e in events if e["k"] == "network.trying"]
    if trying:
        R.append(f"- network changes during a try still under way: {len(trying)}, {len(trying) - sum(map(soon, trying))} of them not up within 10 s (the known limit of S64)")
    return R


def icon_moves(events):
    """Report 40, since the beta after 1.35.0.32: how long the menu bar icon moved (each step costs CPU) and what NetBird said."""
    icon = [e for e in events if e["k"] == "perf" and "iconSeconds" in e]
    if not icon:
        return []
    said = collections.Counter(e.get("netbird") or "not running" for e in icon)
    return [f"- menu bar icon moved {sum(float(e['iconSeconds']) for e in icon) / 60:.0f} min in {len(icon)} readings, at most "
            f"{max(float(e['iconSeconds']) for e in icon) / 60:.0f} min in one; NetBird said then: " + ", ".join(f"{v}x {k}" for k, v in said.most_common())]


def on_a_timer(times):
    """The gap in seconds when the last three drops of one VPN came evenly spaced (within 5%, 2 minutes apart or more), else None."""
    if len(times) < 3 or None in times[-3:]:
        return None
    a, b = times[-2] - times[-3], times[-1] - times[-2]
    return b if abs(a - b) <= b * 0.05 and b >= 120 else None


def nowhere_and_timer(events):
    """Since the beta after 1.35.0.29: drops with no other VPN switched on (report 26), and drops that come on a timer, with
    and without the rule that stops ExpressVPN's server ping inside Xray (report 25: every 11 minutes, for hours)."""
    R = []
    none = [e for e in events if e["k"] == "failover.none"]
    if none:
        R.append(f"- drops with no other VPN to go to: {len(none)}, on " + ", ".join(sorted({e.get('name') or '?' for e in none}))
                 + f" ({none[-1].get('switchedOff')} others switched off in Smart Connect)")
    times, timed, launches, rule = collections.defaultdict(list), collections.Counter(), 0, {}   # by VPN: only Xray has the rule
    for e in events:
        if e["k"] == "v2ray.launch":
            rule[e.get("name")] = bool(e.get("pingBlock"))
            launches += rule[e.get("name")]
        elif e["k"] == "restart" and "stopped answering" in str(e.get("reason")):
            times[e.get("name")].append(when(e["t"]).timestamp())
            timed[rule.get(e.get("name"), False)] += on_a_timer(times[e.get("name")]) is not None
    if timed[False] or timed[True] or launches:
        R.append(f"- drops on a timer: {timed[True]} with ExpressVPN's server ping stopped (target 0), {timed[False]} without")
    return R


def netbird_link(events):
    """Since the beta after 1.35.0.30 (report 30): what NetBird's own links did while its DNS was silent. One line per gap of 2+ looks: links
    dead (handshakes over 3 minutes old) means NetBird or its relay, links alive means the company's side behind them."""
    gaps = []
    for e in events:
        if e["k"] == "netbird.link" and e.get("dns") == "0/1":
            if gaps and (when(e["t"]) - when(gaps[-1][-1]["t"])).total_seconds() < 90:
                gaps[-1].append(e)
            else:
                gaps.append([e])
    R, short = [], sum(len(g) < 2 for g in gaps)
    for g in gaps:
        if len(g) < 2:
            continue
        last = g[-1]
        R.append(f"- NetBird's links in the DNS gap at {g[0]['t'][5:19]}: {last.get('silent')} of {last.get('peers')} peers silent, newest handshake "
                 f"{last.get('handshake')}s old, {max(0, int(last.get('received', 0)) - int(g[0].get('received', 0))) / 1000:.0f} KB received in {len(g)} looks, "
                 f"relays {last.get('relays')}, management {last.get('management')}, signal {last.get('signal')}")
    if short:
        R.append(f"- NetBird DNS gaps too short to say anything about its links (one look each): {short}")
    return R


def dns_counts(line):
    """The hourly smart DNS line's numbers, {} for any other line. The app names the DNS servers it asked in brackets."""
    n = re.search(r"smart dns: (\d+) names, (\d+) from a company DNS, (\d+) from the normal DNS(?: \([^)]*\))?, (\d+) unanswered", line)
    return dict(zip(("names", "from company DNS", "from normal DNS", "unanswered"), map(int, n.groups()))) if n else {}


def dns_reasons(events):
    """Since the beta after 1.35.0.31. Report 38: why a company proxy's address stayed. Report 30: whether NetBird's DNS was
    slow (the checks wait 2 s) or silent when a gap began: asked once more with 10 s to answer."""
    why = collections.Counter()
    for e in events:
        if e["k"] == "smartdns.proxy.stuck":
            why.update(e.get("why") or {})
    ms = [int(e.get("ms", -1)) for e in events if e["k"] == "netbird.dns.late"]
    slow = sorted(m for m in ms if m >= 2000)   # under 2 s the checks would have seen it: only a lost packet or a short gap
    R = ["- why the company proxy's address was kept, by the public DNS: " + ", ".join(f"{k} {n}x" for k, n in why.most_common())] if why else []
    if ms:
        R.append(f"- NetBird DNS gaps, asked again with 10 s to answer: {len(slow)} slow" + (f" (slowest {slow[-1]} ms)" if slow else "")
                 + f", {sum(0 <= m < 2000 for m in ms)} back at once, {ms.count(-1)} no answer to one packet")
    return R


def socket_lines(events):
    """Since the beta after 1.35.0.34 (report 42): how often FiveT lost the socket of its command line and assistants."""
    ev = [e for e in events if e["k"] == "mcp.socket"]
    lost = [e["t"][:16].replace("T", " ") for e in ev if not e.get("back")]
    return [f"- command line socket lost and made again: {len(ev) - len(lost)}x" + (f"; NOT made again (target 0): {', '.join(lost)}" if lost else "")] if ev else []


def dns_way(events):
    """Since the beta after 1.35.0.33 (report 30): with NetBird connected a VPN's DNS is set without moving the Mac's default
    route, so NetBird keeps its links. Counts the VPN starts that did it, and how long NetBird's DNS stayed silent after the VPN was up."""
    way = [e for e in events if e["k"] == "dns.primary"]
    switched = ("network changed", "no answer yet")   # a VPN that is up goes over to the tunnel way: not a start
    starts = [e for e in way if e.get("way") == "network" or e.get("why") not in switched]
    kept = sum(e.get("way") == "network" for e in starts)
    why = collections.Counter(str(e.get("why")) for e in way if e.get("way") == "tunnel")
    failed, blamed = sum(e.get("ok") is False for e in way), sum(e["k"] == "dns.primary.blamed" for e in events)
    R = []
    if way:
        R.append(f"- VPN starts with NetBird connected that left the default route alone: {kept} of {len(starts)} (target: all)"
                 + ("; the tunnel took it: " + ", ".join(f"{k} {n}x" for k, n in why.most_common()) if why else "")
                 + (f"; names failed that way and worked the other: {blamed}x (target 0)" if blamed else "")
                 + (f"; THE TUNNEL WAY FAILED TOO: {failed}x" if failed else ""))
    tails, start, up = [], None, None
    for e in events:
        if e["k"] == "up":
            up = when(e["t"])
        elif e["k"] == "netbird.dns":
            now, total = (str(e.get("available", "")).split("/") + [""])[:2]
            if total and now != total:
                start = start or when(e["t"])
            elif start:
                if total and up and up > start and (when(e["t"]) - up).total_seconds() <= 120:
                    tails.append((when(e["t"]) - up).total_seconds())
                start = None
    if tails:
        R.append(f"- NetBird DNS silent after the VPN was up again: {len(tails)} gaps, median {pct(tails, 50):.0f} s, longest {max(tails):.0f} s (about 14 s while the default route moved)")
    return R


def early_probe(events):
    """Shadow (since the beta after 1.35.0.30; after 1.36.1 the early ask acts, and silent_drops counts it): a silent V2Ray VPN asked again 1 s after the miss instead of 5 s. Against what
    the recheck found: real drops it would have found about 4 s sooner, and VPNs it would have restarted although they came back."""
    # It is logged when it ends, up to 5 s after it asked, so also after the recheck's result: sorted by when it asked.
    asked = lambda e: when(e["t"]).timestamp() - (float(e.get("ms", 0)) / 1000 if e["k"] == "probe.early" else 0)
    n, waiting = collections.Counter(), {}
    for e in sorted((e for e in events if e["k"] in ("probe.early", "restart", "retry.skip", "outage")), key=asked):
        if e.get("acts"):
            continue
        if e["k"] == "probe.early":
            waiting[e.get("name")] = (asked(e), e.get("ok"))
            continue
        at, ok = waiting.pop(e.get("from") if e["k"] == "outage" else e.get("name"), (0, None))
        if asked(e) - at > 30:   # none, or one whose own recheck never came (disconnected by hand)
            continue
        if e["k"] != "outage":   # retry.skip: a real drop too, without a restart of its own (report 35)
            n["missed" if ok else "sooner"] += e["k"] == "retry.skip" or "stopped answering" in str(e.get("reason"))
        elif e.get("how") == "answered again":
            n["back" if ok else "needless"] += 1
    if not sum(n.values()):
        return []
    return [f"- a recheck after 1 s instead of 5 s (shadow): {n['sooner']} real drops found sooner, {n['needless']} VPNs restarted that came back by "
            f"themselves, {n['back']} short silences rightly left alone, {n['missed']} real drops not seen by it"]


def side_lines(events):
    """Since the beta after 1.36.1.1: local proxies for a script, each through another server, next to the VPN. They must not
    disturb it, so the VPN restarts while one was open are counted too."""
    E = [e for e in events if e["k"] in ("line.open", "line.close", "line.pause", "restart") or e["k"] == "network" and e.get("first")]
    asked, opened, silent, paused, up, beside = 0, 0, 0, 0, 0, 0
    for e in E:
        if e["k"] == "line.open":
            asked, silent, n = asked + (e.get("wanted") or 0), silent + (e.get("noAnswer") or 0), len(e.get("opened") or [])
            opened, up = opened + n, up + n
        elif e["k"] == "line.close":
            up = max(0, up - 1)
        elif e["k"] == "line.pause":
            paused += bool(e.get("on"))
        elif e["k"] == "restart":
            beside += up > 0
        else:
            up = 0   # FiveT started: no line outlives it
    if not asked:
        return []
    ends = collections.Counter(e.get("why") for e in E if e["k"] == "line.close")
    return [f"- side lines: {opened} opened of {asked} asked, {silent} servers without an answer; closed: "
            + (", ".join(f"{v}x {k}" for k, v in ends.most_common()) or "none") + f"; paused {paused} times; VPN restarts while one was open: {beside}"]


def backups_and_repairs(events):
    """Since 1.35.0.8 (knowledge/seven-features.md): backups chosen for being unlike the failed VPN, servers repaired with
    another TLS hello, and whether a repaired server then carried traffic."""
    unlike = [e for e in events if e["k"] == "failover.unlike"]
    tried = [e for e in events if e["k"] == "server.repair"]
    R = []
    rules = [e for e in events if e["k"] == "network.rule"]
    if rules:
        R.append(f"- arrivals at a network with a rule: {len(rules)}, acted {sum(bool(e.get('did')) for e in rules)}: "
                 + ", ".join(f"{v}x {k}" for k, v in collections.Counter(f"{e.get('action')} {e.get('name') or ''}".strip() for e in rules).most_common(3)))
    shared = [e for e in events if e["k"] == "share"]
    if shared:
        R.append(f"- Share VPN: started {sum(bool(e.get('on')) for e in shared)} times" + "".join(f", {v}x {k}" for k, v in collections.Counter(e["why"] for e in shared if e.get("why")).most_common(3)))
    R += side_lines(events)
    use = {}   # since 1.35.0.8, logged every 10 minutes: the last reading of each day is that day's total
    for e in events:
        if e["k"] == "data.use":
            use[e["day"]] = e.get("mb") or {}   # the Mac's own day, not UTC
    if use:
        R.append("- data counted per VPN (MB): " + "; ".join(f"{d[5:]} " + ", ".join(f"{n} {mb}" for n, mb in sorted(v.items(), key=lambda x: -x[1])[:3]) for d, v in sorted(use.items())[-2:]))
    if unlike:
        R.append(f"- backups chosen for another address range or type: {len(unlike)}: " + ", ".join(f"{e.get('to')} not {e.get('insteadOf')}" for e in unlike[-3:]))
    if tried:
        good = [e for e in tried if e.get("worked")]
        used = [e for e in events if e["k"] == "v2ray.launch" and e.get("repaired")]
        R.append(f"- servers that did not answer, tried with another handshake: {len(tried)}, repaired {len(good)}"
                 + (" (" + ", ".join(f"{e.get('name')}: {e['worked']}" for e in good[-3:]) + ")" if good else "") + f"; connects with a repair: {len(used)}")
    return R + nowhere_and_timer(events)


def verdict(passed, hours):
    """PASS needs targets met and enough use: "nothing went wrong" says nothing when nothing ran."""
    if not passed:
        return "FAIL"
    return "PASS" if hours >= MIN_USE_H else "NOT ENOUGH DATA"


def vpn_hours(checks):
    """Hours in which a site check ran with a VPN up."""
    return len({c["t"][:16] for c in checks if on_vpn(c)}) / 60


def score(events, screens=()):
    """(report lines, passed). Outages are measured awake (time asleep is not felt)."""
    m = measure(events, screens)
    slept, outages, secs, wakes, p95, mx, wp95, blocked, nb, checks = (m[k] for k in
        ("slept", "outages", "secs", "wakes", "p95", "mx", "wp95", "blocked", "nb", "checks"))
    R = ["## Smart Connect (detailed diagnostics)", "",
         f"{len(events)} diag events, {len(outages)} felt outages, {len(wakes)} wakes with a VPN in use.", ""]
    if slept:
        R.append(f"- {len(slept)} outage(s) ran through a sleep: not counted")
    if secs:
        R.append(f"- outage seconds: p50 {pct(secs, 50):.1f}, p95 {p95:.1f}, max {mx:.1f}")
        by = collections.Counter(f"{e.get('cause')} -> {e.get('how')}" for e in outages)
        R += [f"- {v}x {k}" for k, v in by.most_common(12)]
    if wakes:
        R.append(f"- after a wake: p50 {pct(wakes, 50):.1f}s, p95 {wp95:.1f}s, max {max(wakes):.1f}s")
    starts = [e for e in events if e["k"] == "rescore.start"]
    if starts:
        wins, open_at = [], None
        for e in events:
            if e["k"] == "rescore.start":
                open_at = when(e["t"])
            elif e["k"] == "rescore.end" and open_at:
                wins.append((open_at, when(e["t"])))
                open_at = None
        outs = [when(e["t"]) for e in events if e["k"] == "outage.start"]
        inside = sum(any(a <= o <= b for a, b in wins) for o in outs)
        R.append(f"- background re-checks: {len(starts)}, outages that started during one: {inside} (of {len(outs)} outage starts)")
    else:
        R.append("- background re-checks: none logged (beta before rescore logging)")
    kinds = collections.Counter(e["k"] for e in events)
    R.append("- events: " + ", ".join(f"{k} {v}" for k, v in sorted(kinds.items())))
    triage = collections.Counter(e.get("verdict") for e in events if e["k"] == "lookup.triage")
    if triage:
        R.append("- failed server lookups: " + ", ".join(f"{v}x {k}" for k, v in triage.most_common()))
    smart = collections.Counter(e.get("outcome") for e in events if e["k"] == "smart.end" and (not e.get("second") or e.get("switched") or e.get("outcome") == "failed"))
    if smart:
        R.append("- Smart Connect runs: " + ", ".join(f"{v}x {k}" for k, v in smart.most_common()))
    R += connect_first(events) + site_choice(events)
    R += speed_tests(events)
    R += around_the_vpn(events)
    R += backups_and_repairs(events)
    R += names_not_found(events)
    R += quicker_drops(events)
    R += dead_servers(events)
    flushes = [e for e in events if e["k"] == "dns.flush" and "noNames" not in e]
    if flushes:   # since 1.34.3.2: a VPN that comes up empties the DNS cache (helper v17)
        bad = sum(1 for e in flushes if not e.get("ok"))
        R.append(f"- DNS cache emptied when a VPN came up: {len(flushes) - bad} of {len(flushes)}" + (f" ({bad} failed)" if bad else ""))
    # Since 1.34.3.3: FiveT's own cost. "perf" is hourly (cpuSeconds counts from launch), "log.rotate" is 2 MB written.
    perf = [e for e in events if e["k"] == "perf"]
    rates = [(float(b["cpuSeconds"]) - float(a["cpuSeconds"])) * 3600 / (float(b["up"]) - float(a["up"]))
             for a, b in zip(perf, perf[1:]) if float(b["up"]) > float(a["up"]) and float(b["cpuSeconds"]) >= float(a["cpuSeconds"])]
    if perf:
        mbs = sorted(float(e.get("footprintMB", 0)) for e in perf)
        R.append(f"- FiveT cost: CPU {pct(rates, 50):.0f} s/hour median" if rates else "- FiveT cost: CPU not yet measured (one reading)")
        R[-1] += f", memory {mbs[len(mbs) // 2]:.0f} MB median, peak {max(float(e.get('peakMB', 0)) for e in perf):.0f} MB ({len(perf)} hourly readings)"
    rot = [e for e in events if e["k"] == "log.rotate"]
    if rot:
        R.append(f"- log written: {sum(int(e.get('bytes', 0)) for e in rot) / 1e6:.0f} MB ({len(rot)} rotations)")
    offs = collections.Counter(e.get("name") for e in events if e["k"] == "log.switch.off")
    if offs:
        R.append("- troubleshooting switches that turned themselves off: " + ", ".join(f"{v}x {k}" for k, v in offs.most_common()))
    skipped = collections.Counter(e.get("name") for e in events if e["k"] == "smart.kept.skip")
    if skipped:   # since 1.34.2.8: a company connection whose last login was refused is left for the user's click
        R.append("- Smart Connect left alone (last login refused): " + ", ".join(f"{v}x {k}" for k, v in skipped.most_common()))
    # Who asked (since 1.34.1.12): a stopped run that took the VPN down, a disconnect nobody clicked.
    for kind, label in (("smart.start", "Smart Connect started from"), ("smart.stop", "Smart Connect stopped from"),
                        ("disconnect", "VPN disconnected from"), ("disconnect.all", "everything disconnected from")):
        by = collections.Counter(e.get("from") or "?" for e in events if e["k"] == kind)
        if by:
            R.append(f"- {label}: " + ", ".join(f"{v}x {k}" for k, v in by.most_common()))
    for s_, d, ended in blocked:
        R.append(f"- screen on at {d.strftime('%m-%d %H:%M:%S')} with the internet blocked: {s_:.1f}s until the block ended" + ("" if ended else " (still blocked at the last event)"))
    for s_, t in nb:
        why = next((e.get("why") for e in events if e["k"] == "netbird.dns" and e["t"] == t and e.get("why")), "")
        R.append(f"- NetBird DNS down {s_:.0f}s from {t[5:19]}" + (f" ({why})" if why else ""))
    nb = [e for e in events if e["k"] == "netbird.dns"]
    if nb:
        R.append("- NetBird DNS changes: " + "; ".join(f"{e['t'][11:19]} {e.get('was') or '?'} -> {e.get('available')} (server via {e.get('serverVia')})" for e in nb))
    for e in (e for e in events if e["k"] == "v2ray.notraffic"):
        R.append(f"- no traffic through {e.get('name')} at {e['t'][11:19]} (blocked {e.get('blocked')}): "
                 f"default via {e.get('defaultVia')}, server {', '.join(e.get('serverVia') or [])}; others: {'; '.join(e.get('others') or []) or 'none'}")
    worst = worst_outages(secs, outages)
    if worst:
        R += ["", "### The worst outages (what happened around each: the -timelines.md file next to this report)", ""]
        R += [outage_line(s, o) for s, o in worst]
    R += ["", "### Targets", ""]
    for name, ok, val in checks:
        shown = "measured: " + (f"{val:.1f}" if isinstance(val, float) else str(val)) if val is not None else "nothing to measure in this period"
        R.append(f"- {'n/a ' if val is None else 'PASS' if ok else 'FAIL'} {name} ({shown})")
    passed = all(ok for _, ok, _ in checks)
    R += ["", f"**{'PASS' if passed else 'FAIL'}**" + ("" if events else " (no diag events: is the beta running?)")]
    return R, passed and bool(events)


def silent_drops(events):
    """Since the beta after 1.36.1 (reports 46 and 51): a V2Ray VPN silent at the early ask too gets 3 s at the recheck, not 5, and the
    retry of a VPN that went silent is not checked a second time for its DNS. How long each step took."""
    R, first, found, back, died, retry, blamed, doubted = [], {}, [], 0, {}, [], 0, None
    for e in events:
        n, at = e.get("name"), when(e["t"]).timestamp()
        if e["k"] == "probe" and e.get("limit"):
            if not e.get("ok") and not e.get("misses"):
                first[n] = at - float(e.get("ms", 0)) / 1000
            elif e.get("misses") and float(e["limit"]) < 5:
                back += bool(e.get("ok"))
                if not e.get("ok") and n in first:
                    found.append(at - first[n])
        elif e["k"] == "restart":
            died[n] = at if "stopped answering" in str(e.get("reason")) else 0
        elif e["k"] == "v2ray.notraffic" and e.get("dnsAsked") is False and at - died.get(n, 0) <= 30:
            retry.append(at - died.pop(n)); doubted = at
        elif e["k"] == "dns.primary.blamed" and doubted and at - doubted <= 60:
            blamed += 1
    if found or back:
        R.append(f"- silent at the early ask too, so 3 s at the recheck: {len(found)} VPNs left" + (f" after {pct(found, 50):.0f} s (median; 15 s before)" if found else "")
                 + f", {back} answered in time and stayed")
    if retry:
        R.append(f"- own retries of a silent VPN that failed: {len(retry)}, {pct(retry, 50):.0f} s each (median), longest {max(retry):.0f} s (13 s when the DNS was checked too)"
                 + f"; the DNS was to blame after all: {blamed}x (target 0)")
    return R


def self_check():
    assert on_vpn({"via": "utun100"}) and on_vpn({"via": "ppp0"}) and not on_vpn({"via": "en0"}), "on_vpn"
    ev = [{"t": "2026-12-18T10:00:00", "up": 100, "k": "outage.start"},
          {"t": "2026-12-18T10:00:08", "up": 108, "k": "outage", "awakeSeconds": 8, "cause": "probe missed", "how": "answered again"},
          {"t": "2026-12-18T11:00:00", "up": 200, "k": "wake.recovered", "seconds": 6}]
    R, ok = score(ev)
    assert ok, R
    w = [{"t": "2026-12-18T16:10:35", "k": "wake", "networkUp": False}, {"t": "2026-12-18T16:11:00", "k": "network", "online": True},
         {"t": "2026-12-18T16:11:08", "k": "wake.recovered", "seconds": 32}]
    assert wake_seconds(w) == [7.0] and wake_seconds([{**w[0], "networkUp": True}, w[2]]) == [32.0], wake_seconds(w)
    pf = ev + [{"t": "2026-12-18T13:00:00", "up": 1000, "k": "perf", "cpuSeconds": 10, "footprintMB": 30, "peakMB": 60},
               {"t": "2026-12-18T14:00:00", "up": 4600, "k": "perf", "cpuSeconds": 40, "footprintMB": 34, "peakMB": 140},
               {"t": "2026-12-18T14:10:00", "up": 5200, "k": "log.rotate", "bytes": 2000000},
               {"t": "2026-12-18T14:20:00", "up": 5800, "k": "log.switch.off", "name": "Detailed log"}]
    R, _ = score(pf)
    assert any("FiveT cost: CPU 30 s/hour median, memory 34 MB median, peak 140 MB (2 hourly readings)" in l for l in R), R
    assert any("log written: 2 MB (1 rotations)" in l for l in R) and any("1x Detailed log" in l for l in R), R
    ev.append({"t": "2026-12-18T12:00:00", "up": 300, "k": "outage.start"})   # never ended: a dead end
    R, ok = score(ev)
    assert not ok and any(l.startswith("- FAIL no dead end") for l in R), R
    ev[-1] = {"t": "2026-12-18T12:00:40", "up": 340, "k": "outage", "awakeSeconds": 40, "cause": "x", "how": "y"}
    R, ok = score(ev)
    assert not ok and any("FAIL felt outage max" in l for l in R), R
    ev[-1] = {"t": "2026-12-18T12:31:31", "up": 400, "k": "outage", "seconds": 44918, "awakeSeconds": 875, "cause": "x", "how": "y"}
    R, ok = score(ev)
    assert ok and any("ran through a sleep" in l for l in R), R
    ev.append({"t": "2026-12-18T12:40:00", "up": 500, "k": "v2ray.notraffic", "name": "VPN-A", "blocked": True,
               "defaultVia": "utun100", "serverVia": ["1.2.3.4 via en0"], "others": ["Company-B connecting attempt 3"]})
    ev.append({"t": "2026-12-18T12:40:01", "up": 501, "k": "smart.stop", "from": "fivet/AppDelegate.swift:886"})
    ev.append({"t": "2026-12-18T12:41:00", "up": 560, "k": "netbird.dns", "available": "0/2", "was": "2/2", "serverVia": "en0"})
    R, ok = score(ev)
    assert any("NetBird DNS changes: 12:41:00 2/2 -> 0/2 (server via en0)" in l for l in R), R
    assert any("no traffic through VPN-A" in l and "Company-B connecting" in l for l in R), R
    assert any("stopped from: 1x fivet/AppDelegate.swift:886" in l for l in R), R
    ks = [{"t": "2026-12-19T10:15:53+03:30", "up": 1, "k": "ks.on"}, {"t": "2026-12-19T10:54:50+03:30", "up": 2, "k": "ks.off"}]
    on = [dt.datetime.fromisoformat("2026-12-19T10:54:36+03:30"), dt.datetime.fromisoformat("2026-12-19T10:54:41+03:30")]
    assert [round(b[0]) for b in blocked_after_screen(ks, on)] == [14], blocked_after_screen(ks, on)
    R, ok = score(ks, on)
    assert not ok and any("FAIL blocked at most" in l for l in R), R
    nbe = [{"t": "2026-12-18T17:55:33+03:30", "k": "netbird.dns", "available": "0/2"}, {"t": "2026-12-18T17:55:51+03:30", "k": "netbird.dns", "available": "2/2"},
           {"t": "2026-12-18T18:00:00+03:30", "k": "netbird.dns", "available": "none"}]
    assert [round(n[0]) for n in netbird_dns_down(nbe)] == [18], netbird_dns_down(nbe)
    # Since "recheck": a blip passes, a gap seen for more than 15 s (about 30 s with its unseen start) still fails.
    gap = lambda secs: [{"t": "2026-12-25T10:00:00+03:30", "k": "netbird.dns", "available": "0/1", "recheck": 3},
                        {"t": f"2026-12-25T10:0{secs // 60}:{secs % 60:02d}+03:30", "k": "netbird.dns", "available": "1/1", "recheck": 3}]
    nbok = lambda secs: next(ok for n, ok, _ in measure(gap(secs))["checks"] if n.startswith("NetBird"))
    assert nbok(3) and nbok(15) and not nbok(18) and not nbok(145) and netbird_dns_down(gap(3))[0][0] == 18
    assert pct([1, 2, 3, 4, 100], 50) == 3
    lk = lambda at, dns, silent, got: {"t": f"2026-12-26T{at}+03:30", "k": "netbird.link", "dns": dns, "peers": "6/6", "silent": silent, "handshake": 200,
                                       "received": got, "relays": "2/2", "management": True, "signal": True}
    nl = netbird_link([lk("00:47:30", "0/1", 0, 1000), lk("00:48:00", "0/1", 6, 3000), lk("00:48:30", "1/1", 0, 9000), lk("02:22:13", "0/1", 0, 5),
                       lk("03:00:00", "0/1", 0, 9000), lk("03:00:30", "0/1", 0, 5)])
    assert len(nl) == 3 and "0 KB received" in nl[1] and "(one look each): 1" in nl[2] and "6 of 6/6 peers silent" in nl[0] and "2 KB received in 2 looks" in nl[0] and netbird_link([]) == [], nl
    assert dns_counts("smart dns: 3915 names, 80 from a company DNS, 3814 from the normal DNS (198.18.0.1), 21 unanswered; unanswered: a.example")["unanswered"] == 21
    assert dns_counts("smart dns: 5 names, 1 from a company DNS, 3 from the normal DNS, 1 unanswered")["names"] == 5 and dns_counts("smart dns could not start") == {}
    so = [{"k": "mcp.socket", "t": "2026-12-28T10:00:00", "back": b} for b in (True, True, False)]
    assert socket_lines(so) == ["- command line socket lost and made again: 2x; NOT made again (target 0): 2026-12-28 10:00"] and not socket_lines([])
    dr = dns_reasons([{"k": "smartdns.proxy.stuck", "why": {"no answer": 2}}, {"k": "smartdns.proxy.stuck"}, {"k": "netbird.dns.late", "ms": 3400}, {"k": "netbird.dns.late", "ms": 40}, {"k": "netbird.dns.late", "ms": -1}])
    assert "no answer 2x" in dr[0] and "1 slow (slowest 3400 ms), 1 back at once, 1 no answer to one packet" in dr[1] and dns_reasons([]) == [], dr
    dw = dns_way([{"k": "dns.primary", "way": "network"}, {"k": "dns.primary", "way": "network"}, {"k": "dns.primary", "way": "tunnel", "why": "helper: old (2)", "ok": True},
                  {"k": "dns.primary", "way": "tunnel", "why": "network changed", "ok": True}, {"k": "dns.primary", "way": "tunnel", "why": "no answer yet", "ok": True}, {"k": "dns.primary.blamed"},
                  {"t": "2026-12-29T10:00:00+03:30", "k": "netbird.dns", "available": "0/1"}, {"t": "2026-12-29T10:00:20+03:30", "k": "up"}, {"t": "2026-12-29T10:00:34+03:30", "k": "netbird.dns", "available": "1/1"},
                  {"t": "2026-12-29T11:00:00+03:30", "k": "netbird.dns", "available": "0/1"}, {"t": "2026-12-29T11:00:40+03:30", "k": "netbird.dns", "available": "1/1"}])
    assert "2 of 3 (target: all)" in dw[0] and "network changed 1x" in dw[0] and "worked the other: 1x" in dw[0] and "FAILED TOO" not in dw[0], dw
    assert "1 gaps, median 14 s, longest 14 s" in dw[1] and dns_way([]) == [], dw
    tm = lambda s: f"2026-12-26T00:{s // 60:02d}:{s % 60:02d}+03:30"
    ep = lambda s, ok, ms=300: {"t": tm(s), "k": "probe.early", "name": "A", "ok": ok, "ms": ms}
    gone = lambda s: {"t": tm(s), "k": "restart", "name": "A", "reason": "tunnel stopped answering"}
    back = lambda s: {"t": tm(s), "k": "outage", "how": "answered again", "from": "A"}
    # The second one's answer comes before its own line; the last one was disconnected by hand and belongs to nothing.
    er = early_probe([ep(6, False, 5000), gone(10), back(65), ep(66, False, 5000), ep(121, True), back(125), ep(181, True), gone(190), back(195),
                      ep(241, False), back(400)])
    assert "1 real drops found sooner, 1 VPNs restarted" in er[0] and "1 short silences rightly" in er[0] and "1 real drops not seen" in er[0], er
    assert early_probe([gone(1), back(2)]) == []
    assert early_probe([{**ep(1, False), "acts": True}, back(5)]) == [], "since it acts, silent_drops counts it"
    assert "1 real drops found sooner" in early_probe([ep(6, False, 5000), {"t": tm(10), "k": "retry.skip", "name": "A"}])[0]
    pr = lambda s, ok, misses, limit: {"t": tm(s), "k": "probe", "name": "A", "ok": ok, "ms": 0, "misses": misses, "limit": limit}
    mute = lambda s, **more: {"t": tm(s), "k": "v2ray.notraffic", "name": "A", "dnsAsked": False, **more}
    sd = silent_drops([pr(0, False, 0, 5), pr(13, False, 1, 3), gone(13), mute(20), {"t": tm(28), "k": "dns.primary.blamed"}, pr(60, False, 0, 5), pr(66, True, 1, 3),
                       pr(90, False, 0, 5), pr(105, False, 1, 5), gone(105), mute(118, dnsAsked=True)])
    assert "1 VPNs left after 13 s" in sd[0] and "1 answered in time" in sd[0] and "failed: 1, 7 s each" in sd[1] and "after all: 1x" in sd[1], sd
    assert silent_drops([gone(1), {"t": tm(8), "k": "v2ray.notraffic", "name": "A"}, {**pr(9, False, 1, 5)}]) == [], "older betas"
    qd = quicker_drops([{"t": tm(1), "k": "retry.skip"}, {"t": tm(5), "k": "up"}, {"t": tm(60), "k": "retry.skip"}, {"t": tm(100), "k": "lookup.cut"}, {"t": tm(120), "k": "up"}])
    assert "failing: 2, the next VPN up after 4 s" in qd[0] and "30 s: 1 " in qd[0] and "2 s: 1, a VPN was up within 15 s of 0" in qd[1] and quicker_drops([]) == [], qd
    fo = lambda s, a, b, started: {"t": tm(s), "k": "failover", "from": a, "to": b, "started": started, "tried": 1, "again": 0}
    ds = dead_servers([fo(0, "A", "B", False), fo(8, "B", "C", True), fo(16, "C", "D", True), {"t": tm(20), "k": "up", "name": "D"}, {"t": tm(20), "k": "start.failed", "name": "B", "count": 1},
                       fo(300, "D", "C", False), fo(310, "C", "D", True), {"t": tm(400), "k": "up", "name": "C"}])
    assert "start: 3, after 8 s (median), at most 10 s; a VPN up within 30 s of 2, the one left worked within 2 min in 1 " in ds[0] and ds[1].endswith("1x B") and dead_servers([{"t": tm(0), "k": "failover"}]) == [], ds
    ne = lambda s, used: {"t": tm(s), "k": "network.early", "name": "A", "since": 2.3, "nameNotFound": True, "used": used}
    wn = without_network([{"t": tm(0), "k": "outage", "offlineSeconds": o, "awakeSeconds": a} for o, a in ((9.0, 12), (0, 5), (0, 1))]
                         + [ne(1, False), {"t": tm(4), "k": "up", "name": "A"}, ne(60, True)])
    # Time without any network is not a drop (user decision 2026-12-28); every second with a network still counts, and the limits stay.
    net = lambda up, on: {"t": tm(0), "k": "network", "online": on, "up": up}
    drop = lambda up, awake, **more: {"t": tm(0), "k": "outage", "up": up, "awakeSeconds": awake, "seconds": awake, **more}
    passed = lambda evs, **kw: [n.split(" <=")[0].split(" over")[0] for n, ok, _ in measure(evs, **kw)["checks"] if not ok]
    night = [net(1000, False), {"t": tm(0), "k": "outage.start", "up": 1060}, net(42000, True), drop(42006, 41000)]
    assert measure(night)["secs"] == [6.0] and passed(night) == [], measure(night)["secs"]
    assert measure([drop(500, 40, offlineSeconds=36.0)])["secs"] == [4.0]        # the app's own number, since 1.35.0.33
    assert passed([drop(42006, 41000)]) == ["felt outage p95", "felt outage max", "no dead end"]                 # the network was up
    assert passed([net(100, False), net(130, True), drop(200, 95)]) == ["felt outage p95", "felt outage max"]    # 25 s without, 70 s with
    assert measure([net(100, False), net(100.5, True), drop(120, 25)])["secs"] == [25.0]                         # macOS's short blips do not count
    assert measure([net(90000, False), net(5, True), drop(60, 40)])["secs"] == [40.0]                            # the Mac started again in between
    still = [net(1000, False), {"t": tm(0), "k": "outage.start", "up": 1060}, {"t": tm(0), "k": "perf", "up": 9000}]
    assert passed(still) == [] and passed(still[1:]) == ["no dead end"]                                          # open at the end: offline, or not
    assert passed([still[1], net(1300, False), still[2]]) == ["no dead end"]                                     # 240 s with a network before it went
    assert "(not counted in the outage seconds)" in without_network(night)[0], without_network(night)
    assert "1 of 3 outages: 9 s in all, at most 9 of 12 s" in wn[0] and "1 tried again at once" in wn[1] and "1 of them up" in wn[1] and wn[1].endswith("1 held back"), wn
    nt = [{"t": tm(s), "k": "network.trying", "name": n} for s, n in ((1, "A"), (1, "B"))]
    assert "still under way: 2, 1 of them not up" in without_network(nt + [{"t": tm(4), "k": "up", "name": "A"}])[0]
    assert without_network([{"t": tm(0), "k": "outage", "awakeSeconds": 5}]) == []   # betas before it
    ic = icon_moves([{**pf[3], "iconSeconds": 3300, "netbird": "Connecting"}, {**pf[4], "iconSeconds": 60, "netbird": ""}])
    assert "icon moved 56 min in 2 readings, at most 55 min in one; NetBird said then: 1x Connecting, 1x not running" in ic[0] and icon_moves(pf) == [], ic
    nn = lambda s, ok: {"t": tm(s), "k": "dns.flush", "noNames": 2, "ok": ok}
    nr = names_not_found([nn(1, True), {"t": tm(20), "k": "up"}, nn(60, False), {"t": tm(61), "k": "dns.flush", "name": "A", "ok": True}])
    assert "not found: 2, " in nr[0] and "30 s of 1 " in nr[0] and "emptied: 1," in nr[0], nr
    assert names_not_found([{"t": tm(1), "k": "dns.flush", "name": "A", "ok": True}]) == []
    ab = lambda on, want: {"k": "v2ray.launch", "adblock": on, "adblockWanted": want}
    assert "1 with it, 1 switched off, 1 without its list" in ad_block([ab(True, True), ab(False, False), ab(False, True)])[0]
    assert around_the_vpn([{"k": "probe.around", "verdict": "dead", "from": ["127.0.0.1"]}]) == []   # the self-check's own
    assert around_the_vpn([]) == [] and around_the_vpn([{"k": "failover"}]) == []   # betas before it
    av = around_the_vpn([{"k": "probe.around", "verdict": "dead"}] * 2 + [{"k": "failover", "networkUp": False}, {"k": "failover", "networkUp": True}])
    assert "silent: 2 " in av[0] and "tell: 0 " in av[0] and av[1].endswith("1 of 2"), av
    dr = lambda m, s=0, n="VPN-A": {"k": "restart", "name": n, "t": f"2026-12-25T01:{m:02d}:{s:02d}+03:30", "reason": "tunnel stopped answering (x)"}
    assert nowhere_and_timer([{"k": "v2ray.launch"}, dr(0), dr(11), dr(30)]) == []   # not evenly spaced
    nt = nowhere_and_timer([{"k": "failover.none", "name": "VPN-A", "switchedOff": 4}, dr(0), dr(11), dr(15, 0, "VPN-B"), dr(22, 10), {"k": "v2ray.launch", "name": "VPN-A", "pingBlock": True}, dr(33, 1)])
    assert "go to: 1, on VPN-A (4 others" in nt[0] and "timer: 1 with" in nt[1] and nt[1].endswith("1 without"), nt
    nt = nowhere_and_timer([{"k": "v2ray.launch", "name": "VPN-A", "pingBlock": True}] + [dr(m, 0, "VPN-B") for m in (0, 11, 22)])
    assert "timer: 0 with" in nt[0] and nt[0].endswith("1 without"), nt   # an OpenVPN never has the rule
    assert backups_and_repairs([{"k": "v2ray.launch"}]) == []
    assert backups_and_repairs([{"k": "network.rule", "action": "connect", "name": "VPN-A", "did": True}]) == ["- arrivals at a network with a rule: 1, acted 1: 1x connect VPN-A"]
    assert backups_and_repairs([{"k": "share", "on": True}, {"k": "share", "on": False, "why": "Waiting for a VPN."}]) == ["- Share VPN: started 1 times, 1x Waiting for a VPN."]
    ln = lambda k, **e: {"k": "line." + k, **e}
    sl = side_lines([dr(0), ln("open", wanted=3, opened=["A", "B"], noAnswer=2), dr(1), ln("pause", on=True), ln("pause", on=False),
                     ln("close", why="lost"), {"k": "network", "first": True}, dr(2)])
    assert sl == ["- side lines: 2 opened of 3 asked, 2 servers without an answer; closed: 1x lost; paused 1 times; VPN restarts while one was open: 1"], sl
    du = lambda mb: {"k": "data.use", "day": "2026-12-24", "mb": mb}
    assert backups_and_repairs([du({"VPN-A": 5}), du({"VPN-A": 9, "VPN-B": 20})]) == ["- data counted per VPN (MB): 12-24 VPN-B 20, VPN-A 9"]
    br = backups_and_repairs([{"k": "failover.unlike", "to": "VPN-B", "insteadOf": "VPN-C"}, {"k": "server.repair", "name": "VPN-A", "worked": "safari"},
                              {"k": "server.repair", "name": "VPN-C", "worked": ""}, {"k": "v2ray.launch", "repaired": "safari"}])
    assert "VPN-B not VPN-C" in br[0] and "2, repaired 1 (VPN-A: safari); connects with a repair: 1" in br[1], br
    assert ad_block([{"k": "v2ray.launch"}])[0].startswith("- no V2Ray")
    fp = lambda ok, s: {"k": "smart.first", "name": "VPN-A", "ok": ok, "seconds": s}
    se = lambda moved: {"k": "smart.end", "outcome": "connected", "second": True, "switched": moved}
    C = connect_first([fp(True, 3), fp(True, 5), fp(True, 9), fp(False, 8), se(True), se(False)])
    assert "3 connects, page after 5.0s median, 9.0s slowest (target" in C[0] and "1 picks did not work: 1x VPN-A" in C[0], C
    assert C[1] == "- the test afterwards switched VPN 1 of 2 times (target 1 in 4 at most)", C
    assert " LOW" in connect_first([fp(True, 7)])[0] and " LOW" in connect_first([fp(True, 3)] + [se(True)] * 8)[1]
    sc = lambda win, **sites: {"k": "smart.end", "t": "2026-12-24T22:01:33", "winner": win, "sites": sites}
    assert site_choice([{"k": "smart.end", "t": "2026-12-24T22:01:33", "winner": "A"}]) == []
    assert "ok" in site_choice([sc("B", A=[0, 7], B=[5, 7]), sc("A", A=[0, 7], B=[1, 7])])[0]
    yt = lambda win, b: {**sc(win, A=[7, 8], B=b), "closed": {"A": ["youtu.be"]}}
    assert "LOW" in site_choice([yt("A", [8, 8])])[1] and "22:01 A" in site_choice([yt("A", [8, 8])])[1]
    assert "ok" in site_choice([yt("B", [8, 8]), yt("A", [6, 8])])[1] and "0 of 2 runs" in site_choice([yt("B", [8, 8]), yt("A", [6, 8])])[1]
    assert "LOW" in site_choice([sc("A", A=[0, 7], B=[5, 7])])[0] and "22:01 A 0/7" in site_choice([sc("A", A=[0, 7], B=[5, 7])])[0]
    assert settings_and_imports([{"t": "2026-12-24T14:00:00", "k": "perf", "settings": "sso, out of sight"}, {"t": "2026-12-24T14:00:00", "k": "perf", "settings": "closed"},
                                 {"t": "2026-12-24T14:05:00", "k": "import.failed", "host": "a.example", "reason": "it answered 404"}]) == [
        "- Settings was open at an hourly reading: 1x sso, out of sight", "- imports that failed: 1: 14:05 a.example: it answered 404"] and settings_and_imports([]) == []
    assert connect_first([]) == [] and connect_first([fp(False, 8)])[0].startswith("- first pick from memory: none connected; 1")
    xl = [("2026-01-01 10:00:00", "INFO", "[A] [Warning] core: Xray 1.2.3 started"), ("2026-01-01 11:00:00", "INFO", "[A] [Warning] core: Xray 1.2.4 started")]
    xe = [{"k": "probe", "name": "A", "ok": True, "t": "2026-01-01T10:10:00"}, {"k": "probe", "name": "forti", "ok": False, "t": "2026-01-01T10:10:00"},
          {"k": "probe", "name": "A", "ok": False, "t": "2026-01-01T11:10:00"}, {"k": "exit", "name": "A", "status": 2, "t": "2026-01-01T11:20:00"},
          {"k": "exit", "name": "A", "status": 9, "stopRequested": True, "t": "2026-01-01T11:21:00"}]
    x1, x2 = per_xray(xl, xe, [])
    xs = lambda via: per_xray(xl, xe, [{"target": "s", "ok": False, "direct": True, "via": via, "t": "2026-01-01T10:30:00"}] * 20)[0]
    assert (xs("utun100")["sites"], xs("utun6")["sites"], xs("utun101")["sites"], xs("en0")["sites"]) == (1, 0, 0, 0)
    assert (x1["ok"], x1["crashes"], x2["ok"], x2["crashes"], x2["stops"]) == (100, 0, 0, 1, 1), (x1, x2)
    later = dt.datetime(2026, 12, 30)
    old = dict(version="1", start="2026-12-01 00:00:00", end="2026-12-10 00:00:00", probes=900, ok=99.4, crashes=0, stops=0, sites=6, low=[])
    good = dict(old, version="2", start="2026-12-21 03:00:00", end="2026-12-22 04:00:00", ok=99.1)
    gate = lambda new, crashes=0, now=later: all(met for met, _ in xray_gate("2", [old, new], crashes, now))
    assert gate(good) and not gate(good, crashes=1) and not gate(good, now=dt.datetime(2026, 12, 23))
    assert not all(m for m, _ in xray_gate("2", [old, good], 0, later, "2026-12-24 15:40:00"))   # 6 days of logs left: not 7 watched
    for bad in (dict(ok=98.9), dict(ok=None, probes=0), dict(probes=50), dict(sites=0), dict(low=[(94.6, "x")]), dict(end="2026-12-22 02:00:00"), dict(version="3")):
        assert not gate(dict(good, **bad)), bad
    assert not all(m for m, _ in xray_gate("2", [dict(old, ok=99.9), good], 0, later))
    assert per_xray([], [], []) == [] and " LOW" in per_xray_lines([x2])[-1]
    assert speed_tests([]) == [] and speed_tests([{"k": "speedtest", "mb": 4.0}, {"k": "speedtest", "mb": 2.0}]) == [
        "- speed tests: 2, 6 MB of data, 3.0 MB each, largest 4.0 MB"]
    hand = [{"t": "2026-12-19T23:29:50+03:30", "k": "outage.start", "name": "VPN-A"},
            {"t": "2026-12-19T23:30:25+03:30", "k": "disconnect", "name": "VPN-A", "from": "fivet/VPNManager.swift:332"},
            {"t": "2026-12-19T23:30:28+03:30", "k": "connect", "name": "VPN-B", "byUser": True, "from": "fivet/AppDelegate.swift:904"},
            {"t": "2026-12-19T23:31:00+03:30", "k": "connect", "name": "VPN-C", "byUser": False, "from": "fivet/AppDelegate.swift:987"},
            {"t": "2026-12-19T23:31:05+03:30", "k": "connect", "name": "VPN-C", "byUser": True, "from": "fivet/SmartConnect.swift:857"},
            {"t": "2026-12-19T23:50:00+03:30", "k": "smart.start", "background": False, "goal": "general", "from": "fivet/SmartConnectView.swift"}]
    assert manual_action({"k": "reconnect.hurry", "name": "VPN-A"}) == "asked VPN-A to reconnect now"
    assert manual_action({"k": "failover", "from": "VPN-A", "byUser": True}) == "asked for another VPN than VPN-A" and manual_action({"k": "failover", "from": "VPN-A", "byUser": False}) is None
    assert manual_action({"k": "disconnect", "name": "VPN-A", "byUser": True, "from": "fivet/X.swift:1"}) == "disconnected VPN-A"
    checks = [{"t": "2026-12-19T23:29:40+03:30", "target": "site-a", "ok": False},
              {"t": "2026-12-19T23:31:10+03:30", "target": "site-a", "ok": True},
              {"t": "2026-12-19T23:50:30+03:30", "target": "site-a", "ok": False}]
    M = manual_changes(hand, checks)
    assert any("2 hand changes, 1 made while something was broken (rescues), 1 of those fixed" in l for l in M), M
    assert any("disconnected VPN-A, connected VPN-B | before: sites down: site-a; outage.start VPN-A | all sites ok after" in l for l in M), M
    assert any("ran Smart Connect (general) | before: nothing broken | still failing after: site-a" in l for l in M), M
    assert not any("VPN-C" in l for l in M), M
    A = anti_ban([{"t": "2026-12-20T00:44:17+03:30", "k": "antiban", "on": True, "addresses": 26},
                  {"t": "2026-12-20T00:54:17+03:30", "k": "antiban", "on": True, "addresses": 27}],
                 [{"t": "2026-12-20T00:45:00+03:30", "target": "anti-ban en0 api.example", "ok": True},
                  {"t": "2026-12-20T00:45:30+03:30", "target": "anti-ban en0 api.example", "ok": False, "err": "LEAK: x"}])
    assert A[3].startswith("- FAIL leak checks over the Wi-Fi: 2, leaks: 1; helper failures: 0"), A
    assert A[4] == "- switched: 12-20 00:44 on for all (26 addresses)" and A[5].startswith("- LEAK 00:45:30"), A
    sh = [{"t": "2026-12-19T22:00:00+03:30", "k": "slow.shadow", "name": "VPN-A", "state": "start"},
          {"t": "2026-12-19T22:10:00+03:30", "k": "slow.shadow", "name": "VPN-A", "state": "end"},
          {"t": "2026-12-19T22:20:00+03:30", "k": "slow.shadow", "name": "VPN-A", "state": "start"},
          {"t": "2026-12-19T22:21:00+03:30", "k": "slow.shadow", "name": "VPN-B", "state": "start"},
          {"t": "2026-12-19T22:25:00+03:30", "k": "disconnect", "name": "VPN-A", "from": "fivet/VPNManager.swift:332"},
          {"t": "2026-12-19T22:30:00+03:30", "k": "probe"}]
    sc = [{"t": "2026-12-19T22:05:00+03:30", "target": "s", "ok": True, "ms": 200},
          {"t": "2026-12-19T22:22:00+03:30", "target": "s", "ok": False},
          {"t": "2026-12-19T22:23:00+03:30", "target": "s", "ok": True, "ms": 4000}]
    S = shadow(sh, sc)
    assert any("3 slow spells, 2 real (sites failing), 0 of those with only that VPN slow" in l for l in S), S
    assert any("1 of 1 rescues came during a slow spell" in l for l in S), S
    assert any("22:00 VPN-A slow 10 min: false alarm" in l for l in S), S
    assert any("22:20 VPN-A slow 5 min: real" in l and "also slow: VPN-B" in l for l in S), S
    assert verdict(True, 0.3) == "NOT ENOUGH DATA" and verdict(True, 8) == "PASS" and verdict(False, 0.3) == "FAIL"
    assert vpn_hours([{"t": f"2026-12-22T10:{m:02d}:0{s}", "via": "utun100"} for m in range(30) for s in (1, 2)] + [{"t": "2026-12-22T11:00:00", "via": "en0"}]) == 0.5
    R, _ = score(ev[:1] + ev[2:3])
    assert any(l.startswith("- n/a  felt outage max") for l in R), R
    kb = [{"t": f"2026-12-{d}T10:00:00", "target": s, "ok": s == "good", "via": "utun100", "route": r}
          for d in (21, 22) for s in ("good", "bad") for r in ("utun6", "ppp1") for _ in range(150)]
    known = known_blocks(kb)
    assert set(known) == {("utun6", "bad"), ("ppp", "bad")} and {c["target"] for c in without_known(kb, known)} == {"good"}, known
    assert known_blocks([c for c in kb if "-21T" in c["t"]]) == {}, "one bad day is an incident, not a rule"
    assert known_blocks([{**c, "ip": ip} for c, ip in zip(kb, ["000", None] * len(kb))]) == {}, "no address: the route is a guess"
    assert set(known_blocks([{**c, "ip": "192.0.2.1"} for c in kb])) == set(known)
    assert not on_xray({"via": "utun100", "route": "utun101"}) and on_xray({"via": "utun100", "route": None})
    yt = lambda route, direct=True: {"t": "2026-12-25T14:00:00", "target": "www.youtube.com", "ok": True, "ms": 900, "code": 200, "direct": direct, "via": "utun100", "route": route}
    assert youtube_split([yt("utun101"), yt("utun100"), yt("utun101", False)]) == (1, 2)
    assert any("page went through NetBird" in l and "1 of 2" in l for l in availability([yt("utun101"), yt("utun100")]))
    assert not any("page went through NetBird" in l for l in availability([yt("utun100"), yt("utun101", False)]))
    smp = lambda line, err="": {**yt("utun100"), "line": line, "ok": not err, **({"why": "tls", "err": err} if err else {})}
    fl = fake_alert_lines([smp("fake alert"), smp("fake alert", "tlsv1 alert protocol version"), smp("silent"), yt("utun100")])
    assert len(fl) == 5 and fl[3].startswith("- LOW ") and "1 of 2 opened" in fl[3] and fl[4].startswith("- ok ") and fake_alert_lines([yt("utun100")]) == []
    assert fake_alert_lines([smp("silent", "timed out")])[-1].startswith("- LOW ")   # nothing opened is never "ok"
    vid = lambda ok, near="refused": {**yt("utun100"), "target": "youtube video", "ok": ok, "near": near, **({} if ok else {"why": "refused"})}
    assert "answers in 2 of 2" in youtube_servers([vid(True), vid(True, "answered")]) and "over the VPN in 1 and not even there in 1" in youtube_servers([vid(True), vid(True, "over the VPN"), vid(True, "answered")])
    assert youtube_servers([vid(True), vid(False)]).startswith("- LOW  YouTube named no server that answered in 1 of 2")
    assert any("no checks of YouTube's video servers" in l for l in availability([yt("utun100")])) and not any("video server" in l for l in availability([yt("utun100", False)]))
    # History: VPN-A drops every day on this network and VPN-B never does, so after the first day it prefers VPN-B, rightly.
    hy = [{"t": "2026-12-20T08:00:00", "k": "network.snapshot", "interface": "en0", "gateway": "192.0.2.1"}, {"t": "2026-12-20T08:00:00", "k": "v2ray.launch", "name": "VPN-B"}]
    for d in (20, 21):
        for n, h in (("VPN-A", 9), ("VPN-B", 10)):
            hy += [{"t": f"2026-12-{d}T{h:02d}:{s // 60:02d}:{s % 60:02d}", "k": "probe", "name": n, "ok": True} for s in range(0, 3600, 10)]
        hy += [{"t": f"2026-12-{d}T09:{m:02d}:05", "k": "outage.start", "name": "VPN-A", "cause": "probe missed"} for m in range(0, 60, 5)]
    assert history_replay(hy) == (1, 0, 0), history_replay(hy)
    assert any("leave it off" in l for l in history_lines(hy + [{"t": "2026-12-21T12:00:00", "k": "smart.learn", "chosen": "VPN-A", "byHistory": "VPN-B"}]))
    print("beta-review self-check: ok")


def connect_first(events):
    """Smart Connect's first connect from memory (since 1.35.0.4, knowledge/connect-first.md): time from the click to a
    loaded page, dead picks, and how often the test afterwards moved to another VPN. [] before that version."""
    tries = [e for e in events if e["k"] == "smart.first"]
    if not tries:
        return []
    good, dead = [float(e["seconds"]) for e in tries if e.get("ok")], [e for e in tries if not e.get("ok")]
    R = [f"- first pick from memory: {len(good)} connects, page after {pct(good, 50):.1f}s median, {max(good):.1f}s slowest"
         + (" LOW" if pct(good, 50) > 6 else "") + " (target 6s median)" if good else "- first pick from memory: none connected"]
    if dead:
        R[0] += f"; {len(dead)} picks did not work: " + ", ".join(f"{v}x {k}" for k, v in collections.Counter(e.get("name") for e in dead).most_common(3))
    ends = [e for e in events if e["k"] == "smart.end" and e.get("second")]
    moved = sum(bool(e.get("switched")) for e in ends)
    if ends:
        R.append(f"- the test afterwards switched VPN {moved} of {len(ends)} times" + (" LOW" if len(ends) >= 8 and moved * 4 > len(ends) else "") + " (target 1 in 4 at most)")
    return R


def site_choice(events):
    """Smart Connect runs that ended on a VPN that opens fewer than half of the sites while another one opened half or more
    (since 1.35.0.17; before, opening none counted like missing two). [] without runs that say what opened."""
    runs = [e for e in events if e["k"] == "smart.end" and e.get("winner") in (e.get("sites") or {})]
    few = lambda s: s[0] * 2 < s[1]
    bad = [e for e in runs if few(e["sites"][e["winner"]]) and not all(map(few, e["sites"].values()))]
    named = [e for e in runs if "closed" in e]   # since the beta after 1.35.0.32 (report 39)
    cut = [e for e in named if "youtu.be" in e["closed"].get(e["winner"], []) and any(o == a for o, a in e["sites"].values())]
    yt = [f"- {'LOW ' if cut else 'ok  '} stayed on a VPN that cuts YouTube while another one opened every site: {len(cut)} of {len(named)} runs (target 0)"
          + "".join(f"; {e['t'][11:16]} {e['winner']}" for e in cut[-3:])] if named else []
    return [f"- {'LOW ' if bad else 'ok  '} chose a VPN that opens fewer than half of the sites over one that opens more: {len(bad)} of {len(runs)} runs (target 0)"
            + "".join(f"; {e['t'][11:16]} {e['winner']} {e['sites'][e['winner']][0]}/{e['sites'][e['winner']][1]}" for e in bad[-3:])] + yt if runs else []


def settings_and_imports(events):
    """Hours that ended with Settings open (it must cost next to nothing, also hidden: report #15) and imports that failed (#17)."""
    where = collections.Counter(e["settings"] for e in events if e["k"] == "perf" and e.get("settings", "closed") != "closed")
    bad = [e for e in events if e["k"] == "import.failed"]
    return (["- Settings was open at an hourly reading: " + ", ".join(f"{v}x {k}" for k, v in where.most_common())] if where else []) \
        + ([f"- imports that failed: {len(bad)}: " + "; ".join(f"{e['t'][11:16]} {e.get('host') or 'no address'}: {e.get('reason')}" for e in bad[-5:])] if bad else [])


def ad_block(events):
    """V2Ray and Outline connects with the ad blocker on, off, and on without its list; its check is the target "ad-blocker"."""
    es = [e for e in events if e["k"] == "v2ray.launch" and "adblock" in e]
    if not es:
        return ["- no V2Ray or Outline connect with a version that has it"]
    on, missing = sum(bool(e["adblock"]) for e in es), sum(bool(e.get("adblockWanted")) and not e["adblock"] for e in es)
    return [f"- {'LOW ' if missing else 'ok  '} connects: {on} with it, {len(es) - on - missing} switched off, {missing} without its list (target 0)",
            "- does it block: the site \"ad-blocker\" under the site checks"]


def avail_module():
    spec = importlib.util.spec_from_file_location("avail", os.path.join(os.path.dirname(os.path.abspath(__file__)), "availability-watch.py"))
    avail = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(avail)
    return avail


# Where a diag "from" means the user's own click (menu, Settings, Smart Connect panel), not a link, MCP, quit or failover.
# shortcut: line numbers for events before 1.34.1.26 (since then a menu or Settings disconnect logs byUser); drop them later.
USER_DISCONNECT = ("fivet/AppDelegate.swift:902", "fivet/AppDelegate.swift:904", "fivet/AppDelegate.swift:937", "fivet/AppDelegate.swift:939", "fivet/VPNManager.swift:331", "fivet/VPNManager.swift:332")
TROUBLE = ("outage.start", "v2ray.notraffic", "failover", "gave.up")


def manual_action(e):
    """What the user changed by hand in this diag event, or None (links, MCP, quit, restore and failover are not the user)."""
    k, src, name = e.get("k"), e.get("from") or "", e.get("name", "")
    if k == "connect" and e.get("byUser") and "SmartConnect.swift" not in src:
        return f"connected {name}"
    if k in ("disconnect", "disconnect.all") and (e.get("byUser") or src.startswith("fivet/SettingsView.swift") or src in USER_DISCONNECT):
        return f"disconnected {name}" if k == "disconnect" else "disconnected all"
    if k == "smart.start" and e.get("background") is False and src and "MCPServer" not in src:
        return f"ran Smart Connect ({e.get('goal', '?')})"
    if k == "smart.stop" and (src.startswith("fivet/SmartConnectView.swift") or src == "fivet/AppDelegate.swift:888"):
        return "stopped Smart Connect"
    if k == "failover" and e.get("byUser"):
        return f"asked for another VPN than {e.get('from')}"
    if k == "reconnect.hurry":
        return f"asked {name} to reconnect now"
    if k == "ks.off" and src.startswith("fivet/AppDelegate.swift"):
        return "chose Unblock Internet"
    return None


def hand_runs(events, checks, before=180, after=120, group=60):
    """The user's hand changes (clicks within `group` s are one), each with what was broken in the `before` seconds
    before it (sites failing, VPN trouble) and the sites that still failed in the `after` seconds after."""
    acts = [(when(e["t"]), a) for e in events if (a := manual_action(e))]
    runs = []
    for t, a in acts:
        if runs and (t - runs[-1][-1][0]).total_seconds() <= group:
            runs[-1].append((t, a))
        else:
            runs.append([(t, a)])
    C = [(when(c["t"]), c) for c in checks]
    out = []
    for run in runs:
        t0, t1 = run[0][0], run[-1][0]
        down = sorted({c["target"] for t, c in C if 0 <= (t0 - t).total_seconds() <= before and not c.get("ok")})
        trouble = [f"{e['k']} {e.get('name') or e.get('from', '')}".strip() for e in events
                   if e.get("k") in TROUBLE and not e.get("byUser") and 0 <= (t0 - when(e["t"])).total_seconds() <= before]
        trouble += [f"outage {e.get('to', '')} {e.get('seconds', 0):.0f}s".replace("  ", " ") for e in events if e.get("k") == "outage"
                    and when(e["t"]).timestamp() - e.get("seconds", 0) <= t0.timestamp() <= when(e["t"]).timestamp() + 5]
        later = [c for t, c in C if 0 < (t - t1).total_seconds() <= after]
        out.append({"t": t0, "acts": [a for _, a in run], "down": down, "trouble": list(dict.fromkeys(trouble)),
                    "later": later, "badAfter": sorted({c["target"] for c in later if not c.get("ok")}),
                    "broken": bool(down or trouble)})
    return out


def manual_changes(events, checks, after=120):
    """Report lines for the user's hand changes. A change made while something was broken is a rescue: FiveT should
    have fixed it alone (report only; target 0)."""
    runs = hand_runs(events, checks, after=after)
    if not runs:
        return []
    lines = []
    for r in runs:
        result = "no site checks after" if not r["later"] else ("all sites ok after" if not r["badAfter"] else "still failing after: " + ", ".join(r["badAfter"]))
        before = "; ".join((["sites down: " + ", ".join(r["down"])] if r["down"] else []) + ([", ".join(r["trouble"])] if r["trouble"] else []))
        lines.append(f"- {r['t'].strftime('%m-%d %H:%M:%S')} {', '.join(r['acts'])} | before: {before or 'nothing broken'} | {result}")
    rescues = [r for r in runs if r["broken"]]
    fixed = [r for r in rescues if r["later"] and not r["badAfter"]]
    return (["", "## Manual changes (you fixed it by hand; report only, target 0 rescues)", "",
             f"- {len(runs)} hand changes, {len(rescues)} made while something was broken (rescues), {len(fixed)} of those fixed every site within {after // 60} min",
             ""] + lines[-40:])


def slow_spells(events):
    """(name, start, end, open) for each "slow.shadow" spell. FiveT logs no end when the VPN itself goes away, so a spell
    also ends when its VPN stops or FiveT quits or starts (one ran "1644 min" that way); one still open ends at the last event."""
    last = when(events[-1]["t"]) if events else None
    opened, out = {}, []
    for e in events:
        n = e.get("name", "")
        if e.get("k") in ("exit", "disconnect") and n in opened:
            out.append((n, opened.pop(n), when(e["t"]), False))
        elif e.get("k") == "disconnect.all" or e.get("k") == "network" and e.get("first"):
            out += [(m, t, when(e["t"]), False) for m, t in opened.items()]
            opened = {}
        if e.get("k") != "slow.shadow":
            continue
        if e.get("state") == "start":
            opened[n] = when(e["t"])
        elif n in opened:
            out.append((n, opened.pop(n), when(e["t"]), False))
    out += [(n, t, last, True) for n, t in opened.items()]
    return sorted(out, key=lambda x: x[1])


def shadow(events, checks):
    """Report lines judging the slow-VPN switch, which runs in shadow mode (logs "slow.shadow", switches nothing).
    A spell is real when the sites failed or crawled (over 3 s) in SHADOW_REAL of the checks during it; it overlaps
    another VPN's spell = every VPN slow, the link itself (a switch would not help). Turn the switch on when the
    spells are mostly real and they come before most rescues."""
    spells = slow_spells(events)
    if not spells:
        return []
    C = [(when(c["t"]), c) for c in checks]
    lines, real, alone = [], 0, 0
    for n, a, b, still in spells:
        during = [c for t, c in C if a <= t <= b]
        bad = sum(1 for c in during if not c.get("ok") or c.get("ms", 0) > 3000)
        share = bad / len(during) if during else None
        others = [m for m, x, y, _ in spells if m != n and x <= b and y >= a]
        verdict = "no site checks" if share is None else ("real" if share >= SHADOW_REAL else "false alarm")
        real += verdict == "real"
        alone += verdict == "real" and not others
        lines.append(f"- {a.strftime('%m-%d %H:%M')} {n} slow {(b - a).total_seconds() / 60:.0f} min{' (still slow)' if still else ''}: {verdict}"
                     + (f", sites bad in {share:.0%} of {len(during)} checks" if share is not None else "")
                     + (f"; also slow: {', '.join(sorted(set(others)))} (the link, not the VPN)" if others else ""))
    rescues = [r for r in hand_runs(events, checks) if r["broken"]]
    caught = sum(1 for r in rescues if any(a <= r["t"] <= b for _, a, b, _ in spells))
    return (["", "## Shadow: slow-VPN switch (logged only, nothing switched)", "",
             f"- {len(spells)} slow spells, {real} real (sites failing), {alone} of those with only that VPN slow (a switch would have helped)",
             f"- {caught} of {len(rescues)} rescues came during a slow spell (the switch would have acted before you)",
             f"- turn the switch on when most spells are real and they come before most rescues", ""] + lines[-30:])


def history_replay(events):
    """Would Smart Connect's history (Sources/fivet/SmartHistory.swift) have chosen right? For every day and network, each
    pair of internet VPNs that were both up half an hour or more: does the one with fewer points taken off for its drops
    on the days BEFORE then drop less that day? Same numbers as the app (20 h of caution, 2 points per drop an hour, 10
    at most) but without the fading and the part of the day. Returns (right, wrong, no opinion)."""
    vpns = {e.get(f) for e in events if e["k"] in ("outage", "outage.start", "v2ray.launch") for f in ("name", "from", "to")} - {None}
    net, last, hours, drops = "?", {}, collections.Counter(), collections.Counter()
    for e in events:
        k, n = e["k"], e.get("name")
        if k == "network.snapshot" and str(e.get("interface", "")).startswith("en") and e.get("gateway"):
            net = e["gateway"]
        elif k == "probe" and n in vpns and e.get("ok"):
            t, before = when(e["t"]), last.get(n)
            if before and 0 < (t - before).total_seconds() <= 60:
                hours[e["t"][:10], net, n] += (t - before).total_seconds() / 3600
            last[n] = t
        elif k == "outage.start" and e.get("cause") in ("probe missed", "program ended"):
            drops[e["t"][:10], net, n] += 1
    right = wrong = none = 0
    for day, where in sorted({k[:2] for k in hours}):
        def past(wanted):
            return (sum(h for k, h in hours.items() if k[0] < day and wanted(k)), sum(d for k, d in drops.items() if k[0] < day and wanted(k)))
        h, d = past(lambda k: True)
        if not h:
            continue   # the first day has no past
        def points(n):
            rate = (d + 0.5) / (h + 1)
            for a, b in (past(lambda k: k[2] == n), past(lambda k: k[1:] == (where, n))):
                rate = (b + 20 * rate) / (a + 20)
            return min(10, round(2 * rate))
        used = sorted(k[2] for k, x in hours.items() if k[:2] == (day, where) and x >= 0.5)
        for i, a in enumerate(used):
            for b in used[i + 1:]:
                ra, rb = (drops[day, where, n] / hours[day, where, n] for n in (a, b))
                pa, pb = points(a), points(b)
                if pa == pb or ra == rb:
                    none += 1
                elif (pa < pb) == (ra < rb):
                    right += 1
                else:
                    wrong += 1
    return right, wrong, none


def history_lines(events):
    right, wrong, none = history_replay(events)
    learn = [e for e in events if e["k"] == "smart.learn"]
    other = [e for e in learn if e.get("chosen") != e.get("byHistory")]
    judged = right + wrong
    ready = judged >= HISTORY_MIN and right / judged >= HISTORY_RIGHT
    acts = bool(learn and learn[-1].get("acts"))
    say = ("history chooses (smartHistoryActs is on)" + ("" if ready else ": switch it off, it no longer earns it") if acts
           else "READY: propose switching it on (`defaults write app.fivet smartHistoryActs -bool true`)" if ready
           else f"leave it off (needs {HISTORY_MIN} judged and {HISTORY_RIGHT:.0%} right)")
    return ["", "## Shadow: Smart Connect learns the networks (last 14 days)", "",
            f"- replay: a choice by history was right {right} times, wrong {wrong}, no opinion {none}" + (f" ({right / judged:.0%} right)" if judged else ""),
            f"- live: {len(learn)} choices logged, history would have picked another VPN in {len(other)}"
            + (": " + ", ".join(f"{v}x {k}" for k, v in collections.Counter(f"{e.get('byHistory')} instead of {e.get('chosen')}" for e in other).most_common(5)) if other else ""),
            f"- {say}"]


def anti_ban(events, checks):
    """Report lines for Anti Ban: its on/off changes, helper failures, and the watcher's leak checks (an AI service
    reachable over the Wi-Fi while it is on). Target: 0 leaks, 0 failures."""
    states = [e for e in events if e.get("k") == "antiban"]
    fails = [e for e in events if e.get("k") == "antiban.fail"]
    leaks = [c for c in checks if c["target"].startswith("anti-ban ")]
    if not states and not fails and not leaks:
        return []
    changes, last = [], None
    for e in states:
        now = tuple(e.get("services", ["all"])) if e.get("on") else ()
        if now != last:
            changes.append(f"{e['t'][5:16].replace('T', ' ')} " + (f"on for {', '.join(now)} ({e.get('addresses')} addresses)" if now else "off"))
            last = now
    bad = [c for c in leaks if not c.get("ok")]
    R = ["", "## Anti Ban (AI services only through a VPN; target 0 leaks, 0 failures)", "",
         f"- {'PASS' if not bad and not fails else 'FAIL'} leak checks over the Wi-Fi: {len(leaks)}, leaks: {len(bad)}; helper failures: {len(fails)}",
         "- switched: " + (", ".join(changes[-10:]) or "no change")]
    R += [f"- LEAK {c['t'][11:19]} {c['target']}: {c.get('err', '')}" for c in bad[-10:]]
    R += [f"- helper failed {e['t'][11:19]}: {e.get('output', '')[:100]}" for e in fails[-5:]]
    return R


def pipeline(events, checks, since):
    """The pipeline's numbers: quality = rescues per day (target 0), betas that undo a beta; speed = report to fix."""
    runs = hand_runs(events, checks)
    days = sorted({r["t"].date() for r in runs})
    per_day = collections.Counter(r["t"].date() for r in runs if r["broken"])
    R = ["", "## Pipeline numbers (report only)", "",
         "- quality: rescues per day " + (", ".join(f"{d.strftime('%m-%d')} {per_day[d]}" for d in days) or "none") + " (target 0)"]
    spec = importlib.util.spec_from_file_location("ledger", os.path.join(os.path.dirname(os.path.abspath(__file__)), "report-ledger.py"))
    ledger = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ledger)
    return R + (ledger.summary(ledger.load(), since) or ["- no reports in Tools/report-ledger.py"])


def on_vpn(check):
    """A site check that went through a tunnel (utun/ppp), not straight out over the Wi-Fi or Ethernet (en*)."""
    return not str(check.get("via") or "").startswith("en")


def carrier(check):
    """The interface that carried a check: its address's own route; the default route when the name gave no address or the
    check is from before routes were logged. "via" alone is not enough: NetBird carried 3 of 4 checks while it said utun100."""
    return re.sub(r"^ppp\d+$", "ppp", str(check.get("route") or check.get("via")))


def on_xray(check):
    """Through Xray's own tunnel (VPNManager names it utun100 and up; utun101 is NetBird's). Filtered sites open directly
    only there: over another VPN the switch does nothing, and what that VPN blocks says nothing about Xray."""
    return bool(re.fullmatch(r"utun1\d\d", carrier(check))) and carrier(check) != "utun101"


def known_blocks(checks):
    """{(route, site): (% answered, checks)} for the sites a route blocks for good (KNOWN_*). Never applied to Xray's KPIs.
    A failed check with no address ("000" until 2026-12-26) does not say which route it would have taken: it proves no block."""
    by = collections.defaultdict(lambda: collections.defaultdict(list))
    for c in checks:
        if on_vpn(c) and not c["target"].startswith("anti-ban ") and (c["ok"] or c.get("ip", "?") not in (None, "000")):
            by[(carrier(c), c["target"])][c["t"][:10]].append(bool(c["ok"]))
    out = {}
    for key, days in by.items():
        every = [ok for d in days.values() for ok in d]
        bad_days = sum(len(d) >= 20 and sum(d) / len(d) < KNOWN_OK for d in days.values())
        if len(every) >= KNOWN_CHECKS and sum(every) / len(every) < KNOWN_OK and bad_days >= KNOWN_DAYS:
            out[key] = (round(100 * sum(every) / len(every)), len(every))
    return out


def without_known(checks, known):
    return [c for c in checks if (carrier(c), c["target"]) not in known]


def known_lines(known):
    if not known:
        return []
    return ["", "## Blocked for good on one route (not counted in the site and rescue numbers)", "",
            "A new line here is news: something that used to work stopped for days.", ""] + [
            f"- {site} over {route}: {p}% of {n} checks" for (route, site), (p, n) in sorted(known.items())]


def youtube_split(checks):
    """(checks of YouTube's page that NetBird carried, all of them) with the direct switch on. The video then goes out over
    the home line and YouTube sees two addresses: 4 of 18 videos started, 16 of 16 once both took one way (2026-12-25)."""
    page = [c for c in checks if c["target"] == "www.youtube.com" and c.get("direct") is True and on_vpn(c)]
    return sum(carrier(c) == "utun101" for c in page), len(page)


def youtube_servers(checks):
    """The servers YouTube names for a video (availability-watch.py's video_check, 1.35.0.31): FiveT refuses the near one when it is
    not Google's own, so the player takes the other instead of falling to 144p (report 29), and asks it over the VPN every fourth
    try, for a video that has no other. None answering, there either = no video plays."""
    part = [c for c in checks if c["target"] == "youtube video"]
    if not part:
        return "- no checks of YouTube's video servers (a V2Ray or Outline VPN must be up; if it was, the page changed: video_servers in availability-watch.py)"
    down = [c for c in part if not c["ok"]]
    vpn, near = (sum(c.get("near") == k for c in part) for k in ("over the VPN", "refused"))
    return ((f"- LOW  YouTube named no server that answered in {len(down)} of {len(part)} checks (target 0; videos do not play: compare "
             f"V2RayConfig.googleNetworks with gstatic.com/ipranges/goog.json, S45), last {down[-1]['t'][11:19]}" if down
             else f"- ok   YouTube named a video server that answers in {len(part)} of {len(part)} checks")
            + f"; the near server, when not Google's own, answered over the VPN in {vpn} and not even there in {near}")


def fake_alert_lines(samples):
    """Report 45: do the directly opened sites open on a line whose filter answers a whole hello with a fake TLS alert? "line" of
    availability-watch.py's xray_samples, since 2026-12-30: asked with the first site only, others may get another answer."""
    out = []
    for line in ("fake alert", "silent", "closed", "open"):
        part = [c for c in samples if c.get("line") == line]
        if part:
            faked = sum("alert protocol version" in c.get("err", "") for c in part)
            sites = ", ".join(f"{r['target']} {r['pct']:.0f}%" for r in avail_module().summary(part))
            opened = sum(bool(c["ok"]) for c in part)
            low = faked or 100 * opened / len(part) < AVAIL_MIN
            out.append(f"- {'LOW ' if low else 'ok  '} while the line answered a whole hello with \"{line}\" (one site asked): {opened} of {len(part)} opened, "
                       f"a \"protocol version\" alert reached the app {faked}x (target 0, report 45): {sites}")
    return ["", "## Directly opened sites by what the filter does (report only)", ""] + out if out else []


def availability(checks):
    """Report lines for Tools/availability-watch.py's checks of real sites (report only: a company server that is down
    must not fail a FiveT release). Target: each site answers AVAIL_MIN % of the checks."""
    avail = avail_module()
    all_checks = [c for c in checks if not c["target"].startswith("anti-ban ")]
    # FiveT is judged while a VPN is up; a check over the Wi-Fi had no VPN (switched off by hand, or a bug left none).
    bare = [c for c in all_checks if not on_vpn(c)]
    rows = avail.summary([c for c in all_checks if on_vpn(c)])
    if not rows:
        return []
    R = ["", "## Sites while a VPN is up (Tools/availability-watch.py, every %ds; report only)" % avail.EVERY, ""]
    if bare:
        R.append(f"- no VPN up: {len(bare)} checks ({len({c['t'][:16] for c in bare})} minutes), "
                 f"{sum(not c['ok'] for c in bare)} failed; not counted below (see Manual changes for why)")
    for r in rows:
        routes = ", ".join(f"{k} {100 * v / r['checks']:.0f}%" for k, v in r["routes"])
        R.append(f"- {'ok  ' if r['pct'] >= AVAIL_MIN else 'LOW '} {r['target']}: {r['pct']:.1f}% of {r['checks']} checks "
                 f"(target {AVAIL_MIN:g}%), slow over {avail.SLOW_MS} ms {r['slow']}x, p95 {r['p95']} ms, "
                 f"longest down {r['longest']:.0f}s, last failure {r['lastFail'] or '-'}"
                 + (f"; via {routes}" if routes else "")
                 + (f"; failed: {', '.join(f'{k} {v}' for k, v in r['why'])}" if r.get("why") else ""))
    R += ["", "## Open Some Filtered Sites Directly (report only)", ""]
    for label, want in (("switch on", True), ("switch off", False)):
        part = [c for c in all_checks if on_xray(c) and "direct" in c and c["direct"] is want]
        if not part and want:
            R.append("- no checks with the switch on")
        if want and youtube_split(all_checks)[0]:
            R.append("- LOW  YouTube's page went through NetBird and its video did not: %d of %d checks (target 0; videos do not start: "
                     "NetBird's YouTube networks are selected again, S56)" % youtube_split(all_checks))
        if want and part:
            R.append(youtube_servers(all_checks))
        for r in avail.summary(part):
            R.append(f"- {label}: {r['target']}: {r['pct']:.1f}% of {r['checks']} checks, p95 {r['p95']} ms"
                     + (f"; failed: {', '.join(f'{k} {v}' for k, v in r['why'])}" if r.get("why") else ""))
    return R


VERSION = re.compile(r"\bfivet-cli (\d+\.\d+\.\d+(?:\.\d+)?)\b")


def version_starts(L):
    """[(version, start)] in install order, from the journal: the CLI names its version in every call and the install
    scripts call it at once, so a beta starts at the last launch before the first line naming it. A version lower than
    the one before (a test copy) is skipped."""
    out, launch = [], None
    key = lambda v: tuple(int(x) for x in v.split("."))
    for t, _, msg in L:
        if msg.startswith("FiveT launched"):
            launch = t
        m = VERSION.search(msg)
        if m and (not out or key(m.group(1)) > key(out[-1][0])):
            near = launch and (dt.datetime.fromisoformat(t) - dt.datetime.fromisoformat(launch)).total_seconds() < 600
            out.append((m.group(1), launch if near else t))
    return out


def per_version(L, events, screens, checks):
    """One row per beta: its targets measured on its own hours, and the share of site checks that passed."""
    starts = version_starts(L)
    stamp = lambda e: e["t"][:19].replace("T", " ")
    rows = []
    for i, (v, start) in enumerate(starts):
        end = starts[i + 1][1] if i + 1 < len(starts) else "9999"
        ev = [e for e in events if start <= stamp(e) < end]
        if not ev:
            continue
        m = measure(ev, screens, open_counts=end == "9999")
        site = [c for c in checks if start <= stamp(c) < end and not c["target"].startswith("anti-ban ") and on_vpn(c)]
        hours = (dt.datetime.fromisoformat(stamp(ev[-1])) - dt.datetime.fromisoformat(stamp(ev[0]))).total_seconds() / 3600
        rows.append(dict(version=v, start=start, hours=round(hours, 1), outages=len(m["outages"]),
                         passed=sum(ok for _, ok, val in m["checks"] if val is not None),
                         targets=sum(val is not None for _, _, val in m["checks"]),
                         sites=round(100 * sum(c["ok"] for c in site) / len(site), 1) if site else None,
                         no_vpn_min=len({c["t"][:16] for c in checks if start <= stamp(c) < end and not on_vpn(c)
                                         and not c["target"].startswith("anti-ban ")}),
                         **{name: val for name, _, val in m["checks"]}))
    return rows


def per_version_lines(rows):
    if not rows:
        return []
    names = [k for k in rows[0] if k not in ("version", "start", "hours", "outages", "passed", "targets", "sites", "no_vpn_min")]
    show = lambda v: "-" if v is None else (f"{v:.1f}" if isinstance(v, float) else str(v))
    R = ["", "## Per beta (each beta's own hours; targets met of those it measured: a beta with no sleep measures no wake)", "",
         "| beta | from | hours | outages | targets met | sites ok % (VPN up) | minutes with no VPN | " + " | ".join(names) + " |",
         "|" + "---|" * (8 + len(names))]
    for r in rows:
        R.append(f"| {r['version']} | {r['start'][5:16]} | {r['hours']} | {r['outages']} | {r['passed']}/{r['targets']} | "
                 f"{show(r['sites'])} | {r['no_vpn_min']} | " + " | ".join(show(r[n]) for n in names) + " |")
    return R


LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (\w+)\s+(.*)$")


XRAY = re.compile(r"\[([^\]]+)\] .*\bcore: Xray (\d+\.\d+\.\d+) started")


def per_xray(L, events, samples):
    """One row per bundled Xray version: its KPIs (knowledge/smart-connect-reliability.md, "New Xray") on its own hours.
    samples: availability-watch.py's xray_samples, taken at an even pace; the ordinary site checks are not one."""
    starts, names = [], set()
    for t, _, msg in L:
        m = XRAY.search(msg)
        if m:
            names.add(m.group(1))
            if not starts or m.group(2) != starts[-1][0]:
                starts.append((m.group(2), t))
    stamp = lambda e: e["t"][:19].replace("T", " ")
    rows = []
    for i, (v, start) in enumerate(starts):
        end = starts[i + 1][1] if i + 1 < len(starts) else "9999"
        ev = [e for e in events if start <= stamp(e) < end and e.get("name") in names]
        probes = [bool(e.get("ok")) for e in ev if e["k"] == "probe"]
        exits = [e for e in ev if e["k"] == "exit" and not e.get("stopRequested") and not e.get("restartRequested")]
        sites = collections.defaultdict(list)
        for c in samples:
            if start <= stamp(c) < end and c.get("direct") is True and on_xray(c):
                sites[c["target"]].append(bool(c["ok"]))
        rows.append(dict(version=v, start=start, probes=len(probes), ok=round(100 * sum(probes) / len(probes), 2) if probes else None,
                         crashes=sum(e.get("status") not in (0, None) for e in exits), stops=len(exits),
                         sites=sum(len(s) >= 20 for s in sites.values()),
                         end=max(map(stamp, ev), default=start), low=sorted((round(100 * sum(s) / len(s), 1), t) for t, s in sites.items()
                                    if len(s) >= 20 and sum(s) / len(s) < XRAY_SITE_MIN / 100)))
    return rows


def per_xray_lines(rows):
    if not rows:
        return []
    R = ["", "## Per Xray version (KPIs: checks answered %g%%, 0 crashes, each filtered site %g%%; they block a public release)" % (XRAY_PROBE_MIN, XRAY_SITE_MIN),
         "", "| Xray | from | checks | answered % | crashes | unasked stops | filtered sites under target |", "|" + "---|" * 7]
    for r in rows:
        answered = "-" if r["ok"] is None else f"{r['ok']:.2f}{'' if r['ok'] >= XRAY_PROBE_MIN else ' LOW'}"
        R.append(f"| {r['version']} | {r['start'][5:16]} | {r['probes']} | {answered} | {r['crashes']} | {r['stops']} | "
                 + (", ".join(f"{t} {p}%" for p, t in r["low"]) or "none") + " |")
    return R


def xray_gate(version, rows, crashes, now, seen=XRAY_FORK_SINCE):
    """[(met, text)] for a public release with this Xray (the link types are checked by Tools/test-xray-compat.py).
    crashes: Xray's unasked exits with an error in the last 7 days, any version. seen: the oldest diag line there is; days
    whose logs are gone (cleaned away on 2026-12-24) were not watched. Something not measured is not met."""
    mine = [i for i, r in enumerate(rows) if r["version"] == version]
    if not mine:
        return [(False, f"Xray {version} has not run in a beta on this Mac")]
    r, parse = rows[mine[-1]], dt.datetime.fromisoformat
    before = next((p for p in reversed(rows[:mine[-1]]) if p["version"] != version and p["probes"] >= 200), None)
    hours = sum((parse(rows[i]["end"]) - parse(rows[i]["start"])).total_seconds() / 3600 for i in mine)
    days = max(0.0, (now - parse(max(XRAY_FORK_SINCE, seen))).total_seconds() / 86400)
    out = [(hours >= 24, f"in a beta for {hours:.1f} h (at least 24)"),
           (r["ok"] is not None and r["probes"] >= 200 and r["ok"] >= XRAY_PROBE_MIN,
            f"{r['ok']}% of {r['probes']} connection checks answered (at least {XRAY_PROBE_MIN:g}% of 200 or more)")]
    if before and r["ok"] is not None:
        out.append((r["ok"] >= before["ok"] - XRAY_WORSE, f"no worse than Xray {before['version']}: {r['ok']}% against {before['ok']}% (at most {XRAY_WORSE:g} points lower)"))
    out.append((crashes == 0 and days >= 7, f"{crashes} crashes in 7 days (target 0), {min(days, 7):.1f} of 7 days watched"))
    low = ", ".join(f"{t} {p}%" for p, t in r["low"])
    out.append((r["sites"] > 0 and not low, f"filtered sites opened directly, each at least {XRAY_SITE_MIN:g}%: {r['sites']} measured, under it: {low or 'none'}"))
    return out


def run_xray_gate(version):
    now = dt.datetime.now()
    since = (now - dt.timedelta(days=30)).isoformat(sep=" ", timespec="seconds")
    L, week = lines(since), (now - dt.timedelta(days=7)).isoformat(sep=" ", timespec="seconds")
    events = diag_events(since)
    crashes = sum(r["crashes"] for r in per_xray(L, [e for e in events if e["t"][:19].replace("T", " ") >= week], []))
    seen = events[0]["t"][:19].replace("T", " ") if events else now.isoformat(sep=" ", timespec="seconds")
    result = xray_gate(version, per_xray(L, events, avail_module().load(since, kind="xray")), crashes, now, seen)
    for met, text in result:
        print(f"  {'met    ' if met else 'NOT MET'} {text}")
    return 0 if all(met for met, _ in result) else 1


def save_state(result, since):
    """What only the repository knows, for Tools/status-panel.py's background copy (macOS keeps background jobs out of
    Documents): when a review last ran, the public version, and the app changes that wait for a release."""
    import subprocess
    git = lambda *a: subprocess.run(["git", *a], capture_output=True, text=True).stdout.strip()
    if not git("branch", "--show-current").startswith("beta/"):
        return   # a release branch or a test copy: its waiting list is not the beta's
    tag = git("describe", "--tags", "--abbrev=0")
    # shortcut: a released commit is recognised by its title (a release cherry-picks, so the hashes differ).
    out = set(git("log", "-300", "--format=%s", tag).splitlines())
    log = git("log", "--no-merges", "--format=%cI%x09%s", f"{tag}..HEAD", "--", "Sources", "Resources", "Tools/fetch-xray.sh")
    waiting = [dict(zip(("t", "title"), l.split("\t", 1))) for l in log.splitlines()]
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    json.dump({"at": dt.datetime.now().astimezone().isoformat(timespec="seconds"), "result": result, "since": since,
               "public": tag.lstrip("v"), "waiting": [w for w in waiting if w["title"] not in out]}, open(STATE, "w"))


def lines(since):
    out = []
    for f in (os.path.join(LOGDIR, "fivet.log.1"), os.path.join(LOGDIR, "fivet.log")):
        if not os.path.exists(f):
            continue
        for raw in open(f, errors="replace"):
            m = LINE.match(raw.rstrip("\n"))
            if m and m.group(1) >= since.replace("T", " "):
                out.append((m.group(1), m.group(2), m.group(3)))
    return out


def main():
    if "--self-check" in sys.argv:
        return self_check()
    if "--xray-gate" in sys.argv:
        return run_xray_gate(sys.argv[sys.argv.index("--xray-gate") + 1])
    since = (dt.date.today() - dt.timedelta(days=7)).isoformat()
    if "--since" in sys.argv:
        since = sys.argv[sys.argv.index("--since") + 1]
    L = lines(since)
    conn = collections.defaultdict(collections.Counter)
    errors, launches, company_names, unanswered = collections.Counter(), [], collections.Counter(), collections.Counter()
    dns = collections.Counter()
    for t, lvl, msg in L:
        m = re.match(r"\[([^\]]+)\] (.*)", msg)
        name, text = (m.group(1), m.group(2)) if m else ("", msg)
        if msg.startswith("FiveT launched") or "version" in msg and msg.startswith("FiveT "):
            launches.append(f"{t} {msg}")
        if text.startswith("tunnel "):
            conn[name]["connected"] += 1
        if "FAILED:" in text or text.startswith("login to") and "failed" in text:
            conn[name]["failed"] += 1
        if "reconnect" in text.lower():
            conn[name]["reconnect lines"] += 1
        if "after the wake" in text or "wake" in text.lower() and "watchdog" in text.lower():
            conn[name]["wake lines"] += 1
        if text.startswith("smart dns:") and "answers only names" in text:
            dns["take-overs"] += 1
        if text.startswith("smart dns could not"):
            dns["take-over failures"] += 1
        if msg.startswith("smart dns:") and " names, " in msg:
            for k, v in dns_counts(msg).items():
                dns[k] += v
            for part, bag in (("company names: ", company_names), ("unanswered: ", unanswered)):
                if part in msg:
                    bag.update(msg.split(part, 1)[1].split(";")[0].split())
        if text.startswith("company networks only"):
            conn[name]["company-networks: " + text.split(":", 1)[1].strip()[:70]] += 1
        if lvl == "ERROR":
            errors[re.sub(r"\d+", "N", msg)[:160]] += 1
    crashes = sorted(f for f in glob.glob(os.path.expanduser("~/Library/Logs/DiagnosticReports/FiveT*"))
                     if dt.datetime.fromtimestamp(os.path.getmtime(f)).date().isoformat() >= since[:10])
    R = [f"# FiveT beta review since {since}", "", f"{len(L)} journal lines, first {L[0][0] if L else '-'}, last {L[-1][0] if L else '-'}.", ""]
    R += ["## Crashes", ""] + ([f"- {os.path.basename(c)}" for c in crashes] or ["- none"])
    R += ["", "## Launches", ""] + ([f"- {x}" for x in launches[-15:]] or ["- none"])
    R += ["", "## Connections", ""]
    for name, c in sorted(conn.items()):
        R.append(f"- **{name or '(app)'}**: " + ", ".join(f"{k} {v}" for k, v in c.most_common()))
    D = diag_events(since)
    R += ["", "## Block Ads and Trackers", ""] + ad_block(D)
    extra = without_network(D) + icon_moves(D)
    R += ["", "## Times without a network, and the menu bar icon", ""] + extra if extra else []
    extra = settings_and_imports(D)
    R += ["", "## Settings window and imports", ""] + extra if extra else []
    R += ["", "## Smart DNS", ""] + ([f"- {k}: {v}" for k, v in dns.items()] or ["- no smart DNS activity"])
    if dns["names"]:   # report 44: some lookups through the VPN's DNS had no answer
        held = sum(int(e.get("count", 0)) for e in D if e["k"] == "smartdns.proxy.withheld")
        R.append(f"- share unanswered: {100 * dns['unanswered'] / dns['names']:.2f}% (0.5% on 2026-12-28, before the lookups got ports of their own)"
                 + (f"; {held} of these names were held back (report 38), not lost" if held else ""))
    fb = [e for e in D if e["k"] == "smartdns.fallback"]
    if fb:
        top = collections.Counter(n for e in fb for n in e.get("names") or []).most_common(5)
        R.append(f"- NetBird DNS silent, normal DNS used: {sum(int(e.get('count', 0)) for e in fb)} names in {len(fb)} reports; top: "
                 + " ".join(n for n, _ in top))
    R += netbird_link(D) + dns_reasons(D) + dns_way(D) + socket_lines(D)
    early = early_probe(D)
    silent = silent_drops(D)
    R += ["", "## Silent VPNs", ""] + early + silent if early or silent else []
    for kind, words in (("smartdns.proxy", "company proxy's address replaced by the real one"), ("smartdns.proxy.stuck", "company proxy's address kept, nothing better (target 0)"),
                        ("smartdns.proxy.withheld", "company proxy's address held back, the public DNS was silent: the app asks again (target 0; up to 1.35.0.34 these counted as kept)")):
        ev = [e for e in D if e["k"] == kind]
        if ev:
            R.append(f"- {words}: {sum(int(e.get('count', 0)) for e in ev)} names; " + " ".join(sorted({n for e in ev for n in e.get("names") or []})[:10]))
    if company_names:
        R.append("- answered by a company DNS: " + " ".join(n for n, _ in company_names.most_common(60)))
    if unanswered:
        R.append("- unanswered (check none of these is a company site): " + " ".join(n for n, _ in unanswered.most_common(60)))
    R += ["", "## Errors (distinct, numbers as N)", ""] + ([f"- {v}x {k}" for k, v in errors.most_common(40)] or ["- none"])
    passed, screens = None, screen_on_times(since)   # reading macOS's power log takes 5 s: once
    if D or os.path.isdir(DIAGDIR):
        S, passed = score(D, screens)
        R += [""] + S
    week = (dt.date.today() - dt.timedelta(days=7)).isoformat()
    every = avail_module().load(min(since, week))   # what is blocked for good shows over days, not in a window of hours
    window = [c for c in every if c["t"][:len(since)] >= since.replace(" ", "T")]
    known = known_blocks(every)
    checks = without_known(window, known)
    R += availability(checks) + known_lines(known)
    R += anti_ban(D, checks) + manual_changes(D, checks) + shadow(D, checks) + history_lines(diag_events((dt.date.today() - dt.timedelta(days=14)).isoformat())) + pipeline(D, checks, since)
    rows = per_version(L, D, screens, checks)
    R += per_version_lines(rows)
    R += per_xray_lines(per_xray(L, D, avail_module().load(since, kind="xray")))
    R += fake_alert_lines(avail_module().load(since, kind="xray"))
    out = os.path.join("build", "beta-review")
    os.makedirs(out, exist_ok=True)
    path = os.path.join(out, dt.date.today().isoformat() + ".md")
    json.dump(rows, open(os.path.join(out, "per-version.json"), "w"), indent=1)   # for a chart of the betas
    hours = vpn_hours(window)
    result = None if passed is None else verdict(passed, hours)
    if result:
        R[2:2] = [f"**Smart Connect targets: {result}** ({hours:.1f} h with a VPN up; a verdict needs {MIN_USE_H:g})", ""]
    open(path, "w").write("\n".join(R) + "\n")
    open(path[:-3] + "-timelines.md", "w").write("\n".join(timelines(D)) + "\n")
    save_state(result, since)
    print("\n".join(R[:14]))
    print("report:", path)
    if result:
        print(f"Smart Connect targets: {result} ({hours:.1f} h with a VPN up; a verdict needs {MIN_USE_H:g})")
        return 0 if result == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
