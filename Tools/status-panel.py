#!/usr/bin/env python3
"""The facts of the daily report: how FiveT and its beta process did in the last 24 hours, in plain words. No AI.

  python3 Tools/status-panel.py --text     what the 04:00 review reads first, the 06:00 fix run's result included
  python3 Tools/status-panel.py --up       the VPNs that are up by the log, for Tools/install-beta.sh; exit 1 when it cannot tell
  python3 Tools/status-panel.py --self-check

It replays the last 24 hours of FiveT's logs through the alert rules of Tools/watch-beta.py and groups the result. The
scoring is Tools/beta-review.py's. A background job counts as late by its last finished work, never by its exit code: the
bundled programs check ended with "ok" every day for seven weeks without checking anything.
Until 2026-12-23 it also made a page and sent Mac notifications: the user wants one daily report and nothing else.
"""
import datetime as dt, glob, importlib.util, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
FIXES_OK = os.path.expanduser("~/.config/fivet/fix-run.ok")   # written by the daily fix run as its last step: its result
CORES_OK = os.path.expanduser("~/Library/Application Support/fivet-cores/last-ok")
# shortcut: every run reads all 7 days again (about 2 s of CPU with full days); keep counts per finished day if that grows.
DAYS, TEST_H = 7, 24

# Part of a Tools/watch-beta.py line -> (plain words, serious). Serious = act today. A line that matches nothing is routine.
KINDS = [
    ("ANTI BAN LEAK", "An AI site was reachable without the VPN", True),
    ("ANTI BAN helper failed", "Anti Ban could not be applied", True),
    ("gave.up", "FiveT stopped trying to reconnect", True),
    ("kill switch BLOCKING", "The kill switch blocked the internet for over 10 seconds", True),
    ("AD BLOCKER is on but", "The ad blocker was on without its list", False),
    ("ended by itself", "A VPN ended by itself", False),
    (" outage ", "The VPN dropped for more than 15 seconds", False),
    ("failover ", "FiveT moved to another VPN by itself", False),
    ("'s first pick ", "Smart Connect's remembered VPN did not work, so it tried the next one", False),
    ("WG got no answer", "An AmneziaWG VPN got no answer: this network may block it", False),
    ("WIREGUARD got no answer", "A WireGuard VPN got no answer: this network may block it", False),
    ("NOWHERE TO GO", "The VPN was down and no other saved one was switched on in Smart Connect", False),
    ("DROPS ON A TIMER", "The VPN stopped at regular times: a program on this Mac may do it", False),
    ("VPN EMPTY", "The VPN carried nothing, seen although NetBird still answered", False),
    ("VPN CHECK UNSURE", "FiveT could not tell whether the VPN works", False),
    ("v2ray.notraffic", "A VPN was connected but nothing came through", False),
    ("NetBird LINKS DEAD", "NetBird counted as connected but nothing came through it", False),
    ("NetBird DNS NOT", "NetBird's name lookups stopped for over 30 seconds", False),
    ("NetBird DNS SLOW", "NetBird's name lookups were very slow", False),
    ("SITE DOWN", "A site did not open for 5 minutes", False),
    ("SITE FILTERED", "A site was answered by the filter", False),
    ("SITE FAKED", "The filter answered in place of a site that FiveT opens directly", False),
    ("SITE SLOW", "A site was slow", False),
    ("slow after wake", "Slow to come back after sleep", False),
    (" was slow ", "A VPN was slow for 2 minutes or more", False),
    ("YOU (by hand)", "You changed the VPN yourself", False),
    ("FiveT busy", "FiveT used more power than planned", False),
    ("IMPORT FAILED", "Adding a VPN or subscription did not work", False),
    ("memory high", "FiveT used more memory than planned", False),
    ("smart DNS held back", "The company proxy's address was held back and the app asked again", False),
    ("socket removed: NOT BACK", "FiveT's command line and AI assistants were cut off", True),
    ("another copy: NOT BACK", "FiveT's command line and AI assistants were cut off", True),
    ("command line socket", "FiveT made its command line socket again", False),
    ("smart DNS could NOT", "Claude or another site was sent to a company proxy", False),
    ("smart DNS fell back", "Name lookups went around NetBird", False),
    ("NO DNS THROUGH THE VPN", "A VPN was connected but its name lookups could not be set", True),
    ("took the default route", "A VPN change made NetBird build its links again", False),
    ("names failed with Wi-Fi", "Name lookups failed the new way, so FiveT used the old way", False),
    ("SIDE LINE LOST", "A side line (a local proxy for a script) stopped before its time", False),
    ("DNS cache NOT", "Old name lookups may have stayed after a VPN change", False),
]

SITES = {"udp stun": "calls (UDP)", "ad-blocker": "the ad blocker"}
ROUTES = {"utun100": "V2Ray or Outline", "utun101": "NetBird", "ppp": "a Forti connection"}   # any other utun is an OpenVPN one


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


wb = load("watch_beta", "watch-beta.py")
br = wb.br
when = br.when


def read_json(path):
    try:
        return json.load(open(path))
    except (OSError, ValueError):
        return {}


def happened(events, checks):
    """The alert lines of a period, grouped: [{words, serious, count, last (datetime), line}], serious first, then latest."""
    w, groups = wb.Watch(), {}
    merged = sorted([(e["t"], 0, i, e) for i, e in enumerate(events)] + [(c["t"], 1, i, c) for i, c in enumerate(checks)], key=lambda x: x[:3])
    for t, is_check, _, e in merged:
        at = when(t)
        now = at.timestamp()
        for text in (w.block_overdue(now), w.dns_overdue(now), w.avail(e) if is_check else w.diag(e, now)):
            for line in (text or "").split("\n"):
                hit = next(((words, serious) for part, words, serious in KINDS if part in line), None)
                if hit:
                    g = groups.setdefault(hit[0], dict(words=hit[0], serious=hit[1], count=0))
                    g.update(count=g["count"] + 1, last=at, line=line)
    return sorted(groups.values(), key=lambda g: (not g["serious"], -g["last"].timestamp()))


def connected(events, exact=False):
    """The VPNs that are up at the last event. `exact`: with the spaces around a name, as `FiveT connect` needs it."""
    up = []
    for e in events:
        k, n = e["k"], e.get("name", "")
        n = n if exact else n.strip()
        if k == "disconnect.all" or k == "network" and e.get("first"):
            up = []
        elif k == "up" and n not in up:
            up.append(n)
        elif k in ("exit", "disconnect") and n in up:
            up.remove(n)
    return up


def tells(events):
    """Whether these events say anything about which VPNs are up: without one of them "none" would be a guess."""
    return any(e["k"] in ("up", "exit", "disconnect", "disconnect.all") or e["k"] == "network" and e.get("first") for e in events)


def limits(events, checks):
    """[(words, value or None, limit, unit)]: every row is "less is better"."""
    m = br.measure(events)
    val = {name.split(" ")[0] + " " + name.split(" ")[1] + (" max" if " max " in name else ""): v for name, _, v in m["checks"]}
    on = [c for c in checks if br.on_vpn(c)]
    failed = 100 * sum(not c["ok"] for c in on) / len(on) if on else None
    return [("Longest VPN drop", val["felt outage max"], br.OUTAGE_MAX, "s"),
            ("95% of VPN drops end within", val["felt outage"], br.OUTAGE_P95, "s"),
            ("Back after sleep within", val["back within"], br.WAKE_P95, "s"),
            ("NetBird lookups down for", val["NetBird DNS"], br.NETBIRD_MAX, "s"),
            ("Site checks that failed", failed, 100 - br.AVAIL_MIN, "%")]


def road(review, starts, now):
    """The changes that wait for everyone: hours of testing = since the first beta installed after the change."""
    rows = []
    for w in review.get("waiting", []):
        t = when(w["t"]).replace(tzinfo=None)
        first = next((dt.datetime.fromisoformat(s) for _, s in starts if dt.datetime.fromisoformat(s) >= t), None)
        rows.append(dict(title=w["title"], hours=(now.replace(tzinfo=None) - first).total_seconds() / 3600 if first else None))
    return rows


def jobs(now, last_check, last_wake, review):
    """[(name, last finished work or None, late)]. Late = its usual pause plus some patience has passed without finished work."""
    seen = max((t for t in (last_check, last_wake) if t), default=None)
    def touched(path):
        try:
            return dt.datetime.fromtimestamp(os.path.getmtime(path)).astimezone()
        except OSError:
            return None
    cores, fixes = touched(CORES_OK), touched(FIXES_OK)
    reviewed = when(review["at"]) if review.get("at") else None
    late = lambda t, hours: t is None or (now - t).total_seconds() > hours * 3600
    return [("Site checker, every 30 seconds", last_check, late(seen, 1 / 6)),
            ("Daily review, 04:00", reviewed, late(reviewed, 30)),
            ("Daily fix run, 06:00", fixes, late(fixes, 30)),
            ("Check for new bundled programs, 10:15", cores, late(cores, 50))]


def fix_run(now):
    """What the 06:00 fix run wrote, for the next morning's report; "" when it is older than that."""
    try:
        fresh = now.timestamp() - os.path.getmtime(FIXES_OK) < 30 * 3600
        return open(FIXES_OK, encoding="utf-8").read().strip() if fresh else ""
    except OSError:
        return ""


def agent_run(lines, touched, now):
    """One scheduled Claude run from its session file, as a line for the report; None for any other session."""
    title, first, last, stop, out, cost, seen = None, None, None, None, 0, None, set()
    for line in lines:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        m = d.get("message") or {}
        if title is None and d.get("type") == "user" and not d.get("isMeta"):
            c = m.get("content")
            t = c if isinstance(c, str) else next((x.get("text", "") for x in c or [] if x.get("type") == "text"), "")
            if not t:
                continue
            name = re.search(r"Daily FiveT ([^(\n]+) \(", t)
            if not (t.startswith("[T3 Code: scheduled task") and name):
                return None
            title, first = name[1], when(d["timestamp"])
        elif d.get("type") == "assistant":
            last, stop = when(d["timestamp"]), m.get("stop_reason")
            if m.get("id") not in seen:
                seen.add(m.get("id"))
                out += (m.get("usage") or {}).get("output_tokens", 0)
        elif d.get("type") == "cost-state":
            cost = d.get("totalCostUSD")
    if title is None:
        return None
    first = first.astimezone(now.tzinfo)
    state = "" if stop == "end_turn" else "still running, " if (now - touched).total_seconds() < 900 else "DID NOT FINISH, "
    minutes = ((last or when(first.isoformat())) - first).total_seconds() / 60
    price = f", {cost:.2f} USD at list price" if cost else ""
    return f"{first:%m-%d %H:%M} {title}: {state}{minutes:.0f} min, {out / 1000:.0f}k tokens written{price}"


def agent_runs(now, hours=30):
    """The scheduled runs of the last day, read from Claude Code's own session files: nothing an agent could forget to write."""
    runs = []
    for p in glob.glob(os.path.expanduser("~/.claude/projects/*/*.jsonl")):
        touched = dt.datetime.fromtimestamp(os.path.getmtime(p)).astimezone()
        if (now - touched).total_seconds() < hours * 3600:
            with open(p, encoding="utf-8", errors="replace") as f:
                runs.append(agent_run(f, touched, now))
    return sorted(r for r in runs if r)


def gather(now):
    week = (now - dt.timedelta(days=DAYS - 1)).date().isoformat()
    day = (now - dt.timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    D, every = br.diag_events(week), br.avail_module().load(week)
    known = br.known_blocks(every)
    sites = br.without_known([c for c in every if not c["target"].startswith("anti-ban ")], known)
    recent = lambda es: [e for e in es if e["t"][:19].replace("T", " ") >= day]
    D24, S24 = recent(D), recent(sites)
    leaks = [c for c in recent(every) if c["target"].startswith("anti-ban ")]
    starts = br.version_starts(br.lines(week))
    review = read_json(br.STATE)
    beta, since = starts[-1] if starts else (None, None)
    mine = lambda es: [e for e in es if since and e["t"][:19].replace("T", " ") >= since]
    hours = br.vpn_hours(mine(every))
    passed = all(ok for _, ok, _ in br.measure(mine(D))["checks"]) if since else True
    missed = [words for words, v, limit, unit in limits(mine(D), []) if v is not None and v > limit]
    last = when(every[-1]["t"]) if every else None
    latest = {c["target"]: c for c in sites if last and (last - when(c["t"])).total_seconds() < 180}
    wake = next((when(e["t"]) for e in reversed(D) if e["k"] == "wake"), None)
    ledger = load("ledger", "report-ledger.py").load()
    fixed = {e["id"] for e in ledger if e["k"] == "fixed"}
    return dict(runs=agent_runs(now), now=now, happened=happened(D24, S24 + leaks), limits=limits(D24, S24), known=known,
                up=connected(D), app=wb.app_version(), running=subprocess.run(["/usr/bin/pgrep", "-x", "FiveT"], capture_output=True).returncode == 0,
                beta=beta, since=since, hours=hours, verdict=br.verdict(passed, hours), missed=missed, public=review.get("public"),
                road=road(review, starts, now), jobs=jobs(now, last, wake, review),
                failing=sorted(SITES.get(t, t) for t, c in latest.items() if not c["ok"]), watched=len(latest),
                on_vpn=any(br.on_vpn(c) for c in latest.values()),
                reports=[e for e in ledger if e["k"] == "report" and e["id"] not in fixed], fixes=fix_run(now))


def ago(now, t):
    m = int((now - t).total_seconds() // 60)
    return "just now" if m < 1 else f"{m} min ago" if m < 60 else f"{m // 60} h ago" if m < 48 * 60 else f"{m // 1440} days ago"


def headline(d):
    """(state, sentence): state is "ok", "look" or "bad". The first thing that is wrong wins."""
    late = [name.split(",")[0] for name, _, is_late in d["jobs"] if is_late]
    serious = [h for h in d["happened"] if h["serious"] and (d["now"] - h["last"]).total_seconds() < 3600]
    if not d["running"]:
        return "bad", "FiveT is not running."
    if late and late[0].startswith("Site checker"):
        return "bad", "The site checker stopped, so this report is blind."
    if serious:
        return "bad", serious[0]["words"] + "."
    if d["failing"] and len(d["failing"]) >= max(3, d["watched"] / 4):
        return "bad", f"{len(d['failing'])} of {d['watched']} sites do not open right now."
    if not d["on_vpn"]:
        return "look", "FiveT is running, but no VPN is on."
    if late:
        return "look", f"FiveT works. This job is late: {late[0]}."
    if d["failing"]:
        return "look", "FiveT works. Not opening right now: " + ", ".join(d["failing"]) + "."
    return "ok", "FiveT works."


def shown(v, unit):
    return f"{v:.1f}{'%' if unit == '%' else ' s'}"


def block_name(route, site):
    return f"{SITES.get(site, site)} over {ROUTES.get(route, f'OpenVPN ({route})')}"


def groups_of(d):
    done = [r for r in d["road"] if r["hours"] is not None and r["hours"] >= TEST_H]
    new = [r for r in d["road"] if r["hours"] is None]
    return done, [r for r in d["road"] if r not in done and r not in new], new


def text(d):
    done, testing, new = groups_of(d)
    R = [f"{headline(d)[1]} ({d['now']:%Y-%m-%d %H:%M})",
         f"VPN up: {', '.join(d['up']) or 'none'}. Installed {d['app']}, public {d['public'] or '?'}.",
         f"Beta {d['beta']} since {d['since']}: {d['verdict']}, {d['hours']:.1f} of {br.MIN_USE_H:g} h with a VPN up.",
         f"Waiting for a release: {len(d['road'])} changes, {len(done)} tested {TEST_H} h, {len(testing)} still in test, {len(new)} in no beta yet.",
         "", "Last 24 hours against the limits:"]
    for words, v, limit, unit in d["limits"]:
        R.append(f"- {'nothing to measure' if v is None else ('OVER ' if v > limit else 'ok ') + shown(v, unit)}: {words} (limit {limit:g} {unit})")
    R += ["", "Last 24 hours, grouped alerts:"] + [
        f"- {'SERIOUS ' if h['serious'] else ''}{h['count']}x {h['words']}; last: {h['line'][:170]}" for h in d["happened"]]
    R += ["", "Background jobs:"] + [f"- {'LATE' if late else 'ok'} {name}: {ago(d['now'], t) if t else 'never finished'}" for name, t, late in d["jobs"]]
    if d.get("runs"):
        R += ["", "Agent runs, last 30 hours (tokens of their helper agents not counted):"] + ["- " + x for x in d["runs"]]
    if d.get("fixes"):
        R += ["", "Daily fix run says:", d["fixes"]]
    R += ["", "Open reports:"] + [f"- #{r['id']} {r['t'][:10]} {r['text'][:140]}" for r in d["reports"]]
    R += ["", "Blocked for good on one route, not counted: " + ("; ".join(f"{block_name(r, s)} ({p}%)" for (r, s), (p, _) in sorted(d["known"].items())) or "none")]
    return "\n".join(R)


def self_check():
    tz = dt.timezone(dt.timedelta(hours=3, minutes=30))
    now = dt.datetime(2026, 12, 22, 12, 0, tzinfo=tz)
    at = lambda h, m=0, s=0: now.replace(hour=h, minute=m, second=s).isoformat()
    ev = [{"t": at(8), "k": "network", "first": True}, {"t": at(8, 1), "k": "up", "name": "VPN-A"}, {"t": at(8, 2), "k": "up", "name": " VPN-B"},
          {"t": at(9), "k": "exit", "name": "VPN-A", "status": 0},
          {"t": at(10), "k": "outage", "awakeSeconds": 20, "from": "VPN-B", "cause": "x", "how": "y", "to": "VPN-B"},
          {"t": at(11), "k": "outage", "awakeSeconds": 40, "from": "VPN-B", "cause": "x", "how": "y", "to": "VPN-B"},
          {"t": at(11, 30), "k": "ks.on", "name": "VPN-B"}]
    ck = [{"t": at(h, m), "target": "site-a", "ok": h != 10 or m % 2 == 0, "ms": 100, "via": "utun100", "route": "utun100"} for h in (9, 10, 11) for m in range(60)]
    assert connected(ev) == ["VPN-B"] and connected(ev, exact=True) == [" VPN-B"]
    assert tells(ev) and not tells([{"t": at(9), "k": "perf"}, {"t": at(9), "k": "network"}]) and not tells([])
    assert "remembered" in happened([{"t": at(9), "k": "smart.first", "name": "VPN-A", "ok": False, "failure": "x"}], [])[0]["words"]
    h = happened(ev, ck)
    assert h[0]["serious"] and "kill switch" in h[0]["words"], h
    assert next(g for g in h if "dropped" in g["words"])["count"] == 2, h
    lim = {w: (v, l) for w, v, l, _ in limits(ev, ck)}
    assert lim["Longest VPN drop"] == (40.0, 30.0) and lim["Back after sleep within"][0] is None and round(lim["Site checks that failed"][0], 1) == 16.7, lim
    rv = {"at": at(9), "public": "1.0.0", "waiting": [{"t": at(8), "title": "old <b>"}, {"t": at(11, 50), "title": "new"}]}
    r = road(rv, [("1.0.0.1", "2026-12-21 08:00:00"), ("1.0.0.2", "2026-12-22 09:00:00")], now)
    assert [x["hours"] for x in r] == [3.0, None], r
    j = {n.split(",")[0]: late for n, _, late in jobs(now, now - dt.timedelta(minutes=11), None, rv)}
    assert j["Site checker"] and not j["Daily review"], j
    assert "Daily fix run" in j, j
    assert not jobs(now, now - dt.timedelta(hours=8), now - dt.timedelta(minutes=2), rv)[0][2], "just woke up: not late yet"
    say = lambda k, **m: json.dumps(dict(type=k, timestamp=at(9, m.pop("minute", 0)), message=m))
    job = [say("user", content="[T3 Code: scheduled task x\nDaily FiveT fix run (scheduled"), say("assistant", minute=12, id="a", stop_reason="tool_use", usage={"output_tokens": 3000})]
    assert agent_run(job, now, now) == "12-22 09:00 fix run: still running, 12 min, 3k tokens written"
    assert "DID NOT FINISH" in agent_run(job, now - dt.timedelta(hours=1), now)
    done = job + [say("assistant", minute=20, id="b", stop_reason="end_turn", usage={"output_tokens": 1000}), json.dumps({"type": "cost-state", "totalCostUSD": 2.5})]
    assert agent_run(done, now, now) == "12-22 09:00 fix run: 20 min, 4k tokens written, 2.50 USD at list price"
    assert agent_run([say("user", content="hello")], now, now) is None
    d = dict(now=now, happened=h, limits=limits(ev, ck), known={("utun6", "site-b"): (0, 900)}, up=["VPN-B"], app="1.0.0.2", running=True,
             beta="1.0.0.2", since="2026-12-22 09:00:00", hours=3.0, verdict="NOT ENOUGH DATA", missed=["Longest VPN drop"], public="1.0.0", road=r,
             jobs=[("Site checker, x", now, False), ("Daily review, x", None, True)], failing=[], watched=1, on_vpn=True,
             reports=[{"id": 2, "t": at(7), "text": "site-c <slow>"}])
    T = text(d)
    assert "LATE Daily review" in T and "SERIOUS 1x" in T and "3.0 of 8 h" in T and "site-b over OpenVPN (utun6)" in T, T
    assert headline(d) == ("bad", "The kill switch blocked the internet for over 10 seconds.")
    assert headline(dict(d, happened=[]))[1] == "FiveT works. This job is late: Daily review."
    assert headline(dict(d, happened=[], jobs=[]))[0] == "ok" and headline(dict(d, running=False))[0] == "bad"
    empty = dict(d, happened=[], limits=limits([], []), known={}, up=[], beta=None, road=[], public=None, reports=[], jobs=[])
    assert text(empty) and "Daily fix run says" not in text(empty) and "Daily fix run says:\nfixed #1" in text(dict(empty, fixes="fixed #1"))
    print("status-panel self-check: ok")


def main():
    if "--self-check" in sys.argv:
        return self_check()
    if "--up" in sys.argv:
        events = br.diag_events((dt.date.today() - dt.timedelta(days=DAYS)).isoformat())
        print("\n".join(connected(events, exact=True)))
        return 0 if tells(events) else 1
    print(text(gather(dt.datetime.now().astimezone())))


if __name__ == "__main__":
    sys.exit(main())
