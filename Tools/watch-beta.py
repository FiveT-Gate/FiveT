#!/usr/bin/env python3
"""The alert rules for a FiveT beta: one line per event worth a look.

Tools/status-panel.py replays the last 24 hours through these rules for the daily report, without AI, and
groups the result. Run it live only while testing one thing, never as a standing Monitor: each line, and each
30-minute expiry, wakes a Claude session (227 wake-ups in the 3 days before 2026-12-23).

  python3 -u Tools/watch-beta.py          follow today's files, across midnight
  python3 Tools/watch-beta.py --self-check

Reads FiveT's diag lines (~/Library/Logs/fivet/diag) and the site checks of Tools/availability-watch.py
(~/Library/Logs/fivet/avail). Alerts on:
  - felt outages over 15 s, failovers, no-traffic runs (a WireGuard one apart: blocked UDP looks like that), tunnels that ended by themselves, FiveT giving up;
  - a VPN that carried nothing while NetBird still answered the check ("VPN EMPTY"), a check that could not tell ("UNSURE");
  - a kill switch block over 10 s; slow-VPN spells of 2 min or more (when they end);
  - Anti Ban: a leak (reachable over the Wi-Fi), a helper failure, switched on or off;
  - NetBird DNS not answering ("0/1") over 30 s, and when it is back; all its peers silent ("LINKS DEAD"); a wake that took over 10 s to bring a VPN back;
    FiveT quit or started; a new FiveT version installed (the watch itself may need an update);
  - changes the user made by hand (Tools/beta-review.py manual_action);
  - sites: down after 10 failed checks in a row (5 min), back, slow 3 checks in a row; at once, a filtered answer (the
    name gave the filter's address) and a site that moved to another tunnel (2 checks in a row on a new interface).
An outage during a background re-check (rescore.start/end) says so.
Restarts lose nothing: the read position of each file is kept in ~/.config/fivet/watch-beta.json.
Quiet otherwise: a felt outage under 15 s or a VPN switch's 2 s block is no alert.
"""
import datetime, importlib.util, json, os, plistlib, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
DIAG = os.path.expanduser("~/Library/Logs/fivet/diag")
AVAIL = os.path.expanduser("~/Library/Logs/fivet/avail")
STATE = os.path.expanduser("~/.config/fivet/watch-beta.json")
APP_PLIST = "/Applications/FiveT.app/Contents/Info.plist"
DOWN_AFTER, SLOW_AFTER, SLOW_MS, MOVED_AFTER = 10, 3, 3000, 2
SLOW_MS_DIRECT = 5000   # direct sites: the split hello adds ~0.5 s and big pages sit at 3-4 s (2026-12-21)
CHURN_QUIET = 300       # s after a VPN switch, wake or NetBird DNS change: smart DNS fallbacks are expected
PERF_CPU_PER_HOUR = 30   # FiveT alone: 1.1% of a core (40 s/h) with Detailed log on, the target after 1.34.3.3 is under 30
PERF_MB = 150            # Settings open adds ~40 MB to ~30; more than this at an hourly reading is worth a look

_spec = importlib.util.spec_from_file_location("beta_review", os.path.join(HERE, "beta-review.py"))
br = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(br)


def family(iface):
    """utun100 -> utun, ppp1 -> ppp: the numbers change with every reconnect, the kind of tunnel does not."""
    return (iface or "").rstrip("0123456789")


def _epoch(t):
    try:
        return datetime.datetime.fromisoformat(t).timestamp()
    except (TypeError, ValueError):
        return None


class Watch:
    def __init__(self):
        self.antiban = None          # last Anti Ban on/off seen
        self.serverless = None       # last Open Some Filtered Sites Directly on/off seen
        self.adblock = None          # last Block Ads and Trackers on/off seen
        self.types = {}              # V2Ray connection -> its server type ("WireGuard", "VLESS..."), since the WireGuard beta
        self.block = None            # (since, time text, name) of a kill switch block
        self.block_told = False
        self.nbdns = None            # (since, why) while NetBird's DNS does not answer
        self.nbdns_told = False
        self.rescoring = False       # a background re-check is running
        self.woke = None             # (wake time, network-up time or None) of the last wake
        self.held = None             # (VPN, seconds since its last try), when a network change after that wake was not followed at once
        self.nblink = None           # every connected NetBird peer is silent: [event time of the first look, told]
        self.churn = None            # event time of the last VPN up/down, wake, network or NetBird DNS change
        self.site = {}               # target -> dict(fails, slow, since, filtered, route, moved, count)
        self.drops = {}              # VPN -> event times of its last silences, to see drops that come on a timer
        self.timer_told = None       # event time of the last alert about them: once in 6 hours
        self.perf = None             # (event time, cpuSeconds) of FiveT's last hourly reading (since 1.34.3.3)

    # FiveT's own diag lines
    def diag(self, e, now=None):
        k, t, n = e.get("k"), e.get("t", "")[11:19], e.get("name", "")
        now = time.time() if now is None else now
        if k == "antiban.fail":
            return f"{t} ANTI BAN helper failed: {str(e.get('output'))[:100]}"
        if k == "antiban" and e.get("on") != self.antiban:
            was, self.antiban = self.antiban, e.get("on")
            if was is None:
                return None
            return f"{t} Anti Ban switched {'ON' if self.antiban else 'OFF'}" + (f" ({e.get('addresses')} addresses)" if self.antiban else "")
        if k == "v2ray.launch":
            out = []
            self.types[n] = e.get("type", "")
            if e.get("serverless") != self.serverless:
                was, self.serverless = self.serverless, e.get("serverless")
                if was is not None:
                    out.append(f"{t} Open Some Filtered Sites Directly {'ON' if self.serverless else 'OFF'} for {n}")
            if e.get("adblockWanted") and not e.get("adblock"):
                out.append(f"{t} AD BLOCKER is on but its list is not installed: {n} connected without it")
            elif "adblock" in e and e["adblock"] != self.adblock:
                was, self.adblock = self.adblock, e["adblock"]
                if was is not None:   # switched off by hand: most likely it broke a site
                    out.append(f"{t} Block Ads and Trackers {'ON' if self.adblock else 'OFF (did it break a site?)'} for {n}")
            return "\n".join(out) or None
        hand = br.manual_action(e)
        if hand:
            return f"{t} YOU (by hand): {hand}"
        if k == "rescore.start":
            self.rescoring = True
        if k == "rescore.end":
            self.rescoring = False
        if k == "netbird.dns":
            a = str(e.get("available"))
            if a == "0/1":
                self.nbdns, self.nbdns_told = (now, e.get("why") or ""), False
                return None
            was, told, self.nbdns = self.nbdns, self.nbdns_told, None
            return f"{t} NetBird DNS back after {now - was[0]:.0f}s" if was and told else None
        at = _epoch(e.get("t"))
        if k == "wake" or (k == "network" and e.get("first")):
            self.nblink = None   # a look from before a sleep or a restart says nothing about now
        if k == "netbird.link":
            # Every connected peer silent for 3 minutes, in two looks (one alone is a fresh wake): what NetBird carries hangs.
            if not int(e.get("silent", 0)) or str(e["silent"]) != str(e.get("peers")).split("/")[0]:
                self.nblink = None
                return None
            self.nblink = self.nblink or [at, False]
            if self.nblink[1] or at - self.nblink[0] < 25:
                return None
            self.nblink[1] = True
            return f"{t} NetBird LINKS DEAD: {e['silent']} of {e['peers']} peers silent, relays {e.get('relays')}, DNS {e.get('dns')}"
        if k in ("up", "exit", "disconnect", "wake", "network", "netbird.dns", "failover"):
            self.churn = at if at is not None else self.churn
        if k == "smartdns.fallback" and int(e.get("count", 0)) >= 10:
            if at is not None and self.churn is not None and at - self.churn < CHURN_QUIET:
                return None   # lookups cut off by the switch: expected, every one fell back and was answered
            return f"{t} smart DNS fell back to the normal DNS {e['count']} times ({', '.join(e.get('names') or [])}...)"
        if k == "smartdns.proxy.stuck":   # since 1.35.0.29; "smartdns.proxy" (replaced) is the normal case: quiet
            why = ", ".join(f"{r} {n}x" for r, n in (e.get("why") or {}).items())   # since the beta after 1.35.0.31 (report 38)
            return (f"{t} smart DNS could NOT get past the company proxy for {e.get('count')} names ({', '.join(e.get('names') or [])}...)"
                    + (f": the public DNS gave {why}" if why else ""))
        if k == "smartdns.proxy.withheld":   # report 38, since the beta after 1.35.0.34
            return f"{t} smart DNS held back the company proxy for {e.get('count')} names ({', '.join(e.get('names') or [])}...): the public DNS was silent, the app asks again"
        if k == "mcp.socket":   # report 42, since the beta after 1.35.0.34
            how = "removed" if e.get("why") == "gone" else "taken by another copy"
            return f"{t} command line socket {how}: " + ("FiveT listens again" if e.get("back") else "NOT BACK, assistants and the command line are cut off")
        if k == "netbird.dns.late":   # since the beta after 1.35.0.31 (report 30); no answer at all is told by dns_overdue
            return f"{t} NetBird DNS SLOW, not silent: it answered after {e['ms'] / 1000:.1f} s" if int(e.get("ms", -1)) >= 5000 else None
        if k == "dns.flush" and not e.get("ok"):
            if "noNames" in e:   # report 32
                return f"{t} DNS cache NOT emptied after a failed VPN check: the next VPNs may fail on the same remembered answer"
            return f"{t} DNS cache NOT emptied after {n} came up (helper older than v17?): blocked answers may stay cached"
        if k == "probe.around" and br.own_test(e):
            return None
        if k == "probe.around":   # since 1.34.3.9; FiveT writes "dead" once a minute and "unknown" once an hour at most
            return (f"{t} VPN EMPTY: it carried nothing while another tunnel still answered" if e.get("verdict") == "dead"
                    else f"{t} VPN CHECK UNSURE: too many of its sites go around the VPN")
        if k == "failover.none":   # since the beta after 1.35.0.29, once in 10 minutes at most
            return f"{t} NOWHERE TO GO: {n} is down and no other saved VPN is switched on in Smart Connect"
        if k == "restart" and "stopped answering" in str(e.get("reason")):
            self.drops[n] = (self.drops.get(n, []) + [at])[-3:]
            gap = br.on_a_timer(self.drops[n])
            if not gap or (self.timer_told and at - self.timer_told < 6 * 3600):
                return None
            self.timer_told = at
            return f"{t} DROPS ON A TIMER: {n} went silent every {gap / 60:.0f} min, a program on this Mac may do it"
        if k == "log.switch.off":
            return f"{t} {n} switched itself off (troubleshooting log costs CPU and disk)"
        if k == "perf":
            # FiveT's own CPU per hour from two hourly readings; cpuSeconds counts from launch, so a drop means a restart.
            was, self.perf = self.perf, (at, float(e.get("cpuSeconds", 0)))
            mb = float(e.get("footprintMB", 0))
            if was and at is not None and was[0] is not None and at > was[0] and self.perf[1] >= was[1]:
                per_hour = (self.perf[1] - was[1]) * 3600 / (at - was[0])
                if per_hour > PERF_CPU_PER_HOUR:
                    return (f"{t} FiveT busy: {per_hour:.0f} CPU s/hour (target under {PERF_CPU_PER_HOUR}), memory {mb:.0f} MB"
                            + (f", Settings {e['settings']}" if e.get("settings") else "")   # since 1.35.0.5
                            + (f", menu bar icon moved {float(e['iconSeconds']) / 60:.0f} min (NetBird {e.get('netbird') or 'not running'})"
                               if float(e.get("iconSeconds", 0)) >= 300 else ""))   # report 40, since the beta after 1.35.0.32
            return f"{t} FiveT memory high: {mb:.0f} MB" if mb > PERF_MB else None
        if k == "import.failed":   # since 1.35.0.5
            return f"{t} IMPORT FAILED{' from ' + e['host'] if e.get('host') else ''}: {e.get('reason')}"
        if k == "smart.end" and e.get("winner") in (e.get("sites") or {}):   # since 1.35.0.17
            ok, of = e["sites"][e["winner"]]
            better = [m for m, (o, a) in e["sites"].items() if o * 2 >= a]
            whole = [m for m, (o, a) in e["sites"].items() if o == a]
            if "youtu.be" in (e.get("closed") or {}).get(e["winner"], []) and whole:   # report 39, since the beta after 1.35.0.32
                return f"{t} SMART CONNECT CHOSE WRONG: {e['winner']} cuts YouTube, {whole[0]} opens every site"
            return f"{t} SMART CONNECT CHOSE WRONG: {e['winner']} opens {ok} of {of} sites, {better[0]} opens more" if ok * 2 < of and better else None
        if k == "smart.first" and not e.get("ok"):   # since 1.35.0.4: connected from memory before any test
            if e.get("login") and e.get("sent") is False:   # report 36: no login was used up, so it stays a choice
                return f"{t} Smart Connect's first pick {n} (OpenVPN) got no answer from its server ({e.get('failure')}): no login was sent, it stays in the test"
            if e.get("login"):   # since 1.35.0.8: one login a click, so the full test comes next
                return f"{t} Smart Connect's first pick {n} (OpenVPN, one login) did not work ({e.get('failure')}): it tests the others"
            return f"{t} Smart Connect's first pick {n} did not work ({e.get('failure')}): it tries the next one"
        if k == "retry.failed" and e.get("count") == 2:   # report 35; retry.skip is counted by the review
            return f"{t} {n}'s own retry failed 2 times in a row: for 3 days its drops go straight to the next VPN"
        if k == "start.failed" and e.get("count") == 2:   # report 43, since the beta after 1.35.0.33
            return f"{t} {n} gave no answer 2 times in a row while another VPN worked: for 3 days a failover takes it last"
        if k == "dns.primary" and e.get("way") == "tunnel":   # report 30, since the beta after 1.35.0.33
            if not e.get("ok", True):
                return f"{t} NO DNS THROUGH THE VPN: {n}'s DNS could not be set ({e.get('why')})"
            return None if e.get("why") in ("network changed", "no answer yet") else f"{t} {n} took the default route, so NetBird builds its links again ({e.get('why')})"
        if k == "dns.primary.blamed":
            return f"{t} names failed with Wi-Fi as the main network and worked with the tunnel ({e.get('count')} time(s); after 2 FiveT keeps to the tunnel)"
        if k == "server.repair" and e.get("worked"):   # since 1.35.0.8
            return f"{t} {n} did not answer as saved, it does with the {e['worked']} handshake: used on this network for 7 days"
        if k == "share" and "Port" in str(e.get("why")):   # since 1.35.0.8
            return f"{t} Share VPN cannot start: {e['why']}"
        if k == "line.close" and e.get("why") == "lost":   # since the beta after 1.36.1.1
            return f"{t} SIDE LINE LOST: {n}'s line through {e.get('server')} stopped after {e.get('minutes')} min, before its time limit"
        if k == "network.rule" and e.get("did"):   # since 1.35.0.8
            return f"{t} the rule of this network was followed: {e.get('action')} {n or ''}".rstrip()
        if k == "smart.kept.skip":
            return f"{t} Smart Connect left {n} alone: its last login was refused (click it yourself once the password is right)"
        if k == "wake" and at is not None and (self.woke is None or self.woke[0] != at):
            self.woke, self.held = (at, at if e.get("networkUp", True) else None), None
        if k == "network.early" and not (e.get("nameNotFound") and not e.get("used")):   # report 41, since the beta after 1.35.0.32
            self.held = (e.get("name"), float(e.get("since", 0)))
        if k == "network" and e.get("online") and self.woke and self.woke[1] is None and at is not None:
            self.woke = (self.woke[0], at)
        if k == "wake.recovered":
            s, wait = float(e.get("seconds", 0)), 0.0
            if self.woke and self.woke[1] is not None:
                wait = max(0.0, self.woke[1] - self.woke[0])   # joining Wi-Fi is not FiveT's to speed up
            self.woke = None
            if s - wait > 10:
                more = f", network took {wait:.0f}s of it" if wait else ""
                if self.held and self.held[0] == e.get("name"):
                    more += f", a network change {self.held[1]:.0f}s after the last try was held back"
                return f"{t} slow after wake: {n} back in {s:.0f}s ({e.get('how')}{more})"
        if k == "disconnect.all" and "AppDelegate" in (e.get("from") or ""):
            return f"{t} FiveT quit (tunnels {e.get('sessions')})"
        if k == "network" and e.get("first"):
            return f"{t} FiveT started"
        if k == "outage" and float(e.get("seconds", 0)) - float(e.get("awakeSeconds", 0)) > 60:
            return None   # it ran through a sleep: not felt (the review leaves it out too)
        felt = float(e.get("awakeSeconds", 0)) - float(e.get("offlineSeconds", 0))   # without any network is no drop (as in the review)
        if k == "outage" and felt > 15:
            return (f"{t} outage {felt:.0f}s on {e.get('from')}: {e.get('cause')} -> {e.get('how')} {e.get('to')}"
                    + (" (during background re-check)" if self.rescoring else ""))
        if k == "ks.on" and not e.get("wasOn"):
            self.block, self.block_told = (now, t, n), False
            return None
        if k == "ks.off":
            was, self.block = self.block, None
            return f"{t} kill switch block lifted after {now - was[0]:.0f}s" if was and now - was[0] > 10 else None
        if k == "slow.shadow":
            if e.get("state") == "end" and float(e.get("seconds", 0)) >= 120:
                return f"{t} {n} was slow {float(e['seconds']) / 60:.1f} min ({e.get('why')})"
            return None
        if k == "v2ray.notraffic" and self.types.get(n) in ("WireGuard", "AmneziaWG"):
            return f"{t} {self.types[n].upper()} got no answer: {n} (its server is down, or this network blocks UDP)"
        if k in ("v2ray.notraffic", "gave.up", "failover"):
            rest = {x: y for x, y in e.items() if x not in ("t", "up", "k")}
            return f"{t} {k} {json.dumps(rest, ensure_ascii=False)[:200]}"
        if k == "exit" and not e.get("stopRequested") and e.get("status", 0) != 0:
            return f"{t} {n} ended by itself: {str(e.get('lastError'))[:120]}"
        return None

    def block_overdue(self, now=None):
        now = time.time() if now is None else now
        if self.block and not self.block_told and now - self.block[0] > 10:
            self.block_told = True
            return f"{self.block[1]} kill switch BLOCKING over 10 s ({self.block[2]})"
        return None

    def dns_overdue(self, now=None):
        now = time.time() if now is None else now
        if self.nbdns and not self.nbdns_told and now - self.nbdns[0] > 30:
            self.nbdns_told = True
            return f"{time.strftime('%H:%M:%S', time.localtime(now))} NetBird DNS NOT ANSWERING over 30 s" + (f" ({self.nbdns[1]})" if self.nbdns[1] else "")
        return None

    # Tools/availability-watch.py's site checks
    def avail(self, e):
        n, t = e["target"], e["t"][11:19]
        if n.startswith("anti-ban "):
            return None if e["ok"] else f"{t} ANTI BAN LEAK: {n[9:]} reachable without the VPN ({e.get('err', '')})"
        if n == "youtube video":   # one check in 3 hours: the first failure already counts
            return None if e["ok"] else f"{t} YOUTUBE VIDEOS CANNOT PLAY: no video server answered (near {e.get('near')}, Google's {e.get('why')})"
        lab = n + (" [direct]" if e.get("direct") else "")
        s = self.site.setdefault(n, dict(fails=0, slow=0, since=None, filtered=False, route=None, moved=None, count=0))
        out = []
        r = e.get("route")
        if r and family(r) != family(s["route"]):
            if s["route"] is None:
                s["route"] = r
            else:
                s["count"] = s["count"] + 1 if s["moved"] == family(r) else 1
                s["moved"] = family(r)
                if s["count"] >= MOVED_AFTER:
                    out.append(f"{t} SITE ROUTE {n} now via {r} (was {s['route']})")
                    s["route"], s["moved"], s["count"] = r, None, 0
        elif r:
            s["route"], s["moved"], s["count"] = r, None, 0
        if not e["ok"]:
            s["fails"] += 1
            s["since"] = s["since"] or t
            if e.get("why") == "filtered" and not s["filtered"]:
                s["filtered"] = True
                out.append(f"{t} SITE FILTERED {lab}: its name gave the filter's address {e.get('ip')} (via {r or e.get('via')})")
            if e.get("direct") and family(r) == "utun" and "alert protocol version" in e.get("err", "") and s.get("faked") != e["t"][:13]:
                s["faked"] = e["t"][:13]   # once an hour: such a line fails and opens by turns
                out.append(f"{t} SITE FAKED {lab}: the filter answered in its place (report 45; route {r})")
            if s["fails"] == DOWN_AFTER:
                out.append(f"{t} SITE DOWN {lab} since {s['since']}: {e.get('why') or ''} {e.get('err', '')[:80]} (route {r}, default {e.get('via')})")
        else:
            if s["fails"] >= DOWN_AFTER:
                out.append(f"{t} site back {lab} (down since {s['since']}, {s['fails']} failed checks, via {r})")
            s["fails"], s["since"], s["filtered"] = 0, None, False
            limit = SLOW_MS_DIRECT if e.get("direct") else SLOW_MS
            s["slow"] = s["slow"] + 1 if e["ms"] > limit else 0
            if s["slow"] == SLOW_AFTER:
                out.append(f"{t} SITE SLOW {lab}: {SLOW_AFTER} checks over {limit / 1000:g} s, last {e['ms']} ms (via {r})")
        return "\n".join(out) or None


def load_state():
    try:
        return json.load(open(STATE))
    except (OSError, ValueError):
        return {}


def save_key(key, value):
    state = load_state()
    state[key] = value
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    json.dump(state, open(STATE, "w"))


class Follow:
    """Today's file in a folder (prefix-YYYY-MM-DD.jsonl), moving to the next day's at midnight. It starts where the last
    run stopped (position kept in STATE) so a restart loses no line; with no usable position, at the end."""

    def __init__(self, folder, prefix):
        self.folder, self.prefix, self.path, self.f = folder, prefix, None, None
        self.saved = load_state().get(prefix) or {}

    def lines(self):
        want = os.path.join(self.folder, f"{self.prefix}-{datetime.date.today().isoformat()}.jsonl")
        if want != self.path and os.path.exists(want):
            first = self.path is None
            self.path, self.f = want, open(want, "rb")
            if first:
                resume = self.saved.get("path") == want and self.saved.get("offset", 0) <= os.path.getsize(want)
                self.f.seek(self.saved["offset"] if resume else 0, os.SEEK_SET if resume else os.SEEK_END)
        while self.f:
            raw = self.f.readline()
            if not raw.endswith(b"\n"):   # nothing, or a half-written line: wait for the rest
                self.f.seek(-len(raw), os.SEEK_CUR)
                return
            try:
                yield json.loads(raw.decode(errors="replace"))
            except ValueError:
                continue

    def save(self):
        """Keep the read position (this prefix only: the other Follow has its own key)."""
        if not self.f:
            return
        save_key(self.prefix, {"path": self.path, "offset": self.f.tell()})


def app_version():
    try:
        with open(APP_PLIST, "rb") as f:
            return plistlib.load(f).get("CFBundleShortVersionString")
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None


def self_check():
    w = Watch()
    site = lambda ok, route, why=None, ip="1.1.1.1": {"t": "2026-12-20T05:00:00", "target": "x", "ok": ok, "ms": 200,
                                                     "route": route, "why": why, "ip": ip, "via": "utun100"}
    assert w.avail(site(True, "ppp0")) is None                       # the first route is learned, no alert
    assert w.avail(site(True, "ppp1")) is None                       # same kind of tunnel, new number: no alert
    assert w.avail(site(True, "utun100")) is None                    # one check on another tunnel: not yet
    assert "SITE ROUTE" in (w.avail(site(True, "utun100")) or "")    # the second one is a move
    assert "SITE FILTERED" in (w.avail(site(False, "utun100", "filtered", "10.10.34.36")) or "")
    assert w.avail(site(False, "utun100", "filtered", "10.10.34.36")) is None   # told once per run of failures
    for _ in range(DOWN_AFTER - 3):
        w.avail(site(False, "utun100", "timeout"))
    assert "SITE DOWN" in (w.avail(site(False, "utun100", "timeout")) or "")
    assert "site back" in (w.avail(site(True, "utun100")) or "")
    d = lambda ok: {**site(ok, "utun100", None if ok else "timeout"), "target": "y", "direct": True}
    assert "SITE SLOW y [direct]" in "".join(w.avail({**d(True), "ms": 6000}) or "" for _ in range(SLOW_AFTER))
    assert "SITE DOWN y [direct]" in "".join(w.avail(d(False)) or "" for _ in range(DOWN_AFTER))
    assert "site back y [direct]" in (w.avail(d(True)) or "")
    fake = {**d(False), "why": "tls", "err": "curl: (35) tlsv1 alert protocol version"}
    assert "SITE FAKED y [direct]" in (w.avail(fake) or "") and w.avail(fake) is None
    assert w.avail(d(True)) is None and w.avail(fake) is None   # opens and fails by turns: told once an hour
    later = {**fake, "t": fake["t"][:11] + "23" + fake["t"][13:]}
    assert not any("SITE FAKED" in (w.avail(x) or "") for x in ({**later, "direct": False}, {**later, "route": "en0"})) and "SITE FAKED" in (w.avail(later) or "")
    vid = {**d(False), "target": "youtube video", "near": "refused", "why": "refused"}
    assert "CANNOT PLAY" in (w.avail(vid) or "") and w.avail({**vid, "ok": True}) is None
    w.diag({"k": "v2ray.launch", "t": "2026-12-20T05:00:00", "name": "W", "type": "WireGuard"})
    assert "WIREGUARD got no answer: W" in w.diag({"k": "v2ray.notraffic", "t": "2026-12-20T05:00:20", "name": "W"})
    assert "v2ray.notraffic" in w.diag({"k": "v2ray.notraffic", "t": "2026-12-20T05:00:20", "name": "A"})
    w = Watch()
    sl = lambda on: {"k": "v2ray.launch", "t": "2026-12-20T05:00:00", "name": "A", "serverless": on}
    assert w.diag(sl(False)) is None and w.diag(sl(False)) is None
    assert "Open Some Filtered Sites Directly ON for A" in (w.diag(sl(True)) or "") and "OFF for A" in (w.diag(sl(False)) or "")
    ab = lambda on, want=True: {"k": "v2ray.launch", "t": "2026-12-20T05:00:00", "name": "A", "serverless": False, "adblock": on, "adblockWanted": want}
    assert w.diag(ab(True)) is None and "break a site" in (w.diag(ab(False, False)) or "") and "Trackers ON" in (w.diag(ab(True)) or "")
    assert "list is not installed" in (w.diag(ab(False)) or "")
    assert "LEAK" in (w.avail({"t": "2026-12-20T05:00:00", "target": "anti-ban en0 a.example", "ok": False}) or "")
    assert w.diag({"k": "ks.on", "t": "2026-12-20T05:00:00", "name": "A"}, now=0) is None
    sc = lambda win: {"k": "smart.end", "t": "2026-12-24T05:00:00", "winner": win, "sites": {"A": [0, 7], "B": [5, 7]}}
    assert w.diag(sc("B"), now=0) is None and "CHOSE WRONG: A opens 0 of 7" in (w.diag(sc("A"), now=0) or "")
    yt = lambda win: {**sc(win), "sites": {"A": [7, 8], "B": [8, 8]}, "closed": {"A": ["youtu.be"]}}
    assert w.diag(yt("B"), now=0) is None and "A cuts YouTube, B opens every site" in (w.diag(yt("A"), now=0) or "")
    fp = lambda ok: {"k": "smart.first", "t": "2026-12-24T05:00:00", "name": "A", "ok": ok, "failure": "Did not connect in time"}
    assert w.diag(fp(True), now=0) is None and "first pick A did not work" in (w.diag(fp(False), now=0) or "")
    assert all("one login" in (w.diag({**fp(False), "login": True, **more}, now=0) or "") for more in ({}, {"sent": True}))
    assert "stays in the test" in (w.diag({**fp(False), "login": True, "sent": False}, now=0) or "")
    # Quiet on purpose, also since the early ask shortens the recheck (reports 46 and 51): the restart that may follow is told, the review counts.
    assert w.diag({"k": "probe.early", "t": "2026-12-27T05:00:00", "name": "A", "ok": False, "ms": 3500}, now=0) is None
    rf = lambda n: w.diag({"k": "retry.failed", "t": "2026-12-27T05:00:00", "name": "A", "count": n}, now=0)
    assert rf(1) is None and "straight to the next VPN" in (rf(2) or "") and rf(3) is None
    sf = lambda n: w.diag({"k": "start.failed", "t": "2026-12-29T05:00:00", "name": "A", "count": n}, now=0)
    assert sf(1) is None and "takes it last" in (sf(2) or "") and sf(3) is None
    dp = lambda **more: w.diag({"k": "dns.primary", "t": "2026-12-29T05:00:00", "name": "A", **more}, now=0)
    assert dp(way="network") is None and dp(way="tunnel", why="network changed", ok=True) is None
    assert "default route" in (dp(way="tunnel", why="helper: old (2)", ok=True) or "") and "NO DNS" in (dp(way="tunnel", why="network changed", ok=False) or "")
    assert "worked with the tunnel (1 time" in (w.diag({"k": "dns.primary.blamed", "t": "2026-12-29T05:00:00", "count": 1}, now=0) or "")
    rp = lambda worked: {"k": "server.repair", "t": "2026-12-24T05:00:00", "name": "A", "tried": ["safari"], "worked": worked}
    assert w.diag(rp(""), now=0) is None and "safari handshake" in (w.diag(rp("safari"), now=0) or "")
    lc = lambda why: w.diag({"k": "line.close", "t": "2027-01-02T05:00:00", "name": "A", "server": "Berlin", "why": why, "minutes": 7}, now=0)
    assert all(lc(why) is None for why in ("asked", "time limit", "quit")) and "SIDE LINE LOST: A's line through Berlin stopped after 7 min" in (lc("lost") or "")
    assert w.block_overdue(now=5) is None and "BLOCKING" in (w.block_overdue(now=11) or "")
    assert "lifted after 12s" in (w.diag({"k": "ks.off", "t": "2026-12-20T05:00:12"}, now=12) or "")
    assert w.diag({"k": "outage", "t": "x" * 19, "awakeSeconds": 9}) is None
    assert "outage 20s" in (w.diag({"k": "outage", "t": "x" * 19, "awakeSeconds": 20, "from": "A"}) or "")
    assert w.diag({"k": "outage", "t": "x" * 19, "awakeSeconds": 41283, "offlineSeconds": 41277, "from": "A"}) is None
    assert "outage 20s" in (w.diag({"k": "outage", "t": "x" * 19, "awakeSeconds": 50, "offlineSeconds": 30, "from": "A"}) or "")
    assert w.diag({"k": "outage", "t": "x" * 19, "awakeSeconds": 64, "seconds": 900, "from": "A"}) is None
    nb = lambda a, why=None: {"k": "netbird.dns", "t": "2026-12-20T05:00:00", "available": a, "why": why}
    assert w.diag(nb("0/1", "timeout"), now=100) is None and w.dns_overdue(now=120) is None
    told = w.dns_overdue(now=131) or ""   # its own time, not the clock's: the daily report replays the last 24 hours
    assert "over 30 s (timeout)" in told and told.startswith(time.strftime("%H:%M:%S", time.localtime(131))) and w.dns_overdue(now=140) is None
    assert "back after 45s" in (w.diag(nb("1/1"), now=145) or "") and w.diag(nb("1/1"), now=150) is None
    w.diag(nb("0/1"), now=200)
    assert w.diag(nb("1/1"), now=210) is None                        # back before the alert: quiet
    ln = lambda at, silent: w.diag({"k": "netbird.link", "t": f"2026-12-20T05:{at}", "dns": "0/1", "silent": silent, "peers": "5/6", "relays": "2/2"})
    assert ln("00:00", 0) is None and ln("00:30", 1) is None and ln("01:00", 5) is None                  # one look: maybe a fresh wake
    assert "LINKS DEAD: 5 of 5/6 peers" in (ln("01:30", 5) or "") and ln("02:00", 5) is None             # told once
    w.diag({"k": "network", "t": "2026-12-20T05:02:10", "first": True})                                  # FiveT restarted
    assert ln("02:20", 5) is None and "LINKS DEAD" in (ln("02:50", 5) or "") and ln("03:20", 0) is None
    assert ln("03:50", 5) is None and w.diag({"k": "wake", "t": "2026-12-20T09:00:00"}) is None and ln("59:00", 5) is None   # slept in between
    ts = "2026-12-20T05:00:00"
    fb = lambda n: {"k": "smartdns.fallback", "t": ts, "count": n, "names": ["a.example", "b.example"]}
    w.churn = None
    pf = lambda at, cpu, mb=40: {"k": "perf", "t": at, "cpuSeconds": cpu, "footprintMB": mb}
    assert w.diag(pf("2026-12-20T05:00:00", 100)) is None and w.diag(pf("2026-12-20T06:00:00", 120)) is None
    assert "40 CPU s/hour" in (w.diag(pf("2026-12-20T07:00:00", 160)) or "")
    assert "Settings sso, out of sight" in (w.diag({**pf("2026-12-20T07:30:00", 1000), "settings": "sso, out of sight"}) or "")
    assert "icon moved 55 min (NetBird Connecting)" in (w.diag({**pf("2026-12-20T07:40:00", 2000), "iconSeconds": 3300, "netbird": "Connecting"}) or "")
    assert "icon" not in (w.diag({**pf("2026-12-20T07:50:00", 3000), "iconSeconds": 60, "netbird": "Connecting"}) or "icon")
    imp = lambda host: w.diag({"k": "import.failed", "t": ts, "host": host, "reason": "it answered 404"})
    assert imp("a.example") == "05:00:00 IMPORT FAILED from a.example: it answered 404" and imp("") == "05:00:00 IMPORT FAILED: it answered 404"
    assert w.diag(pf("2026-12-20T08:00:00", 5)) is None                           # restarted: no rate from two launches
    assert "memory high: 200 MB" in (w.diag(pf("2026-12-20T09:00:00", 6, 200)) or "")
    pa = lambda v: w.diag({"k": "probe.around", "t": ts, "verdict": v, "from": ["100.92.0.9"], "asked": 3}) or ""
    assert w.diag({"k": "probe.around", "t": ts, "verdict": "dead", "from": ["127.0.0.1"], "asked": 3}) is None
    assert "VPN EMPTY" in pa("dead") and "UNSURE" in pa("unknown")
    assert "NOWHERE TO GO: A is down" in w.diag({"k": "failover.none", "t": ts, "name": "A", "switchedOff": 4})
    dr = lambda m: w.diag({"k": "restart", "t": f"2026-12-20T05:{m:02d}:57", "name": "A", "reason": "tunnel stopped answering (x)"})
    assert dr(0) is None and dr(11) is None and "silent every 11 min" in (dr(22) or "") and dr(33) is None and dr(40) is None   # told once
    assert "switched itself off" in (w.diag({"k": "log.switch.off", "t": ts, "name": "Detailed log"}) or "")
    assert w.diag(fb(9)) is None and "fell back to the normal DNS 10 times (a.example, b.example...)" in (w.diag(fb(10)) or "")
    assert "SITE SLOW" not in "".join(w.avail({**d(True), "ms": 4500}) or "" for _ in range(SLOW_AFTER))   # direct: 5 s line
    w.diag({"k": "up", "t": "2026-12-20T04:58:00", "name": "A"})
    assert w.diag(fb(30)) is None                                    # 2 min after a switch: quiet
    w.diag({"k": "up", "t": "2026-12-20T04:50:00", "name": "A"})
    assert "30 times" in (w.diag(fb(30)) or "")                      # 10 min after: told
    assert "slow after wake: A back in 12s (probe)" in (w.diag({"k": "wake.recovered", "t": ts, "name": "A", "how": "probe", "seconds": 12}) or "")
    assert w.diag({"k": "wake.recovered", "t": ts, "name": "A", "seconds": 9}) is None
    late_net = lambda at, used, other="A": [w.diag(e) for e in ({"k": "wake", "t": at + ":00"}, {"k": "network.early", "t": at + ":02", "name": other, "since": 2.3, "nameNotFound": True, "used": used},
                                                    {"k": "wake.recovered", "t": at + ":13", "name": "A", "how": "up", "seconds": 13})][-1] or ""
    assert "2s after the last try was held back" in late_net("2026-12-20T05:01", True) and "held" not in (late_net("2026-12-20T05:02", False) or "held")
    assert "slow after wake: A" in late_net("2026-12-20T05:03", True, "B") and "held" not in late_net("2026-12-20T05:04", True, "B")   # another VPN's
    assert "after A came up" in (w.diag({"k": "dns.flush", "t": ts, "name": "A", "ok": False}) or "")
    assert "failed VPN check" in (w.diag({"k": "dns.flush", "t": ts, "noNames": 2, "ok": False}) or "")
    assert "company proxy for 3 names (a.example, b.example...)" in (w.diag({**fb(3), "k": "smartdns.proxy.stuck"}) or "")
    assert (w.diag({**fb(3), "k": "smartdns.proxy.stuck", "why": {"no answer": 2, "error 2": 1}}) or "").endswith("the public DNS gave no answer 2x, error 2 1x")
    assert w.diag({**fb(30), "k": "smartdns.proxy"}) is None
    assert "held back the company proxy for 3 names" in (w.diag({**fb(3), "k": "smartdns.proxy.withheld"}) or "")
    ms = lambda why, back: w.diag({"k": "mcp.socket", "t": ts, "why": why, "back": back}) or ""
    assert ms("other", True).endswith("taken by another copy: FiveT listens again") and "removed: NOT BACK" in ms("gone", False)
    late = lambda ms: w.diag({"k": "netbird.dns.late", "t": ts, "ms": ms})
    assert "SLOW, not silent: it answered after 6.2 s" in (late(6200) or "") and late(2300) is None and late(-1) is None
    assert w.diag({"k": "dns.flush", "t": ts, "name": "A", "ok": True}) is None
    w.diag({"k": "wake", "t": "2026-12-20T05:10:35", "networkUp": False})
    w.diag({"k": "network", "t": "2026-12-20T05:11:00", "online": True})
    assert w.diag({"k": "wake.recovered", "t": "2026-12-20T05:11:08", "name": "A", "seconds": 32}) is None   # 7 s after the network
    assert "FiveT quit (tunnels ['A'])" in (w.diag({"k": "disconnect.all", "t": ts, "from": "fivet/AppDelegate.swift:1", "sessions": ["A"]}) or "")
    assert "FiveT started" in (w.diag({"k": "network", "t": ts, "first": True}) or "")
    assert w.diag({"k": "network", "t": ts, "first": False}) is None
    out = {"k": "outage", "t": ts, "awakeSeconds": 20, "from": "A"}
    w.diag({"k": "rescore.start", "t": ts})
    assert "(during background re-check)" in (w.diag(out) or "")
    w.diag({"k": "rescore.end", "t": ts})
    assert "re-check" not in (w.diag(out) or "")
    print("watch-beta self-check: ok")


def main():
    if "--self-check" in sys.argv:
        return self_check()
    w, diag, avail = Watch(), Follow(DIAG, "diag"), Follow(AVAIL, "avail")
    w.site = load_state().get("sites") or {}   # a site already told DOWN is not told again after a restart
    w.perf = tuple(load_state().get("perf") or ()) or None   # the last hourly reading: a restart must not lose the CPU rate
    version, checked = app_version(), time.time()
    while True:
        if time.time() - checked >= 60:
            checked, new = time.time(), app_version()
            if new and version and new != version:
                print(f"{time.strftime('%H:%M:%S')} NEW VERSION installed {new}: update watch-beta.py / beta-review.py for its changes "
                      "(knowledge/smart-connect-reliability.md, Beta monitoring)", flush=True)
            version = new or version
        for e in avail.lines():
            msg = w.avail(e)
            if msg:
                print(msg, flush=True)
        busy = False
        for e in diag.lines():
            busy = True
            msg = w.diag(e)
            if msg:
                print(msg, flush=True)
        for msg in (w.block_overdue(), w.dns_overdue()):
            if msg:
                print(msg, flush=True)
        avail.save()
        diag.save()
        save_key("sites", w.site)
        save_key("perf", list(w.perf) if w.perf else None)
        if not busy:
            time.sleep(1)


if __name__ == "__main__":
    main()
