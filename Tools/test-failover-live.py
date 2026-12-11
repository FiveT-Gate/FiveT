#!/usr/bin/env python3 -I
"""Reads FiveT's real event log and judges the failover and watchdog scenarios that happened.

  python3 -I Tools/test-failover-live.py [--since "YYYY-MM-DD HH:MM:SS"] [--hours N] [--log FILE]

Needs a real Mac with VPNs that drop (see knowledge/feature-testing.md); prints PASS/FAIL/INFO per scenario and
exits 1 on any FAIL. No passwords are in the log. Default window: the last 3 hours.
"""
import re, sys, argparse, os
from datetime import datetime, timedelta

ap = argparse.ArgumentParser()
ap.add_argument("--since"); ap.add_argument("--hours", type=float, default=3)
ap.add_argument("--log", default=os.path.expanduser("~/Library/Logs/fivet/journal/fivet.log"))
a = ap.parse_args()
since = datetime.strptime(a.since, "%Y-%m-%d %H:%M:%S") if a.since else datetime.now() - timedelta(hours=a.hours)
LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (INFO|ERROR|WARN\w*)\s+(.*)$")
ev = []
for f in (a.log + ".1", a.log):
    if os.path.exists(f):
        for l in open(f, errors="replace"):
            m = LINE.match(l.rstrip("\n"))
            if m:
                t = datetime.strptime(m[1], "%Y-%m-%d %H:%M:%S")
                if t >= since: ev.append((t, m[3]))
ev.sort(key=lambda e: e[0])
fails = 0
def out(ok, what):
    global fails
    print(("PASS " if ok else "FAIL ") + what); fails += 0 if ok else 1
def info(what): print("INFO " + what)

restarts = []   # (t, vpn)  watchdog gave up on the tunnel
switches = []   # (t, vpn_from, vpn_to)
silent = []     # (t, vpn, n)
blocks = []     # [start, end|None]
reconn = []
for t, m in ev:
    if x := re.match(r"\[(.+?)\] tunnel stopped answering", m): restarts.append((t, x[1]))
    if x := re.match(r"\[(.+?)\] went silent (\d+) times", m): silent.append((t, x[1], int(x[2])))
    if x := re.match(r"\[(.+?)\] still down after \d+ tries; failing over to (.+)$", m): switches.append((t, x[1], x[2]))
    if x := re.match(r"\[(.+?)\] reconnected after", m): reconn.append(t)
    if "kill switch: the Mac's internet is blocked" in m: blocks.append([t, None])
    if "kill switch: the Mac's internet is open again" in m and blocks and blocks[-1][1] is None: blocks[-1][1] = t

if not ev: print("no log lines in the window"); sys.exit(2)
info(f"window {ev[0][0]} .. {ev[-1][0]} ({(ev[-1][0]-ev[0][0]).total_seconds()/60:.0f} min), {len(restarts)} watchdog restarts, {len(switches)} switches")

# S1: three restarts of one VPN in 20 min must end in a switch (when a switch was possible).
missed = 0
for i, (t, v) in enumerate(restarts):
    n = sum(1 for (t2, v2) in restarts[:i+1] if v2 == v and (t - t2).total_seconds() < 1200)
    cooled = any(0 <= (t - s[0]).total_seconds() < 300 for s in switches)
    if n >= 3 and not cooled and t > since:
        if not any(0 <= (s[0] - t).total_seconds() <= 30 for s in switches): missed += 1
out(missed == 0, f"S1 3 restarts in 20 min lead to a switch ({missed} missed)")
# S2: no switch within 5 min of another one.
close = [(s1, s2) for s1, s2 in zip(switches, switches[1:]) if (s2[0] - s1[0]).total_seconds() < 300]
out(not close, f"S2 cooldown: no two switches within 5 min ({len(close)} found)")
# S3: every switch has 3+ restarts of that VPN in the 20 min before it, or 3 failed reconnects.
bad = 0
for t, v, to in switches:
    n = sum(1 for (t2, v2) in restarts if v2 == v and 0 <= (t - t2).total_seconds() < 1200)
    fr = sum(1 for (t2, m) in ev if 0 <= (t - t2).total_seconds() < 300 and re.search(rf"\[{re.escape(v)}\] reconnect attempt \d+ failed", m))
    if n < 3 and fr < 3: bad += 1
out(bad == 0, f"S3 no switch without a reason ({bad} unexplained)")
# S4: a switch never goes back to the same VPN, and lands on a VPN that connects.
same = [s for s in switches if s[1] == s[2]]
out(not same, f"S4 a switch goes to a different VPN ({len(same)} to itself)")
for t, v, to in switches:
    ok = any(0 <= (r - t).total_seconds() < 90 for r in reconn) or any(re.search(rf"\[{re.escape(to)}\].*(carries traffic|reconnected)", m) and 0 <= (t2 - t).total_seconds() < 90 for t2, m in ev)
    out(ok, f"S4b after {t:%H:%M:%S} {v} -> {to}: the new VPN carried traffic within 90 s")
# S8: kill switch during a switch: the block stays until the NEW VPN carries traffic (no leak), and it opens after.
for t, v, to in switches:
    win = [(t2, m) for t2, m in ev if 0 <= (t2 - t).total_seconds() <= 120]
    up = next((t2 for t2, m in win if re.search(rf"\[{re.escape(to)}\] (the server carries traffic|tunnel \S+ )", m)), None)
    opened = next((t2 for t2, m in win if "internet is open again" in m), None)
    guarded = any("blocking the Mac's internet before" in m or "internet is blocked" in m for _, m in win)
    if not guarded:
        info(f"S8 {t:%H:%M:%S} {v} -> {to}: kill switch not engaged (setting off, or no block lines): nothing to check")
        continue
    out(up is not None, f"S8a {t:%H:%M:%S} {v} -> {to}: the new VPN came up while the block was on")
    out(not (opened and up and opened < up), f"S8b {t:%H:%M:%S}: internet stayed blocked until {to} was up (no leak)")
    out(opened is not None, f"S8c {t:%H:%M:%S}: the block was lifted after {to} came up")
    order = [m for _, m in win if "went silent" in m or "failing over" in m or "switching from" in m]
    info(f"S8 order: {' | '.join(o[:50] for o in order)}")
# S5: the kill switch never stays on: each block ends, and how long.
stuck = [b for b in blocks[:-1] if b[1] is None]
durs = [(b[1] - b[0]).total_seconds() for b in blocks if b[1]]
out(not stuck, f"S5 every kill-switch block ended ({len(stuck)} stuck)")
if durs:
    out(max(durs) <= 120, f"S5b longest internet cut {max(durs):.0f} s (limit 120 s); average {sum(durs)/len(durs):.0f} s over {len(durs)} cuts")
# S6: a restart brings the VPN back (a reconnect follows each restart within 2 min, or a switch did).
lost = 0
for t, v in restarts:
    if t + timedelta(minutes=2) > ev[-1][0]: continue
    if not any(0 <= (r - t).total_seconds() <= 120 for r in reconn) and not any(0 <= (s[0] - t).total_seconds() <= 120 for s in switches): lost += 1
out(lost == 0, f"S6 every restart came back within 2 min ({lost} did not)")
# S7: stability: restarts per hour for the whole window and per VPN.
hrs = max((ev[-1][0] - ev[0][0]).total_seconds() / 3600, 0.01)
for v in sorted({v for _, v in restarts}):
    n = sum(1 for _, v2 in restarts if v2 == v)
    info(f"S7 {v}: {n} restarts, {n/hrs:.1f} per hour")
sys.exit(1 if fails else 0)
