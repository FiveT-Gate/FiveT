#!/usr/bin/env python3
"""Review of a beta period before a release: what FiveT's journal and crash reports say since a date.

  python3 Tools/beta-review.py [--since 2026-12-04]      (default: the last 7 days)

Reads ~/Library/Logs/fivet/journal/fivet.log(.1) (events only, kept for weeks) and FiveT crash reports, and writes
build/beta-review/<today>.md: launches and versions, crashes, connects and failures per connection, failed logins,
smart DNS (take-overs, hourly summaries, company names, unanswered names), company-networks lines, reconnects and
every distinct error. No AI involved; Claude reads the report and decides whether the release is safe.
"""
import collections, datetime as dt, glob, os, re, sys

LOGDIR = os.path.expanduser("~/Library/Logs/fivet/journal")
LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (\w+)\s+(.*)$")


def lines(since):
    out = []
    for f in (os.path.join(LOGDIR, "fivet.log.1"), os.path.join(LOGDIR, "fivet.log")):
        if not os.path.exists(f):
            continue
        for raw in open(f, errors="replace"):
            m = LINE.match(raw.rstrip("\n"))
            if m and m.group(1) >= since:
                out.append((m.group(1), m.group(2), m.group(3)))
    return out


def main():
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
            n = re.search(r"smart dns: (\d+) names, (\d+) from a company DNS, (\d+) from the normal DNS, (\d+) unanswered", msg)
            if n:
                for k, v in zip(("names", "from company DNS", "from normal DNS", "unanswered"), map(int, n.groups())):
                    dns[k] += v
            for part, bag in (("company names: ", company_names), ("unanswered: ", unanswered)):
                if part in msg:
                    bag.update(msg.split(part, 1)[1].split(";")[0].split())
        if text.startswith("company networks only"):
            conn[name]["company-networks: " + text.split(":", 1)[1].strip()[:70]] += 1
        if lvl == "ERROR":
            errors[re.sub(r"\d+", "N", msg)[:160]] += 1
    crashes = sorted(f for f in glob.glob(os.path.expanduser("~/Library/Logs/DiagnosticReports/FiveT*"))
                     if dt.datetime.fromtimestamp(os.path.getmtime(f)).date().isoformat() >= since)
    R = [f"# FiveT beta review since {since}", "", f"{len(L)} journal lines, first {L[0][0] if L else '-'}, last {L[-1][0] if L else '-'}.", ""]
    R += ["## Crashes", ""] + ([f"- {os.path.basename(c)}" for c in crashes] or ["- none"])
    R += ["", "## Launches", ""] + ([f"- {x}" for x in launches[-15:]] or ["- none"])
    R += ["", "## Connections", ""]
    for name, c in sorted(conn.items()):
        R.append(f"- **{name or '(app)'}**: " + ", ".join(f"{k} {v}" for k, v in c.most_common()))
    R += ["", "## Smart DNS", ""] + ([f"- {k}: {v}" for k, v in dns.items()] or ["- no smart DNS activity"])
    if company_names:
        R.append("- answered by a company DNS: " + " ".join(n for n, _ in company_names.most_common(60)))
    if unanswered:
        R.append("- unanswered (check none of these is a company site): " + " ".join(n for n, _ in unanswered.most_common(60)))
    R += ["", "## Errors (distinct, numbers as N)", ""] + ([f"- {v}x {k}" for k, v in errors.most_common(40)] or ["- none"])
    out = os.path.join("build", "beta-review")
    os.makedirs(out, exist_ok=True)
    path = os.path.join(out, dt.date.today().isoformat() + ".md")
    open(path, "w").write("\n".join(R) + "\n")
    print("\n".join(R[:12]))
    print("report:", path)


if __name__ == "__main__":
    main()
