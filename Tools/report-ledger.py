#!/usr/bin/env python3
"""The maintainer's problem reports and the betas that fixed them: the pipeline's speed number (report -> fix installed)
and quality number (betas that undo an earlier beta). Local only (~/Library/Logs/fivet/reports.jsonl, never in the repo:
report texts can name company sites). Tools/beta-review.py prints the summary.

  report-ledger.py add "Claude drops through the VPN" [--at 2026-12-19T22:24]   -> prints the report's id
  report-ledger.py fixed <id> 1.34.1.22 [--at ...]        the beta with the fix is installed on the Mac
  report-ledger.py undo 1.34.1.22 1.34.1.17 [--at ...]    1.34.1.22 takes back a change 1.34.1.17 made (a regression)
  report-ledger.py list | --summary [--since 2026-12-17] | --self-check
"""
import datetime as dt, json, os, statistics, sys, tempfile

LEDGER = os.path.expanduser("~/Library/Logs/fivet/reports.jsonl")


def now():
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def at(args):
    if "--at" in args:
        i = args.index("--at")
        t = dt.datetime.fromisoformat(args[i + 1])
        del args[i:i + 2]
        return (t if t.tzinfo else t.astimezone()).isoformat(timespec="seconds")
    return now()


def load(path=None):
    path = path or LEDGER
    if not os.path.exists(path):
        return []
    out = []
    for raw in open(path, errors="replace"):
        try:
            out.append(json.loads(raw))
        except ValueError:
            pass
    return out


def append(e, path=None):
    path = path or LEDGER
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a") as f:
        f.write(json.dumps(e, ensure_ascii=False) + "\n")


def summary(events, since=""):
    """Report lines: hours from report to installed fix (median, worst), open reports, undo betas."""
    reports = {e["id"]: dict(e) for e in events if e["k"] == "report" and e["t"] >= since}
    for e in events:
        if e["k"] == "fixed" and e["id"] in reports:
            reports[e["id"]].update(fixedIn=e["version"], fixedAt=e["t"])
    hours = [(dt.datetime.fromisoformat(r["fixedAt"]) - dt.datetime.fromisoformat(r["t"])).total_seconds() / 3600
             for r in reports.values() if "fixedAt" in r]
    undos = [e for e in events if e["k"] == "undo" and e["t"] >= since]
    open_ = [r for r in reports.values() if "fixedAt" not in r]
    if not reports and not undos:
        return []
    R = [f"- speed: {len(hours)} report(s) fixed, report to installed fix median "
         f"{statistics.median(hours):.1f} h, worst {max(hours):.1f} h" if hours else "- speed: no report fixed yet",
         f"- quality: {len(undos)} beta(s) took back an earlier beta's change" +
         ("".join(f"; {u['version']} undid {u['undoes']}" for u in undos)),
         f"- open reports: {len(open_)}"]
    R += [f"  - #{r['id']} {r['t'][:16]} {r['text']}" for r in sorted(open_, key=lambda r: r["t"])[-10:]]
    return R


def main(argv):
    args = list(argv[1:])
    if args[:1] == ["--self-check"]:
        return self_check()
    if args[:1] == ["--summary"]:
        since = args[args.index("--since") + 1] if "--since" in args else ""
        print("\n".join(summary(load(), since)) or "no reports")
        return 0
    when = at(args)
    ev = load()
    if args[:1] == ["add"] and len(args) == 2:
        rid = 1 + max([e["id"] for e in ev if e["k"] == "report"] or [0])
        append({"k": "report", "id": rid, "t": when, "text": args[1]})
        print(rid)
    elif args[:1] == ["fixed"] and len(args) == 3:
        append({"k": "fixed", "id": int(args[1]), "version": args[2], "t": when})
    elif args[:1] == ["undo"] and len(args) == 3:
        append({"k": "undo", "version": args[1], "undoes": args[2], "t": when})
    elif args[:1] == ["list"]:
        for e in ev:
            print(json.dumps(e, ensure_ascii=False))
    else:
        print(__doc__)
        return 2
    return 0


def self_check():
    global LEDGER
    with tempfile.TemporaryDirectory() as d:
        LEDGER = os.path.join(d, "r.jsonl")
        assert main(["x", "add", "VPN-A drops", "--at", "2026-12-19T22:00:00+03:30"]) == 0
        assert main(["x", "add", "site-b slow", "--at", "2026-12-19T23:00:00+03:30"]) == 0
        assert main(["x", "fixed", "1", "1.0.0.2", "--at", "2026-12-20T01:00:00+03:30"]) == 0
        assert main(["x", "undo", "1.0.0.2", "1.0.0.1", "--at", "2026-12-20T01:00:00+03:30"]) == 0
        R = summary(load(LEDGER))
        assert R[0] == "- speed: 1 report(s) fixed, report to installed fix median 3.0 h, worst 3.0 h", R
        assert R[1] == "- quality: 1 beta(s) took back an earlier beta's change; 1.0.0.2 undid 1.0.0.1", R
        assert R[2] == "- open reports: 1" and "#2" in R[3] and "site-b slow" in R[3], R
        assert summary(load(LEDGER), since="2026-12-21") == [], "nothing after the date: no section"
    print("report-ledger self-check: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
