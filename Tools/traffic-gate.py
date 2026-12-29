#!/usr/bin/env python3
"""Traffic gate: ./build.sh stops when Smart Connect's speed tests could use more data than their budget
(rule: knowledge/smart-connect-reliability.md, "Test traffic").

  python3 Tools/traffic-gate.py source        the test code: every speed test has a byte limit and logs its data
  python3 Tools/traffic-gate.py app <binary>  the built app's own numbers (FiveT --print-traffic) against BUDGET
  python3 Tools/traffic-gate.py --self-check

New test code is economical without doing anything: the speed tests stop at SmartGoal.testCap unless told otherwise.
BUDGET is the most MB one VPN's tests may move. Lower it when a test gets cheaper. Raising it is the user's decision.
"""
import os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "Sources", "fivet")
BUDGET = {"general": 4, "call": 28.75, "gaming": 25, "video": 22.5, "streaming": 47.5, "download": 225, "upload": 100,
          "chatbot": 0, "dev": 25, "work": 30, "social": 5}
SPEED_FUNCS = ("downloadSpeed", "uploadSpeed", "sustained")
# Smart Connect and the subscription tests measure only through WindscribeCLI's limited functions.
TESTERS = re.compile(r"^(Smart[A-Za-z]*|SubscriptionTests)\.swift$")


def source_problems(files):
    """files: {name: text}. What would let a test use data without a limit."""
    bad = []
    for name, text in sorted(files.items()):
        for n, line in enumerate(text.splitlines(), 1):
            code = re.sub(r"(^|\s)//.*", "", line)
            at = f"{name}:{n}"
            if TESTERS.match(name):
                if re.search(r"/usr/bin/curl|URLSession|Data\(contentsOf: URL\(string|https://speed\.", code):
                    bad.append(f"{at} downloads by itself: use WindscribeCLI's speed tests, which have a limit")
                if re.search(r"maxBytes:\s*[\d_]+", code):
                    bad.append(f"{at} sets its own byte limit: use goal.testBytes, or leave it out for the usual one")
            elif name != "WindscribeCLI.swift" and re.search(r"speed\.cloudflare\.com|__down\?", code):
                bad.append(f"{at} uses the speed test server around WindscribeCLI's limits")
    cli = files.get("WindscribeCLI.swift", "")
    for f in SPEED_FUNCS:
        m = re.search(rf"static func {f}\(.*", cli)
        if not m or "maxBytes: Int = SmartGoal.testCap" not in m.group(0):
            bad.append(f"WindscribeCLI.{f} no longer stops at SmartGoal.testCap by default")
    if cli.count('Diag.event("speedtest"') < 2:
        bad.append("WindscribeCLI's download and upload tests must both log their data (Diag speedtest)")
    return bad


def app_problems(text, budget=BUDGET):
    """text: "goal MB" lines of FiveT --print-traffic."""
    got = {f[0]: float(f[1]) for f in (l.split() for l in text.splitlines()) if len(f) == 2}
    if "general" not in got:
        return ["the app did not say what its tests use (FiveT --print-traffic)"]
    bad = []
    for goal, mb in got.items():
        if goal not in budget:
            bad.append(f"goal \"{goal}\" ({mb:g} MB a VPN) has no budget in Tools/traffic-gate.py")
        elif mb > budget[goal] + 0.001:
            bad.append(f"goal \"{goal}\" may use {mb:g} MB a VPN, its budget is {budget[goal]:g} MB")
    return bad


def report(bad, ok):
    if not bad:
        print("traffic gate: ok, " + ok)
        return 0
    print("✗ traffic gate: Smart Connect's tests would use more data than allowed:\n  " + "\n  ".join(bad)
          + "\n  Rule: knowledge/smart-connect-reliability.md, \"Test traffic\". A higher budget is the user's decision.", file=sys.stderr)
    return 1


def self_check():
    good = "\n".join(f"static func {f}(maxBytes: Int = SmartGoal.testCap) {{" for f in SPEED_FUNCS) + '\nDiag.event("speedtest"\n' * 2
    ok = {"WindscribeCLI.swift": good, "SmartConnect.swift": "await WindscribeCLI.downloadSpeed(maxBytes: goal.testBytes(up: false))  // not /usr/bin/curl"}
    assert source_problems(ok) == [], source_problems(ok)
    for name, text in (("SmartConnect.swift", 'run("/usr/bin/curl", [])'), ("SmartConnect.swift", "downloadSpeed(maxBytes: 90_000_000)"),
                       ("SubscriptionTests.swift", "URLSession.shared"), ("VPNManager.swift", '"https://speed.cloudflare.com/__down?bytes=1"'),
                       ("WindscribeCLI.swift", good.replace("SmartGoal.testCap", "25_000_000", 1)), ("WindscribeCLI.swift", good.replace("speedtest", "x", 1))):
        assert len(source_problems({**ok, name: text})) == 1, (name, text)
    assert app_problems("general 4\nvideo 22.5\n") == []
    assert len(app_problems("general 25\n")) == 1 and len(app_problems("general 4\nnewgoal 3\n")) == 1 and len(app_problems("")) == 1
    print("self-check: ok")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["--self-check"]:
        self_check()
    elif a == ["source"]:
        files = {f: open(os.path.join(SRC, f), encoding="utf-8").read() for f in os.listdir(SRC) if f.endswith(".swift")}
        sys.exit(report(source_problems(files), "every speed test has a limit"))
    elif len(a) == 2 and a[0] == "app":
        out = subprocess.run([os.path.abspath(a[1]), "--print-traffic"], capture_output=True, text=True, timeout=30).stdout
        sys.exit(report(app_problems(out), "Smart Connect's normal test moves 4 MB a VPN at most, every goal is in its budget"))
    else:
        sys.exit(__doc__)
