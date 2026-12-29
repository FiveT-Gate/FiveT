#!/usr/bin/env python3
"""Beta gates of ./build.sh --beta (rules: knowledge/beta-process.md). "Beta monitoring": it stops when the app code changed
since the last installed beta but the monitoring did not. "One beta a day": it stops a second beta on the same day.

  python3 Tools/beta-gate.py check             exit 1 with a plain message when the monitoring is missing
  python3 Tools/beta-gate.py daily             exit 1 when today's beta is already installed (FIVET_URGENT_BETA="reason" goes on)
  python3 Tools/beta-gate.py record <version>  remember the installed beta: build/beta-installed.json {version, commit, at}
  python3 Tools/beta-gate.py --self-check

App code = Sources/fivet/*.swift except the *Check.swift self-check files. Monitoring = Tools/watch-beta.py,
Tools/beta-review.py or Tools/availability-watch.py changed in the same range (the last installed commit to HEAD, plus
uncommitted files), or every app-code commit carries a line "Beta-monitoring: <why no new monitoring is needed>".
"""
import datetime as dt, json, os, plistlib, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.path.join(ROOT, "build", "beta-installed.json")
MONITORING = {"Tools/watch-beta.py", "Tools/beta-review.py", "Tools/availability-watch.py"}
TRAILER = re.compile(r"^Beta-monitoring:\s*\S", re.M)
FIX_RUN = dt.timedelta(hours=6)   # the daily fix run installs the day's beta: a beta day starts there, not at midnight


def is_app_code(path):
    return bool(re.fullmatch(r"Sources/fivet/[^/]+\.swift", path)) and not path.endswith("Check.swift")


def verdict(commits, uncommitted_app, monitoring):
    """commits: [(hash, message)] of the range's commits that change app code. Returns the problems (empty = pass)."""
    if monitoring:
        return []
    bad = [h[:7] for h, msg in commits if not TRAILER.search(msg)]
    return ([f"uncommitted app code"] if uncommitted_app else []) + [f"commit {h}" for h in bad]


def one_a_day(last, base, now):
    """Why no beta goes in now, or None. release.sh counts a beta's 8 hours of use from its install, so every beta that
    replaces it starts them again (2026-12-24: 25 betas in 9 hours, none of them could be judged)."""
    version = last.get("version", "")
    if version.rpartition(".")[0] != base:   # none yet, or the first one above a release: without it the updater replaces the beta
        return None
    if (dt.datetime.fromisoformat(last["at"]) - FIX_RUN).date() != (now - FIX_RUN).date():
        return None
    return f"today's beta is already installed ({version}, {last['at'][:16].replace('T', ' ')})"


def git(*a):
    return subprocess.run(["git", *a], cwd=ROOT, capture_output=True, text=True, check=True).stdout


def check():
    try:
        last = json.load(open(STATE))
    except (OSError, ValueError):
        print("beta gate: no build/beta-installed.json yet; the first beta install records it. Passing.")
        return 0
    try:
        hashes = git("rev-list", f"{last['commit']}..HEAD").split()
    except (subprocess.CalledProcessError, KeyError):
        print(f"beta gate: the recorded commit {last.get('commit')} is not in this repository. Passing.")
        return 0
    files = lambda out: out.split()
    dirty = set(files(git("diff", "--name-only", "HEAD"))) | set(files(git("ls-files", "-o", "--exclude-standard")))
    commits, changed = [], set(dirty)
    for h in hashes:
        fs = set(files(git("diff-tree", "--no-commit-id", "--name-only", "-r", h)))
        changed |= fs
        if any(map(is_app_code, fs)):
            commits.append((h, git("log", "-1", "--format=%B", h)))
    problems = verdict(commits, any(map(is_app_code, dirty)), bool(changed & MONITORING))
    if not problems:
        print(f"beta gate: ok (since beta {last.get('version')}, {last['commit'][:7]})")
        return 0
    print(f"beta gate: the app code changed since beta {last.get('version')} ({last['commit'][:7]}) but the monitoring did not:\n"
          f"  {', '.join(problems)}\n"
          "Add the logs and the alert/report lines for what changed in Tools/watch-beta.py and Tools/beta-review.py "
          "(Tools/availability-watch.py for reachability), or put a line \"Beta-monitoring: <why none is needed>\" in each "
          "commit message. To go on anyway: FIVET_SKIP_BETA_MONITOR=\"reason\" ./build.sh --beta", file=sys.stderr)
    return 1


def daily():
    try:
        last = json.load(open(STATE))
        base = plistlib.load(open(os.path.join(ROOT, "Resources", "Info.plist"), "rb"))["CFBundleShortVersionString"]
        why = one_a_day(last, base, dt.datetime.now().astimezone())
    except (OSError, ValueError, KeyError) as e:
        print(f"beta gate: the last install could not be read ({type(e).__name__}). Passing.")
        return 0
    urgent = os.environ.get("FIVET_URGENT_BETA", "").strip()
    if why and not urgent:
        print(f"beta gate: {why}. One beta a day, so that it collects the hours a release needs. Commit the change: the 06:00 "
              "fix run installs everything that waits. Only for a serious bug (no internet, a VPN or login that fails, a crash, "
              "lost data) or when the user asks for it now: FIVET_URGENT_BETA=\"reason\" Tools/install-beta.sh", file=sys.stderr)
        return 1
    if why:
        print(f"beta gate: {why}; an extra one goes in: {urgent}")
    return 0


def record(version):
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    json.dump({"version": version, "commit": git("rev-parse", "HEAD").strip(),
               "at": dt.datetime.now().astimezone().isoformat(timespec="seconds")}, open(STATE, "w"))
    print(f"beta gate: recorded {version} at {git('rev-parse', '--short', 'HEAD').strip()}")
    # The background watch runs copies of the monitoring scripts: a new beta brings its new rules along.
    if subprocess.run([os.path.join(ROOT, "Tools", "monitor-install.sh"), "--refresh"]).returncode:
        print("beta gate: the background watch was not refreshed; run Tools/monitor-install.sh", file=sys.stderr)


def self_check():
    assert is_app_code("Sources/fivet/SmartDNS.swift") and not is_app_code("Sources/fivet/NetworkCheck.swift")
    assert not is_app_code("Sources/fivet/sub/X.swift") and not is_app_code("Tools/a.py") and not is_app_code("windows/src/A.swift")
    assert verdict([], False, False) == [] and verdict([("a" * 40, "x")], False, True) == []
    assert verdict([("a" * 40, "x\n\nBeta-monitoring: none needed, UI text only")], False, False) == []
    assert verdict([("a" * 40, "x\n\nBeta-monitoring:")], False, False) == ["commit aaaaaaa"]
    assert verdict([("a" * 40, "x")], True, False) == ["uncommitted app code", "commit aaaaaaa"]
    at = lambda d, h, m=0: dt.datetime(2026, 12, d, h, m)
    last = {"version": "1.35.0.30", "at": at(25, 6, 40).isoformat()}
    for now in (at(25, 6, 41), at(25, 23), at(26, 0, 47), at(26, 5, 59)):
        assert "1.35.0.30" in (one_a_day(last, "1.35.0", now) or ""), now
        assert one_a_day(last, "1.35.1", now) is None, "the first beta above a release always goes in"
    assert one_a_day(last, "1.35.0", at(26, 6)) is None
    assert one_a_day({"version": "1.35.0.29", "at": at(25, 0, 47).isoformat()}, "1.35.0", at(25, 6, 5)) is None, "last night's beta is yesterday's"
    assert one_a_day({}, "1.35.0", at(25, 7)) is None
    print("beta-gate self-check: ok")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["--self-check"]:
        self_check()
    elif a[:1] == ["check"]:
        sys.exit(check())
    elif a[:1] == ["daily"]:
        sys.exit(daily())
    elif a[:1] == ["record"] and len(a) == 2:
        record(a[1])
    else:
        sys.exit(__doc__)
