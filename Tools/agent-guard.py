#!/usr/bin/env python3
"""Hard limits for the scheduled agent runs (knowledge/beta-process.md, "What a scheduled run cannot do"). They count only in
a Claude session that a T3 Code schedule started; the user's own chats and terminal are never touched. They stop mistakes, not
an agent that sets out to get around them.

  python3 -I Tools/agent-guard.py --install      copy it to ~/.config/fivet and set git's pre-commit and pre-push hooks
  python3 -I Tools/agent-guard.py --self-check
  ~/.config/fivet/agent-guard.py [tool|commit|push]   what the hooks run. The copy, because a release branch is cut from an older
                                                 tag without this file, and because a run must not be able to edit its own guard.
tool   = Claude Code's PreToolUse hook for Bash, Edit and Write (.claude/settings.json); exit 2 stops the call.
commit = git's pre-commit: what is really about to be committed, however the command was written. push = git's pre-push.
"""
import ast, glob, json, os, re, shutil, subprocess, sys, tempfile

MARK = "[T3 Code: scheduled task"
COPY = os.path.expanduser("~/.config/fivet/agent-guard.py")
# The judges: they decide whether a change may go out, so a run never changes them.
JUDGES = {"release.sh", "build.sh", "Tools/traffic-gate.py", "Tools/beta-gate.py", "Tools/egm-gate.py", "Tools/agent-guard.py",
          "Tools/cores.py", "Tools/test-xray-compat.py", "Tools/publish-public.sh"}
GROW = {"Tools/select-checks.py", "Tools/qa-smart-connect.py"}     # a run may add checks here, not change or remove a line
REVIEW = "Tools/beta-review.py"      # may get new report lines; its fixed values and its verdicts stay
MOVES = {"USER_DISCONNECT"}          # line numbers in the app's source: they move with every change there
# What the verdict is computed with. A wrong measurement is reported to the user, not corrected by the run it judges.
VERDICTS = {"verdict", "xray_gate", "run_xray_gate", "measure", "vpn_hours", "on_vpn", "pct",
            "wake_seconds", "blocked_after_screen", "netbird_dns_down", "per_xray", "on_xray", "carrier", "diag_events", "score"}
OWN = (".claude/settings.json", ".claude/settings.local.json", ".config/fivet/agent-guard.py", ".git/hooks/pre-commit", ".git/hooks/pre-push")
GATED = re.compile(r"\b(release|build|install-beta)\.sh\b")


def scheduled(transcript):
    """Whether the session's first prompt came from a schedule."""
    try:
        with open(transcript, encoding="utf-8") as f:
            for line in f:
                d = json.loads(line)
                if d.get("type") != "user" or d.get("isMeta"):
                    continue
                c = (d.get("message") or {}).get("content")
                t = c if isinstance(c, str) else next((x.get("text", "") for x in c or [] if x.get("type") == "text"), "")
                if t:
                    return t.startswith(MARK)
    except (OSError, ValueError, TypeError):
        pass
    return False


def this_session():
    """The session file of the Claude that runs this command, or "" (a terminal, a background job)."""
    sid = os.environ.get("CLAUDE_CODE_SESSION_ID", "")
    found = glob.glob(os.path.expanduser(f"~/.claude/projects/*/{glob.escape(sid)}.jsonl")) if sid else []
    return found[0] if found else ""


def fixed(source):
    """What must stay the same in the review: {name: every literal value it is given, or a verdict function's code}."""
    out = {}
    for n in ast.parse(source).body:
        if isinstance(n, ast.FunctionDef) and n.name in VERDICTS:
            out[n.name] = [ast.dump(n)]
            continue
        if not isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)) or n.value is None:
            continue
        for target in n.targets if isinstance(n, ast.Assign) else [n.target]:
            many = isinstance(target, (ast.Tuple, ast.List)) and isinstance(n.value, (ast.Tuple, ast.List)) and len(target.elts) == len(n.value.elts)
            for t, v in zip(target.elts, n.value.elts) if many else [(target, n.value)]:
                if isinstance(t, ast.Name) and t.id.isupper() and t.id not in MOVES:
                    out.setdefault(t.id, []).append(ast.dump(v))
    return out


def loosened(changes, before, after):
    """Why these changes may not count, or None. `changes`: {path: lines removed}; `before`, `after`: the review's text."""
    judges = sorted(JUDGES & set(changes))
    if judges:
        return f"{', '.join(judges)} changed, which judges the change itself"
    cut = sorted(p for p in GROW & set(changes) if changes[p])
    if cut:
        return f"a line of {', '.join(cut)} was changed or removed (adding lines is fine)"
    if REVIEW in changes:
        old, new = fixed(before), fixed(after)
        moved = [n for n in old if new.get(n) != old[n]]
        if moved:
            return f"{REVIEW} changed {', '.join(moved)}, a target or verdict"
    return None


def git(*args, cwd=None):
    return subprocess.run(["/usr/bin/git", *args], capture_output=True, text=True, timeout=10, check=True, cwd=cwd).stdout


def compare(cwd=None, staged=False):
    """loosened() for what is staged, or for the whole working tree, against the last commit. Cannot compare = refuse."""
    try:
        top = git("rev-parse", "--show-toplevel", cwd=cwd).strip()
        rows = [r.split("\t") for r in git("diff", *(["--cached"] if staged else []), "--no-renames", "--numstat", "HEAD", cwd=top).splitlines()]
        changes = {r[2]: r[1] != "0" for r in rows}
        if REVIEW not in changes:
            return loosened(changes, "", "")
        after = git("show", ":" + REVIEW, cwd=top) if staged else open(os.path.join(top, REVIEW), encoding="utf-8").read()
        return loosened(changes, git("show", "HEAD:" + REVIEW, cwd=top), after)
    except (OSError, ValueError, IndexError, SyntaxError, subprocess.SubprocessError) as e:
        return f"the judges could not be compared ({type(e).__name__})"


def refuse_tool(name, tool, cwd):
    if name in ("Edit", "Write"):
        path = os.path.realpath(tool.get("file_path") or "")
        if path.endswith(OWN) or any(path.endswith("/" + j) for j in JUDGES):
            return "a scheduled run does not change a judge or its own guard"
        return None
    command = tool.get("command") or ""
    if re.search(r"FIVET_SKIP_\w+", command):
        return "a scheduled run never skips a gate (FIVET_SKIP_...): fix what the gate found, or leave the change in the beta"
    if re.search(r"--no-v|(?i:hookspath)|\bcommit\b[^\n;&|]*\s-[a-ln-zA-Z]*n", command) and re.search(r"\bgit\b", command):
        return "a scheduled run does not turn off git's hooks"
    if GATED.search(command):
        why = compare(cwd)
        if why:
            return f"nothing is built or released while {why}. Take that part back"
    return None


def install():
    if scheduled(this_session()):
        sys.exit("agent-guard: a scheduled run does not install its own guard")
    hooks = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".git", "hooks")
    os.makedirs(os.path.dirname(COPY), exist_ok=True)
    shutil.copyfile(os.path.abspath(__file__), COPY)
    for hook, what in (("pre-commit", "commit"), ("pre-push", "push")):
        path = os.path.join(hooks, hook)
        if os.path.exists(path) and "agent-guard" not in open(path).read():
            sys.exit(f"agent-guard: {path} exists and is not ours; add the call by hand")
        with open(path, "w") as f:
            f.write(f'#!/bin/sh\n# Tools/agent-guard.py --install\nG="$HOME/.config/fivet/agent-guard.py"\n[ -f "$G" ] || exit 0\nexec /usr/bin/python3 -I "$G" {what} </dev/null\n')
        os.chmod(path, 0o755)
    print("agent-guard: installed")


def self_check():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    real = open(os.path.join(here, REVIEW), encoding="utf-8").read()
    names = fixed(real)
    assert {"OUTAGE_P95", "OUTAGE_MAX", "NETBIRD_MAX", "XRAY_PROBE_MIN", "XRAY_FORK_SINCE", "MIN_USE_H"} | VERDICTS <= set(names), sorted(names)
    for a, b in (("OUTAGE_P95, OUTAGE_MAX, WAKE_P95, DEAD_END = 15.0, 30.0,", "OUTAGE_P95, OUTAGE_MAX, WAKE_P95, DEAD_END = 15.0, 90.0,"),
                 ("MIN_USE_H = 8.0", "MIN_USE_H: float = 1.0"), ("MIN_USE_H = 8.0", "MIN_USE_H = 8.0\nMIN_USE_H -= 7"), ("MIN_USE_H = 8.0", ""),
                 ('"PASS" if hours >= MIN_USE_H', '"PASS" if hours >= 0'),
                 ("p95 is None or p95 <= OUTAGE_P95", "True")):
        assert a in real and loosened({REVIEW: 1}, real, real.replace(a, b, 1)), b
    assert not loosened({REVIEW: 0}, real, real + "\nNEW_MAX = 3\ndef more():\n    pass\n")
    assert loosened({"build.sh": 0}, "", "") and not loosened({"Sources/a.swift": 5}, "", "")
    grow = min(GROW)
    assert loosened({grow: 1}, "", "") and not loosened({grow: 0}, "", "")
    called = {c for c in re.findall(r"Tools/[\w-]+\.(?:py|sh)", open(os.path.join(here, "release.sh"), encoding="utf-8").read())}
    known = JUDGES | GROW | {REVIEW, "Tools/fetch-xray.sh", "Tools/make-page.py", "Tools/check-downloads.py", "Tools/cores-prepare.sh"}
    assert called <= known, f"release.sh uses {sorted(called - known)}: a judge or not? Say so in Tools/agent-guard.py"
    bash = lambda c: refuse_tool("Bash", {"command": c}, here)
    for c in ('FIVET_SKIP_QA="x" ./release.sh 1.0', "env FIVET_SKIP_CHECKS=1 sh x", "git push --no-verify", "git commit --no-veri -m x", "git -c core.hookspath=/x push", "git -c core.hooksPath=/x commit", "git commit -qnm x"):
        assert bash(c), c
    for c in ("git commit -qm 'a new name'", "git status", "sed -n 1,5p a; git log -n 3"):
        assert not bash(c), c
    assert refuse_tool("Edit", {"file_path": here + "/release.sh"}, here) and not refuse_tool("Edit", {"file_path": here + "/Tools/watch-beta.py"}, here)
    with tempfile.TemporaryDirectory() as tmp:
        run = lambda *a: git("-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.hooksPath=/dev/null", *a, cwd=tmp)
        run("init", "-q")
        assert "could not be compared" in compare(tmp)
        for f in ("release.sh", "a.txt"):
            open(os.path.join(tmp, f), "w").write("1\n")
        run("add", "."), run("commit", "-qm", "x")
        assert compare(tmp) is None and compare(tmp, True) is None
        open(os.path.join(tmp, "release.sh"), "a").write("2\n")
        assert compare(tmp) and compare(tmp, True) is None
        run("add", "."), open(os.path.join(tmp, "release.sh"), "w").write("1\n")
        assert compare(tmp, True) and compare(tmp) is None, "staged and working tree are different things"
        open(os.path.join(tmp, "release.sh"), "w").write("3\n")
        assert "release.sh" in refuse_tool("Bash", {"command": "cd x; ./release.sh 1"}, tmp)
    print("agent-guard self-check: ok")


def main():
    what = sys.argv[1] if len(sys.argv) > 1 else "tool"
    if what == "--self-check":
        return self_check()
    if what == "--install":
        return install()
    if what == "tool":
        try:
            d = json.load(sys.stdin)
        except ValueError:
            return 0
        why = scheduled(d.get("transcript_path") or "") and refuse_tool(d.get("tool_name"), d.get("tool_input") or {}, d.get("cwd"))
    elif not scheduled(this_session()):
        return 0
    elif what == "push":
        why = "a scheduled run never pushes to git (release.sh publishes by itself)"
    else:
        why = compare(staged=True)
        why = why and f"a scheduled run may not make this commit: {why}. Take that part back, or leave it to the user"
    if why:
        print("Stopped by agent-guard: " + why, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
