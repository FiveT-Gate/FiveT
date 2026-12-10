#!/usr/bin/env python3
"""Skill router: Claude Code UserPromptSubmit hook. Reads the hook JSON on stdin, matches the prompt against the keyword
table below and tells Claude which addyosmani/agent-skills skills to load before acting. No AI, standard library only.
Guide: knowledge/agent-skills.md. Self-check: Tools/skill-router.py --test
"""
import json
import re
import sys

A = "agent-skills:"
# (pattern, skills, why). Order = order shown. Several rules can match one prompt.
RULES = [
    (r"\b(idea|should we|new feature|add support|how (should|could)|not sure|unclear|design|spec|proposal)\b",
     ["idea-refine", "spec-driven-development", "planning-and-task-breakdown"], "scope unclear or new"),
    (r"\b(implement|build|add|change|make|create|rename|update|write|refactor|migrate)\b",
     ["incremental-implementation", "test-driven-development"], "writing code"),
    (r"\b(bug|broken|not working|doesn'?t work|fails?|failed|crash\w*|error|stuck|hang\w*|wrong|regression|log)\b",
     ["debugging-and-error-recovery"], "something is broken"),
    (r"\b(test|verify|does it work|check it|prove|works\?)\b",
     ["test-driven-development", "browser-testing-with-devtools"], "proving it works"),
    (r"\b(review|audit|diff|pull request|pr)\b",
     ["code-review-and-quality", "security-and-hardening"], "review"),
    (r"\b(helper|sudoers?|root|kill ?switch|password|keychain|secret|signing|token|otp|2fa|login|encrypt\w*|backup|import|"
     r"updater|certificate|firewall|pf)\b", ["security-and-hardening", "doubt-driven-development"], "trust boundary"),
    (r"\b(simplif\w+|clean ?up|dead code|too complex|lean|remove unused)\b", ["code-simplification"], "simplify"),
    (r"\b(slow|fast|speed|memory|ram|cpu|battery|performance|latency|startup|size)\b",
     ["performance-optimization"], "performance"),
    (r"\b(ui|settings|menu|window|tab|layout|button|screen|website|site|page|landing|design|icon|animation)\b",
     ["frontend-ui-engineering"], "interface work"),
    (r"\b(accessib\w+|voiceover|contrast|keyboard nav\w*|a11y|screen reader)\b", ["accessibility-engineering"], "a11y"),
    (r"\b(api|mcp|cli|protocol|interface|schema|format|feed|\.fivet)\b", ["api-and-interface-design"], "interface contract"),
    (r"\b(doc|docs|document|readme|adr|decision|knowledge|changelog|explain why)\b",
     ["documentation-and-adrs"], "record the why"),
    (r"\b(release|publish|ship|deploy|version|rollout|roll ?back|website live)\b",
     ["shipping-and-launch", "ci-cd-and-automation", "git-workflow-and-versioning"], "release"),
    (r"\b(commit|branch|merge|rebase|tag|worktree|push)\b", ["git-workflow-and-versioning"], "version control"),
    (r"\b(deprecat\w+|remove (the )?old|legacy|replace .* with|sunset|drop support)\b",
     ["deprecation-and-migration"], "removal or migration"),
    (r"\b(logging|diagnostics?|telemetry|metrics?|observab\w+|trace)\b", ["observability-and-instrumentation"], "visibility"),
    (r"\b(openfortivpn|openvpn|xray|sing-?box|openssl|sdk|swiftui|macos \d+|framework|library|dependency|upgrade|latest)\b",
     ["source-driven-development"], "check official docs, not memory"),
    (r"\b(constraint|must not|never exceed|budget|limit)\b", ["constraint-driven-development"], "hard limits"),
    (r"\b(context|long session|lost track|compact)\b", ["context-engineering"], "context"),
]
RESEARCH = r"\b(research|investigate|compare|survey|study|find out|look into|state of the art|alternatives|deep dive)\b"
MESSAGE = (
    "SKILL ROUTER (FiveT rule: use the matching agent-skills skill at each step). For this request load, via the Skill tool, "
    "before acting: {skills}. Reason: {why}. Then follow the skill, then the FiveT command in knowledge/agent-skills.md. "
    "FiveT rules (no commit/push/release unless asked, no secrets, say what was NOT run) override a skill's checklist. "
    "A skill that clearly does not apply may be skipped; say so in one line."
)
RESEARCH_MSG = (
    " LONG RESEARCH: read-only and long (many sources, comparison, survey) goes to a GPT model, not Claude: "
    "orchestrator_capabilities once, then delegate_task provider codex, model gpt-6.2-sol, reasoningEffort high, "
    "read-only brief that names the question, asks for a report file in build/research/ with source links, and repeats "
    "the CLAUDE.md Defaults (no secrets, no commit). Claude then checks the key claims against their sources "
    "(agent-skills:source-driven-development) before using them."
)
FALLBACK = ["using-agent-skills"]


def route(prompt):
    text = prompt.lower()
    skills, why = [], []
    for pat, names, reason in RULES:
        if re.search(pat, text):
            why.append(reason)
            for n in names:
                if n not in skills:
                    skills.append(n)
    research = bool(re.search(RESEARCH, text))
    if not skills and not research and len(text.split()) < 4:
        return ""  # "ok", "yes", "continue"
    if not skills:
        skills, why = FALLBACK[:], ["no keyword matched; this skill tells which skill fits"]
    msg = MESSAGE.format(skills=", ".join(A + s for s in skills[:6]), why="; ".join(why[:4]))
    return msg + (RESEARCH_MSG if research else "")


def selftest():
    cases = [
        ("the menu reconnect is broken after sleep", "debugging-and-error-recovery"),
        ("add a new switch in Settings", "incremental-implementation"),
        ("release 1.30", "shipping-and-launch"),
        ("research the alternatives to sing-box for apps-only mode", "LONG RESEARCH"),
        ("review my diff", "code-review-and-quality"),
        ("make the helper accept a new command", "security-and-hardening"),
        ("hello there my good friend", "using-agent-skills"),
    ]
    for prompt, want in cases:
        assert want in route(prompt), (prompt, route(prompt))
    assert route("ok") == ""
    print("skill-router: all self-checks passed")


if __name__ == "__main__":
    if "--test" in sys.argv:
        selftest()
        sys.exit(0)
    try:
        prompt = json.load(sys.stdin).get("prompt", "")
    except (ValueError, OSError):
        sys.exit(0)  # never block the user's prompt
    out = route(prompt)
    if out:
        try:  # log only the skills named (not the prompt) so a week of use can be judged
            import os
            d = os.path.join(os.environ.get("CLAUDE_PROJECT_DIR", "."), "build")
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "skill-router.log"), "a") as f:
                f.write(re.sub(r".*load, via the Skill tool, before acting: (.*?)\. Reason: (.*?)\. Then.*", r"\1 | \2", out, flags=re.S)[:200] + "\n")
        except OSError:
            pass
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": out}}))
