#!/usr/bin/env python3
"""Smart Connect scenario tests (level 2 of knowledge/smart-connect-reliability.md), the apps-only part: no root, no
routes, never the installed FiveT and never the user's tunnels.

  python3 -I Tools/qa-smart-connect.py [--only Q2,Q4] [--keep]

A throwaway copy of build/FiveT.app (given a four-part version, so its Diag events are on) runs with its own
data (FIVET_DATA_DIR), log folder (FIVET_LOG_DIR) and MCP socket (FIVET_SOCKET), in VPN for Chosen Apps mode: its
Xray is only a local SOCKS proxy, nothing on the Mac is routed through it. Two local Xray Shadowsocks servers on
127.0.0.1 ("QA-A", "QA-B") stand in for VPN servers; faults are kill -STOP (silent), kill -9 (gone) and a restart.
Each scenario prints PASS/FAIL with the times measured from the copy's diag events; the report goes to
build/qa/smart-<date>.md and the exit status is 1 when a scenario failed. The run takes about 5 minutes.
What it cannot do (still MANUAL): kill switch, full tunnel, real sleep/wake and Wi-Fi changes.
"""
import datetime as dt, fcntl, glob, json, os, plistlib, shutil, signal, socket, subprocess, sys, tempfile, threading, time, uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_APP = os.environ.get("FIVET_QA_APP") or os.path.join(ROOT, "build", "FiveT.app")   # another build, to see a scenario fail before its fix
WORK = tempfile.mkdtemp(prefix="fivet-qa-")
APP = os.path.join(WORK, "FiveT.app")
BIN = os.path.join(APP, "Contents", "MacOS", "FiveT")
XRAY = os.path.join(APP, "Contents", "Helpers", "xray")
DATA, LOGS = os.path.join(WORK, "data"), os.path.join(WORK, "logs")
SOCK = f"/tmp/fvt-qa-{os.getpid()}.sock"   # short (a unix socket path must stay under 104 bytes), one per run
PASSWORD = uuid.uuid4().hex
WINDSCRIBE, EXPRESS = "57D1B5C0-0000-4000-8000-00000000AAA1", "57D1B5C0-0000-4000-8000-00000000AAA2"
ENV = dict(os.environ, FIVET_DATA_DIR=DATA, FIVET_LOG_DIR=LOGS, FIVET_SOCKET=SOCK, FIVET_QA_LOOPBACK="1")

servers = {}   # name -> {"port", "proc"}
app_proc = None
results = []


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def outbound(port):
    return json.dumps({"protocol": "shadowsocks", "settings": {"servers": [
        {"address": "127.0.0.1", "port": port, "method": "aes-256-gcm", "password": PASSWORD}]}})


def start_server(name, blocked=()):
    """`blocked`: sites this server does not open, as a VPN whose exit is refused."""
    port = servers[name]["port"]
    cfg = os.path.join(WORK, f"server-{name}.json")
    json.dump({"log": {"loglevel": "warning"},
               "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "shadowsocks",
                             "settings": {"method": "aes-256-gcm", "password": PASSWORD, "network": "tcp,udp"}}],
               "outbounds": [{"protocol": "freedom"}, {"protocol": "blackhole", "tag": "blocked"}],
               "routing": {"rules": [{"type": "field", "domain": [f"domain:{d}" for d in blocked], "outboundTag": "blocked"}] if blocked else []}}, open(cfg, "w"))
    servers[name]["proc"] = subprocess.Popen([XRAY, "run", "-c", cfg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(40):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise SystemExit(f"test server {name} did not start")


def kill_server(name, sig=signal.SIGKILL):
    p = servers[name].get("proc")
    if p and p.poll() is None:
        p.send_signal(sig)
        if sig == signal.SIGKILL:
            p.wait()


def server_up(name):
    p = servers[name].get("proc")
    return p is not None and p.poll() is None


def prepare():
    if not os.path.isdir(SRC_APP):
        raise SystemExit("build/FiveT.app is missing: run ./build.sh first")
    subprocess.run(["ditto", SRC_APP, APP], check=True)
    # A four-part version turns the copy's Diag events on (Diag.isBeta); a normal ./build.sh is enough.
    plist = os.path.join(APP, "Contents", "Info.plist")
    version = plistlib.load(open(plist, "rb"))["CFBundleShortVersionString"]
    if len(version.split(".")) < 4:
        subprocess.run(["plutil", "-replace", "CFBundleShortVersionString", "-string", version + ".999", plist], check=True)
    # The copy must never take fivet:// links from the installed app.
    subprocess.run(["/usr/libexec/PlistBuddy", "-c", "Delete :CFBundleURLTypes", os.path.join(APP, "Contents", "Info.plist")],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["codesign", "--force", "--deep", "--sign", "-", APP], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.makedirs(DATA)
    os.makedirs(LOGS)
    conns = []
    for name in ("QA-A", "QA-B"):
        servers[name] = {"port": free_port()}
        conns.append({"id": str(uuid.uuid4()).upper(), "name": name, "kind": "v2ray", "v2rayOutbound": outbound(servers[name]["port"])})
    json.dump({"version": 1, "connections": conns, "appsOnly": True, "vpnApps": ["/System/Applications/Calculator.app"],
               "autoFailover": True, "killSwitch": False, "bypassIran": False,
               "autoUpdate": False, "mcpEnabled": True, "showNameInMenuBar": False, "smartOff": [WINDSCRIBE, EXPRESS]},
              open(os.path.join(DATA, "connections.json"), "w"), indent=1)


def launch_app():
    global app_proc
    if os.path.exists(SOCK):
        os.remove(SOCK)
    app_proc = subprocess.Popen([BIN], env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not wait(lambda: cli("status") is not None, 30):
        raise SystemExit("the test copy did not answer on its socket")


def cli(*args, timeout=90):
    try:
        r = subprocess.run([BIN, *args, "--json"], env=ENV, capture_output=True, text=True, timeout=timeout)
        return json.loads(r.stdout) if r.stdout.strip().startswith("{") else None
    except (subprocess.TimeoutExpired, ValueError):
        return None


def status():
    s = cli("status") or {}
    return s.get("connection") if s.get("state") == "connected" else None, s


def smart_connect(timeout=150):
    """Calls the MCP tool smart_connect through the copy's own bridge (FiveT --mcp)."""
    p = subprocess.Popen([BIN, "--mcp"], env=ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    def send(o):
        p.stdin.write(json.dumps(o) + "\n")
        p.stdin.flush()
    send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                                          "clientInfo": {"name": "qa", "version": "1"}}})
    p.stdout.readline()
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "smart_connect", "arguments": {"timeout_seconds": timeout}}})
    text = ""
    deadline = time.time() + timeout + 20
    while time.time() < deadline:
        line = p.stdout.readline()
        if not line:
            break
        msg = json.loads(line)
        if msg.get("id") == 2:
            text = " ".join(c.get("text", "") for c in msg.get("result", {}).get("content", []))
            break
    p.kill()
    return text


def diag(kind=None, since=0.0):
    out = []
    for f in sorted(glob.glob(os.path.join(LOGS, "diag", "diag-*.jsonl"))):
        for raw in open(f):
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            if (kind is None or e["k"] == kind) and dt.datetime.fromisoformat(e["t"]).timestamp() >= since:
                out.append(e)
    return out


def wait(cond, seconds, step=1.0):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(step)
    return False


def baseline(name="QA-A"):
    """Both servers up, `name` connected and watched."""
    for n in servers:
        if not server_up(n):
            start_server(n)
    cli("connect", name, "--timeout", "30")
    if not wait(lambda: status()[0] == name, 40):
        raise SystemExit(f"baseline: {name} did not connect: {status()[1]}")
    time.sleep(12)   # the watchdog's first probe


def record(qid, title, ok, detail, budget_ok=None):
    ok = ok and budget_ok is not False   # a scenario that works but misses its time target fails: the target is the point
    results.append((qid, title, ok, detail, budget_ok))
    flag = "PASS" if ok else "FAIL"
    print(f"{flag} {qid} {title}: {detail}", flush=True)


def outage_after(t0):
    o = diag("outage", t0)
    return o[-1] if o else None


# ---- scenarios -------------------------------------------------------------------------------------------------

def q1():
    """Server silent 8 s, then fine: no switch away, back on its own."""
    baseline("QA-A")
    t0 = time.time()
    kill_server("QA-A", signal.SIGSTOP)
    time.sleep(8)
    kill_server("QA-A", signal.SIGCONT)
    ok = wait(lambda: status()[0] == "QA-A" and any(e["ok"] for e in diag("probe", t0 + 8)), 40)
    restarts = len(diag("restart", t0))
    o = outage_after(t0)
    record("Q1", "server silent 8 s, then back", ok and status()[0] == "QA-A",
           f"restarts {restarts}, felt outage {o['awakeSeconds']:.1f}s ({o['how']})" if o else f"restarts {restarts}, no outage seen")


def q2():
    """Server gone for good: failover to the other one. Budget from the plan: back within 30 s."""
    baseline("QA-A")
    t0 = time.time()
    kill_server("QA-A", signal.SIGSTOP)   # silent, as a server that a filter cuts off
    ok = wait(lambda: status()[0] == "QA-B", 150)
    took = time.time() - t0
    o = outage_after(t0)
    kill_server("QA-A", signal.SIGCONT)
    kill_server("QA-A")
    felt = o["awakeSeconds"] if o else took
    noted = wait(lambda: diag("retry.failed", t0), 5)   # QA-A's own retry failed and QA-B came up: that is remembered (Q12)
    record("Q2", "server silent for good -> failover", ok and noted, f"on QA-B after {took:.0f}s, felt outage {felt:.1f}s (target 30s), "
           f"failed retry noted: {noted}", budget_ok=felt <= 30)


def q3():
    """Server process restarts (3 s down): back on the same one."""
    baseline("QA-B")
    t0 = time.time()
    kill_server("QA-B")
    time.sleep(3)
    start_server("QA-B")
    ok = wait(lambda: status()[0] == "QA-B" and bool(diag("outage", t0) or not diag("outage.start", t0)), 60)
    o = outage_after(t0)
    felt = o["awakeSeconds"] if o else 0.0
    record("Q3", "server restarts after 3 s", ok, f"felt outage {felt:.1f}s ({o['how'] if o else 'no outage'}) (target 15s)",
           budget_ok=felt <= 15)


def q4():
    """Every server down: Smart Connect finds nothing, retries by itself, connects when one is back."""
    cli("disconnect")
    for n in servers:
        kill_server(n)
    text = smart_connect(120)
    armed = "Trying again" in text
    t0 = time.time()
    start_server("QA-A")
    ok = wait(lambda: status()[0] == "QA-A", 60)
    took = time.time() - t0
    record("Q4", "all down, then one back -> Smart Connect retries", armed and ok,
           f"retry announced: {armed}; up {took:.0f}s after the server came back (retry step 30s)" if ok else f"retry announced: {armed}; not up after 60s ({text[:120]})")


def q5():
    """A retry is waiting and the person disconnects: nothing connects afterwards."""
    cli("disconnect")
    for n in servers:
        kill_server(n)
    text = smart_connect(120)
    cli("disconnect")
    start_server("QA-A")
    time.sleep(45)
    up = status()[0]
    record("Q5", "Disconnect cancels the retry", "Trying again" in text and up is None, f"after 45 s: {up or 'nothing connected'}")


def remembered(hours, **score):
    """Nothing up, both servers up, and the copy started again with scores of both that are `hours` old."""
    cli("disconnect")
    for n in servers:
        kill_server(n)
        start_server(n)
    kept = os.path.join(DATA, "smart-connect.json")
    ids = {c["name"]: c["id"] for c in json.load(open(os.path.join(DATA, "connections.json")))["connections"]}
    def both():
        got = json.load(open(kept)) if os.path.exists(kept) else {}
        return all(any(i in k for k in got) for i in ids.values())
    if not both():
        smart_connect(60)
        cli("disconnect")
    if not both():
        raise SystemExit("the first full test did not leave a score of both servers")
    app_proc.send_signal(signal.SIGTERM)
    app_proc.wait(15)
    got = json.load(open(kept))
    for k, m in got.items():
        m["at"] = time.time() - 978307200 - hours * 3600   # Swift counts from 2001
        m["score"] = next((v for n, v in score.items() if ids[n.replace("_", "-")] in k), m["score"])
        m["sitesFailed"] = []
    json.dump(got, open(kept, "w"))
    launch_app()


def q6():
    """Connect first: nothing up, scores from an hour ago. The remembered best is up and loads a page within 6 s."""
    remembered(1, QA_A=95, QA_B=60)
    t0 = time.time()
    text = smart_connect(60)
    f, second = diag("smart.first", t0), diag("smart.second", t0)
    ok = len(f) == 1 and f[0]["ok"] and f[0]["name"] == "QA-A" and len(second) == 1 and second[0]["tested"] == 2 and status()[0] in servers
    record("Q6", "Connect with a remembered VPN", ok, f"{f[0]['name']} after {f[0]['seconds']:.1f}s (target 6s), the others tested after {second[0]['seconds']:.0f}s"
           if f and second else f"first {len(f)}, second {len(second)}: {text[:120]}", budget_ok=bool(f) and f[0]["seconds"] <= 6)


def q7():
    """Connect first, and the remembered best is dead: the next one takes over by itself."""
    remembered(1, QA_A=95, QA_B=60)
    kill_server("QA-A")
    t0 = time.time()
    smart_connect(60)
    f = diag("smart.first", t0)
    ok = [(e["name"], e["ok"]) for e in f] == [("QA-A", False), ("QA-B", True)] and status()[0] == "QA-B"
    record("Q7", "the remembered VPN is dead", ok, f"{[(e['name'], e['ok'], round(e['seconds'], 1)) for e in f]}, now {status()[0]} (target 15s)",
           budget_ok=bool(f) and f[-1]["seconds"] <= 15)


def q8():
    """Connect first, then the person disconnects while the others are tested: nothing connects afterwards."""
    remembered(1, QA_A=95, QA_B=60)
    t0 = time.time()
    run = threading.Thread(target=smart_connect, args=(60,))
    run.start()
    up = wait(lambda: any(e["ok"] for e in diag("smart.first", t0)), 30, step=0.3)
    time.sleep(1)
    cli("disconnect")
    time.sleep(20)
    run.join(10)
    ok = up and status()[0] is None and not diag("smart.second", t0)
    record("Q8", "Disconnect during the later test", ok, f"after 20 s: {status()[0] or 'nothing connected'}, later test {'ended' if not run.is_alive() else 'still waited for'}")


ALL_SITES = ("youtube.com", "youtu.be", "x.com", "instagram.com", "telegram.org", "chatgpt.com", "whatsapp.com", "claude.ai")


def later_test(blocked_b=()):
    """Smart Connect connects QA-A from memory, which opens none of the sites; returns the first picks, the later test's end
    and how many tries that took. The test servers reach the internet through the Mac's own VPN: when that one is silent for
    some seconds QA-A is not the first pick that works, and there is nothing to test yet (2026-12-24, 3 of 4 runs)."""
    for tries in (1, 2, 3):
        remembered(1, QA_A=95, QA_B=60)
        for n, blocked in (("QA-A", ALL_SITES), ("QA-B", blocked_b)):
            kill_server(n)
            start_server(n, blocked=blocked)
        t0 = time.time()
        smart_connect(60)
        f = diag("smart.first", t0)
        if f and f[0]["name"] == "QA-A" and f[0]["ok"]:
            break
    # The tool answers when the VPN is up; the line comes once its traffic is checked, seconds later.
    wait(lambda: any(e.get("second") for e in diag("smart.end", t0)), 20)
    return f, [e for e in diag("smart.end", t0) if e.get("second")], tries


def q9():
    """Connect first, and the remembered best no longer opens the sites: one switch to the other one."""
    f, end, tries = later_test()
    ok = [e["name"] for e in f] == ["QA-A"] and len(end) == 1 and end[0]["switched"] is True and status()[0] == "QA-B"
    record("Q9", "the later test finds a clearly better VPN", ok, f"first {[e['name'] for e in f]}, now {status()[0]}, switched {[e.get('switched') for e in end]}, set up {tries} time(s)")


def q10():
    """As Q9, and the person disconnects while it switches: nothing is up afterwards, not the first VPN either."""
    remembered(1, QA_A=95, QA_B=60)
    kill_server("QA-A")
    start_server("QA-A", blocked=ALL_SITES)
    t0 = time.time()
    run = threading.Thread(target=smart_connect, args=(60,))
    run.start()
    switching = wait(lambda: any(e["name"] == "QA-B" for e in diag("connect", t0)), 40, step=0.2)
    cli("disconnect")
    time.sleep(15)
    run.join(10)
    record("Q10", "Disconnect during the second switch", switching and status()[0] is None,
           f"switch seen: {switching}; after 15 s: {status()[0] or 'nothing connected'}")


def q11():
    """The remembered best opens none of the sites, the other one all but two: that one is still the better VPN."""
    f, end, tries = later_test(blocked_b=("chatgpt.com", "claude.ai"))
    ok = [e["name"] for e in f] == ["QA-A"] and len(end) == 1 and end[0]["switched"] is True and status()[0] == "QA-B"
    record("Q11", "a VPN that opens 6 of 8 sites beats one that opens none", ok,
           f"now {status()[0]}, results {[e.get('results') for e in end]}, sites {[e.get('sites') for e in end]}, set up {tries} time(s)")


def q12():
    """QA-A's own retry failed the last two times: a drop goes straight to QA-B, without a third retry of QA-A."""
    cli("disconnect")
    ids = {c["name"]: c["id"] for c in json.load(open(os.path.join(DATA, "connections.json")))["connections"]}
    app_proc.send_signal(signal.SIGTERM)
    app_proc.wait(15)
    json.dump({"fails": {ids["QA-A"]: {"count": 2, "at": time.time() - 978307200 - 3600}}}, open(os.path.join(DATA, "own-retries.json"), "w"))
    launch_app()
    baseline("QA-A")
    t0 = time.time()
    kill_server("QA-A", signal.SIGSTOP)
    up = wait(lambda: status()[0] == "QA-B", 90)
    took = time.time() - t0
    wait(lambda: outage_after(t0), 5)
    o, restarts, skipped = outage_after(t0), len(diag("restart", t0)), len(diag("retry.skip", t0))
    kill_server("QA-A", signal.SIGCONT)
    kill_server("QA-A")
    felt = o["awakeSeconds"] if o else took
    record("Q12", "a retry that keeps failing is skipped", up and restarts == 0 and skipped == 1,
           f"on QA-B after {took:.0f}s, felt outage {felt:.1f}s (target 20s), retries of QA-A {restarts}, skipped {skipped}", budget_ok=felt <= 20)
    # Reports 46 and 51: QA-A was silent at the early ask too, so the recheck that decided waited 3 s, not 5.
    rechecks = [e.get("limit") for e in diag("probe", t0) if e["name"] == "QA-A" and not e["ok"] and e.get("misses")]
    record("Q12", "a silent early ask shortens the recheck", rechecks == [3], f"limits of the rechecks: {rechecks}")


def q13():
    """The failover's first pick is a server that never answers (report 43): it is left after one try, the next one is used."""
    global mute
    cli("disconnect")
    app_proc.send_signal(signal.SIGTERM)
    app_proc.wait(15)
    path = os.path.join(DATA, "connections.json")
    store = json.load(open(path))
    ids = {c["name"]: c["id"] for c in store["connections"]}
    # Takes the connection and never says a word, as a server that is gone behind a filter.
    mute = socket.create_server(("127.0.0.1", 0), backlog=128)
    dead = {**next(c for c in store["connections"] if c["name"] == "QA-B"), "id": str(uuid.uuid4()).upper(), "name": "QA-DEAD",
            "v2rayOutbound": outbound(mute.getsockname()[1])}
    store["connections"].insert(1, dead)   # right after QA-A: next in the list
    json.dump(store, open(path, "w"), indent=1)
    for f in ("smart-connect.json", "own-starts.json"):   # no scores: the list's order decides
        if os.path.exists(os.path.join(DATA, f)):
            os.remove(os.path.join(DATA, f))
    json.dump({"fails": {ids["QA-A"]: {"count": 2, "at": time.time() - 978307200 - 3600}}}, open(os.path.join(DATA, "own-retries.json"), "w"))
    launch_app()

    def drop():
        baseline("QA-A")
        t0 = time.time()
        kill_server("QA-A", signal.SIGSTOP)
        up = wait(lambda: status()[0] == "QA-B", 150)
        took = time.time() - t0
        wait(lambda: outage_after(t0), 5)
        way, o = [e["to"] for e in diag("failover", t0)], outage_after(t0)
        kill_server("QA-A", signal.SIGCONT)
        kill_server("QA-A")
        return up, way, o["awakeSeconds"] if o else took
    up, way, felt = drop()
    record("Q13", "a dead server is left after one try", up and way == ["QA-DEAD", "QA-B"], f"went {way}, felt outage {felt:.1f}s (target 30s)", budget_ok=felt <= 30)
    json.dump({"fails": {dead["id"]: {"count": 2, "at": time.time() - 978307200 - 3600}}}, open(os.path.join(WORK, "starts.json"), "w"))
    app_proc.send_signal(signal.SIGTERM)
    app_proc.wait(15)
    shutil.copy(os.path.join(WORK, "starts.json"), os.path.join(DATA, "own-starts.json"))
    if os.path.exists(os.path.join(DATA, "smart-connect.json")):
        os.remove(os.path.join(DATA, "smart-connect.json"))
    launch_app()
    up, way, felt = drop()
    record("Q13", "a server known as dead is taken last", up and way == ["QA-B"], f"went {way}, felt outage {felt:.1f}s (target 20s)", budget_ok=felt <= 20)


SCENARIOS = {"Q1": q1, "Q2": q2, "Q3": q3, "Q4": q4, "Q5": q5, "Q6": q6, "Q7": q7, "Q8": q8, "Q9": q9, "Q10": q10, "Q11": q11, "Q12": q12, "Q13": q13}


def cleanup(keep):
    if app_proc and app_proc.poll() is None:
        app_proc.send_signal(signal.SIGTERM)
        try:
            app_proc.wait(15)
        except subprocess.TimeoutExpired:
            app_proc.kill()
    for n in servers:
        kill_server(n, signal.SIGCONT)
        kill_server(n)
    lsreg = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
    subprocess.run([lsreg, "-u", APP], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not keep:
        shutil.rmtree(WORK, ignore_errors=True)
    else:
        print("kept:", WORK)


def main():
    only = None
    if "--only" in sys.argv:
        only = sys.argv[sys.argv.index("--only") + 1].upper().split(",")
    keep = "--keep" in sys.argv
    # Two sessions running this at once share the copy's ports and timings and fail each other: take turns.
    # In the project, not /tmp: each Claude session may see its own /tmp, and two labs on the same ports fail each other.
    os.makedirs(os.path.join(ROOT, "build", "qa"), exist_ok=True)
    lock = open(os.path.join(ROOT, "build", "qa", ".lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("another Smart Connect QA run is in progress; waiting for it to finish", flush=True)
        fcntl.flock(lock, fcntl.LOCK_EX)
    started = dt.datetime.now()
    try:
        prepare()
        for n in servers:
            start_server(n)
        launch_app()
        for qid, fn in SCENARIOS.items():
            if only and qid not in only:
                continue
            try:
                fn()
            except SystemExit as e:
                record(qid, fn.__doc__.split(":")[0], False, f"could not run: {e}")
        _, st = status()
        if st.get("interface") not in (None, "", "app-proxy"):
            record("SAFE", "the copy stayed in apps-only mode", False, f"interface {st.get('interface')}")
        # The installed FiveT owns the Mac's DNS entry for NetBird: a copy that takes it gives it back when it quits, and the
        # Mac's names go wrong until the installed one looks again (2026-12-24).
        if diag("netbird.smartdns"):
            record("SAFE", "the copy leaves the Mac's DNS alone", False, f"it took NetBird's DNS entry {len(diag('netbird.smartdns'))} times")
    finally:
        if os.path.isdir(LOGS) and keep is False:
            os.makedirs(os.path.join(ROOT, "build", "qa"), exist_ok=True)
            for f in glob.glob(os.path.join(LOGS, "diag", "*.jsonl")):
                shutil.copy(f, os.path.join(ROOT, "build", "qa", "smart-diag-" + started.strftime("%Y%m%d-%H%M") + ".jsonl"))
        cleanup(keep)
    lines = [f"# Smart Connect scenarios {started:%Y-%m-%d %H:%M}", "",
             "Apps-only lab (Tools/qa-smart-connect.py). Kill switch, full tunnel, sleep/wake and Wi-Fi changes: MANUAL.", ""]
    for qid, title, ok, detail, budget in results:
        lines.append(f"- {'PASS' if ok else 'FAIL'} {qid} {title}: {detail}" + ("" if budget is None else f" — target {'met' if budget else 'MISSED'}"))
    passed = bool(results) and all(r[2] for r in results)
    lines += ["", f"**{'PASS' if passed else 'FAIL'}**"]
    os.makedirs(os.path.join(ROOT, "build", "qa"), exist_ok=True)
    path = os.path.join(ROOT, "build", "qa", f"smart-{started:%Y%m%d-%H%M}.md")
    open(path, "w").write("\n".join(lines) + "\n")
    print("\n".join(lines[-2:]), "\nreport:", path)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
