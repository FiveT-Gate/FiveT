#!/usr/bin/env python3
"""Can the Mac reach the sites people use, through whatever VPN is up? A check every 30 s, for the beta review.

FiveT's watchdog only asks "does the tunnel answer within 5 s": a slow tunnel (checks of 0.5-2.9 s, 2026-12-19 22:22)
passed while Claude's API connection was reset and git push failed. This asks the real sites.

  python3 Tools/availability-watch.py --run          check forever (the LaunchAgent app.fivet.availability runs this)
  python3 Tools/availability-watch.py --summary [--since 2026-12-19]
  python3 Tools/availability-watch.py --self-check

Writes ~/Library/Logs/fivet/avail/avail-YYYY-MM-DD.jsonl: {"t", "target", "ok", "ms", "code", "via", "ip", "route", "why"}:
"via" the Mac's default route, "ip" the address the site's name gave (also when it never connected; none when the name
was not found), "route" the interface that address goes out on (which tunnel carried it), "why" the cause of a failure (dns, refused, timeout, tls, reset, empty, filtered). Any HTTP
answer, 404 too, counts as reachable, except one from the filter's address: that site was blocked, not answered. The target "udp stun" is one STUN request over UDP (same fields, no HTTP code). The target "ad-blocker" (Block Ads and Trackers on, a V2Ray or Outline tunnel up) asks the tunnel's DNS for an ad site: ok = it said there is none. The target "youtube video" (Open Some Filtered Sites Directly on, every 3 hours) asks the servers YouTube names for one video: ok = one answered; "near" = the first one was refused, as FiveT wants it when it is not Google's own, or "over the VPN" = it answered only there (the fourth try). Extra targets (company sites, which must not be in this public file), one URL per line:
~/.config/fivet/availability-targets.txt. Tools/beta-review.py reports these lines.
"""
import collections, datetime as dt, glob, json, os, re, socket, struct, subprocess, sys, time, urllib.parse

AVAILDIR = os.path.expanduser("~/Library/Logs/fivet/avail")
EXTRA = os.path.expanduser("~/.config/fivet/availability-targets.txt")
TARGETS = ["https://api.anthropic.com/", "https://github.com/robots.txt", "https://www.google.com/generate_204"]
EVERY, TIMEOUT, SLOW_MS = 30, 8, 3000
XRAY_EVERY = 300   # seconds between two samples of the directly opened sites through Xray's own tunnel (xray_samples)
DIAGDIR = os.path.expanduser("~/Library/Logs/fivet/diag")
# Anti Ban's leak check: while FiveT's Anti Ban is on, these must not be reachable over the Wi-Fi (TCP connect only: no
# request, no account, so a leak shows the address and nothing else). Logged as target "anti-ban en0 <host>", ok = blocked.
# shortcut: en0 only (the Mac's Wi-Fi); a USB Ethernet port is not checked.
AI_HOSTS, WIFI = {"claude": "api.anthropic.com", "chatgpt": "chatgpt.com"}, "en0"
IP_BOUND_IF = 25   # macOS <netinet/in.h>
# curl's exit codes (man curl, EXIT CODES) by the cause the review names.
CURL_WHY = {6: "dns", 7: "refused", 18: "partial", 28: "timeout", 35: "tls", 52: "empty", 56: "reset", 60: "tls"}
# Where Iran's filter points a blocked name: a check that reached it was filtered, whatever the page said.
FILTER_NET = "10.10.34."
# Sites FiveT's "Open Some Filtered Sites Directly" sends out directly (V2RayConfig.serverlessDomains).
DIRECT = ["youtube.com", "youtu.be", "youtube-nocookie.com", "ytimg.com", "googlevideo.com", "ggpht.com", "facebook.com", "facebook.net",
          "fbcdn.net", "fb.com", "reddit.com", "redd.it", "redditmedia.com",
          "redditstatic.com", "soundcloud.com", "sndcdn.com", "vimeo.com", "vimeocdn.com", "pinterest.com", "pinimg.com"]
CONNECTIONS = os.path.expanduser("~/Library/Application Support/fivet/connections.json")


def serverless_on(path=CONNECTIONS):
    try:
        return json.load(open(path)).get("serverlessSites") is True
    except (OSError, ValueError, AttributeError):
        return False


def ad_block_on(path=CONNECTIONS):
    try:
        return json.load(open(path)).get("adBlock") is True
    except (OSError, ValueError, AttributeError):
        return False


# V2RayConfig.tunGateway: it answers only while FiveT's V2Ray or Outline tunnel is up. The name is on every list FiveT ships.
TUN_DNS, AD_HOST = "198.18.0.1", "yektanet.com"


def ad_check(server=(TUN_DNS, 53), host=AD_HOST):
    """Is an ad name blocked? None when no tunnel answers. A switch turned on counts from the next connect."""
    start, qid = time.time(), os.urandom(2)
    q = qid + b"\x01\x00\x00\x01" + bytes(6) + b"".join(bytes([len(p)]) + p.encode() for p in host.split(".")) + b"\x00\x00\x01\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(5)
        s.sendto(q, server)
        r = s.recvfrom(1500)[0]
    except OSError:
        return None
    finally:
        s.close()
    if len(r) < 4 or r[:2] != qid:
        return None
    ok = r[3] & 15 == 3   # NXDOMAIN
    return {"target": "ad-blocker", "ok": ok, "ms": round((time.time() - start) * 1000), "code": 0, "direct": False,
            **({} if ok else {"why": "not blocked", "err": f"{host} answered with code {r[3] & 15}"})}


def is_direct(host, on):
    return on and any(host == d or host.endswith("." + d) for d in DIRECT)


def anti_ban_on(folder=DIAGDIR):
    """The services Anti Ban blocks, from FiveT's last "antiban" diag line (one at every apply, every 10 min while on).
    A line from before the per-service switches (no "services") means both."""
    state = None
    for f in sorted(glob.glob(os.path.join(folder, "diag-*.jsonl")))[-2:]:
        for raw in open(f, errors="replace"):
            if '"k":"antiban"' in raw:
                try:
                    state = json.loads(raw)
                except ValueError:
                    pass
    if not state or not state.get("on"):
        return []
    return [s for s in state.get("services", list(AI_HOSTS)) if s in AI_HOSTS]


def leak_check(host, ifname=WIFI):
    start = time.time()
    try:
        ip = next(a[4][0] for a in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM))
    except (OSError, StopIteration) as e:
        return {"target": f"anti-ban {ifname} {host}", "ok": True, "ms": 0, "code": 0, "err": f"lookup: {e}"[:120]}
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(ifname))
        s.settimeout(3)
        s.connect((ip, 443))
        leaked, err = True, f"LEAK: {ip}:443 answered over {ifname}"
    except OSError as e:
        leaked, err = False, f"{ip}: {e}"[:120]
    finally:
        s.close()
    return {"target": f"anti-ban {ifname} {host}", "ok": not leaked, "ms": round((time.time() - start) * 1000), "code": 0, "err": err}


def targets():
    try:
        extra = [l.strip() for l in open(EXTRA) if l.strip().startswith("https://")]
    except OSError:
        extra = []
    return TARGETS + [u for u in extra if u not in TARGETS]


def default_via():
    """The card the Mac's internet traffic goes out on. Asked for an address on the internet, not for the default route: with
    a VPN up that route can stay on Wi-Fi (TunnelDNS.swift), and the VPN's more exact routes carry the traffic."""
    out = subprocess.run(["/sbin/route", "-n", "get", "203.0.113.1"], capture_output=True, text=True).stdout
    return next((l.split(":")[1].strip() for l in out.splitlines() if "interface:" in l), "none")


def names(urls):
    """Each target's name in the log: its host, or host/path when another target shares the host (a site and one page on it)."""
    hosts = [u.split("/")[2] for u in urls]
    return {u: h if hosts.count(h) == 1 or u.rstrip("/").count("/") == 2 else u.split("://", 1)[1].rstrip("/")
            for u, h in zip(urls, hosts)}


def route_of(ip):
    """The interface `ip` goes out on now (utun*, ppp* = a tunnel; en* = straight out), or None."""
    if not ip:
        return None
    out = subprocess.run(["/sbin/route", "-n", "get", ip], capture_output=True, text=True).stdout
    return next((l.split(":")[1].strip() for l in out.splitlines() if "interface:" in l), None)


def classify(rc, code, ip):
    """(ok, why): reachable unless curl failed or the answer came from the filter's address."""
    if ip.startswith(FILTER_NET):
        return False, "filtered"
    if code != "000":
        return True, None
    return False, CURL_WHY.get(rc, f"curl {rc}")


# A UDP check through the tunnel (QUIC was dropped, calls and games worked, 2026-12-21): one STUN Binding Request (RFC 5389).
STUN = ("stun.l.google.com", 19302)


def stun_reply_ok(reply, tid):
    """A Binding success response (type 0x0101) with the magic cookie and our transaction id."""
    return len(reply) >= 20 and reply[:2] == b"\x01\x01" and reply[4:8] == b"\x21\x12\xa4\x42" and reply[8:20] == tid


def udp_check(host=STUN[0], port=STUN[1]):
    start, tid = time.time(), os.urandom(12)
    e = {"target": "udp stun", "code": 0, "direct": False}
    try:
        ip = next(a[4][0] for a in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM))
    except (OSError, StopIteration) as err:
        return {**e, "ok": False, "ms": 0, "why": "dns", "err": str(err)[:120]}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(3)
        s.sendto(struct.pack(">HHI", 1, 0, 0x2112A442) + tid, (ip, port))
        ok, why = stun_reply_ok(s.recvfrom(512)[0], tid), "bad reply"
    except socket.timeout:
        ok, why = False, "timeout"
    except OSError as err:
        ok, why = False, "refused" if "refused" in str(err).lower() else "error"
    finally:
        s.close()
    return {**e, "ok": ok, "ms": round((time.time() - start) * 1000), "ip": ip, "route": route_of(ip), **({} if ok else {"why": why})}


def xray_tunnel(route):
    """`route` when it is Xray's own tunnel (utun100 and up; utun101 is NetBird's), else None."""
    return route if route and route.startswith("utun1") and len(route) == 7 and route != "utun101" else None


def curl_result(out, err):
    """(code, seconds, address) of a curl -v run. A check that never connected has no remote_ip: then the address curl tried
    last. Until 2026-12-26 that was logged as "000", whose route is the default one, so NetBird's sites counted against the VPN."""
    out = out.split()
    code, secs, ip = out + ["000", "0", ""][len(out):]
    return code, secs, ip or (re.findall(r"^\*\s+Trying (\d+\.\d+\.\d+\.\d+):", err, re.M) or [""])[-1]


def check(url, name=None, direct=False, tunnel=None):
    r = subprocess.run(["/usr/bin/curl", "-sSv", "-o", "/dev/null", "-m", str(TIMEOUT), *(["--interface", tunnel] if tunnel else []),
                        "-w", "%{http_code} %{time_total} %{remote_ip}", url],
                       capture_output=True, text=True, errors="replace")   # -v prints a site's headers as they came
    code, secs, ip = curl_result(r.stdout, r.stderr)
    ok, why = classify(r.returncode, code, ip)
    return {"target": name or url.split("/")[2], "ok": ok, "ms": round(float(secs) * 1000), "code": int(code),
            "ip": ip or None, "route": tunnel or route_of(ip), "direct": direct,
            **({} if ok else {"why": why, "err": r.stderr.strip().split("\n")[-1][:120]})}


VIDEO_EVERY = 3 * 3600   # seconds between two video_check: one page of 350 KB each
VIDEO_PAGE = "https://www.youtube.com/watch?v=dQw4w9WgXcQ"


def video_servers(page):
    """The hosts YouTube names for a video in its page: the one in the link, then the others of its "mn" list. [] = no link."""
    m = re.search(r'https://(r+\d+---sn-[\w-]+\.googlevideo\.com)/videoplayback\?([^"]+)', page)
    if not m:
        return []
    q = urllib.parse.parse_qs(m[2].replace("\\u0026", "&"))
    return [m[1]] + [f"rr{q.get('fvip', ['1'])[0]}---{x}.googlevideo.com" for x in q.get("mn", [""])[0].split(",")[1:]]


def video_server(url, name, tunnel, ask=check):
    """FiveT refuses a server outside Google's own addresses 3 times and asks it over the VPN the fourth, so one refusal (curl
    sees the connection close: "tls") says nothing yet. "tries" = how many were needed."""
    for n in range(1, 5):
        r = ask(url, name, True, tunnel)
        if r["ok"] or r["why"] in ("timeout", "dns", "filtered"):
            break
    return {**r, "tries": n}


def video_verdict(servers):
    """One log line from the checks of a video's servers (nearest first): it plays while one of them answers."""
    good = next((s for s in servers if s["ok"]), None)
    near = servers[0]
    return {**(good or servers[-1]), "target": "youtube video",
            "near": ("over the VPN" if near["tries"] > 1 else "answered") if near["ok"] else "refused" if near["tries"] == 4 else near["why"]}


def video_check(via):
    """FiveT refuses YouTube's video servers outside Google's own addresses (V2RayConfig.googleNetworks), all but every fourth
    try (serverlessMix): does YouTube still name one that answers? Google's own first: the player takes that one."""
    tunnel = xray_tunnel(route_of(TUN_DNS))
    if not tunnel or not serverless_on():
        return
    page = subprocess.run(["/usr/bin/curl", "-s", "--compressed", "-m", "15", "--interface", tunnel, "-A", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                           "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", VIDEO_PAGE], capture_output=True).stdout
    hosts = video_servers(page.decode("utf-8", "replace"))
    if hosts:   # about 1 page in 50 has no link
        write("avail", video_verdict([video_server(f"https://{h}/", h, tunnel) for h in hosts]), via)


def write(kind, e, via):
    e = {"t": dt.datetime.now().astimezone().isoformat(timespec="seconds"), **e, "via": via}
    os.makedirs(AVAILDIR, exist_ok=True)
    with open(os.path.join(AVAILDIR, f"{kind}-{dt.date.today().isoformat()}.jsonl"), "a") as f:
        f.write(json.dumps(e) + "\n")


FAKE_ALERT = "alert protocol version"   # curl's words for the TLS alert some filters send in the site's place (report 45)


def line_answer(rc, err, tls):
    """What a whole TLS hello with a filtered site's name gets on this line without FiveT. `tls`: seconds until TLS was up, 0 = never.
    None: curl could not use the Wi-Fi at all (45), so nothing was measured."""
    if rc == 45:
        return None
    return "fake alert" if FAKE_ALERT in err else "open" if float(tls or 0) > 0 else "silent" if rc == 28 else "closed"


def line_check(host, ip):
    """One such hello straight over the Wi-Fi, to the real address the VPN's DNS gave (headers only, about 5 KB)."""
    r = subprocess.run(["/usr/bin/curl", "-sSI", "-o", "/dev/null", "-m", "4", "-w", "%{time_appconnect}", "--interface", WIFI,
                        "--resolve", f"{host}:443:{ip}", f"https://{host}/"], capture_output=True, text=True, errors="replace")
    return line_answer(r.returncode, r.stderr, r.stdout)


def xray_samples(via):
    """The directly opened sites through Xray's own tunnel, whatever route NetBird takes them on, at an even pace: the
    ordinary checks reach Xray almost only while NetBird is off or a VPN changes. In xray-<day>.jsonl, for the Xray gate. "line":
    what the filter does with the first of them, and only that one, when nothing hides its name (line_check), for the review."""
    tunnel = xray_tunnel(route_of(TUN_DNS))
    if not tunnel or not serverless_on():
        return
    urls = [u for u in targets() if is_direct(u.split("/")[2], True)]
    line, asked = None, False
    for u, name in names(urls).items():
        e = check(u, name, True, tunnel)
        if e["ip"] and not asked:
            line, asked = line_check(u.split("/")[2], e["ip"]), True
        write("xray", {**e, **({"line": line} if line else {})}, via)


def run():
    sampled = filmed = 0.0
    while True:
        start = time.time()
        via = default_via()
        urls = targets()
        named = names(urls)
        on = serverless_on()
        checks = [lambda u=url: check(u, named[u], is_direct(u.split("/")[2], on)) for url in urls]
        checks.append(udp_check)
        if ad_block_on():
            checks.append(ad_check)
        checks += [lambda h=AI_HOSTS[s]: leak_check(h) for s in anti_ban_on()]
        for c in checks:
            result = c()
            if result is None:
                continue
            write("avail", result, via)
        if start - sampled >= XRAY_EVERY:
            sampled = start
            xray_samples(via)
        if start - filmed >= VIDEO_EVERY:
            filmed = start
            video_check(via)
        time.sleep(max(1, EVERY - (time.time() - start)))


def load(since, folder=AVAILDIR, kind="avail"):
    out = []
    for f in sorted(glob.glob(os.path.join(folder, kind + "-*.jsonl"))):
        if os.path.basename(f)[len(kind) + 1:-6] < since[:10]:
            continue
        for raw in open(f, errors="replace"):
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            if e.get("t", "")[:len(since)] >= since.replace(" ", "T"):
                out.append(e)
    return out


def summary(events):
    """Per site: checks, % answered, slow answers, p95 ms, longest run of failed checks (s, from its first to its last)."""
    by = {}
    for e in events:
        by.setdefault(e["target"], []).append(e)
    rows = []
    for name, es in sorted(by.items()):
        ok = [e for e in es if e["ok"]]
        ms = sorted(e["ms"] for e in ok)
        longest, run_start, last_fail = 0.0, None, None
        for e in es:
            t = dt.datetime.fromisoformat(e["t"])
            if not e["ok"]:
                run_start = run_start or t
                last_fail = t
                longest = max(longest, (t - run_start).total_seconds() + EVERY)
            else:
                run_start = None
        rows.append({"target": name, "checks": len(es), "pct": 100.0 * len(ok) / len(es), "slow": sum(m > SLOW_MS for m in ms),
                     "p95": ms[min(len(ms) - 1, int(round(0.95 * (len(ms) - 1))))] if ms else None, "longest": longest,
                     "lastFail": last_fail.isoformat(timespec="seconds")[11:19] if last_fail else None,
                     # Which tunnel carried it (checks from before routes were logged are left out) and why it failed.
                     "routes": collections.Counter(e["route"] for e in es if e.get("route")).most_common(),
                     "why": collections.Counter(e.get("why") or "?" for e in es if not e["ok"]).most_common()})
    return rows


def self_check():
    assert classify(0, "200", "1.2.3.4") == (True, None) and classify(0, "200", FILTER_NET + "7") == (False, "filtered")
    assert classify(28, "000", "") == (False, "timeout") and classify(99, "000", "") == (False, "curl 99")
    tried = "*   Trying 192.0.2.1:443...\n* Connection timed out\n*   Trying 192.0.2.2:443...\ncurl: (28) Connection timed out"
    assert curl_result("000 8.004 ", tried) == ("000", "8.004", "192.0.2.2") and curl_result("200 0.4 192.0.2.1", tried)[2] == "192.0.2.1"
    assert curl_result("000 0.1 ", "* Could not resolve host: a") == ("000", "0.1", "") and curl_result("", "") == ("000", "0", "")
    e = check("https://127.0.0.1:1/")   # curl itself: nothing listens there
    assert (e["ok"], e["why"], e["ip"], e["route"]) == (False, "refused", "127.0.0.1", "lo0") and e["err"].startswith("curl: (7)"), e
    assert [line_answer(35, "tlsv1 alert protocol version", "0"), line_answer(35, "SSL_ERROR_SYSCALL", "0.000000"), line_answer(28, "", "0"), line_answer(28, "", "0.4"),
            line_answer(0, "", "0.4"), line_answer(45, "", "")] == ["fake alert", "closed", "silent", "open", "open", None]
    n = names(["https://a.example/", "https://a.example/page", "https://b.example/x/"])
    assert n == {"https://a.example/": "a.example", "https://a.example/page": "a.example/page", "https://b.example/x/": "b.example"}, n
    ev = [{"t": f"2026-12-19T22:{m:02d}:00+03:30", "target": "a.example", "ok": m not in (3, 4), "ms": 5000 if m == 5 else 200,
           "code": 200 if m not in (3, 4) else 0} for m in range(10)]
    r = summary(ev)[0]
    assert r["checks"] == 10 and r["pct"] == 80.0 and r["slow"] == 1 and r["longest"] == 60 + EVERY and r["lastFail"] == "22:04:00", r
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, "diag-2026-12-20.jsonl"), "w").write('{"k":"antiban","on":true}\n{"k":"probe"}\n{"k":"antiban","on":false}\n')
        assert anti_ban_on(d) == []
        open(os.path.join(d, "diag-2026-12-21.jsonl"), "w").write('{"k":"antiban","on":true,"addresses":26}\n')
        assert anti_ban_on(d) == ["claude", "chatgpt"]
        open(os.path.join(d, "diag-2026-12-22.jsonl"), "w").write('{"k":"antiban","on":true,"services":["claude"]}\n')
        assert anti_ban_on(d) == ["claude"]
    assert is_direct("www.youtube.com", True) and not is_direct("www.youtube.com", False) and not is_direct("www.instagram.com", True)
    assert not is_direct("notx.com", True) and not serverless_on("/nonexistent")
    assert [xray_tunnel(r) for r in ("utun100", "utun102", "utun101", "utun6", "utun10", "en0", None)] == ["utun100", "utun102"] + [None] * 5
    with tempfile.TemporaryDirectory() as d:   # the samples stay out of the site numbers
        for kind in ("avail", "xray"):
            open(os.path.join(d, kind + "-2026-12-24.jsonl"), "w").write('{"t": "2026-12-24T10:00:00", "target": "%s"}\n' % kind)
        assert [[e["target"] for e in load("2026-12-24", d, k)] for k in ("avail", "xray")] == [["avail"], ["xray"]] and load("2026-12-25", d, "xray") == []
    tid = bytes(range(12))
    assert stun_reply_ok(b"\x01\x01\x00\x00\x21\x12\xa4\x42" + tid, tid) and not stun_reply_ok(b"\x01\x01\x00\x00\x21\x12\xa4\x42" + tid[::-1], tid)
    assert not stun_reply_ok(b"", tid) and not stun_reply_ok(b"\x01\x11\x00\x00\x21\x12\xa4\x42" + tid, tid)
    import threading
    for code, blocked in ((3, True), (0, False)):
        fake = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        fake.bind(("127.0.0.1", 0))
        def answer():
            q, who = fake.recvfrom(512)
            assert q[12:].startswith(b"\x08yektanet\x03com\x00")
            fake.sendto(q[:2] + bytes([0x81, 0x80 | code]) + q[4:], who)
        threading.Thread(target=answer).start()
        assert ad_check(fake.getsockname())["ok"] is blocked
        fake.close()
    assert not ad_block_on("/nonexistent")
    link = r'"https://rr1---sn-aaa-bb.googlevideo.com/videoplayback?expire=1\u0026mn=sn-aaa-bb%2Csn-ccc\u0026fvip=4\u0026x=1"'
    assert video_servers(link) == ["rr1---sn-aaa-bb.googlevideo.com", "rr4---sn-ccc.googlevideo.com"] and video_servers("no link") == []
    no, yes = {"target": "a", "ok": False, "why": "tls", "ms": 5}, {"target": "b", "ok": True, "ms": 300}
    def server(*answers):
        left = list(answers)
        return video_server("u", "n", "utun100", lambda *_: left.pop(0))
    near, far = server(no, no, no, no), server(yes)
    assert (near["tries"], far["tries"], server(no, no, yes)["tries"], server({**no, "why": "timeout"})["tries"]) == (4, 1, 3, 1)
    assert video_verdict([near, far]) == {"target": "youtube video", "ok": True, "ms": 300, "near": "refused", "tries": 1}
    assert video_verdict([near, near])["ok"] is False and video_verdict([far, near])["near"] == "answered"
    assert video_verdict([server(no, no, yes), near])["near"] == "over the VPN"
    assert video_verdict([server({**no, "why": "timeout"}), far])["near"] == "timeout"
    r = leak_check("localhost", "lo0")   # nothing listens on 127.0.0.1:443 here: refused, so "blocked"
    assert r["target"] == "anti-ban lo0 localhost" and r["ok"] is True, r
    print("availability self-check: ok")


if __name__ == "__main__":
    if "--self-check" in sys.argv:
        self_check()
    elif "--run" in sys.argv:
        run()
    else:
        since = sys.argv[sys.argv.index("--since") + 1] if "--since" in sys.argv else dt.date.today().isoformat()
        for r in summary(load(since)):
            print(f"{r['target']}: {r['pct']:.1f}% of {r['checks']} checks, slow {r['slow']}, p95 {r['p95']} ms, "
                  f"longest down {r['longest']:.0f}s, last failure {r['lastFail'] or '-'}")
