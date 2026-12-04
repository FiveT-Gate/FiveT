#!/usr/bin/env python3
"""Live test of Forti routing ("Use Forti only for company networks") against real gateways.

Drives the installed FiveT through its CLI, runs every scenario (each Forti alone, in both modes, with a VPN
before and after, two Fortis, VPN swaps, reconnects, drops), and after each one records: what FiveT reports,
the routes over the tunnels, the default route, the Mac's DNS, the address websites see, and for every test
site whether it answered, how fast, at which address and over which interface. Writes results.jsonl and
report.md to build/test-runs/<time>/. No AI involved: Claude only reads the report.

  python3 Tools/test-forti-routing.py <sites.json> [--only S03,S04] [--list]

sites.json (keep it under build/, it names private company sites):
  {"forti": {"<Forti name>": ["https://intranet.example/", ...], ...},   # 1 or 2 Forti connections
   "otp_connections": ["<Forti name with a one-time code>"],              # waits for a fresh code
   "vpns": ["<V2Ray/Outline name>", "<second VPN>"],
   "international": [...], "iranian": [...], "local": "192.168.1.1"}

Safety: stops at the first failed Forti login (a gateway may ban the address after a few), never retries a
login, waits for a fresh one-time code between logins, and at the end disconnects everything and puts each
Forti connection's switch back to what it was.
"""
import concurrent.futures as cf, datetime as dt, json, os, re, socket, subprocess, sys, time

FIVET = "/Applications/FiveT.app/Contents/MacOS/FiveT"
HALF = {"0.0.0.0/1", "128.0.0.0/1"}


def sh(args, timeout=30):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def fivet(*args, timeout=150):
    code, out = sh([FIVET, *args, "--json"], timeout)
    try:
        return json.loads(out)
    except ValueError:
        return {"outcome": "cli_error", "exit": code, "raw": out[-400:]}


# ---------- probes ----------

def route_iface(ip):
    if not ip:
        return ""
    _, out = sh(["/sbin/route", "-n", "get", ip], 5)
    m = re.search(r"interface:\s*(\S+)", out)
    return m.group(1) if m else ""


def http(url):
    host = re.sub(r"^https?://([^/:]+).*", r"\1", url)
    try:
        ip = socket.getaddrinfo(host, 443, socket.AF_INET)[0][4][0]
        dns = ip
    except OSError as e:
        ip, dns = "", "NXDOMAIN/err: %s" % e.strerror if hasattr(e, "strerror") else str(e)
    code, out = sh(["/usr/bin/curl", "-s", "-o", "/dev/null", "-m", "12", "-w", "%{http_code} %{time_total} %{remote_ip}", url], 20)
    parts = out.split()
    status = parts[0] if parts else "000"
    secs = float(parts[1]) if len(parts) > 1 else 0.0
    rip = parts[2] if len(parts) > 2 else ip
    return {"url": url, "dns": dns, "code": status, "ok": status != "000", "secs": round(secs, 2), "ip": rip, "iface": route_iface(rip or ip)}


def exit_ip():
    _, out = sh(["/usr/bin/curl", "-s", "-m", "10", "https://ipwho.is/"], 15)
    try:
        j = json.loads(out)
        return {"ip": j.get("ip", ""), "country": j.get("country_code", ""), "org": (j.get("connection") or {}).get("org", "")}
    except ValueError:
        _, ip = sh(["/usr/bin/curl", "-s", "-m", "8", "https://api.ipify.org"], 12)
        return {"ip": ip.strip()[:45], "country": "", "org": ""}


def tunnel_routes():
    _, out = sh(["/usr/sbin/netstat", "-rn", "-f", "inet"], 10)
    routes, default = {}, ""
    for line in out.splitlines():
        c = line.split()
        if len(c) < 4:
            continue
        iface = c[3] if not c[3].isdigit() else (c[4] if len(c) > 4 else "")
        if c[0] == "default" and not default:
            default = iface
        if iface.startswith("ppp") or iface.startswith("utun"):
            routes.setdefault(iface, []).append(c[0])
    return default, routes


def crash_count():
    d = os.path.expanduser("~/Library/Logs/DiagnosticReports")
    return sum(1 for f in os.listdir(d) if f.startswith("FiveT")) if os.path.isdir(d) else 0


def mac_dns():
    _, out = sh(["/usr/sbin/scutil", "--dns"], 10)
    block = out.split("resolver #2")[0]
    return re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", block)


def probe(cfg, up_forti):
    default, routes = tunnel_routes()
    urls = [u for f in cfg["forti"] for u in cfg["forti"][f]] + cfg["international"] + cfg.get("iranian", [])
    with cf.ThreadPoolExecutor(8) as ex:
        res = list(ex.map(http, urls))
        ipf = ex.submit(exit_ip)
        local = ex.submit(sh, ["/sbin/ping", "-c", "1", "-t", "2", cfg["local"]], 5) if cfg.get("local") else None
        exit_info = ipf.result()
    by_url = {r["url"]: r for r in res}
    st = fivet("status")
    sessions = [{"name": s.get("connection"), "state": s.get("state"), "iface": (s.get("network") or {}).get("interface"),
                 "routes": (s.get("network") or {}).get("routes", []), "dns": (s.get("network") or {}).get("dns_servers", [])}
                for s in st.get("sessions", [])]
    return {"default_iface": default, "tunnel_routes": routes, "mac_dns": mac_dns(), "exit": exit_info,
            "local_ok": (local.result()[0] == 0) if local else None, "sessions": sessions,
            "company": {f: [by_url[u] for u in cfg["forti"][f]] for f in cfg["forti"]},
            "international": [by_url[u] for u in cfg["international"]],
            "iranian": [by_url[u] for u in cfg.get("iranian", [])]}


# ---------- scenarios ----------

def scenarios(F, V):
    """F: Forti names (1 or 2), V: VPN names (1 or 2). Steps: ("c", name, company_only|None), ("d", name), ("D",)."""
    f1 = F[0]; f2 = F[1] if len(F) > 1 else None
    v1 = V[0]; v2 = V[1] if len(V) > 1 else None
    S = [("S01", "nothing connected (baseline)", [("D",)]),
         ("S02", f"{v1} alone (VPN baseline)", [("D",), ("c", v1, None)])]
    n = 3
    for f in [x for x in (f1, f2) if x]:
        for co, mode in ((False, "full mode (switch off)"), (True, "company-only")):
            S.append((f"S{n:02d}", f"{f} alone, {mode}", [("D",), ("c", f, co)])); n += 1
    for f in [x for x in (f1, f2) if x]:
        for co, mode in ((True, "company-only"), (False, "full mode")):
            S.append((f"S{n:02d}", f"{v1} first, then {f} {mode}", [("D",), ("c", v1, None), ("c", f, co)])); n += 1
            S.append((f"S{n:02d}", f"{f} {mode} first, then {v1}", [("D",), ("c", f, co), ("c", v1, None)])); n += 1
    if f2:
        S += [(f"S{n:02d}", f"{f1} then {f2}, both company-only", [("D",), ("c", f1, True), ("c", f2, True)]),
              (f"S{n+1:02d}", f"{f2} then {f1}, both company-only", [("D",), ("c", f2, True), ("c", f1, True)]),
              (f"S{n+2:02d}", f"{v1} + {f1} + {f2}, all company-only", [("D",), ("c", v1, None), ("c", f1, True), ("c", f2, True)]),
              (f"S{n+3:02d}", f"{f1} full + {f2} company-only", [("D",), ("c", f1, False), ("c", f2, True)])]
        n += 4
    S.append((f"S{n:02d}", f"{f1} company-only: disconnect and connect again (reconnect)", [("D",), ("c", f1, True), ("d", f1), ("c", f1, True)])); n += 1
    if v2:
        S.append((f"S{n:02d}", f"{f1} company-only + {v1}, then swap VPN to {v2}", [("D",), ("c", f1, True), ("c", v1, None), ("c", v2, None)])); n += 1
    S.append((f"S{n:02d}", f"{f1} company-only + {v1}, then {v1} disconnected (VPN drop)", [("D",), ("c", f1, True), ("c", v1, None), ("d", v1)])); n += 1
    S.append((f"S{n:02d}", f"{f1} company-only, then switch turned off while connected (no change until reconnect)", [("D",), ("c", f1, True), ("c", f1, False)])); n += 1
    S.append((f"S{n:02d}", "everything disconnected again (clean-up check)", [("D",)]))
    return S


class Runner:
    def __init__(self, cfg, out):
        self.cfg, self.out = cfg, out
        self.otp = set(cfg.get("otp_connections", []))
        self.last_login = {}
        self.ref = {}   # exit addresses learned in the baselines
        self.crashes = crash_count()
        self.full_gateway = {}   # Forti name -> True when its gateway sends all traffic (half routes seen in full mode)

    def wait_fresh_code(self, name):
        if name not in self.otp or name not in self.last_login:
            return
        last = self.last_login[name]
        nxt = (int(last) // 30 + 1) * 30 + 2     # first second of the next 30-s code window
        # A gateway refused a login that came about a minute after the previous one: two minutes apart.
        while time.time() < max(nxt, last + 120):
            time.sleep(1)

    def step(self, s):
        if s[0] == "D":
            return fivet("disconnect")
        if s[0] == "d":
            return fivet("disconnect", s[1])
        name, co = s[1], s[2]
        args = ["connect", name, "--timeout", "90"]
        if co is not None:
            args += ["--company-only", "on" if co else "off"]
        is_forti = name in self.cfg["forti"]
        if is_forti:
            self.wait_fresh_code(name)
        r = fivet(*args)
        if is_forti and r.get("outcome") not in ("connected", "already_connected"):
            if r.get("outcome") not in ("still_connecting",):
                raise SystemExit(f"STOP: {name} did not connect ({r.get('outcome')}: {r.get('message') or r.get('last_error') or r.get('raw')}). "
                                 "No retry, so the gateway does not ban this address.")
        if is_forti and r.get("outcome") == "connected":
            self.last_login[name] = time.time()
        return r

    def run(self, sid, title, steps):
        t0 = dt.datetime.now().astimezone().isoformat(timespec="seconds")
        results, up_forti = [], {}
        for s in steps:
            r = self.step(s)
            results.append({"step": list(s), "outcome": r.get("outcome"), "message": (r.get("message") or "")[:200]})
            if s[0] == "D":
                up_forti.clear()
            elif s[0] == "d":
                up_forti.pop(s[1], None)
            elif s[1] in self.cfg["forti"]:
                up_forti[s[1]] = s[2]
            time.sleep(1)
        time.sleep(5)   # FiveT narrows the routes about 1 s after the tunnel is up
        p = probe(self.cfg, up_forti)
        log = fivet("log", "--since", t0, "--lines", "200")
        lines = [l for l in (log.get("lines") or log.get("log") or []) if isinstance(l, str)
                 and re.search(r"company networks|routes via tunnel|error|ERROR|failed|disconnect", l)]
        rec = {"id": sid, "title": title, "started": t0, "steps": results, "up_forti": up_forti, "probe": p, "log": lines[-40:]}
        rec["checks"] = self.checks(sid, steps, up_forti, p)
        return rec

    def checks(self, sid, steps, up_forti, p):
        c = []
        def add(ok, what):
            c.append({"ok": bool(ok), "what": what})
        sessions = {s["name"]: s for s in p["sessions"]}
        vpn_up = [v for v in self.cfg["vpns"] if sessions.get(v, {}).get("state") == "connected"]
        if sid == "S01":
            self.ref["direct"] = p["exit"]["ip"]; self.ref["intl_direct"] = {r["url"]: r["ok"] for r in p["international"]}
        if sid == "S02":
            self.ref["vpn"] = p["exit"]["ip"]; self.ref["intl_vpn"] = {r["url"]: r["ok"] for r in p["international"]}
        for f, co in up_forti.items():
            s = sessions.get(f)
            add(s and s["state"] == "connected", f"{f} is connected")
            if not s:
                continue
            half = HALF <= set(s["routes"])
            if co is False and len(steps) == 2 and not vpn_up:
                self.full_gateway[f] = half   # learned in the "alone, full mode" scenario
                self.ref[("codes", f)] = {r["url"]: r["code"] for r in p["company"][f]}
            if co:
                add(not half, f"{f}: no all-traffic routes on {s['iface']} (company-only)")
                add(not set(s["dns"]) & set(p["mac_dns"][:1]), f"{f}: its DNS {s['dns']} is not the Mac's main DNS ({p['mac_dns'][:1]})")
            # A company site must answer the way it does with Forti in full mode (same status code): a 403 or
            # no answer where full mode got a page means the site only lets the company's address in.
            want = self.ref.get(("codes", f), {})
            for r in p["company"][f]:
                w = want.get(r["url"])
                if w is None:
                    add(r["ok"], f"{f}: {r['url']} answers ({r['code']}, dns {r['dns']}, via {r['iface'] or '?'})")
                else:
                    add(r["code"] == w or w == "000", f"{f}: {r['url']} {r['code']} as in full mode ({w}), dns {r['dns']}, via {r['iface'] or '?'}")
        # International sites: each one that answered in the matching baseline (no VPN: S01, a VPN: S02) answers now.
        base = self.ref.get("intl_vpn" if vpn_up else "intl_direct") or {}
        for r in p["international"]:
            if base.get(r["url"], True):
                add(r["ok"], f"{r['url']} answers ({r['code']} {r['secs']}s via {r['iface'] or '?'})")
        # Slow sites are noted, not failed: the line itself was slow with nothing connected (2026-12-04 runs).
        slow = [r["url"] for r in p["international"] if r["ok"] and r["secs"] > 5]
        if slow:
            c.append({"ok": True, "what": "note: slow (over 5 s): " + ", ".join(slow)})
        if p["local_ok"] is not None:
            add(p["local_ok"], "the local router still answers")
        add(p["default_iface"] and not p["default_iface"].startswith("ppp"), f"default route stays on {p['default_iface']}")
        full_up = [f for f, co in up_forti.items() if co is False and self.full_gateway.get(f)]
        if vpn_up and self.ref.get("direct"):
            # Any VPN's address (each VPN has its own), never the Mac's own one.
            add(p["exit"]["ip"] != self.ref["direct"] or bool(full_up), f"websites see a VPN's address, not the Mac's own ({p['exit']['ip']} {p['exit']['country']})")
        elif up_forti and not full_up and self.ref.get("direct"):
            add(p["exit"]["ip"] == self.ref["direct"], f"websites see the Mac's normal address, not the company's ({p['exit']['ip']} {p['exit']['country']})")
        if not up_forti:
            add(not any(k.startswith("ppp") for k in p["tunnel_routes"]), "no routes left on a ppp interface")
        crashes = crash_count()
        add(crashes == self.crashes, "FiveT did not crash" + ("" if crashes == self.crashes else f" ({crashes - self.crashes} new crash report)"))
        self.crashes = crashes
        return c


def report(recs, out, cfg):
    L = ["# Forti routing live test", "", f"Run {os.path.basename(out)}. Raw data: results.jsonl.", ""]
    total = sum(len(r["checks"]) for r in recs); bad = sum(1 for r in recs for x in r["checks"] if not x["ok"])
    L += [f"**{total - bad} of {total} checks passed, {bad} failed.**", "", "| Scenario | Result | Exit address | Default | Tunnel routes |", "|---|---|---|---|---|"]
    for r in recs:
        p = r["probe"]; fails = [x for x in r["checks"] if not x["ok"]]
        tr = "; ".join(f"{k}: {len(v)}" + (" (all traffic)" if {"0/1", "128.0/1"} <= set(v) else "") for k, v in p["tunnel_routes"].items()) or "none"
        L.append(f"| {r['id']} {r['title']} | {'PASS' if not fails else 'FAIL ' + str(len(fails))} | {p['exit']['ip']} {p['exit']['country']} | {p['default_iface']} | {tr} |")
    for r in recs:
        p = r["probe"]
        L += ["", f"## {r['id']} {r['title']}", ""]
        L += [f"- {'✅' if x['ok'] else '❌'} {x['what']}" for x in r["checks"]]
        L.append(f"- steps: " + ", ".join(f"{' '.join(str(a) for a in s['step'])} → {s['outcome']}" for s in r["steps"]))
        L.append(f"- Mac DNS: {', '.join(p['mac_dns']) or '?'}; exit: {p['exit']}")
        for f, rows in p["company"].items():
            L.append(f"- {f} sites: " + "; ".join(f"{re.sub(r'^https?://', '', x['url'])} {x['code']} {x['secs']}s {x['ip']}→{x['iface']}" for x in rows))
        L.append("- international: " + "; ".join(f"{re.sub(r'^https?://(www\\.)?', '', x['url'])} {x['code']} {x['secs']}s →{x['iface']}" for x in p["international"]))
        if p["iranian"]:
            L.append("- Iranian: " + "; ".join(f"{re.sub(r'^https?://(www\\.)?', '', x['url'])} {x['code']} {x['secs']}s →{x['iface']}" for x in p["iranian"]))
        if r["log"]:
            L += ["", "```", *r["log"][-12:], "```"]
    open(os.path.join(out, "report.md"), "w").write("\n".join(L) + "\n")


def main():
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(2)
    cfg = json.load(open(sys.argv[1]))
    S = scenarios(list(cfg["forti"]), cfg["vpns"])
    if "--list" in sys.argv:
        for s in S: print(s[0], s[1])
        return
    only = set(sys.argv[sys.argv.index("--only") + 1].split(",")) if "--only" in sys.argv else None
    out = os.path.join("build", "test-runs", dt.datetime.now().strftime("%Y%m%d-%H%M%S"))
    os.makedirs(out, exist_ok=True)
    before = {c["name"]: c.get("company_networks_only", False) for c in fivet("list").get("connections", [])}
    run = Runner(cfg, out); recs = []
    try:
        for sid, title, steps in S:
            if only and sid not in only and sid not in ("S01", "S02"):
                continue
            print(f"{sid} {title} ...", flush=True)
            rec = run.run(sid, title, steps); recs.append(rec)
            with open(os.path.join(out, "results.jsonl"), "a") as fh:
                fh.write(json.dumps(rec) + "\n")
            fails = [x["what"] for x in rec["checks"] if not x["ok"]]
            print(f"   {'PASS' if not fails else 'FAIL: ' + ' | '.join(fails)}", flush=True)
    except SystemExit as e:
        print(e, flush=True); open(os.path.join(out, "STOPPED.txt"), "w").write(str(e) + "\n")
    finally:
        fivet("disconnect")
        # Each switch back to what it was. Saving it needs a connect: done only when it changed and the run
        # was not stopped by a failed login (that gateway gets no further attempt).
        stopped = os.path.exists(os.path.join(out, "STOPPED.txt"))
        cur = {c["name"]: c.get("company_networks_only") for c in fivet("list").get("connections", [])}
        for f in cfg["forti"]:
            if cur.get(f) is not None and cur.get(f) != before.get(f, False):
                if stopped:
                    print(f"note: {f}'s switch is left {'on' if cur.get(f) else 'off'}; set it back in Settings", flush=True)
                    continue
                try:
                    run.step(("c", f, before.get(f, False))); fivet("disconnect", f)
                except SystemExit as e:
                    print(e, flush=True)
        report(recs, out, cfg)
        print("report:", os.path.join(out, "report.md"), flush=True)


if __name__ == "__main__":
    main()
