"""WireGuard and AmneziaWG end to end, without a tunnel or root: FiveT reads a .conf made here, and the bundled Xray runs
the config FiveT writes for it against a WireGuard server on this Mac (a second Xray). Checks that a page and 3 MB come
through, that the disguise (I1, then the junk packets) really goes out ahead of the handshake, and that the root
helper's own allow-list takes the tunnel's config and refuses a mask that names a script.
Usage: python3 -I Tools/test-wireguard.py <FiveT binary> <xray>"""
import http.server
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

APP, XRAY = (os.path.abspath(p) for p in sys.argv[1:3])
failed = 0


def check(ok, what):
    global failed
    failed += not ok
    print(("PASS " if ok else "FAIL ") + what)


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def keys():
    """A private and public key pair, made by Xray for this run only."""
    lines = subprocess.run([XRAY, "wg"], capture_output=True, text=True, check=True).stdout.splitlines()
    return [l.split(":", 1)[1].strip() for l in lines if ":" in l][:2]


class Web(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"x" * 3_000_000 if self.path == "/big" else b"hello"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Relay:
    """Between the client and the server: remembers the size of every packet the client sends."""
    def __init__(self, server_port):
        self.sizes, self.client = [], None
        self.down = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.down.bind(("127.0.0.1", 0))
        self.up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.up.connect(("127.0.0.1", server_port))
        self.port = self.down.getsockname()[1]
        for f in (self.out, self.back):
            threading.Thread(target=f, daemon=True).start()

    def out(self):
        while True:
            data, self.client = self.down.recvfrom(65535)
            self.sizes.append(len(data))
            try:
                self.up.send(data)
            except OSError:
                pass

    def back(self):
        while True:
            try:
                data = self.up.recv(65535)
            except OSError:   # the server is not up yet
                time.sleep(0.05)
                continue
            if self.client:
                self.down.sendto(data, self.client)


def xray(config):
    p = subprocess.Popen([XRAY, "run", "-c", "stdin:"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)
    p.stdin.write(json.dumps(config))
    p.stdin.close()
    return p


def wait_port(port):
    for _ in range(50):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)


def curl(port, path):
    return subprocess.run(["curl", "-s", "-m", "8", "-o", os.devnull, "-x", f"socks5h://127.0.0.1:{port}", f"http://192.0.2.1{path}",
                           "-w", "%{http_code} %{size_download} %{time_total}"], capture_output=True, text=True).stdout


def port_shared(port, pid):
    """Another program holds the client's UDP port on 127.0.0.1 and gets the answers meant for it (adb did, 2026-12-23).
    Only on the loopback: a real server answers the Mac's own address."""
    out = subprocess.run(["lsof", "-nP", "-Fp", f"-iUDP:{port}"], capture_output=True, text=True).stdout
    return bool(set(re.findall(r"^p(\d+)$", out, re.M)) - {str(pid)})


def allowed(helper, config):
    """The helper's verdict on a config, from the JavaScript inside the script that sudo runs."""
    js = helper.split("<<'JS'", 1)[1].split("\n", 1)[1].split("\nJS\n", 1)[0]
    return subprocess.run(["/usr/bin/osascript", "-l", "JavaScript", "-"], input=js, capture_output=True, text=True,
                          env={"FIVET_CONF": json.dumps(config)}).stdout.strip()


server_key, server_pub = keys()
client_key, client_pub = keys()
web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Web)
threading.Thread(target=web.serve_forever, daemon=True).start()
wg_port = free_port(socket.SOCK_DGRAM)
server = xray({"log": {"loglevel": "none"},
               "inbounds": [{"protocol": "wireguard", "listen": "127.0.0.1", "port": wg_port,
                             "settings": {"secretKey": server_key, "address": ["10.9.0.1/32"], "mtu": 1420, "peers": [{"publicKey": client_pub, "allowedIPs": ["10.9.0.2/32"]}]}}],
               "outbounds": [{"protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{web.server_port}", "finalRules": [{"action": "allow", "ip": ["0.0.0.0/0"]}]}}]})
helper = subprocess.run([APP, "--print-helper"], capture_output=True, text=True, check=True).stdout
AWG = "Jc = 3\nJmin = 40\nJmax = 70\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nI1 = <b 0xc6000000010843290a47ba8ba2ed0000><rc 5><rd 5><t><r 500><r 500>\n"
try:
    with tempfile.TemporaryDirectory() as folder:
        for name, disguise, host in (("WireGuard", "", "127.0.0.1"), ("AmneziaWG", AWG, "127.0.0.1"), ("AmneziaWG by name", AWG.replace("Jmax = 70", "Jmax = 40"), "localhost")):
            relay = Relay(wg_port)
            conf = os.path.join(folder, "test.conf")
            with open(conf, "w") as f:
                f.write(f"[Interface]\nPrivateKey = {client_key}\nAddress = 10.9.0.2/32\nDNS = 1.1.1.1\nMTU = 1280\n{disguise}\n"
                        f"[Peer]\nPublicKey = {server_pub}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {host}:{relay.port}\nPersistentKeepalive = 25\n")
            said = subprocess.run([APP, "--check-v2ray", conf], capture_output=True, text=True, env=dict(os.environ, FIVET_LAUNCH_CONFIG=folder)).stdout
            check(f"OK name=test server={host}:{relay.port} {name.split()[0]}" in said and client_key not in said, f"{name}: the .conf is read ({said.strip()})")
            tunnel = json.load(open(os.path.join(folder, f"{host}-{relay.port}.json")))
            verdict = allowed(helper, tunnel)
            check(verdict.startswith("OK "), f"{name}: the root helper takes the tunnel's config" + ("" if verdict.startswith("OK ") else f": {verdict[:200]}"))
            test = subprocess.run([XRAY, "run", "-test", "-c", os.path.join(folder, f"{host}-{relay.port}.json")], capture_output=True, text=True,
                                  env=dict(os.environ, XRAY_LOCATION_ASSET=os.path.dirname(XRAY)))
            check(test.returncode == 0, f"{name}: Xray takes the tunnel's config" + ("" if test.returncode == 0 else ": " + (test.stdout + test.stderr)[-300:]))
            probe = json.load(open(os.path.join(folder, f"probe-{host}-{relay.port}.json")))
            check(all(c["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"] == "UseIPv4v6" for c in (tunnel, probe)),
                  f"{name}: the server's IPv4 address before its IPv6 one (localhost has both, and Xray draws one at random)")
            port = probe["inbounds"][0]["port"] = free_port(socket.SOCK_STREAM)
            for o in probe["outbounds"]:
                (o.get("streamSettings") or {}).get("sockopt", {}).pop("interface", None)   # the server is on the loopback here
            for _ in range(3):
                relay.sizes.clear()
                p = xray(probe)
                try:
                    wait_port(port)
                    page, big = curl(port, "/"), curl(port, "/big")
                    done = page.startswith("200 5 ") and big.startswith("200 3000000 ")
                    if done or not relay.client or not port_shared(relay.client[1], p.pid):
                        break
                    print(f"NOTE {name}: another program holds port {relay.client[1]} on the loopback; once more with another port")
                finally:
                    p.terminate()
                    p.wait()
            check(page.startswith("200 5 "), f"{name}: a page comes through")
            check(big.startswith("200 3000000 "), f"{name}: 3 MB come through (status, bytes, seconds: {big})")
            first = relay.sizes[:5]
            if disguise:
                most = int(re.search(r"Jmax = (\d+)", disguise).group(1))
                check(len(first) == 5 and first[0] > 1000 and all(40 <= n <= most for n in first[1:4]) and first[4] == 148, f"{name}: I1, three junk packets, then the handshake: {first}")
                tunnel["outbounds"][0]["streamSettings"]["finalmask"]["udp"][0]["settings"]["script"] = "/tmp/x.lua"
                check(allowed(helper, tunnel) == "script", f"{name}: the root helper refuses a mask that names a script")
            else:
                check(first[:1] == [148], f"{name}: the handshake goes first: {first}")
finally:
    server.terminate()
print("wireguard: all checks passed" if not failed else f"wireguard: {failed} check(s) FAILED")
sys.exit(1 if failed else 0)
