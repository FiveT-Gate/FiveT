"""Subscription download rules against a local fake server: a normal list, a 404, an answer over 16 MB,
a connection that drops once (one retry) and one that always drops; and the diag line of a failed import, which
must not hold the address. Needs build/FiveT.app (a test build)."""
import glob, http.server, json, os, subprocess, sys, tempfile, threading

APP = "build/FiveT.app/Contents/MacOS/FiveT"
LINK = "vless://00000000-0000-0000-0000-000000000000@example.com:443?security=tls&type=tcp&sni=example.com#sample"
hits = {}

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        hits[self.path] = hits.get(self.path, 0) + 1
        if self.path == "/ok":
            body = LINK.encode(); self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        elif self.path.startswith("/unreadable"):
            body = b"vless://TOKEN-broken"; self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        elif self.path.startswith("/404"):
            self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers()
        elif self.path == "/big":
            self.send_response(200); self.send_header("Content-Length", str(20 * 1024 * 1024)); self.end_headers()
            try: self.wfile.write(b"x" * (20 * 1024 * 1024))
            except OSError: pass
        elif self.path == "/bigchunked":   # no Content-Length: the reader must stop by itself
            self.send_response(200); self.end_headers()
            try:
                for _ in range(20): self.wfile.write(b"x" * (1024 * 1024))
            except OSError: pass
        elif self.path == "/droponce" and hits[self.path] == 1:
            self.connection.close()
        elif self.path == "/droponce":
            body = LINK.encode(); self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        elif self.path == "/dropalways":
            self.connection.close()

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % srv.server_address[1]

def run(path):
    r = subprocess.run([APP, "--check-download", base + path], capture_output=True, text=True, timeout=90)
    return r.stdout.strip()

failed = 0
def check(ok, what):
    global failed
    print(("PASS " if ok else "FAIL ") + what)
    failed += 0 if ok else 1

check(run("/ok") == "OK 1 configs", "a normal list imports")
out = run("/404"); check(out.startswith("REFUSED") and "404" in out and hits["/404"] == 1, "a 404 is refused at once, no retry: " + out)
out = run("/big"); check(out.startswith("REFUSED") and "16 MB" in out, "an answer over 16 MB is refused: " + out)
out = run("/bigchunked"); check(out.startswith("REFUSED") and "16 MB" in out, "an unsized answer over 16 MB is cut off: " + out)
out = run("/droponce"); check(out == "OK 1 configs" and hits["/droponce"] == 2, "a connection dropped once is retried once: %s (%d requests)" % (out, hits.get("/droponce", 0)))
out = run("/dropalways"); check(out.startswith("REFUSED") and "127.0.0.1" not in out and hits["/dropalways"] >= 2, "a connection that always drops is tried again, then a plain reason without the address (%d requests): %s" % (hits.get("/dropalways", 0), out))

def failures(text):
    """The import.failed diag events of importing `text` into an empty test copy."""
    with tempfile.TemporaryDirectory(prefix="fivet-import-") as d:
        env = dict(os.environ, FIVET_DATA_DIR=d, FIVET_LOG_DIR=os.path.join(d, "log"))
        added = subprocess.run([APP, "--check-import", text, "-diagnostics", "YES"], env=env, capture_output=True, text=True, timeout=90).stdout
        lines = [l for f in glob.glob(os.path.join(d, "log", "diag", "*.jsonl")) for l in open(f)]
        return [json.loads(l) for l in lines if '"import.failed"' in l], added

address = base.replace("//", "//USERINFO:TOKEN@")
for what, text, host, reason in [
        ("a refused subscription", address + "/404/TOKEN?key=TOKEN", "127.0.0.1", "404"),
        ("a subscription nothing of which can be read", address + "/unreadable/TOKEN", "127.0.0.1", "none of 1"),
        ("text without a link", "TOKEN and nothing else", "", "no link")]:
    e, _ = failures(text)
    check(len(e) == 1 and e[0]["host"] == host and reason in e[0]["reason"] and not any(s in json.dumps(e) for s in ("TOKEN", "USERINFO", "://", "unreadable/")),
          "%s leaves one diag line, the reason and the host only: %s" % (what, e))
e, added = failures(base + "/ok"); check(e == [] and "added 1" in added, "a subscription that imports is added and leaves no failure line: %s %s" % (added.strip(), e))
e, added = failures("vless://TOKEN-broken\n" + base + "/ok"); check(e == [] and "added 1" in added, "a bad link next to a good subscription is no failed import: %s %s" % (added.strip(), e))
print("subscription fetch: all checks passed" if not failed else "subscription fetch: %d check(s) FAILED" % failed)
sys.exit(1 if failed else 0)
