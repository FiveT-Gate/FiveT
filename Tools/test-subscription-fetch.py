"""Subscription download rules against a local fake server: a normal list, a 404, an answer over 16 MB,
a connection that drops once (one retry) and one that always drops. Needs build/FiveT.app (a test build)."""
import http.server, subprocess, sys, threading

APP = "build/FiveT.app/Contents/MacOS/FiveT"
LINK = "vless://00000000-0000-0000-0000-000000000000@example.com:443?security=tls&type=tcp&sni=example.com#sample"
hits = {}

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        hits[self.path] = hits.get(self.path, 0) + 1
        if self.path == "/ok":
            body = LINK.encode(); self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        elif self.path == "/404":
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
print("subscription fetch: all checks passed" if not failed else "subscription fetch: %d check(s) FAILED" % failed)
sys.exit(1 if failed else 0)
