"""engine/gate_proxy.py — the browser's own requests meet the same scope as bbcurl's.

Each test runs a real backend and the real proxy on loopback ports. Off-scope names are
routed (via the proxy's dial override) to the SAME backend, so a test can prove that a
refused request never arrived rather than only that the proxy answered 403.
"""
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import gate_proxy  # noqa: E402
from pacing import Engagement  # noqa: E402
from request_broker import RequestBroker  # noqa: E402
from scope import _scope_from_md  # noqa: E402

IN, OUT = "shop.lab.example", "evil.lab.example"


class _Backend(BaseHTTPRequestHandler):
    hits: list = []
    bodies: list = []          # (Transfer-Encoding, Content-Length, body) per POST

    def log_message(self, *a):
        pass

    def do_GET(self):
        _Backend.hits.append((self.headers.get("Host"), self.path))
        if self.path == "/redir-out":
            self.send_response(302)
            self.send_header("Location", f"http://{OUT}/stolen")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/slow-down":
            body = b"slow down"
            self.send_response(429)
        else:
            body = f"ok {self.path}".encode()
            self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        _Backend.bodies.append((self.headers.get("Transfer-Encoding"), length,
                                self.rfile.read(length).decode("utf-8", "replace")))
        self.do_GET()


def _echo_server():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(4)

    def run():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            data = c.recv(1024)
            c.sendall(b"echo:" + data)
            c.close()
    threading.Thread(target=run, daemon=True).start()
    return s


class GateProxyTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.eng = root / "Targets" / "lab" / "shop"
        self.eng.mkdir(parents=True)
        (self.eng / "scope.md").write_text(f"# lab\n\n## In scope\n- {IN}\n\n## Out of scope\n- {OUT}\n")
        self.profile = {"min_interval_seconds": 0}
        self.mem = root / "mem"
        self.mem.mkdir()
        self._env = os.environ.get("CBH_MEMORY_DIR")
        os.environ["CBH_MEMORY_DIR"] = str(self.mem)
        _Backend.hits = []
        self.backend = ThreadingHTTPServer(("127.0.0.1", 0), _Backend)
        threading.Thread(target=self.backend.serve_forever, daemon=True).start()
        self.echo = _echo_server()
        self.proxy = None

    def start(self, profile=None):
        eng = Engagement(self.eng, profile=profile or self.profile, state_dir=self.mem / "pacing")
        broker = RequestBroker(eng, scope=_scope_from_md(str(self.eng / "scope.md")),
                               source=gate_proxy.SOURCE)
        bport, eport = self.backend.server_address[1], self.echo.getsockname()[1]
        dial = {f"{h}:80": ("127.0.0.1", bport) for h in (IN, OUT)}
        dial.update({f"{h}:443": ("127.0.0.1", eport) for h in (IN, OUT)})
        self.proxy = gate_proxy.serve("127.0.0.1:0", broker, dial)
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
        port = self.proxy.server_address[1]
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}"}))
        return port

    def tearDown(self):
        if self.proxy:
            self.proxy.shutdown()
            self.proxy.server_close()
        self.backend.shutdown()
        self.backend.server_close()
        self.echo.close()
        if self._env is None:
            os.environ.pop("CBH_MEMORY_DIR", None)
        else:
            os.environ["CBH_MEMORY_DIR"] = self._env
        self._tmp.cleanup()

    def audit(self):
        p = self.mem / "audit.jsonl"
        return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []

    def get(self, url):
        try:
            r = self.opener.open(url, timeout=5)
            return r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers

    def connect(self, port, target):
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        head = s.recv(4096)
        return s, head

    # ------------------------------------------------------------------ tests
    def test_in_scope_request_is_forwarded_and_audited(self):
        self.start()
        code, body, _ = self.get(f"http://{IN}/api/orders/1")
        self.assertEqual((code, body), (200, b"ok /api/orders/1"))
        row = self.audit()[-1]
        self.assertEqual((row["source"], row["gate"], row["http_code"]), ("gate-proxy", "allowed", 200))
        self.assertTrue(row["body_sha256"])

    def test_off_scope_request_is_refused_and_never_sent(self):
        self.start()
        code, body, hdr = self.get(f"http://{OUT}/x")
        self.assertEqual(code, 403)
        self.assertEqual(hdr.get("X-CBH-Gate"), "refused")
        self.assertEqual(_Backend.hits, [])
        self.assertEqual(self.audit()[-1]["gate"], "refused")

    def test_server_redirect_to_another_host_is_stopped_at_the_second_hop(self):
        # The hole from handoff 7.3: the browser follows a 302 on its own.
        self.start()
        code, _, _ = self.get(f"http://{IN}/redir-out")
        self.assertEqual(code, 403)
        self.assertEqual([h for h, _ in _Backend.hits], [IN])
        rows = self.audit()
        self.assertEqual(rows[0]["redirect_to"], f"http://{OUT}/stolen")
        self.assertEqual((rows[1]["urls"][0], rows[1]["gate"]), (f"http://{OUT}/stolen", "refused"))

    def test_post_body_off_scope_is_drained_not_forwarded(self):
        port = self.start()
        req = urllib.request.Request(f"http://{OUT}/api", data=b"a=1", method="POST")
        try:
            self.opener.open(req, timeout=5)
            self.fail("expected 403")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 403)
        self.assertEqual(_Backend.hits, [])

    def test_connect_to_off_scope_host_is_refused(self):
        port = self.start()
        s, head = self.connect(port, f"{OUT}:443")
        s.close()
        self.assertIn(b" 403 ", head.split(b"\r\n")[0] + b" ")
        self.assertEqual(self.audit()[-1]["method"], "CONNECT")

    def test_connect_to_in_scope_host_tunnels_bytes(self):
        port = self.start()
        s, head = self.connect(port, f"{IN}:443")
        self.assertTrue(head.startswith(b"HTTP/1.1 200"))
        s.sendall(b"hello")
        self.assertEqual(s.recv(100), b"echo:hello")
        s.close()

    def test_a_429_through_the_proxy_arms_the_shared_wall(self):
        self.start()
        self.get(f"http://{IN}/slow-down")
        state = json.loads((self.mem / "pacing" / "shop.throttle.json").read_text())
        self.assertIn(IN, json.dumps(state))

    def test_a_host_in_cooldown_is_refused_locally(self):
        # The penalty may have been armed by bbcurl or poc_runtime; the browser obeys it too.
        self.start()
        self.proxy.broker.engagement.note_throttle(IN, 429, retry_after="600")
        code, body, _ = self.get(f"http://{IN}/api/orders/2")
        self.assertEqual(code, 429)
        self.assertIn(b"throttled", body)
        self.assertEqual(_Backend.hits, [])

    def test_per_request_pacing_is_opt_in(self):
        self.start({"min_interval_seconds": 0, "gate_proxy_pace": True})
        self.assertTrue(self.proxy.pace)

    def _raw(self, request: bytes, read_timeout: float = 5.0) -> bytes:
        """One hand-framed request straight at the proxy socket."""
        host, port = self.proxy.server_address[:2]
        s = socket.create_connection((host, port), 5)
        s.settimeout(read_timeout)
        try:
            s.sendall(request)
            out = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    return out
                out += chunk
        except socket.timeout:
            return out + b"<TIMEOUT>"
        finally:
            s.close()

    def test_a_chunked_request_body_reaches_the_origin(self):
        self.start()
        # `Transfer-Encoding` is hop-by-hop, so it is stripped; before the proxy read the
        # chunks itself the body was dropped and the origin saw Content-Length: 0 while
        # the lane got a 200 back — a response to a request it never made.
        _Backend.bodies.clear()
        got = self._raw(
            f"POST http://{IN}/chunked HTTP/1.1\r\nHost: {IN}\r\n"
            "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            "9\r\npart-one;\r\n8\r\npart-two\r\n0\r\n\r\n".encode())
        self.assertIn(b"200 OK", got.split(b"\r\n")[0])
        self.assertEqual(_Backend.bodies, [(None, 17, "part-one;part-two")])

    def test_a_refused_chunked_request_sends_nothing(self):
        self.start()
        _Backend.bodies.clear()
        got = self._raw(
            f"POST http://{OUT}/chunked HTTP/1.1\r\nHost: {OUT}\r\n"
            "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            "4\r\nbody\r\n0\r\n\r\n".encode())
        self.assertIn(b"403", got.split(b"\r\n")[0])
        self.assertEqual(_Backend.bodies, [])

    def test_a_bad_chunk_size_is_refused_not_forwarded(self):
        self.start()
        _Backend.bodies.clear()
        got = self._raw(
            f"POST http://{IN}/chunked HTTP/1.1\r\nHost: {IN}\r\n"
            "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            "zz\r\nbody\r\n0\r\n\r\n".encode())
        self.assertIn(b"400", got.split(b"\r\n")[0])
        self.assertEqual(_Backend.bodies, [])

    def test_refuses_to_bind_off_loopback(self):
        with self.assertRaises(ValueError):
            gate_proxy.GateProxy(("0.0.0.0", 0), None)  # type: ignore[arg-type]

    def test_cli_refuses_to_start_without_a_scope(self):
        cwd = os.getcwd()
        env = os.environ.pop("CBH_PROJECT", None)
        try:
            os.chdir(self._tmp.name)
            self.assertEqual(gate_proxy.main(["--listen", "127.0.0.1:0"]), 2)
        finally:
            os.chdir(cwd)
            if env is not None:
                os.environ["CBH_PROJECT"] = env


if __name__ == "__main__":
    unittest.main()
