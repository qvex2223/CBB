#!/usr/bin/env python3
"""Gating upstream proxy for the browser lane: browser -> Caido -> gate_proxy -> network.

Why (handoff 7.3): the MCP gate sees `browser_navigate`, but not what the page does
afterwards. A click that fires a cross-origin XHR, a server-sent 302 (Playwright's
`route()` runs once per original request and the browser follows redirects itself),
and service-worker fetches all reached the network unscoped and unaudited. Caido
cannot be the policy: a backend plugin may not refuse a request and an upstream
plugin cannot deny one. A proxy placed UPSTREAM of Caido sees every request Caido
forwards, whatever caused it, and can refuse it locally before a byte leaves.

What it enforces, per request it can see:
  * scope   — `RequestBroker.validate` (same scope.md, same default-deny on schemes);
              an out-of-scope request gets a local 403 and nothing is sent.
  * walls   — a host in a throttle cooldown (armed by bbcurl, poc_runtime or by this
              proxy after a 429/503) waits out the remaining penalty here, and is refused
              with a local 429 when that penalty is longer than `THROTTLE_MAX_SLEEP` —
              the same rule every other transport follows, so the target is not hammered
              again. A throttling answer arms the same penalty for every transport.
  * audit   — one `audit.jsonl` row per request or tunnel, `source: gate-proxy`,
              refusals included (`gate: refused`), so the corpus finally shows what
              the browser sent on its own.
  * budget  — the engagement's `min_interval_seconds` is charged per request only when
              the profile sets `"gate_proxy_pace": true`. Off by default on purpose: a
              page load is tens of sub-requests and the navigation that caused them is
              already paced by mcp-gate.py; pacing each one at a 10 s interval would make
              the browser lane unusable rather than safer. Nothing that was paced before
              is unpaced now — this proxy only adds.

What it cannot see, stated rather than hidden:
  * Inside HTTPS. Caido sends `CONNECT host:port` to an upstream proxy, so for TLS
    traffic the check is per TUNNEL (host and port), not per request: an off-scope
    host is refused, but requests inside an allowed tunnel are not counted one by one.
    That is still the hole that mattered (a redirect or XHR to ANOTHER host), and it
    is the same check the `playwright-direct` mode needs.
  * Who caused a request. Attribution to a click needs the browser's own events.

Run:  python3 engine/gate_proxy.py --listen 127.0.0.1:8099   (inside Targets/<eng>/ or
      with CBH_PROJECT); then in Caido: Settings → Network → Upstream proxy → HTTP
      127.0.0.1:8099. Binds loopback only; a non-loopback --listen is refused.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import os
import select
import socket
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from pacing import ThrottledHost  # noqa: E402
from request_broker import RequestBlocked, RequestBroker  # noqa: E402

SOURCE = "gate-proxy"
THROTTLE_STATUSES = {429, 503}
# Hop-by-hop headers (RFC 9110 7.6.1) are for this hop only and are not forwarded.
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
       "trailer", "transfer-encoding", "upgrade", "proxy-connection"}
UPSTREAM_TIMEOUT = 30.0
TUNNEL_IDLE = 120.0
# A chunked request body is read whole and forwarded with a Content-Length. Measured in
# the lab 2026-12-14: without this the body was dropped (`Transfer-Encoding` is hop-by-hop,
# so it was stripped, and nothing read the chunks) and the origin saw Content-Length: 0
# while the lane got a 200 back — a response to a request it never actually made.
MAX_REQUEST_BODY = 32 << 20


def _loopback(host: str) -> bool:
    return host in ("127.0.0.1", "::1", "localhost")


class GateProxy(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: Tuple[str, int], broker: RequestBroker,
                 connect_to: Optional[Dict[str, Tuple[str, int]]] = None):
        if not _loopback(addr[0]):
            raise ValueError(f"gate proxy binds loopback only, not {addr[0]}")
        self.broker = broker
        # Dial override, `host:port -> (ip, port)`, the proxy's `curl --resolve`. Used by
        # the tests and the local lab; the scope check always sees the NAME requested.
        self.connect_to = dict(connect_to or {})
        self.pace = (broker.engagement.profile or {}).get("gate_proxy_pace") is True
        self._audit_lock = threading.Lock()
        super().__init__(addr, _Handler)

    def dial(self, host: str, port: int) -> Tuple[str, int]:
        return self.connect_to.get(f"{host}:{port}", (host, port))

    def audit(self, row: dict) -> None:
        row = {"gate": "allowed", **row}
        row.setdefault("timestamp", time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()))
        try:
            with self._audit_lock:
                self.broker.audit(row)
        except Exception as e:  # noqa: BLE001 - a failed audit write must not open the gate
            sys.stderr.write(f"gate-proxy: audit write failed: {e}\n")

    def admit(self, url: str, host: str) -> Optional[Tuple[int, str]]:
        """None when the request may leave, else (status, reason) for a local refusal."""
        try:
            self.broker.validate([url])
        except RequestBlocked as e:
            return 403, str(e)
        try:
            if self.pace:
                self.broker.wait_turn(hosts=[host])
            else:
                self.broker.engagement.throttle_wait([host])
        except ThrottledHost as e:
            return 429, str(e)
        return None


class _Handler(BaseHTTPRequestHandler):
    server: GateProxy
    protocol_version = "HTTP/1.1"
    server_version = "cbh-gate-proxy"
    # StreamRequestHandler puts this on the connection. Without it a request whose body
    # never arrives (a malformed chunk size, a stalled upload) holds its thread until the
    # client gives up; measured in the lab 2026-12-14 with a hand-framed bad chunk.
    timeout = TUNNEL_IDLE

    def log_message(self, *a):  # stderr chatter is not a record; audit.jsonl is
        pass

    # ---------------------------------------------------------------- refusals
    def _refuse(self, status: int, reason: str, url: str, method: str) -> None:
        body = f"cbh gate-proxy refused: {reason}\n".encode("utf-8", "replace")
        self.server.audit({"urls": [url], "method": method, "http_code": status,
                           "gate": "refused", "reason": reason[:300]})
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-CBH-Gate", "refused")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            # The client gave up before the refusal reached it. The audit row above is
            # the record that it was refused; a broken pipe is not a gate failure.
            pass
        self.close_connection = True

    # ---------------------------------------------------------------- CONNECT
    def do_CONNECT(self):
        host, _, port_s = self.path.rpartition(":")
        host = host.strip("[]").lower()
        try:
            port = int(port_s)
        except ValueError:
            return self._refuse(400, f"bad CONNECT target {self.path!r}", self.path, "CONNECT")
        scheme = "https" if port != 80 else "http"
        url = f"{scheme}://{host}:{port}/"
        verdict = self.server.admit(url, host)
        if verdict:
            return self._refuse(verdict[0], verdict[1], url, "CONNECT")
        try:
            upstream = socket.create_connection(self.server.dial(host, port),
                                                timeout=UPSTREAM_TIMEOUT)
        except OSError as e:
            self.server.audit({"urls": [url], "method": "CONNECT", "http_code": 502,
                               "error": str(e)[:200]})
            return self._refuse(502, f"upstream connect failed: {e}", url, "CONNECT")
        self.send_response(200, "Connection Established")
        self.send_header("X-CBH-Gate", "tunnel")
        self.end_headers()
        sent = recv = 0
        t0 = time.time()
        client = self.connection
        try:
            socks = [client, upstream]
            while True:
                r, _, x = select.select(socks, [], socks, TUNNEL_IDLE)
                if x or not r:
                    break
                done = False
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        done = True
                        break
                    if s is client:
                        upstream.sendall(data)
                        sent += len(data)
                    else:
                        client.sendall(data)
                        recv += len(data)
                if done:
                    break
        except OSError:
            pass
        finally:
            upstream.close()
            self.close_connection = True
            self.server.audit({"urls": [url], "method": "CONNECT", "http_code": 200,
                               "tunnel": True, "size_upload": sent, "size_download": recv,
                               "time_total": round(time.time() - t0, 3)})

    # ---------------------------------------------------------------- request body
    def _read_body(self) -> Optional[bytes]:
        """The request body, de-chunked. Raises ValueError on a malformed framing."""
        te = (self.headers.get("Transfer-Encoding") or "").strip().lower()
        if "chunked" in te:
            out = bytearray()
            while True:
                try:
                    line = self.rfile.readline(1 << 16)
                except (socket.timeout, TimeoutError) as e:
                    raise ValueError(f"timed out reading the chunked body: {e}") from None
                if not line:
                    raise ValueError("truncated chunked body")
                try:
                    size = int(line.split(b";", 1)[0].strip() or b"0", 16)
                except ValueError:
                    raise ValueError(f"bad chunk size {line[:32]!r}") from None
                if size == 0:
                    while True:                      # trailers, then the blank line
                        trailer = self.rfile.readline(1 << 16)
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    break
                if len(out) + size > MAX_REQUEST_BODY:
                    raise ValueError("chunked body over the proxy's limit")
                chunk = self.rfile.read(size)
                if len(chunk) != size:
                    raise ValueError("truncated chunk")
                out += chunk
                self.rfile.read(2)                   # CRLF after the chunk
            return bytes(out)
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_REQUEST_BODY:
            raise ValueError("Content-Length over the proxy's limit")
        if not length:
            return None
        try:
            return self.rfile.read(length)
        except (socket.timeout, TimeoutError) as e:
            raise ValueError(f"timed out reading the request body: {e}") from None

    # ---------------------------------------------------------------- plain HTTP
    def _forward(self):
        method = self.command
        url = self.path
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http",) or not parts.hostname:
            # A proxy request must carry an absolute http:// URI; https arrives as CONNECT.
            return self._refuse(400, f"not an absolute http:// proxy request: {url[:120]!r}",
                                url, method)
        host = parts.hostname.lower()
        port = parts.port or 80
        verdict = self.server.admit(url, host)
        if verdict:
            try:                      # drain the body so the refusal is a clean answer
                self._read_body()
            except (ValueError, OSError):
                pass
            return self._refuse(verdict[0], verdict[1], url, method)
        try:
            body = self._read_body()
        except ValueError as e:
            return self._refuse(400, str(e), url, method)
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        if body is not None:
            # The body we forward is de-chunked, so its own length is the honest one.
            headers = {k: v for k, v in headers.items() if k.lower() != "content-length"}
            headers["Content-Length"] = str(len(body))
        try:
            headers = self.server.broker.prepare_headers(headers)
        except Exception as e:  # noqa: BLE001 - e.g. a required header still TODO
            return self._refuse(428, f"required header missing: {e}", url, method)
        path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
        t0 = time.time()
        ip, dport = self.server.dial(host, port)
        conn = http.client.HTTPConnection(ip, dport, timeout=UPSTREAM_TIMEOUT)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
        except OSError as e:
            conn.close()
            self.server.audit({"urls": [url], "method": method, "http_code": 0,
                               "error": str(e)[:200]})
            return self._refuse(502, f"upstream failed: {e}", url, method)
        conn.close()
        if resp.status in THROTTLE_STATUSES:
            try:
                self.server.broker.note_throttle(url, resp.status, resp.getheader("Retry-After"))
            except Exception:  # noqa: BLE001
                pass
        # Audit BEFORE answering: once the client has the response, the record must exist.
        self.server.audit({"urls": [url], "method": method, "http_code": resp.status,
                           "size_upload": len(body or b""), "size_download": len(data),
                           "body_sha256": hashlib.sha256(data).hexdigest(),
                           "body_bytes": len(data),
                           "redirect_to": resp.getheader("Location") or None,
                           "time_total": round(time.time() - t0, 3)})

        try:
            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() not in HOP and k.lower() != "content-length":
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(data)
        except OSError:
            # The request was sent and audited; only the client's copy was lost.
            self.close_connection = True

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _forward


def serve(listen: str, broker: Optional[RequestBroker] = None,
          connect_to: Optional[Dict[str, Tuple[str, int]]] = None) -> GateProxy:
    host, _, port = listen.rpartition(":")
    return GateProxy((host or "127.0.0.1", int(port)),
                     broker or RequestBroker.detect(source=SOURCE), connect_to)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="gate_proxy", description=__doc__.split("\n\n")[0])
    ap.add_argument("--listen", default="127.0.0.1:8099")
    ap.add_argument("--resolve", action="append", default=[],
                    help="host:port:ip — dial ip for host:port (lab use), like curl --resolve")
    a = ap.parse_args(argv)
    broker = RequestBroker.detect(source=SOURCE)
    if broker.engagement.name is None or broker.scope is None:
        print("gate-proxy: no engagement with a scope.md resolved (cd into Targets/<name>/ "
              "or set CBH_PROJECT). Refusing to start an ungated proxy.", file=sys.stderr)
        return 2
    connect_to = {}
    for r in a.resolve:
        h, p, ip = r.rsplit(":", 2)
        connect_to[f"{h}:{p}"] = (ip, int(p))
    srv = serve(a.listen, broker, connect_to)
    print(f"gate-proxy: {broker.engagement.name} on {a.listen} "
          f"(per-request pacing {'on' if srv.pace else 'off'}); set it as Caido's upstream proxy")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
