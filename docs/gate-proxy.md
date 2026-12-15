# Gate proxy (upstream of Caido)

`engine/gate_proxy.py` closes the browser half of handoff 7.3: requests the page makes on its
own (a click's cross-origin XHR, a server 302 the browser follows, service-worker fetches)
now meet the same `scope.md` as `bbcurl`, leave an `audit.jsonl` row (`source: gate-proxy`),
and obey a host's throttle cooldown.

    browser ──► Caido :8080 ──► gate_proxy :8099 ──► network

Start it inside the engagement and point Caido at it:

    cd Targets/<eng> && python3 ../../engine/gate_proxy.py --listen 127.0.0.1:8099
    Caido → Settings → Network → Upstream proxy → HTTP, 127.0.0.1, 8099

| Request | What the gate sees | Result off scope |
|---|---|---|
| `http://` | every request (absolute URI) | local 403, nothing sent |
| `https://` | one `CONNECT host:port` per tunnel | local 403, tunnel never opened |

A chunked request body (`Transfer-Encoding: chunked`, which a streamed browser upload uses)
is read whole and forwarded with its own `Content-Length`; a malformed framing is refused
with a local 400 rather than forwarded half-read. Until 2026-12-14 the body was dropped and
the origin saw an empty one while the lane recorded a 200, so a body that never arrived at
the target looked like it had.

Limits, on purpose and stated: inside an allowed HTTPS tunnel requests are not counted one by
one, and nothing here says which click caused a request. Per-request pacing is off unless the
engagement profile sets `"gate_proxy_pace": true` (navigations stay paced by `mcp-gate.py`).
It refuses to start without an engagement `scope.md`, and binds loopback only.

Lab numbers (2026-12-14, curl standing in for Caido): an off-scope GET, POST, CONNECT and a
302 to an off-scope host were each refused with zero hits on the off-scope host; 200 GETs cost
1.37 s through the gate against 1.13 s direct (about 1 ms each). Caido itself was not in the
loop; check `CONNECT` reaches the gate on the first real run (`cbh recall` shows the rows).
