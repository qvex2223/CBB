# The out-of-band sink

`engine/class_proof.py` will not pass **ssrf**, **xxe** or a **blind rce** without a hit
log, and it is right not to: the effect of those classes is a request the *target* makes,
and the response in front of us cannot witness it. A 200 from a fetcher is not an outbound
request.

Measured across the whole funnel on 2026-12-17: **45 leads and primitives** are closed with
`OOB not permitted`, `no off-host redirector` or `hop re-validation unmeasurable without a
redirector`. That is more dead lanes than any single server-side-execution class holds
items (7 rce, 5 lfi, 3 ssti, 3 xxe, 2 sqli in the entire record). The missing piece was
never the listener — `scripts/oob-responder.py` has shipped since 2026-11-02 — it was a
sink the target can reach. The workspace runs on `172.16.2.85/22`, behind NAT, so a
responder bound here is reachable by nothing.

## The three sinks, and what each one costs

| kind | what it is | who sees the callback |
|---|---|---|
| `self` | the responder on a host **we** control, on a public address | only us; the log is our own file |
| `tunnel` | the same responder published through a relay (`ssh -R`, cloudflared, ngrok) | the relay operator, in full |
| `interactsh` | a **public** interactsh server (`oast.pro`, `oast.live`, `oast.site`, `oast.online`, `oast.fun`, `oast.me`) | whoever runs that server |

Since 2026-12-17 the live sink is `kind=self`: `oob.example-sink.top`, an `interactsh-server`
v1.4.1 on a $4/month DigitalOcean droplet at `203.0.113.9`, token-protected, with a
Let's Encrypt wildcard certificate. Build and verification: `docs/oob-selfhost.md`.

**`kind` says who OWNS the sink; `server` says what RUNS there.** They are separate fields
because that sink is `kind=self` AND `server=interactsh`, and the first version conflated
them, so `cbh oob marker` printed the responder's `http://<sink>:8088/<marker>` payloads
for it. Those reach nothing — interactsh answers on 53/80/443 and mints a session subdomain
the client must be running to receive — and a lane that fired at that dead port would read
the silence as "the target makes no outbound requests". `--server` is `interactsh` by
default for `--kind interactsh` and `responder` otherwise.

An interactsh server's `-token` is a credential: without it anyone who learns the domain can
register a session, and then the hit log carries other people's traffic, at which point a hit
is no longer attributable to a request we made and the log stops being evidence. It is kept
in ONE 0600 file, `hunt-memory/oob/credentials.json` (git-ignored) — never in a
`profile.json`, which write-ups quote freely. `cbh oob arm … --token <t>` puts it there, and
`cbh oob marker` reads it back into the client command it prints.

Two listeners run on that box, and they answer different questions. `interactsh-server` on
53/80/443/25 is the **passive ear**: it records that a request arrived, and always answers
the same thing — a DNS hit alone proves the outbound attempt, which is why a DOMAIN and not
a bare address is the thing worth paying for. `scripts/oob-responder.py` on port 80 is the ear
that answers the way we tell it: `/redirect/<marker>?to=<url>` (one 302 anywhere, which is
how you measure redirect-following and whether an allowlist is re-checked after the hop),
`/loop/<marker>/<n>` (the `301, 302, 303, 307, 308` ladder, twice, then `/final/`), and
`/final/<marker>` (a body WE chose, so an app echoing it proves the bytes came from us).

All three need a path we pick. Where the fetcher picks the path itself and expresses no
port — `standoff365/webmail1`'s `biz-confirmation-fetcher-ssrf-blind-20261201` fetches its
own `/mailru-domain<TOKEN>.html` and `/` over http on a domain `name` we store — none of
them ever arrives, so the destination travels in the HOSTNAME instead:
`r-10-112-75-148.<redirect-token>.<sink>` answers `302 http://10.112.75.148/` on every
path, `-p8080` adds a port, `rx-<base32>` carries a whole URL in 37 bytes. The
`<redirect-token>` label is mandatory and is a CREDENTIAL, kept under `<sink>#redirect` in
`hunt-memory/oob/credentials.json`: the destination is wholly caller-chosen, so without
the label the box would be an open redirector for whoever learns the domain, and a hop out
of it would be someone else's attack. Tokenless names get the ordinary `200` catch-all.
Its log lives on the droplet — it has no client polling from here — so read it with
`cbh oob hits --engagement <eng> --pull`, which merges by whole line and never displaces a
row the interactsh client already wrote.

`self` is the only one that keeps the engagement's hostnames off a third party's logs, and
the only one that needs infrastructure the operator pays for. `interactsh` needs nothing
and works today. `tunnel` is a middle road and carries the same disclosure as a public
server: the relay sees every hit. `cbh oob status` prints the kind every time it runs, so
the trade is never forgotten after it is armed.

Neither `cloudflared`, `ngrok` nor `tailscale` is installed here; `socat` and `ssh` are, so
a `tunnel` sink means `ssh -R` to a box the operator already has.

## The policy gate is in code, not in prose

A programme that bans out-of-band traffic is refused at **`arm` and at `marker` both**, so
a lane cannot mint a payload for it after someone widens a config. Read from the
engagement's own local files only — `program.md`, `scope.md`, `profile.json`, `CLAUDE.md` —
per the standing order that the programme page is never fetched during a hunt.

- **forbidden** — REDPROG states *"DNS exfiltration is forbidden platform-wide on REDPROG: no
  interactsh, no public OOB resolver"*. The lane goes to `blocked-tests/`.
- **graded** — ReviewApp states *"Blind SSRF, an external out-of-band callback, or the
  ability to reach an internal network is not sufficient on its own."* That is a grading
  rule, not a ban: arming is allowed and the note is printed, because the callback proves
  the class while the report still owes an impact.
- **open** — nothing found either way.

A private address is refused outright (`127.0.0.1`, `localhost`, `0.0.0.0`, `10/8`,
`172.16/12`, `192.168/16`): no target can call it, so arming one would only produce a sink
that silently never fires.

## Use

```bash
cbh oob status                                     # per engagement: kind, server, sink, policy, hits
cbh oob arm --engagement standoff365/x --kind self --server interactsh \
            --sink oob.example-sink.top --token '<token>'
cbh oob marker --engagement standoff365/x          # the payloads, and the client line to run
cbh oob serve --engagement standoff365/x           # server=responder only: run the listener
cbh oob hits --engagement standoff365/x --copy-to Targets/standoff365/x/findings/<slug>/
```

`serve` runs `scripts/oob-responder.py`, which answers three shapes: `/<marker>` (a plain
hit), `/redirect/<marker>?to=<url>` (one 302, for an allowlist check, and only to a target
we are authorised to test) and `/loop/<marker>/0` (301 → 302 → 303 → 307 → 308 → … then a
small body carrying the marker — a blind fetcher often becomes readable when it is walked
through a chain and many apps print the final status or body).

Every hit is one JSON line with the client address and the `User-Agent`, which is itself
evidence: `curl/…` or `python-requests/…` says the backend shells out or proxies.

The hit log lives at `hunt-memory/oob/<engagement>.oob.jsonl`. The name is load-bearing —
`class_proof.OOB_NAME_RE` finds the log by name, not by position — so `hits --copy-to`
writes it beside the finding as `oob.jsonl`, where `cbh evidence` and `cbh triage` read it
as the class oracle. An empty file is not a hit: the gate requires at least one JSON row.

For `server=interactsh` there is no local listener; the client writes the log itself, and
`cbh oob marker` prints this line with the token and the path already filled in:

```bash
interactsh-client -s oob.example-sink.top -token '<token>' -json \
                  -o hunt-memory/oob/<engagement>.oob.jsonl
```

The client must be RUNNING when the target fires: the server holds interactions for a
registered session and the client polls them.

Interactsh mints its own subdomain per session, so put the marker in the leftmost label to
keep a hit attributable to the lane that caused it.
