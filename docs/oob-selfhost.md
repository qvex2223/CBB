# Standing up our own OOB sink — the operator's runbook

Checked live on **2026-12-17**. Prices and availability move; re-read the two provider
pages before paying, and treat every figure here as "what the page said that day".

This is the build for `cbh oob --kind self`: a VPS we control plus a domain, running
`interactsh-server`, so SSRF, XXE and blind RCE finally have the oracle
`engine/class_proof.py` demands. Background and the policy gate: `docs/oob.md`.

## Why a domain, and not just an IP

An HTTP-only sink works on a bare address — `http://203.0.113.9:8088/<marker>` — and needs
no domain at all. The domain buys the **DNS** oracle, and that is the one that matters
here: it fires when the target merely *resolves* a name, with no outbound HTTP at all.
That is exactly the shape the Acmeshop `next/image` primitives died on, where every
fetch was walled but resolution was never tested.

## Buy this

Verified on the providers' own pages on 2026-12-17:

| item | where | price |
|---|---|---|
| Droplet, Basic Regular: 512 MiB, 1 vCPU, 10 GiB SSD, 500 GiB transfer | DigitalOcean | **$4.00/month** |
| `.top` domain, first year | Porkbun | **$1.63** |

**First month $5.63.** Then $4.00/month, plus $4.63 once a year when the domain renews.

Step up to the 1 GiB / 25 GiB droplet at **$6.00/month** only for headroom; 512 MiB runs
`interactsh-server` (one Go binary) and the hit logs are kilobytes.

Why DigitalOcean and not the cheaper-looking names:

- Running an **authoritative** nameserver on a droplet is documented by DigitalOcean's own
  tutorials (BIND, NSD), and port 53 is not blocked. This is the check that kills most
  budget hosts: they block 53 because of DNS amplification, which is an *open resolver*
  problem. Interactsh answers only for its own delegated zone and resolves nothing for
  anyone else, so it is not that thing — but a host that blocks the port does not care
  about the distinction, and the sink simply never fires.
- A public IPv4 comes with the droplet. No IPv6-only trap.
- Ordering works today, which Hetzner's does not (see below).

**SMTP is blocked by default on new DigitalOcean accounts.** That costs only the optional
SMTP interaction channel; DNS and HTTP are the two the oracle needs, and both work.

The one thing nobody can verify from here is whether a Kazakhstan-issued card clears at
checkout. If DigitalOcean declines it, the fallback is **Aeza WAWs-1 at €5.93/month**
(1 core, 2 GB, 30 GB NVMe, 1 address, Warsaw) — a Hong Kong entity, EZ Infrastructure
Limited, on payment rails that usually accept cards DigitalOcean refuses. Same build, the
only change is the address in step 2.

## What it costs

`interactsh-server` is free: one Go binary, open source. The whole bill is the VPS and the
domain.

Three corrections to what the price aggregators claim, all read off the live pages:

- **Hetzner cannot be bought at all right now.** Read live on 2026-12-17: all eight
  Cost-Optimized plans (CX23–CX53, CAX11–CAX41) *and* all twelve Regular Performance plans
  (CPX02–CPX62, CPX11–CPX51) show "This product is currently unavailable. Please check back
  later." Only the dedicated-vCPU tier remains, which is several times the price. Any guide
  quoting €3.79 for a CX22 is describing a plan that no longer exists.
- **Aeza's €1.99 is not on the page.** `vpspricetracker.com` lists €1.99; the live plan grid
  shows the entry server at €5.93/month. Aeza bills as EZ Infrastructure Limited, Hong Kong.
- **PQ Hosting no longer sells VPS directly.** `pq.hosting` is now a provider catalogue; its
  plan URLs 404.

Do not buy a €2–3 plan elsewhere without checking it includes a **dedicated IPv4**. Most
fetchers in these targets are IPv4-only, so an IPv6-only sink never fires — and it fails
*silently*: the lane records "no callback" and closes the lead as refuted. That is a worse
outcome than having no sink, because it manufactures false negatives.

Pick `.top` over `.xyz`: the first year is comparable ($1.63 vs $1.29–2.04) but `.xyz`
renews at $14.21 against `.top`'s $4.63. Porkbun includes WHOIS privacy free, which keeps
the operator's name out of the zone.

## Build, in order

### 1. Domain
Register at Porkbun. Nothing is needed from the registry beyond the registration: we
delegate a **subdomain**, so the NS and A records live in Porkbun's own DNS editor and no
registry glue record is involved. (Glue is only needed when the nameserver sits at the
domain's apex; the lowendspirit thread reporting stale glue at the parent TLD is a problem
we simply never enter.)

Done 2026-12-17: `example-sink.top`, registered at Porkbun, expires 2027-12-17, WHOIS privacy on.

### 2. VPS
DigitalOcean Basic droplet, Debian or Ubuntu, smallest plan — `interactsh-server`
is a single Go binary and the responder is a Python stdlib HTTP server; 1 core and 512 MiB
is enough.

Done 2026-12-17: droplet `630941126`, LON1, Ubuntu 24.04.5 LTS, `s-1vcpu-512mb-10gb`,
$4.00/month, SSH key only (no password login), public IPv4 **`203.0.113.9`**. The LON1
region was taken because `ams3` had no capacity that day; `nyc*`, `sfo*`, `tor1`, `lon1`
were the ones offered.

No public IPv6 was enabled, so the sink publishes no AAAA record and an interaction from an
IPv6-only source is missed. `interactsh-client` says so on every start. That is a real gap,
not a cosmetic one, for a target whose egress is v6-only — enabling IPv6 on the droplet and
adding an AAAA for `ns1.oob` closes it, and costs nothing.

### 3. DNS, in Porkbun's editor
Two records, delegating `oob.example-sink.top` to the VPS:

| type | host | answer |
|---|---|---|
| A | `ns1.oob` | `203.0.113.9` |
| NS | `oob` | `ns1.oob.example-sink.top` |

Porkbun's classic editor is a **bulk-replace** form: it carries a checkbox reading "By
unchecking this option your current DNS records will be deleted". Confirm `Do not delete
existing records` is checked before submitting.

Propagation is minutes to a few hours. An `NXDOMAIN` on the apex in the first minutes after
a purchase is registry propagation, not a failed registration — re-check before changing
anything. Verify from this box:

```bash
dig +short NS oob.example-sink.top
dig +short A ns1.oob.example-sink.top
dig +short @203.0.113.9 test.oob.example-sink.top    # answered once the server is up
```

### 4. The server, on the VPS
Release v1.4.1, `interactsh-server_1.4.1_linux_amd64.zip`, 12 077 288 bytes, sha256
`b7dde5f294dc4ca5f3ec3d1b9dec5f3ad3939ea77a68e286909c014369f5115e`, installed at
`/usr/local/bin/interactsh-server`.

`-token` is not optional for us. Without it the sink is open to the whole internet: anyone
who learns the domain can register a session on it, and then our hit log carries other
people's traffic — which destroys the log's value as evidence, because a hit can no longer
be attributed to a request we made. The token lives on this box in
`hunt-memory/oob/credentials.json` (0600, git-ignored) and on the VPS in
`/etc/interactsh/env` (0640 `root:interactsh`); it is in no `profile.json` and in no
document, including this one.

Ports: the binary's defaults are non-privileged (HTTP 8080/tcp, HTTPS 8440/tcp, SMTP
8025/tcp, DNS 8053/udp+tcp). Standard ports are what a target will actually reach, so it is
run on 53/80/443/25 under `CAP_NET_BIND_SERVICE`. Free 53 first: on Ubuntu
`systemd-resolved` holds it.

```bash
systemctl disable --now systemd-resolved
rm -f /etc/resolv.conf                 # it is a symlink into /run/systemd/resolve/
printf 'nameserver 1.1.1.1\nnameserver 9.9.9.9\noptions edns0\n' > /etc/resolv.conf
chattr +i /etc/resolv.conf             # or a dhclient hook rewrites it on the next lease
```

The unit (`/etc/systemd/system/interactsh.service`), running as a `--system` user with no
home:

```ini
[Service]
Type=simple
User=interactsh
Group=interactsh
EnvironmentFile=/etc/interactsh/env
WorkingDirectory=/var/lib/interactsh
Environment=HOME=/var/lib/interactsh
ExecStart=/usr/local/bin/interactsh-server -domain ${DOMAIN} -ip ${IP} -token ${TOKEN} \
          -http-port 8080 -dns-port 53 -https-port 443 -smtp-port 25 -disable-update-check
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/interactsh
Restart=on-failure
RestartSec=5
```

`Environment=HOME=` is load-bearing: without it the binary crash-loops on
`create config directory "/home/interactsh/.config/interactsh-server": mkdir
/home/interactsh: permission denied`, because `ProtectHome=true` plus `--no-create-home`
leaves it nowhere to write its config.

Hardening applied beside it: `ufw` default-deny inbound with 22/53/80/443/25 open,
`PasswordAuthentication no` + `KbdInteractiveAuthentication no` +
`PermitRootLogin prohibit-password` + `MaxAuthTries 3` in
`/etc/ssh/sshd_config.d/99-hardening.conf`, and `unattended-upgrades` enabled — the box
listens on the public internet by design, so an unpatched month is not acceptable.

Verification that the delegation actually works, and the one worth trusting: the server
obtains a Let's Encrypt **wildcard** certificate by `dns-01`, which only succeeds if the
public resolvers reach our nameserver. `journalctl -u interactsh` showing
`authz_status: valid` for `*.oob.example-sink.top` followed by `certificate obtained
successfully` proves the chain registry → Porkbun → our NS end to end.

### 4b. The responder, on port 80
`interactsh-server` is a **passive ear**: it records that a request arrived and always
answers the same thing. Two techniques from
`docs/disclosed-reports/HIGH-CRIT-LESSONS-2026-11.md` need an ear that answers the way we
tell it, which is `scripts/oob-responder.py` (129 lines of stdlib, in the repo since
2026-11-02 and never applicable until now — it needs a public host, and the workspace is
behind NAT on `172.16.2.85/22`):

- **a Location we choose** — `/redirect/<marker>?to=<url>` is one 302 anywhere. That is how
  you measure whether a fetcher follows a redirect at all, and whether its allowlist is
  re-checked AFTER the hop: the classic bypass is an allowed host answering 302 to an
  internal address with no second check. Several funnel items read
  `redirect-following unmeasured` for exactly this reason.
- **a status ladder** — `/loop/<marker>/<n>` walks `301, 302, 303, 307, 308` twice and then
  302s to `/final/<marker>`. Apps often print the chain, the last status or the final body,
  which turns a blind sink readable.
- **a body we control** — `/final/<marker>` returns `cbh-oob-final <marker>`. An app echoing
  that proves the BYTES came from us, a stronger claim than "a request went out".
- **a 302 encoded in the HOSTNAME** (added 2026-12-17) — for a fetcher that lets us choose
  only the name. `r-10-112-75-148.<redirect-token>.oob.<domain>` answers `302` to
  `http://10.112.75.148/` **on every path**, `r-10-112-75-148-p8080.…` adds a port, and
  `rx-<base32 of a url>.…` carries a whole URL (a DNS label holds 63 characters, so 37
  bytes after the `rx-` prefix). The three path routes above all need a path we pick;
  `biz-confirmation-fetcher-ssrf-blind-20261201` gets none, so without this form its one
  paying arm cannot be fired at all.

  The `<redirect-token>` label is mandatory and is a **credential**, not a setting: the
  destination is wholly caller-chosen, so a tokenless form would make the box an open
  redirector for anyone who learned the domain, and a hop out of our host would be
  someone else's attack. Without the label the responder answers the ordinary `200`
  catch-all and emits no `Location`. It is stored 0600 beside the interactsh token, in
  `hunt-memory/oob/credentials.json` under `<sink>#redirect` and in
  `/etc/oob-responder/env` on the box, read into the unit through `EnvironmentFile=`
  because a unit file itself is world-readable. A form that matches but will not decode
  (an octet over 255, base32 that is not an absolute URL) answers `400` with the reason,
  since a typo in a stored name must not read back as "the fetcher never came". Each hop
  is logged with the decoded `redirect_to`.

  Verified live 2026-12-17, redirect following off: the fetcher's own path
  `/mailru-domainTESTTOKEN.html` and `/` both answered `302 Location:
  http://10.112.75.148/`; the `-p8080` form gave `http://10.112.75.148:8080/`; the same
  name without the token label gave `200 cbh-oob /`; `r-999-1-1-1.…` gave
  `400 cbh-oob host redirect: octet out of range`. The synthetic rows were then removed
  from the log, which holds only the three scanner hits.

Installed 2026-12-17 at `/usr/local/bin/oob-responder.py`, as its own `--system` user
`oobresp` under `/etc/systemd/system/oob-responder.service`, hardened as interactsh is plus
`RestrictAddressFamilies=AF_INET AF_INET6`, `SystemCallFilter=@system-service`,
`MemoryDenyWriteExecute=true` and `LockPersonality=true`, run as `python3 -I`.

**It holds port 80, and interactsh's HTTP moved to 8080** (2026-12-17). The reason is a
target, not a preference: `standoff365/webmail1`'s
`primitives/biz-confirmation-fetcher-ssrf-blind-20261201.md` records that the fetch
destination comes solely from the stored domain `name`, the scheme is `http`, the paths are
the server's own `/mailru-domain<TOKEN>.html` and `/`, and **no port is expressible**. The
one arm that would turn that primitive into the paid version is a 302 into an internal
address, so the thing that answers `http://<name>/` has to be the responder. The write-up
calls that arm "the single arm that would turn this into the paid version", and it was
unreachable while interactsh sat on 80.

What the swap costs: an interactsh HTTP payload now lands on the responder instead of the
client, so the hit appears in the responder's log and is collected with
`cbh oob hits --engagement <eng> --pull`, not in the `-o` file. `cbh oob marker` prints that
against the HTTP line, because a lane that fires the HTTP payload and then reads an empty
client log would record "no callback" against a target that answered — the one failure an
OOB oracle must not produce. DNS (53), HTTPS (443) and SMTP (25) are untouched, and the
Let's Encrypt wildcard renews over `dns-01`, so nothing in the certificate path wanted 80.

Binding 80 as an unprivileged user needs `AmbientCapabilities=CAP_NET_BIND_SERVICE` with
`CapabilityBoundingSet=CAP_NET_BIND_SERVICE`; `NoNewPrivileges=true` does not block a
capability systemd grants. `ufw` has 80 and 8080 open; 8088 was closed again.

Port 80 is scanned continuously by the whole internet. Minutes after the move the remote log
held `GET /admin/v2/clusters` and `GET /console/login/LoginForm.jsp` from a cloud scanner,
both addressed to the bare IP. A hit log is evidence, so `engine/oob.py:_addressed_by_name`
merges only rows whose `Host` header names the sink — a target fetches the name we stored,
a scanner dials the address it found. The filter is on the merge, not the capture: the log
on the box keeps every line, and a row whose `Host` cannot be read is kept rather than
dropped.

Verified live from this box, with redirect following switched off:

```
/redirect/cbhr01?to=https://example.com/x   302  Location: https://example.com/x
/loop/cbhr01/0                              301  Location: /loop/cbhr01/1
/loop/cbhr01/1                              302  Location: /loop/cbhr01/2
/final/cbhr01                               200  b'cbh-oob-final cbhr01\n'
/redirect/cbhr01?to=notaurl                 400  b'to= must be an absolute http(s) URL\n'
```

Those five synthetic rows were then removed from both logs, so the record holds no hit that
no target caused.

**Its log lives on the droplet, not here.** interactsh's client polls the server from this
box and therefore writes here; the responder has no client. Without a pull, a redirect-ladder
hit exists only on the VPS, `cbh oob hits` reports "no hit log yet", and the gate returns
`CLASS-UNPROVEN` for a callback we actually received. `cbh oob hits --engagement <eng>
--pull` fetches it over ssh and merges by whole line, so pulling twice adds nothing and a row
the interactsh client already wrote is never displaced.

### 5. Arm it in the toolkit
On this box, per engagement:

```bash
cbh oob arm --engagement standoff365/<name> --kind self --server interactsh \
            --sink oob.example-sink.top --token '<token>' \
            --responder-base http://oob.example-sink.top \
            --responder-ssh root@203.0.113.9 \
            --responder-key ~/.ssh/oob_sink_ed25519 \
            --responder-log /var/lib/oob-responder/oob.jsonl \
            --note "self-hosted interactsh v1.4.1 + oob-responder on 203.0.113.9"
cbh oob status
```

`--kind` says who OWNS the sink; `--server` says what RUNS there. They are separate fields
because our sink is `kind=self` **and** `server=interactsh`, and the first version
conflated them — so `cbh oob marker` printed the responder's `http://<sink>:8088/<marker>`
payloads for it. Those reach nothing: interactsh answers on 53/80/443 and mints a session
subdomain the client must be running to receive. A lane following that output would have
fired at a dead port and read the silence as "the target makes no outbound requests", which
is the one failure an OOB oracle must never produce.

`arm` refuses an engagement whose own files ban out-of-band traffic — REDPROG, platform-wide
— and refuses a private address. It records `third_party: false` for `kind=self`, which is
the whole point of paying for it.

Armed 2026-12-17 on the nine engagements holding OOB-blocked funnel items:
`standoff365/webmail1` (16), `standoff365/acmeshop` (13), `standoff365/cloudco` (4),
`standoff365/paywallet` (3), `standoff365/social_sn` (3), `standoff365/jobboard` (3),
`tbank/autoru` (2), `standoff365/bluemart` (2), `bizone/factorco` (2). `redprog/brandb` holds
3 more and stays refused: that is the programme's own rule.

### 6. Use it in a lane
```bash
cbh oob marker --engagement standoff365/<name>          # mint a marker, print the payloads
```
It prints the exact `interactsh-client` line to run, token included, with `-o` already
pointing at `hunt-memory/oob/standoff365-<name>.oob.jsonl`. The client mints a session
subdomain of its own; the marker is the leftmost label you put in front of it, so a hit
names the lane that caused it:

```
DNS:   <marker>.<session>.oob.example-sink.top
HTTP:  http://<marker>.<session>.oob.example-sink.top/
```

The client must be running when the target fires: the server holds interactions for a
registered session and the client polls them. Record the marker on the lead as
`**OOB:** <marker> via oob.example-sink.top (self)`.

### 7. Turn a hit into evidence
```bash
cbh oob hits --engagement standoff365/<name> --marker <marker> \
             --copy-to Targets/standoff365/<name>/findings/<slug>/
```
That writes the log beside the finding as `oob.jsonl`, which is the name
`class_proof.OOB_NAME_RE` looks for; `cbh evidence` and `cbh triage` then read it as the
class oracle. An empty file is not a hit — the gate requires at least one JSON row. The
`User-Agent` in the row is itself evidence: `curl/…` or `python-requests/…` says the
backend shells out or proxies.

End-to-end proof, 2026-12-17: a client registered against our own server, printed the
payload, and a `dig` at `cbhproof01.<session>.oob.example-sink.top` produced the row

```
dns  cbhproof01.a1b2c3d4e5f6…  remote-address 198.51.100.7  2026-12-17T10:06:01Z
```

`remote-address` is the resolver that reached us, which on a real finding is the target's
egress — and is itself part of the impact argument.

## Standing constraints

The sink is public infrastructure that we own, so it is in scope for nobody and holds
nothing: no credentials, no corpus copies, no account jars. It receives callbacks and
writes a log, and that is all it is for.

It is never pointed at an engagement whose programme bans out-of-band traffic. `cbh oob`
refuses that in code at both `arm` and `marker`, and widening a config does not clear it:
the lane goes to `blocked-tests/` as it does today.

A callback proves the *class*, not the *impact*. ReviewApp states outright that a blind
SSRF or an external callback "is not sufficient on its own" — `cbh oob status` prints that
engagement as `graded` for exactly this reason. The hit gets the finding past
`class_proof`; the report still owes a demonstrated consequence.
