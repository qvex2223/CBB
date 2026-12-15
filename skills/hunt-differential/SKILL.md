---
name: hunt-differential
description: "TRIGGER — you need a finding and the honest way to get one is to hold everything still and move exactly one dimension: role A vs role B, with auth vs without, /v2 vs /v1… SKIP — cases owned by hunt-anomaly, hunt-auth-bypass, hunt-idor go there."
routing: "TRIGGER — you need a finding and the honest way to get one is to hold everything still and move exactly one dimension: role A vs role B, with auth vs without, /v2 vs /v1, declared vs observed, valid input vs garbage. SKIP — you are hunting a known class and already have a payload list (use that hunt-* skill); hunt-anomaly when the question is open-ended 'what does not add up', hunt-auth-bypass when the axis is specifically authentication, hunt-idor when the axis is specifically object ownership and the object is named."
sources: operator
report_count: 0
---

# hunt-differential — compare, don't guess a payload

## The idea

A differential is **falsifiable by construction**: both sides are the same
request with exactly one thing changed, so any difference is the finding, and
no difference is a real negative. That is the opposite of payload guessing,
where a miss is ambiguous — maybe the payload was wrong, maybe the sink is
safe, maybe the WAF ate it.

This is also the track that survives when the easy bugs are burned. Payloads go
stale. **Disagreements between two states of the same call do not**, because
they are about the application's own beliefs, not about a wordlist.

## The axes

Each axis is a belief, not a vulnerability class. The class comes after the
disagreement shows up.

| Axis | Belief under test | Healthy answer |
|---|---|---|
| **auth-strip** | the check is real | status/body change when credentials go away |
| **principal-swap** | ownership is enforced | B cannot see or mutate A's object |
| **identity-headers** | identity comes from the session | proxy-injected headers change nothing |
| **hidden-field** | only declared fields bind | an injected field does not persist |
| **path-version** | withdrawing on `/v2` withdrew it everywhere | `/v1` does not accept what `/v2` dropped |
| **value-boundary** | numbers are validated/clamped | 0 / negative / huge are rejected |
| **garbage-input** | a check is a check | garbage is rejected, not answered the same |
| **method-swap** | the router dispatches on method | an undeclared method is 405/404 |
| **content-type** | one parser, one validation | both formats validate the same |
| **param-pollution** | the parser picks one deterministically | and says which one |

## Running it

```
python3 engine/diff_matrix.py manifest.json --format md --out plan.md
python3 engine/diff_matrix.py manifest.json --out plan.json --audit <mem>/audit.jsonl
python3 engine/coverage.py --engagement <name> --manifest manifest.json --format md
```

`diff_matrix` builds the plan offline from the API manifest
(`cbh api-manifest` normalizes OpenAPI / HAR / Postman / Burp XML / GraphQL
introspection into it). `coverage.py` then says which axes were **actually**
varied — because a plan that exists is not coverage.

## How to run a comparison

1. Pick a row. `priority` ranks by belief weight, and risk hints on the
   operation push it further up — authz and business-flow first.
2. Fire the **baseline** and the **probe** through `bbcurl` / `poc_runtime`.
   Both. The comparison is the unit, not one request.
3. Judge on the two answers, not on one status code. Use `cbh diff <url>
   --fields` if the body is large: a changed body is not a changed answer.
4. Record both directions:
   - **they disagree** → this is a lead. Name the class, load the matching
     `hunt-*` skill for the bypass tables and the report shape, `/poc-run` it.
   - **they agree** → `/remember --result rejected`, naming the axis. That is a
     real result and it stops the next session redoing it.

## The policy decides what a same answer means

`cbh policy draft <feature>` writes `Targets/<eng>/policy/<feature>.json` — who may do what,
once — and `cbh policy check` grades a sweep against it: a PRINCIPAL-SAME-ANSWER row on a
route the policy says both sides may use is dropped, and one on a route it says they may not
is a POLICY-VIOLATION. Without it the axis prints rows nobody can grade. A `draft` policy is
refused until the operator confirms it, so it never grades a hunt on a guess.

## The verdict hints that actually matter

- **"an identical answer means the check is a stub"** — on `auth-strip` and
  `garbage-input`. If the answer does not move when the input does, the finding
  is the **absence of a check**, not a disclosure. That is frequently a Medium
  on its own, and it is invisible if you only look for a leak.
- **"read the object back"** — on `hidden-field`, `value-boundary`,
  `principal-swap`. A 200 on the write is not the finding. The state change is.
- **"whichever value it used is the one to attack with"** — on
  `param-pollution`. Discover the parser's choice first, then aim.

## The refusal body is an axis

Hold the request still and read what each refusal CONTAINS, not what it returns.
Two refusals with the same status and different bodies are a working oracle, and in
HackerOne #3862641 ($15 000) the `422` carried the whole private object because the
handler serialized the model it had already loaded into the error envelope.

The arms, one request each: the real id vs an invented id; our identity vs none;
our identity vs a second account. Grade on the body's CONTENT keys, never on the
status and never on the raw byte count — an echoed parameter or a per-request
request-id makes every length and hash differ for one answer.

`cbh denial-scan` runs this axis backwards over every refusal already captured,
for free: it groups them by (engagement, host, status), subtracts the keys the
family always carries, and ranks what is left.

## Negative space is a deliverable

`diff_matrix` emits `negative_space`: for every operation, which axes were
never applicable and which were never varied. **"We did not test that" is the
honest map. "We found nothing" is not.** When the operator asks what is left,
the answer is this list, not a feeling.

Operations with almost nothing planned (static assets, health checks) are
fine. Operations with authz-shaped risk hints and one planned axis are where
the hunt is thin.

## Parallelising a plan

A plan is a queue. It parallelises cleanly because every row is independent:

- split `plan.json` by host or by axis across headless agents,
- keep every request on `bbcurl` so scope, pacing and audit still hold
  (the pacing budget is global per engagement on purpose — parallel agents
  queue behind each other rather than blowing the rate limit),
- merge results by `operation_id`, and log with `/remember` as they land,
  not at the end of the batch.

See `bb-parallel-roles` for how to split a plan across roles rather than just
across machines.

## What this is not

Not a scanner sweep. Not a reason to fire all 10 axes on all 500 operations in
one go — `--limit` and `--hosts` exist so impact decides the order. And not a
licence to call a plan row a finding: every row carries
`not_a_finding_until`, and it means it.

## Sibling interfaces and parser differentials (from the disclosed crit/high corpus, `docs/disclosed-reports/HIGH-CRIT-LESSONS-2026-11.md`)

**Sibling interface** (vector `sibling-interface`, the most frequent crit/high root cause in
2025–26 write-ups). Hold the operation and the identity fixed, move only the interface:
- REST ↔ GraphQL mutation (GitHub `updateTeamsRepository`: check on REST only).
- Page route ↔ Next.js Server Action (`Next-Action: <id>` from the bundle; the action carries no
  page auth).
- Web ↔ mobile/partner API ↔ export/import ↔ websocket ↔ federation (ActivityPub outbox without
  a read check).
- POST ↔ GET of the same handler (signature verified inside `if method == POST`).
- UI role guard ↔ the admin API it hides.

Proof is the state read back with the low-priv identity, plus the control: the same call
refused on the guarded interface.

**Parser differential** (vector `parser-differential`). Two components, one string, two
meanings. Detection only, no weaponized desync without programme approval:
1. Census the chain from banners: `Server`, `Via`, `X-Cache`, `Cf-Cache-Status`, `x-powered-by`.
2. Header masking: `Host` vs ` Host` vs `Host ` vs `Xost` vs `Host :`. Compare
   status + length + `Server`.
3. Delimiter/normalization map with a cache buster (`;` `.` `%00` `%23` `%3f`, `/a/../x`,
   `/x/..%2fy`).
4. Framework-internal headers from outside (`x-middleware-subrequest`, `x-now-route-matches`,
   `X-Original-URL`). Require a **transition** (blocked→200, cache-control flip), never a bare status.

### More two-parser shapes (corpus gap pass 2026-11-02, `docs/disclosed-reports/corpus-2026-11/GAP.md`)
- **Cookie sandwich:** a page that reflects a cookie value. Set `$Version=1` plus `a="start` …
  `b=end"` via JS/subdomain: the server switches to RFC2109 quoted-string parsing and swallows
  the cookies in between, HttpOnly ones included, into one reflected value.
- **Normalization after validation:** fullwidth `%EF%BC%8E` (U+FF0E `.`) / `%EF%BC%BC` (U+FF3C
  `\`) pass the filter and become `.`/`\` afterwards (.NET `Path.Combine`, Windows best-fit).
  Applies to filenames, paths and hostnames.
- **Email atom splitting:** on a domain-restricted signup or verify flow, send an encoded-word
  `=?utf-8?q?attacker=40own.tld=3e?=@allowed.tld`, UUCP `!` or `%` routes, or malformed punycode
  to your own OOB domain. Read the `RCPT TO` you receive. One request fingerprints the class.

### Cookie Chaos — prefix bypass via cookie-name normalisation (Fedotkin, PortSwigger Research, 2025-09-03)
- **Signal:** a `__Host-` / `__Secure-` cookie guards a session or CSRF token, and you can
  already set *some* cookie for the target (sibling-subdomain XSS, an insecure origin).
- **Axis:** the browser sends a name starting with U+2000 as an ordinary, unrestricted
  cookie; Django's `.strip()` then reads it as `__Host-name` (listed code points: 133, 160,
  5760, 8192–8202, 8232, 8233, 8239, 8287, 12288). The article says ASP.NET also trims names,
  and that `$Version=1` switches Tomcat/Jetty to legacy parsing (see cookie sandwich above).
  Safari rejects multibyte whitespace but accepts U+0085 and U+00A0. On duplicates Django
  usually keeps the last.
- **Probe:** your own session: send `Cookie: <U+00A0>__Host-cbh=1` (raw UTF-8 bytes) and
  check whether the server reads it under the prefixed name (a debug echo, or the app's
  behaviour for that cookie). The article's Burp action is `CookiePrefixBypass.bambda`.
- **Proof:** a cookie the browser treated as unprefixed is honoured server-side as the
  prefixed one — with the cookie-setting primitive shown separately. Django declined to
  treat it as a vulnerability, so impact (CSRF token, session fixation) carries the report.

### Edge vs servlet routing — inconsistent path parsing between layers (Shah & Curry, samcurry.net, 2026-11-07)
Find where two layers route one URL differently; this is a routing inconsistency, not
WAF evasion.
- **Signal:** an edge (LB/WAF) answers admin paths with its own block page, and a Java
  servlet container (Jetty here) sits behind it. Jetty decoded `%2f`, dropped `;` path
  parameters and resolved dot segments before choosing a servlet; the edge judged the raw path.
- **Probe:** a harmless health route, one request per variant, paced: plain, `%2f..%2f`
  (edge 403 in the article), `%2f..;/` (reached the app: 401 from the app's auth filter).
  The article's IP was blocked on admin paths after repeated attempts.
- **Proof:** the same canonical route answered by the edge for one spelling and by the
  application for another (different status family, body and headers). Logging in with
  default credentials is a separate step this axis does not cover: it is someone else's account
  unless the programme's own rules hand it to us, so park it rather than trying it here.
