# Workspace — authorized web bug-bounty operations

**This file and `docs/orchestrator.md` are the whole doctrine.** This file is what every agent,
worker included, carries in its context; the orchestrator's half — client rows, commands, waves,
crew, arming, operator questions, gate replays — lives in **`docs/orchestrator.md`**, which the
orchestrator reads at session start and after every compaction (moved 2026-12-08: this file is
re-read on every worker call, ~2 800 calls a session). It is written for Claude Code, which is the
client this toolkit runs on; another agent CLI reads these same files, since there is no per-model
copy. What
genuinely differs between clients is a capability row in `engine/client.py`, and **`cbh client`
prints yours**. Run it before the first request; the rest of this file applies to you unchanged.

LIVE workspace: `/home/qvex/security-research/BugHunter` (an older path beside it still
resolves — it is a symlink to this one). `FROZEN.md` and any `/opt/...` path are stale.

**What this is.** The operator (`qvex`, Kazakh citizen) is a registered researcher on public
bug-bounty platforms (Standoff 365, BI.ZONE, Intigriti, HackerOne, Bugcrowd). Every target here
belongs to a published bug-bounty program the operator has joined; its scope and rules are copied
into `Targets/<name>/scope.md` and `Targets/<name>/CLAUDE.md` (the same file is also reachable as
`AGENTS.md` in that folder), and code (`engine/scope.py`) refuses anything outside them. Testing is
limited to what the program authorizes, on the operator's own accounts.

Full history, incidents and rationale for every mechanism below: **`docs/workspace-reference.md`**
(read the relevant section on demand — it is not loaded by default).

---

## First thing every session

**Orchestrator only.** A spawned worker (deep-hunter / scout / refuter) skips this whole list: its
role file and its brief already name the engagement, the file and the budget. Measured over four
Grok sessions (2026-11-14..18): workers re-ran it — `cbh client` 433 times, `ls leads/ primitives/`
584 times, `PROJECTS.md` 90 — at ~75 KB of output each, ~19% of all worker input tokens.

0. **`cat docs/orchestrator.md`** — the orchestrator's half of this doctrine (client table,
   commands, waves, crew, arming, questions). Again after every compaction; under Claude Code
   `agent-gate` refuses a spawn in an armed hunt until it has been read since the last one.
1. **`cbh client`** — your client's row: crew size, whether you may send, which gates are live, how
   `skills/`, `commands/` and subagents load for you. Do not assume another client's rules.
2. `Targets/PROJECTS.md` — project index (name · status · scope one-liner).
3. Unclear which project → ask the operator.
4. Read that project's `Targets/<name>/CLAUDE.md` + `notes.md` + `scope.md` first — authoritative
   for scope, program rules and where we left off. Per-host detail: `Targets/<name>/hosts/<host>.md`.
   Clients that do not auto-load those files read them as files; `Targets/` is git-ignored.
5. Outside Claude Code, start the hunt with **`cbh hunt-start <program>`**: it resolves the folder,
   arms hunt mode, prints the standing orders, the crew size and the env to export
   (`CBH_PROJECT`, `CBH_SESSION_ID`). `cbh hunt-stop` when the operator says stop.

One engagement at a time. Never seed a new project from an old one: copy `Targets/_TEMPLATE/`, fill
scope from the program page. Only the safety floor below carries across engagements.

---

## Safety floor (always, every client)

- **Authorized targets only.** In the program's scope, or not touched — even if the domain matches.
- **Own accounts/data only.** Never access other users' data.
- **Minimal PoC.** Anything that could affect other users or availability → stop, park it with
  `**Park:** availability`, and continue elsewhere. No exploitation beyond proof. This is a floor, not
  a permission queue: it covers blast radius on people outside the engagement, **not** a write, a
  POST or an approval question on our own account (`cbh autonomy`).
- **Respect rate limits.** No DoS / MITM / social engineering / physical. No disclosure before fix.
- Harness or classifier denials are respected, never routed around via another tool or
  agent — and never turned into a question either (operator standing order 2026-12-12:
  the hunt runs unattended). A refusal is recorded with its remedy by
  `engine/permission_gaps.py` (`cbh gaps`, rendered to
  `hunt-memory/permission-gaps.md`), the lane closes `--as stalled` or moves to its next
  arm, and the operator reads the ledger when they come back. Our OWN gates (agent-gate,
  crew-gate, skill-gate, control-guard, scope) are answered the way their text says and
  are never cleared by widening a config.
- **Every request aimed at a target goes through `CBH_PROJECT=<name> bbcurl …`** (scope + pacing +
  mandatory headers + audit). Bare `curl` is a gate bypass and cannot back a report.
- **The programme page is never fetched during a hunt** (operator standing order 2026-12-12). Scope,
  rules, reward bands and the not-accepted list are read from the engagement's own
  `Targets/<name>/program.md`, `scope.md` and `CLAUDE.md` — LOCAL FILES ONLY. No `bbcurl`, `curl`,
  `WebFetch`, `web-fetch` agent, `WebSearch`, browser lane or MCP call at the platform's programme URL
  (`bugbounty.standoff365.com`, `app.intigriti.com`, `hackerone.com`, `bugcrowd.com`,
  `bugbounty.bi.zone`, `tmr.example`, the platform host of any engagement), and no verification round trip
  "just to check the rules are current". The operator refreshes those files by pasting the text; a
  lane that thinks the local rules are stale says so in its hand-back and keeps hunting the record it
  has. Platform hosts are also listed under `## Out of scope` in each engagement's `scope.md`, so the
  scope gate refuses them in code.

---

## Enforcement is in code — don't re-implement it by hand

| Mechanism | What it does |
|---|---|
| `engine/client.py` (`cbh client`) | The one client-capability table; every detector delegates to it. |
| `engine/scope.py` (`/scope`, `--resolve`, `--whois`) | Default-deny scope gate; netblock programs require DNS resolution into declared ranges. `UNVERIFIED` ≠ approved. A program that publishes names and netblocks as SEPARATE assets (the domain does not live in the ranges) declares `<!-- scope-mode: independent-assets -->` in its `scope.md` — then a name passes on its name rule and an address on its range; without the line the netblocks resolve-gate every name. `--selftest` after edits. |
| `engine/pacing.py` + `Targets/<name>/profile.json` | Global per-engagement request budget (`min_interval_seconds`, `max_concurrency`, `required_headers`, `required_cookie` — a mandated cookie CANNOT be a required header: `-H "Cookie:"` replaces what `-b` sent and drops the lane's jar), `flock`'d across processes. Change numbers in `profile.json`, not prose. No profile → 10 s default. |
| `scripts/bbcurl` | curl with scope check, pacing, mandatory headers, audit, response corpus. `--bb-dry-run`, `--resolve`/`--connect-to` supported (scope checked on the pinned address). `--bb-caido` routes a proof request through Caido (refuses if Caido is down or a pin would not hold; `docs/caido.md`). Don't use `-o /dev/stdout` (deadlocks). The audit row is written even when the run is killed (`"interrupted": true`); curl exit 6/7 (nothing sent) is retried once, never 28. |
| `scripts/bbarm` | The lane's `fire.sh`, once: `bbarm <label> [--account <name>] [curl args] <url>` → one row (method, status, bytes, sha, content-type, Location, body head), body/headers kept as `<label>.body/.hdr` in the lane dir. `--account` sends a PRIVATE copy of that account's jar, so a sibling lane rewriting the shared jar cannot switch identity mid-arm. |
| `cbh audit` (`engine/audit_query.py`) | The audit trail across EVERY rotation (`audit.jsonl`, `.1` … `.12`): `cbh audit <url-substring> --since <iso> --count`. `grep audit.jsonl` reads one generation and reads a rotation as "under-recording". |
| `scripts/bbscan sqlmap …` / `bbscan nmap …` | Gated wrapper for tools that send their own traffic. Details `docs/bbscan.md`. |
| `scripts/browser-run` | Account-aware browser lane that needs NO `/mcp` reconnect: `--account <name>` picks the profile per RUN, so one lane can drive buyer1 then buyer2 (a two-identity arm). Every navigation and `evaluate` goes through `scripts/mcp-gate.py` — scope, pacing, audit — and a gate that cannot answer is a refusal. `--isolated` for an unauthenticated render; an account lane refuses a busy profile instead of silently going logged-out. `docs/browser-run.md`. |
| `engine/poc_runtime.py` (`/poc-run`) | Fires a PoC spec, captures redirect chain + `Set-Cookie`, judges in code, writes `.result.json`. Multi-step `steps` with captures. A followed redirect without `final_url_contains`/`no_redirect` → INCONCLUSIVE. |
| `engine/evidence.py` (`cbh evidence`, `cbh triage`) | DEMONSTRATED / MISMATCH / NOT-PROVEN / NO-EVIDENCE / WIRE-UNPROVEN / CLASS-UNPROVEN / REFUTED from artifacts, not wording. |
| `engine/class_proof.py` | The oracle a class needs: execution for XSS, a delay or DB output for SQLi, an OOB hit for SSRF/XXE, two identities for IDOR. |
| `engine/capability.py` | ONE supply/demand count for `**Chain:**` lines, read by `chain_graph` and `lead_queue` both. The item's CURRENT chain line is the LAST one (a later line supersedes, never adds); a LEAD never supplies (its `gives` is a hypothesis, which is why the queue pays the LANE that would supply a missing capability instead); a dead or remediated item supplies nothing; a CLOSED item creates no demand; `reach()` is transitive. Before it the two disagreed in the same minute on the same corpus — graph `unblocks 7`, queue `0 wait on an account`. |
| `engine/funnel.py` | What counts as an item in `leads/`/`primitives/`/`findings/`, and its name: flat `<slug>.md`, folder-form `<slug>/README.md` or `<slug>/<one>.md`, never the tier's own README. Read by `lead_queue` and `stop_gate` both, so a count and a queue cannot disagree. |
| `engine/refute.py` (`/refute`) | Fires controls whose PASS kills the finding. Needs `"refute": {"attack","control"}` in the spec; the attack value must be load-bearing. |
| `engine/memory.py` (`/remember`, `/pickup`, `/memory-gc`) | Hunt memory in `hunt-memory/` (`journal`/`patterns`/`audit.jsonl`, `responses/`). Log confirmed **and** rejected results. |
| `engine/vectors.py` (`cbh vectors next\|rotate\|revisit\|mark`) | Impact-ranked untried vectors per host, mutation matrix, refuses `dead` with 0 requests fired. |
| `engine/stop_gate.py` (Stop hook, Claude Code) | Continuous mode: a Medium+ finding is banked and the session continues on the next vector until the operator stops it. Never inflate severity to satisfy it. |
| `engine/passive_authz.py` (`cbh passive-authz`), `engine/coverage.py` (`cbh coverage`), `engine/response_rank.py` (`cbh rarity`), `engine/feature_signal.py` (`cbh features`), `engine/variants.py` (`cbh variants`) | **Request-free**: authorization oracles over history already captured (and a RETEST list), the dimensions NEVER moved, a corpus ranked rarest-first, the programme's changelog as a priority, a confirmed bug's siblings queued as leads. Run these BEFORE spending the lane's budget. |
| `engine/policy.py` (`cbh policy`) | Per-feature authorization policy (`Targets/<eng>/policy/<feature>.json`), so a sweep's same-answer row is graded, not guessed. A `draft` policy is refused until the operator confirms it. |
| `engine/reflection_context.py` (`cbh reflect-map`), `engine/param_discovery.py` (`cbh param-discover`), `engine/js_recon.py` (`cbh js-recon`) | The three that DO send, each bounded: where an input lands and what survives (before any payload); hidden params/headers/JSON keys in batches (echo-stripped, writes refused unless `allow_write_probes`); webpack/vite/Next chunks (no broker = refusal, `--max-requests 150`, one fetch per URL). |
| `engine/responses.py` | Response corpus + PII scrub (`iin`, `msisdn`, `phone*`, …) on every write path. `cbh diff <url> [--fields]`, `cbh spec <url>`. |
| `scripts/mcp-gate.py` + `runtime/inline-gate.mjs` | Scope/pacing/audit for Caido and Playwright MCP calls — the hook version under Claude Code, the inline version everywhere else. Browser control URLs (`about:blank`, `data:`, `blob:`, `chrome://`, `file://`) send nothing and pass ungated; `view-source:` is gated on the URL it fetches; pausing Caido's intercept queue is refused while a proxied browser is live. |
| `engine/browser_hints.py` (`cbh browser hint`, `scripts/mcp-hint.py`) | A browser/proxy failure arrives with the remedy attached. `cbh browser doctor` prints the live lane state: engagement, Caido route, profile holder (EVERY profile — per-engine and per-account, not only `browser-profile/`), which `--user-data-dir` each live MCP server holds, Chrome, display. A lock held by a dead-but-unreaped process is not a holder, and a profile a server holds with NO lock is still busy — both are named. `cbh accounts login <name> --force` takes a profile from a stale lane of this workspace (SIGTERM, ≥30 min old, `--force-after` moves the floor); nothing else is ever signalled. |
| `scripts/control-guard.py` (every agent) | Refuses a bulk rewrite whose needle is never proven non-empty (`grep -rl -- "$T"` + a file writer; use `"${T:?}"` or `[ -n "$T" ] \|\| exit`) — the shape that rewrote 10 118 files on 2026-11-30 — and any copy of Caido's database, and `pkill -f '<pat>'` whose pattern matches its own `bash -c` line (it kills itself; the bracket form `'[g]rep …'` passes). For workers it also guards controls and the engagement record. |
| `engine/funnel_resolve.py` + `scripts/path-hint.py` + `scripts/lane-start-context.py` | A funnel path that does not exist, answered from the record: a `--demote` rename, the item whose `**Chain:**` GIVES that slug, a folder-form item, a near-spelling. `path-hint` (PostToolUse) answers a `No such file` on the spot; `lane-start-context` (SubagentStart) hands a new lane those resolutions and the hosts it shares with lanes still running. `agent-gate` denies a spawn only when NOT ONE funnel file its brief names exists. |
| `scripts/sync_clients.py` | One `skills/` + `commands/` + `agents/roles/` source → every installed client's own location. `--check` is in the test suite. |

Claude Code hooks (`skill-gate`, `crew-gate`, `hunt-nudge`, `hunt-stop-gate`, `session-brief`,
`hunt-arm`, `agent-gate`, `control-guard`, `error-log`, `path-hint`, `lane-start-context`) run only if installed in
`~/.claude/settings.json`: config `docs/setup/hooks.json`, install
`python3 docs/setup/apply-hooks.py --apply`, restart. **A Claude session inside `Targets/<name>/`
must open with the `session-brief` line; no brief → run `cbh doctor`.**

---

## Skills

One source: `skills/` (68) and `commands/` (22) in this repo, deployed to each client by
`python3 scripts/sync_clients.py` (`--check` verifies they are in sync; `--targets` also refreshes
the per-program `AGENTS.md` pointers). After add/remove: `python scripts/gen_skill_index.py &&
python scripts/gen_skill_catalog.py && python scripts/lint_skills.py`.

- Load the matching `hunt-*` / `bb-*` skill before hand-rolling a vuln-class check. New host with no
  class in mind → `bb-methodology`; fingerprinting → `hunt-dispatch`; mapping a frontend's API and
  parameter surface → `api-recon`, then `api-security`; breadth-first recon → `web2-recon`.
- **Don't pick the skill by hand.** `cbh skill-graph --ladder "<url or lead title>"` orders them for
  that surface — the URL-signal table first, then TRIGGER-term overlap — and marks which ones
  `skill-gate` will demand anyway. `cbh autohunt` already puts that ladder in every brief.
- **A proven primitive is a step, not an end.** `cbh skill-graph <skill>` names where the proof
  escalates (`hunt-lfi` → `hunt-rce`, `hunt-saml`/`hunt-oauth`/`hunt-session`/`hunt-mfa-bypass` →
  `hunt-ato`) and which skills own an adjacent surface, so a lane does not spend budget on a class
  another skill covers. Leaving a proven primitive without walking its escalation is how a Critical
  is written up as a Medium.
- On every confirmed finding or anomaly → `/chain` before closing the thread. Before any report →
  `/validate`.
- Under Claude Code, `skill-gate` denies requests to a surface whose skill isn't loaded while a hunt
  is armed; the deny prints the `Skill(...)` call to make. Other clients read the `SKILL.md` instead
  — the obligation to read it first is the same.

---

## How to work

- **A conclusion read from JS/source is a hypothesis (open thread)**, not a closed one, until a real
  request answered it. Prefer sending the in-scope, non-destructive request on your own account over
  more analysis. Pacing and scope are enforced in code — no need to hand-throttle.
- **Funnel:** `Targets/<name>/leads/` (hypothesis) → `primitives/` (capability proven, impact not) →
  `findings/<slug>/` (impact demonstrated, `.result.json` behind it). Impact unproven = not a
  finding. `cbh triage <f> --demote` knocks a claim down a tier. **Lanes come from `cbh leads`**
  (ranked by payout + staleness + WHAT THE LANE UNBLOCKS — a lead whose `gives` supplies a
  capability other open items still need carries `UNBLOCKS n item(s)` and half their reward in its
  score, because the lane IS the missing capability; a lead needing an account marked
  `REGISTER FIRST` rather than held back, and the count of those is on the header line); every lane
  ends with
  `cbh leads close <file> --as proven|refuted|exhausted|blocked|stalled --note "why"`. `blocked` =
  one of `cbh autonomy`'s four reasons, declared on the file with a `**Park:**` line (held back for
  the operator; a `blocked` banner with no declaration stays workable and says so); `stalled` = our own tooling did not
  finish the lane (stays in the queue, flagged `RETRY`). Swapping them emptied a queue on
  2026-11-11: `cbh leads reopen <file> --note "why"` undoes it. It prints the earlier verdicts; the
  first reopen is free, but an item closed on the target twice (REFUTED / EXHAUSTED / PROVEN — not
  STALLED) reopens only with `--again "<what is new>"` (2026-11-30: 3 of 5 reopens closed the same way).
- **Read the paid precedent before the first payload:** `cbh precedent --lead <file>` prints the
  FIRST SIGNAL, the mechanic and the accepted impact proof; `cbh precedent --signals <captured body>`
  names which disclosed opening a response you are holding resembles. A precedent is a hint, never a
  scope. The crit/high doctrine is CARRIED BY THE ROLE (`agents/roles/<role>.md`), not pasted
  into each brief: re-sending an identical prefix per spawn is the Strix antipattern (145.1M
  tokens, 41 subagents, 97% of input tokens re-submitted). `cbh doctrine` prints the same text
  for you; a Freeroam slot reads none of it, deliberately.
- **A code-only sink is not closed until a browser has tried it.** `href`/`location`/`innerHTML`/
  `window.open` fed by a URL, query, hash, postMessage or stored field: drive the page in Playwright
  with a marker in the controllable input and read the DOM/navigation back. "Needs Playwright" is a
  reason to use Playwright, not to skip the lane.
- **Five-minute rule:** no progress on a vector → `vectors.py rotate`, then `revisit`, then `next`;
  host exhausted → next in-scope host. Log the vector as tried in `hosts/<host>.md`.
- **The budget is a stop, not a suggestion.** At the stated tool-call budget a worker hands back
  what it has with the verdict it can defend. The lanes killed on 2026-11-11 were at 77, 63 and 61
  tool calls against a brief that said ~40, and their work was lost with them. A worker with no tool
  call for ~5 minutes is dead: kill it once, give the slot a different lane, note it — and check
  `hunt-memory/audit.jsonl` before believing it died at the target.
- **Browser** work (forms, SPA flows, rendered content) is done by the agent through Playwright MCP,
  with a persistent per-engagement profile at `Targets/<name>/browser-profile/` (start inside the
  engagement folder or set `CBH_PROJECT`). **An authenticated lane, or one needing a second identity,
  uses `scripts/browser-run --account <name> --task <file.mjs>` instead** (`docs/browser-run.md`): the
  MCP server binds its profile at start, so `cbh accounts use` there waits for an operator `/mcp`
  reconnect, while the runner takes the account as an argument and a worker can switch identities
  inside one lane. It is gated by the same `scripts/mcp-gate.py`, so scope, pacing and the audit row
  apply exactly as they do to an MCP call. Don't ask the operator to open pages. **One browser per
  profile, so ONE browser lane per engagement at a time** (`runtime/browser-lock.mjs`); the rest of
  the crew fires `bbcurl`. An unauthenticated render may run concurrently with
  `CBH_PLAYWRIGHT_ISOLATED=1`. Never call `browser_tabs {"action":"list"}` to find your own tab —
  tab 0 is the operator's. A failed navigation is diagnosed, not re-fired:
  `net::ERR_TOO_MANY_RETRIES` in under a second is a refusal, and through this workspace it is
  usually Caido — a PAUSED intercept queue holds every proxied request. `cbh browser doctor`.
- **Caido** (`127.0.0.1:8080`, auto-started by `scripts/caido-up.sh`) for wire-level questions:
  redirect chains, cookies, replay. Land the final proof in a `poc_runtime` spec. Details
  `docs/caido.md`.
  **Captured history is read with `cbh caido-db`** (`list --host`, `show <id> --body --decode`,
  `grep <re> --host`): in place, `mode=ro`, zero requests — the route when the MCP is down and
  the cheap one for a bundle Caido already holds. Never copy `database*.caido` (6.5 GB; a copy
  filled `/tmp` on 2026-11-30 and `control-guard` now refuses it). The MCP wrapper restarts a
  dead server itself and logs why in `hunt-memory/caido-mcp-exits.jsonl`.
- **Accounts:** `identity.json` → `cbh identity new <url>` + self-registration via Playwright → if
  blocked (CAPTCHA, government ID, a phone the operator doesn't have), that is ONE vector: log it in
  `blocked-tests/` and continue on the unauthenticated surface. Never wait for the operator for an account: if `cbh leads`
  holds leads back for one and the program allows self-registration, spend ONE lane registering a
  throwaway and record it in `identity.json` with a `"role"`. The operator has no Russian phone or
  accounts.
- **Wire claims** (redirect/session/cookie) need a multi-step spec, a Caido/`.burp.txt` capture, or a
  cited corpus `sha256` with headers — else `WIRE-UNPROVEN`.
- **The class of a claim names the oracle, and a PASS is not the oracle.** A fired PoC proves the
  request went out and matched its `expect`; for several classes that is not the effect. A reflected
  marker is a sink, not execution; a 500 on a quote is not a database; a 200 from a fetcher is not an
  outbound request; one identity cannot show an ownership boundary. `engine/class_proof.py` reads the
  oracle off the artifacts and the gate returns `CLASS-UNPROVEN` while it is missing: XSS needs a
  browser/proxy artifact (screenshot, console record, Caido export), SQLi a delta between two arms of
  one PoC (>= 2000 ms and >= 3x) or the driver's own error, SSRF/XXE an OOB hit log, RCE command
  output or an OOB hit, LFI the file's bytes, IDOR two identities in one spec, CSRF an `.html` PoC,
  open-redirect a hop whose host is not the host we asked, cache-poisoning a victim leg answered by a
  cache on a busted key, request-smuggling the smuggled path in a LATER step, subdomain-takeover our
  marker commented into a hidden path of the claimed host, CORS a page that performs the credentialed
  read, race two or more of the SAME write with the invariant read back broken. Classes with no rule
  are reported as `not checked` — never silently passed. Declare the class (`**Class:** idor`) so the
  gate grades the right question instead of guessing from the title. Five classes need one more
  declaration each, because no artifact in this toolkit records what they turn on:
  `**Claimed-Host:** <host>` (takeover — which host we claim, as against the provider URL that served
  us), `**Connection:** <how the follow-up was sent>` (smuggling — an answer on the ATTACKING
  connection is a connection-locked quirk, a primitive), `**Concurrency:** <sender and window>` plus a
  capture beside the finding (race — `poc_runtime` fires steps sequentially, so the spec alone cannot
  show a burst), `**Invariant:** <what cannot happen>` (race), `**Handle:** <marker>` (takeover). The
  matching `hunt-*` skill carries the full rule.
- **An item is what `engine/funnel.py` says it is.** A tier holds flat `<slug>.md` and folder-per-item
  write-ups side by side; the one rule is flat file, then `<slug>/README.md`, then `<slug>/<folder
  name>.md`, then the single `.md` in the folder. A tier's own `README.md` is its instructions and is
  never an item, and a folder with several unnamed markdowns is skipped, not guessed at. Name an item
  by `funnel.item_name`, not `Path.stem`, or a folder-form item is called `README` everywhere.
- Before any report: `/poc-run` → `/refute` → `cbh dedup` → `/validate`.
- **Every candidate finding goes through `cbh triage <f>.md` the moment its write-up exists**
  (operator directive 2026-11-12), not at submission time — the gate decides what a finding is, not
  the worker's confidence, and not a PASSing `.result.json` on its own. A `KILL` is answered with
  `cbh triage <f>.md --demote`, never with an argument. Nothing is submitted without proven impact:
  an inference about what a disclosed value would mean is not a demonstrated consequence. Note the
  trap this directive came from — on an **unauthenticated**-exposure claim `cbh refute`'s
  `credentials-removed` control passes by construction (the request carried no credential), and the
  gate reads that as Q1/Q6 overturned, so a claim of that shape cannot pass while it is framed as an
  authorization failure.

---

## Tool stand

Installed list is generated: `skills/bb-local-toolkit/SKILL.md` (`scripts/gen_toolstand.py --check`).
Restricted although installed: `nuclei`, `dalfox` (one targeted check on a confirmed finding, never a
sweep); `interactsh-client` — point it at OUR OWN sink, never a public `oast.*` one, because a
public server puts the engagement's hostnames in a stranger's logs. The sink is armed per
engagement and `cbh oob marker --engagement <eng>` prints the exact client line (server, token and
`-o` path) plus the payloads; `cbh oob` refuses an engagement whose own files ban out-of-band
traffic, which is how `*.redprog.example` stays forbidden in code rather than in prose. `docs/oob.md`,
build `docs/oob-selfhost.md`.
Not installable here (no pip/docker/cargo): `semgrep`, `trufflehog`, `arjun`/`paramspider`/`x8`/`uro`,
`jwt_tool`, `bbot` — use `gitleaks`+`trivy`+`jsluice`, `ffuf`+`katana`+`qsreplace`, manual JWT work,
and say so in write-ups.
Reference data: `~/security-research/tools/data/` (`keyhacks.md`, takeover fingerprints, platform
scope dumps). The repo is git-tracked (`main`); commit only when the operator asks.

---

## Logging discipline

Every step run against a target (request, PoC, browser action, exploit attempt) is logged in the
project's own files as it happens: `hosts/<host>.md` scan-log row, `notes.md` open threads,
`findings/` draft. Each worker writes its own rows and ONE `notes.md` bullet, then hands back ≤10
lines (verdict, counts, file paths); the orchestrator spot-checks one claim per hand-back instead of
re-reading the worker's files line by line. A platform report (`report*.md`) is the exception the
client enforces: it refuses a subagent's `Write` of one, so the worker puts the report text in its
hand-back (one fenced block, headed with its path) and the orchestrator writes the file — a worker
re-sending the refused write through Bash is routing around a denial. When a write-up mixes executed and predicted steps,
confirm with the operator which is which before logging anything as fact.

**One finding, one self-contained folder — in this order** (operator directive 2026-12-12). Validate
the claim FIRST: fire the PoC, fire the refutation controls, run `cbh evidence` and `cbh triage`, and
only once the gate says PASS does the submission package get built. Then everything the report cites
lives inside that finding's own folder, beside the platform text at
`findings/<slug>/report/<YYYY-MM-DD>-<short-name>.platform-form.ru.md`, so the folder can be handed
over whole and nothing it cites sits in `evidence/`, `accounts/<name>/<lane>/` or a lane's scratch
dir. `report/attachments/` holds only the THREE OR FOUR files a triager actually opens (operator,
2026-12-12: 25 attachments is too many) — typically the screenshot of the impact, the control
screenshot, the precondition screenshot and ONE wire file concatenating the labelled
request/response pairs with their statuses and sizes; the rest of the record goes to
`findings/<slug>/artifacts/`, which the platform text does not cite. What belongs in that record: the screenshots, the raw `.hdr`/`.body` request/response pairs, the PoC spec, its
`.result.json`, the refutation record, and an `attachments/INDEX.md` that names each file, the URL and
UTC time it was taken at, and what it proves. Copies are redacted on the way in (JWTs truncated, UUIDs
and account identifiers replaced) — and where a redacted value WAS the proof, the index carries the
`sha256[:12]` of the original instead, so equality and inequality stay checkable without publishing the
identifier. The platform text cites `attachments/…` paths relative to `report/`, never a lane path, and
follows the shape of the accepted report
`Targets/standoff365/acmeshop/findings/www-android-deeplink-callback-javascript-scheme-xss/report/2026-11-03-www-android-callback-xss.platform-form.ru.md`:
an HTML comment carrying the title with its character count, severity, CWE, scope and CVE, then exactly
five sections — `## Где обнаружено`, `## Описание уязвимости`, `## Шаги воспроизведения`,
`## Влияние на безопасность`, `## Дополнительные ссылки`. Controls sit inside the repro steps
(expected vs actual, payload arm vs control arm), the honest limits and the CVSS sit at the end of the
impact section, and there is no separate remediation or triage-notes section. It is written to the
vendor in the second person and in the program's language. Check a redaction regex against
the file after it runs: a `"code"` field holding an error string like `ACCESS_DENIED` is not a token.

## Chat style

caveman `ultracave` is on for chat replies only. Files (`notes.md`, findings, hosts, reports, memory)
stay in full prose.
