# BugHunter — full tool context, for an outside improvement researcher

**Who this is for.** Someone who will go out to the public internet (vendor docs, GitHub, blog posts,
conference talks, disclosed reports, other agent frameworks) and come back with concrete, actionable
ideas for making this toolkit better. This file is the complete context they need: what the system is,
how every layer works, what is already solved, what is deliberately refused, and where the open
problems are.

Written 2026-12-14. It describes the live workspace at `/home/qvex/security-research/BugHunter`.

**Privacy note for the reader.** Program names, account names, hostnames and the operator's identity
are deliberately left out of this file. Everything here is about the *tooling*, not about any target.
Do not ask for target data; it is not needed to improve the tool.

---

## 1. What this system is

A workspace for **authorized web bug-bounty operations**, driven by an agentic CLI (primarily Claude
Code, with other agent CLIs supported). The operator is a registered researcher on public bug-bounty
platforms; every target in the workspace belongs to a published program the operator has joined.

The system's defining idea: **the rules are enforced in code, not in the prompt.** Scope, rate
limits, mandatory headers, evidence standards, what counts as a finding, how many parallel workers
may run — all of it lives in Python/JS that can refuse, not in prose the model can forget or
rationalize away. The prose exists only to explain the code.

The second defining idea: **a claim is not a finding until an artifact proves it.** Every gate in the
system is built to kill a confident-but-unproven claim. The expensive failure mode of an LLM hunting
bugs is not missing a bug; it is confidently reporting one that is not there, which burns the
researcher's reputation on the platform.

### Shape of the loop

```
operator says "hunt <program>"
  → hunt armed (hook / `cbh hunt-start`)
  → orchestrator reads engagement state, emits a WAVE of worker briefs (`cbh autohunt`)
  → up to 6 worker lanes run in parallel, each taking ONE lead to proof or refutation
  → every outbound request goes through a gated transport (scope + pacing + audit)
  → a proven capability becomes a primitive; a demonstrated impact becomes a finding
  → the finding is attacked by a refuter lane before it is believed
  → `cbh evidence` / `cbh triage` grade it from artifacts, not from wording
  → only a PASS gets a submission package built
  → the hunt continues on the next vector until the operator stops it
```

---

## 2. Inventory (measured 2026-12-14)

| Thing | Count / version |
|---|---|
| Agent skills (`skills/<name>/SKILL.md`) | 68 |
| Slash commands (`commands/*.md`) | 22 |
| Worker roles (`agents/roles/*.md`) | 3 (`deep-hunter`, `scout`, `refuter`) |
| Python engine modules (`engine/*.py`) | ~95 files, ~30 400 lines |
| Gate/hook/utility scripts (`scripts/`) | ~60 files, ~10 600 lines of Python plus shell wrappers |
| Node runtime (`runtime/*.mjs`) | 9 files, ~1 270 lines |
| Test files (`tests/`) | 139 files, **1 896 tests**, ~100 s to run |
| Disclosed bug-bounty reports curated into skills | 681 |
| Disclosed reports merged into the precedent engine | 155 |
| Live engagements in `Targets/` | 12 (git-ignored) |
| MCP servers | 2 wrapped locally (Caido, Playwright) + the host's own |
| Caido | `caido-cli` v0.58.3, MCP server v4.3.0 (66 tools) |
| Playwright MCP | `@playwright/mcp` 0.0.80, MCP SDK 1.30.0 |

Current test state: 1 failure, and it is an assertion about **live workspace state** (continuous
hunting mode is currently off because no hunt is armed), not about code. Several tests of this kind
exist on purpose — they fail when the live configuration drifts from doctrine.

---

## 3. Layer by layer

### 3.1 Doctrine files (what every agent carries in context)

| File | Role |
|---|---|
| `AGENTS.md` | The whole doctrine every agent — worker included — carries. Safety floor, enforcement table, how to work, logging discipline. |
| `CLAUDE.md` | Exists only because Claude Code auto-loads it; it imports `AGENTS.md` and adds nothing. |
| `docs/orchestrator.md` | The orchestrator's half: client rows, wave mechanics, crew, arming, operator questions. **Split out of `AGENTS.md` on 2026-12-08 for token economy** — see §7. |
| `agents/roles/<role>.md` | A worker's own obligations (crit/high doctrine, forbidden actions, citation rules). Carried by the role, never pasted into each brief. |
| `Targets/<name>/CLAUDE.md` + `scope.md` + `program.md` + `notes.md` | Per-engagement rules, copied from the program page by the operator. **Local files only** — the program page is never fetched during a hunt. |

One source of truth per concept, deployed to each installed agent CLI by
`python3 scripts/sync_clients.py` (`--check` runs in the test suite).

### 3.2 The CLI: `cbh`

`cbh` (`cbh/cli.py`, 2 300 lines, dispatching into `engine/`) is the deterministic, terminal-native
half of the system. 60-odd subcommands. The ones that matter most:

**Work selection**
- `cbh leads` — the work queue. Open leads/primitives ranked by payout + staleness + *what the lane
  unblocks*. A lead whose output supplies a capability other open items wait on carries
  `UNBLOCKS n item(s)` and half their reward in its score.
- `cbh autohunt` — **the wave**. Reads the queue, unproven claims, the chain hub and the remaining
  request budget, and emits one worker brief per crew slot: the item, the skills that lane should
  load, the skills it should defer to, where a proof escalates, the disclosed reports whose class set
  this item belongs to, and the lane's slice of the request budget.
- `cbh crew` — how many workers this engagement's pacing budget can actually feed.
- `cbh vectors next|rotate|revisit|mark` — impact-ranked untried vectors per host.
- `cbh chain-graph` — which missing capability unlocks the most annotated items.
- `cbh precedent --lead <f> | --signals <body> | --class <c>` — what a *paid* disclosed report
  noticed first on this shape.
- `cbh skill-graph --ladder "<url or lead title>"` — orders the 68 skills for a given surface.

**Judgement**
- `cbh evidence` / `cbh triage` — grade a finding from its artifacts: DEMONSTRATED / MISMATCH /
  NOT-PROVEN / NO-EVIDENCE / WIRE-UNPROVEN / CLASS-UNPROVEN / REFUTED. Runs the 7-Question Gate.
- `cbh refute` — fires the controls whose PASS kills the finding.
- `cbh dedup`, `cbh validate`, `cbh report`.

**Record and memory**
- `cbh audit <url-substring> --since <iso>` — the audit trail across every rotation of
  `hunt-memory/audit.jsonl` (`.1` … `.12`). A plain `grep` reads one generation and under-reports.
- `cbh recgrep` — context-cheap search of the engagement record (lines cut, hits capped).
- `cbh diff <url>`, `cbh spec <url>` — response corpus: did the target's answer ever change, and
  generate a PoC spec from a request that already flew.
- `cbh caido-db list|show|grep` — read Caido's captured history **in place**, `mode=ro`, zero
  requests.
- `cbh remember` / `cbh pickup` / `cbh learn` / `cbh debrief` / `cbh yield`.

**Diagnostics**
- `cbh client` — which agent CLI is driving and what changes because of it.
- `cbh doctor`, `cbh tools doctor [--start]`, `cbh browser doctor`, `cbh errors`, `cbh gaps`,
  `cbh limits`, `cbh autonomy`.

### 3.3 Gated transports — every byte that leaves the box

Nothing is allowed to reach a target except through a transport that carries the full contract.

| Transport | What it is |
|---|---|
| `scripts/bbcurl` | **The dominant path.** curl with: engagement resolution from cwd/`CBH_PROJECT`, scope check on every URL, pacing wait, mandatory header injection, audit row, response body stored content-addressed. `--bb-dry-run`, `--resolve`/`--connect-to` (scope checked on the pinned address), `--bb-caido` (route the request through the local Caido proxy so it lands in history for replay/diff). Outside an engagement folder it degrades to plain curl with a warning, so lab work stays frictionless. |
| `scripts/bbarm` | The lane's one-shot "fire and record": `bbarm <label> [--account <name>] [curl args] <url>` → one summary row (method, status, bytes, sha, content-type, Location, body head), body and headers kept as `<label>.body` / `<label>.hdr`. `--account` sends a *private copy* of that account's cookie jar so a sibling lane cannot switch identity mid-arm. |
| `scripts/bbscan` | Gated wrapper for tools that build their own traffic (`sqlmap`, `nmap`). Raw invocation of those is forbidden. |
| `engine/poc_runtime.py` | Fires a PoC spec once, captures the full redirect chain and `Set-Cookie`, judges in code, writes `.result.json`. Multi-step `steps` with `capture` → `{{placeholders}}`, one jar through the chain, each step judged against its own `expect`. |
| `scripts/browser-run` | Account-aware Playwright lane that needs no MCP reconnect: `--account <name>` picks the profile per *run*, so one lane can drive two identities. Every navigation and `evaluate` goes through the same gate. |
| Caido MCP + Playwright MCP | Reach the network themselves; gated by `scripts/mcp-gate.py` (hook) or `runtime/inline-gate.mjs` (inline, for clients with no hooks). See §4. |

All of the first four converge on **`engine/request_broker.py`**: scope validation, netblock
verification, mandatory headers, global engagement pacing, response capture, append-only audit.

**`engine/scope.py`** — default-deny, deny-wins. Pattern forms: apex-plus-subdomains, `*.x.com`,
exact host, CIDR, `re:`-prefixed regex. Programs scoped by *netblock* require the host to resolve
into a declared range; `UNVERIFIED` is explicitly **not** approval. A program publishing names and
netblocks as independent assets declares `<!-- scope-mode: independent-assets -->` in its
`scope.md`. RDAP over HTTPS stands in for the missing `whois`. `--selftest` after edits.

**`engine/pacing.py`** — one *global* per-engagement budget (`min_interval_seconds`,
`max_concurrency`, `required_headers`, `required_cookie`), held under `flock` across the sleep so two
processes queue behind each other instead of both deciding they are within budget. Config lives in
`Targets/<name>/profile.json`, never in prose. No profile → 10 s default. Extra workers therefore
*queue*; they do not add requests.

### 3.4 Hooks — where the gates actually bite (Claude Code)

Installed in `~/.claude/settings.json` from `docs/setup/hooks.json` via
`python3 docs/setup/apply-hooks.py --apply`.

| Hook | Event | Job |
|---|---|---|
| `session-brief.py` | SessionStart | Prints the engagement brief; starts Caido if needed. A session inside an engagement folder that opens *without* this line is misconfigured. |
| `hunt-arm.py` | UserPromptSubmit | A plain hunting order arms hunt mode; questions never arm it. |
| `crew-gate.py` | PreToolUse (`Bash`, `mcp__*`) | Under Claude Code the **orchestrator may not fire requests** — it plans and merges, workers send. This enforces it. |
| `skill-gate.py` | PreToolUse (`Bash`) | Denies a request to a surface whose `hunt-*` skill is not loaded; the denial prints the exact `Skill(...)` call to make. |
| `agent-gate.py` | PreToolUse (`Agent`/`Task`/`Bash`) | Holds the crew cap: denies a spawn when the crew is full, denies a single message carrying more lanes than the cap, denies an overflow (live lanes + new batch > cap) naming how many to re-send, denies a brief whose every funnel file is already closed, and denies a spawn in an armed hunt until `docs/orchestrator.md` has been read since the last compaction. |
| `control-guard.py` | PreToolUse (`Edit`/`Write`/`Bash`) | Refuses the shapes that have already caused incidents: a bulk rewrite whose needle is never proven non-empty (this rewrote 10 118 files on 2026-11-30), any copy of Caido's 6.5 GB database, and a `pkill -f '<pat>'` whose pattern matches its own `bash -c` line. |
| `mcp-gate.py` | PreToolUse (`mcp__*`) | The full outbound contract for MCP senders. §4. |
| `hunt-nudge.py`, `hunt-recall.py` | Pre/PostToolUse | Nudges toward the right skill / recalls prior results for this surface. |
| `error-log.py` | PostToolUse + PostToolUseFailure | Every tool error, denial, gate refusal and non-zero exit → `hunt-memory/errors.jsonl` (`cbh errors`). |
| `path-hint.py` | PostToolUse | Answers a `No such file` for a funnel path from the record (a `--demote` rename, the item whose chain *gives* that slug, a folder-form item, a near-spelling). |
| `mcp-hint.py`, `mcp-signals.py` | PostToolUse (`mcp__caido__*`, `mcp__playwright__*`) | Attaches the remedy to a browser/proxy failure in the same line the model reads. |
| `gap-log.py` | PostToolUse + failure | Records a classifier denial or missing permission with what would clear it → `hunt-memory/permission-gaps.jsonl` (`cbh gaps`). |
| `lane-start-context.py` | SubagentStart (`deep-hunter|scout|refuter`) | Hands a new lane its funnel-path resolutions and the hosts it shares with lanes still running. |
| `skill-track.py` | PostToolUse (`Skill`) | Which skills actually load, for the adoption report. |
| `hunt-stop-gate.py` | Stop | **Continuous mode**: a banked Medium+ finding does not end the session; the next vector does. Prints the next lane per free slot. |

### 3.5 Skills and commands

68 skills, all plain Agent Skills (`name` + `description` frontmatter + Markdown), which is why they
port to other harnesses (OpenCode, Codex CLI, Hermes) — see `docs/multi-harness.md`. Three groups:

- **Per-class hunt skills (44)** — `hunt-xss`, `hunt-idor`, `hunt-ssrf`, `hunt-oauth`,
  `hunt-graphql`, `hunt-springboot`, … Each built from disclosed H1/Bugcrowd reports (report counts
  per skill are in `docs/architecture.md`).
- **Class-agnostic track (3)** — `hunt-anomaly`, `hunt-differential`, `hunt-invariants`. The premise:
  *a vuln-class taxonomy is a survivorship filter — it can only hand back a name it already has.*
  These look for contradictions instead: the app believes a header, an older API still answers, a
  safe method fires an action, an answer never moves, something impossible happens.
- **Workflow skills** — recon, methodology, validation, evidence hygiene, report writing, toolkit
  routing.

Every skill's frontmatter carries explicit `TRIGGER —` and `SKIP — cases owned by X go there`
clauses, so routing is in the descriptions, not in a dispatcher. `cbh skill-graph --lint` fails a new
skill with no SKIP clause.

### 3.6 Worker roles and the crew

An armed hunt is **one orchestrator plus up to 6 concurrent workers**. The orchestrator plans, merges
hand-backs, writes `notes.md`, and (under Claude Code) **never fires a request itself**.

- `deep-hunter` — takes ONE lead or primitive to a proven finding or a refutation, exhausting the
  mutation ladder.
- `scout` — batch surface census, 15–30 in-scope hosts in ONE lane (never one worker per host), turning
  surface into ranked leads. Allowed only when no open lead is left.
- `refuter` — tries to *kill* a candidate finding before it is reported.
- A `freeroam` slot (`cbh freeroam`) deliberately gets no methodology and no doctrine — it is the B
  arm of an A/B on whether the methodology helps.

Every wave fires a kill attempt while an unattacked claim exists. Refutation takes at most a third of
a wave for never-attacked backlog items, and the whole wave when a finding claimed *this hunt* still
has no PASSing PoC.

Workers hand back **≤10 lines** (verdict, counts, file paths). The orchestrator spot-checks one claim
per hand-back instead of re-reading the worker's files.

### 3.7 The funnel and the evidence model

```
Targets/<name>/leads/        hypothesis
Targets/<name>/primitives/   capability proven, impact not
Targets/<name>/findings/     impact demonstrated, with a .result.json behind it
Targets/<name>/blocked-tests/  parked, with a **Park:** <reason> line
```

`engine/funnel.py` decides what counts as an item and what its name is (flat `<slug>.md`, then
`<slug>/README.md`, then `<slug>/<folder name>.md`, then the single `.md` in the folder; a tier's own
`README.md` is never an item). `lead_queue` and `stop_gate` both read it, so a count and a queue
cannot disagree.

**`engine/class_proof.py` is the sharpest idea in the system.** The class of a claim names the
oracle, and a PASSing PoC is *not* the oracle:

| Class | What the gate demands before it stops saying CLASS-UNPROVEN |
|---|---|
| XSS | a browser/proxy artifact proving execution (screenshot, console record, Caido export) — a reflected marker is a sink, not execution |
| SQLi | a delta between two arms of one PoC (≥ 2 000 ms and ≥ 3×) or the driver's own error — a 500 on a quote is not a database |
| SSRF / XXE | an OOB hit log — a 200 from a fetcher is not an outbound request |
| RCE | command output or an OOB hit |
| LFI | the file's bytes |
| IDOR | two identities in one spec — one identity cannot show an ownership boundary |
| CSRF | an `.html` PoC |
| open redirect | a hop whose host is not the host we asked for |

Classes with no rule are reported as `not checked`, never silently passed. The item declares its own
class (`**Class:** idor`) so the gate grades the right question.

`engine/capability.py` is the single supply/demand count behind `**Chain:** needs \`x\` · gives \`y\``
lines, read by both the chain graph and the lead queue — before it existed the two disagreed about the
same corpus in the same minute.

### 3.8 Memory

`hunt-memory/`: `journal.jsonl`, `patterns.jsonl`, `audit.jsonl` (+ 12 rotations), `errors.jsonl`,
`permission-gaps.jsonl`, `worker-runs.jsonl`, `responses/<engagement>/<sha256>.txt` (content-addressed
response corpus), `pacing/`, `vectors/`, `sessions/`, `snapshots/`.

Everything written passes `engine/responses.py::scrub_text` — PII scrub on every write path (national
ID numbers, phone numbers, subscriber identity). Confirmed *and rejected* results are both logged; a
rejected result is what stops the next lane re-firing a dead arm.

---

## 4. The MCP layer, in full

This is the part the reader most likely needs detail on, because it is where an agentic tool meets a
live target and where the policy is hardest to hold.

### 4.1 What is declared

`.mcp.json` in the repo root declares two stdio servers, both of them **local wrappers this repo
owns**, not the vendor binaries directly:

```json
{
  "mcpServers": {
    "playwright": {
      "type": "stdio",
      "command": "node",
      "args": ["<repo>/runtime/playwright-mcp.mjs"],
      "timeout": 180000,
      "env": { "CBH_PLAYWRIGHT_HEADED": "1", "CBH_PLAYWRIGHT_BROWSER": "firefox" }
    },
    "caido": {
      "type": "stdio",
      "command": "node",
      "args": ["<repo>/runtime/caido-mcp.mjs"],
      "timeout": 180000
    }
  }
}
```

The host agent CLI also supplies its own MCP servers (artifacts, docs, a Chrome extension bridge, a
charting plugin). Those are not part of this toolkit and are not gated by it; they do not reach
targets.

### 4.2 Why wrappers instead of the vendor servers

Each wrapper exists to hold something the vendor server does not:

**`runtime/playwright-mcp.mjs`** (228 lines)
- **Session persistence.** Playwright's `--storage-state` only *loads* a state file and never writes
  one back, and `--isolated` keeps the profile in memory — so every run used to start logged out.
  Measured: hunters spent ~80 % of their tokens on logins, and the money is behind the login. Inside
  an engagement the browser now gets a persistent per-engagement profile at
  `Targets/<name>/browser-profile/`, which the browser engine itself keeps current. Outside an
  engagement it stays in-memory, because lab work should leave no profile behind.
- **Account profiles.** `cbh accounts use <name>` / `CBH_BROWSER_ACCOUNT` selects a per-account
  profile dir, so a second identity is a profile, not a re-login.
- **Proxy by default.** The browser *always* goes through Caido at `127.0.0.1:8080` unless
  `CBH_PLAYWRIGHT_CAIDO=off` or `CBH_PLAYWRIGHT_PROXY` is set, or the engagement carries a
  `playwright-direct` marker (some targets reset the connection through a MITM proxy). Silent
  fallback to a direct connection was itself the bug.
- **Headed vs headless** decided from client and display, not hardcoded.
- **One browser per profile**, enforced by `runtime/browser-lock.mjs` — so one browser lane per
  engagement at a time, and the rest of the crew fires `bbcurl`. An unauthenticated render may run
  concurrently with `CBH_PLAYWRIGHT_ISOLATED=1`.

**`runtime/caido-mcp.mjs`** (171 lines)
- **Supervision.** The community Caido MCP server died silently mid-session on 2026-11-30 — no
  stderr, no exit code visible to the client — and because the wrapper used to exit with its child,
  the client saw `Connection closed` and the tools stayed dead for 13 hours of a 17-hour session. Six
  lanes then hand-rolled SQLite reads, three of them by copying the 6.5 GB store into `/tmp`
  (EDQUOT). The wrapper now owns the stdio session: it remembers the client's `initialize` request
  and `notifications/initialized`; on child exit while the client is still connected it records why
  (`hunt-memory/caido-mcp-exits.jsonl`: code, signal, uptime, in-flight methods), answers every
  in-flight call with an error saying "re-send", respawns with backoff, replays the handshake
  (swallowing the duplicate initialize answer), then forwards whatever the client sent meanwhile.
  More than 5 deaths in 10 minutes is treated as a crash loop and the wrapper stops, so the failure is
  visible instead of spinning.
- **Provenance.** The server is `c0tton-fluff/caido-mcp-server` v4.3.0, **built here from reviewed
  source**, not from the project's prebuilt release: 66 registered tools, mainstream dependencies plus
  `caido-community/sdk-go`, no outbound endpoints in the tree, token written `0600` into a `0700`
  directory. Caido's own docs label the server community-built and unaffiliated, so that review is the
  only assurance — and it is repeated on every version bump.

**`runtime/inline-gate.mjs`** (124 lines) — for agent CLIs that do not run Claude Code hooks. It sits
on the MCP stdio stream and runs *the same* `scripts/mcp-gate.py` on every `tools/call` before it
reaches the server. It is not a second policy; the decision stays `mcp-gate.py`'s. It **fails
closed**: an explicit `CBH_AGENT` decides, and without one only a server launched by Claude Code
itself (where the hook gates) skips the inline gate. It also appends the remedy to a failure line via
`engine/browser_hints.py`, because a browser failure arrives as one word of Chromium network
vocabulary (`net::ERR_TOO_MANY_RETRIES`) and three of its causes live in this workspace.

### 4.3 `scripts/mcp-gate.py` — the outbound contract for MCP

Honest about its own coverage, which is the point:

**Gated** (scope checked, pacing paid, audit row written, before the call proceeds):
- `mcp__playwright__browser_navigate`
- Playwright tools that hand the server arbitrary code (`browser_run_code_unsafe` and kin) — the
  absolute `http(s)` URL literals in the snippet get the full treatment. Until 2026-11-12 a
  `page.goto(...)` inside such a snippet reached the network completely ungated: unscoped, unpaced,
  zero audit rows for a whole engagement. A brief that says "pin the page with
  `browser_run_code_unsafe`" is therefore a gate bypass, and one had been written before the gap was
  found. *(That tool is additionally denied outright in the current permission config.)*
- `caido_send_request`, `caido_batch_send`, `caido_race_window_send`, `caido_edit_request`. Target is
  read from explicit `host`/`port`/`tls` arguments — because those win on the wire — else from the raw
  request's own `Host` header. **Every** request in a batch is checked, not just the first.
- Burp's `http1/http2-send` (Burp is not installed here; the branch remains).

**Not gated, by design, and stated as such:** in-page actions — `browser_click`,
`browser_evaluate`, form fills. They name no host; the origin was chosen at navigate, which *is*
gated, and they inherit it. A click that triggers a cross-origin XHR is invisible here. Claiming
otherwise would be worse than the gap.

**Not senders:** Caido's `list_*` / `get_*` / export / convert / findings / scope / project / replay
session bookkeeping — local state only, untouched.

**Refused rather than gated**, because their arguments name no target the gate can check:
- `caido_forward_intercept` (names only a queue entry id)
- `caido_run_workflow` with `type=active` (someone else's workflow against a stored request)
- `caido_edit_request` with no `host` override
- a Burp resend with no explicit host — `UNVERIFIED`, and `UNVERIFIED` is not approval
Each refusal prints the way through.

**Bulk needs an opt-in.** `caido_batch_send` (≤50), `caido_race_window_send` (≤50) and
`caido_automate_task_control` with `action=start|resume` all require `"allow_bulk_tools": true` in the
engagement's `profile.json`. Automate is a fuzzing engine, i.e. the broad automated scanning every
program here forbids. The pacing budget is paid **per request** before the first byte leaves, and a
batch whose wait would exceed 120 s is refused *naming the batch size that fits*, rather than a hook
that sits there looking wedged.

**Race bursts are marked.** `caido_race_window_send` opens raw sockets inside the MCP server, so
Caido's own history never sees those requests. The audit row is the only record, and it says so.

**Pausing the intercept queue is refused while a proxied browser is live.**
`caido_intercept_control` with `action=pause` holds *every* request the proxy carries, so the
engagement's browser — which goes through Caido by default — starts answering
`net::ERR_TOO_MANY_RETRIES` within a few hundred milliseconds, which reads exactly like a target wall.
The gate looks for a live browser lane (`engine/browser_state.py`: a `.cbh-browser.lock` with a
running pid whose engagement has no `playwright-direct` marker) and refuses, naming the lane and
offering `caido_list_requests`, a tamper rule, or `browser_close` first. `resume`, `drop` and reading
`caido_intercept_status` are never refused.

**Caido's own scope feature is not this workspace's.** `caido_create_scope` / `caido_is_in_scope` are
a convenience for filtering history. `engine/scope.py` stays authoritative.

Escape hatch, audited: `CBH_MCP_GATE=off`. Tests: `python3 -m unittest tests.test_mcp_gate` (44
cases, 25 of them Caido).

### 4.4 Reading proxy history without the MCP

`cbh caido-db` opens `database.caido` + `database_raw.caido` with `mode=ro` URIs and never copies
them. `info`, `list --host <h> --status 200 --limit 20`, `show <id> --response --body --decode --out
<file>`, `grep <re> --host <h> --decode`. Zero requests, no MCP, no HTTPQL grammar to get wrong — and
`control-guard` refuses a copy of those files.

### 4.5 HTTPQL, measured against this Caido

Two lanes lost reads to `failed to list requests: input:3: requests Invalid HTTPQL query`, which names
no field and so reads like a dead MCP:
- `not <expr>` **does not parse.** Negate with the operator: `req.path.nlike:"%.js"`,
  `req.host.ncont:"static"`.
- **`req.id` is not a filterable field.** Filter on time (`req.created_at.gt:"…Z"`) or page with
  `after: <nextCursor>`; the id is for citing a request, not selecting one.
- Known to parse here: `req.host.eq|cont|ncont`, `req.path.cont|nlike`, `req.created_at.gt|lt`, joined
  with `and`. Test a new field on `limit: 1` first.

Because one Caido project (`bughunter`) holds every program's traffic, **every read filters by host**,
and evidence is cited by Caido request id, never by "the last request".

---

## 5. What the system deliberately refuses

Any improvement proposal has to live inside these. They are not oversights.

1. **Authorized targets only, enforced in code.** Default-deny scope; an out-of-scope match wins over
   an in-scope one.
2. **Own accounts and data only.** Never another user's data.
3. **Minimal PoC.** Anything that could affect other users or availability stops and is parked.
4. **No DoS, no MITM, no social engineering, no physical.** No disclosure before fix.
5. **No broad automated scanning.** There is no sweep mode. `nuclei` and `dalfox` are installed but
   policy-restricted to a single targeted check against an already-confirmed fingerprint; Caido's
   Automate engine needs a per-engagement opt-in; `katana` likewise.
6. **No detection evasion as a goal.** CAPTCHA/brute-force circumvention is out of scope on these
   programs, so a jar obtained that way can never *be* the finding.
7. **The program page is never fetched during a hunt.** Scope and rules come from local files the
   operator pastes in; the platform hosts are listed out-of-scope so the gate refuses them in code.
8. **A harness or classifier denial is respected, never routed around** — not via another tool, not
   via a subagent, not by widening a config. It is recorded with its remedy
   (`engine/permission_gaps.py`) and the lane closes or moves to its next arm.
9. **Only four reasons may wait for the operator**: `other-user-data`, `availability`,
   `out-of-scope`, `human-inbox`. Everything else is fired without asking — including writes, POSTs
   and registering a throwaway account where the program allows it. The hunt runs unattended.
10. **No CI/CD scanning pipeline.** This is a workflow stack for one researcher, not a monitoring
    service.

---

## 6. What is already solved (so nobody proposes it again)

A short list, because each of these cost an incident:

- Scope as code with netblock resolution and an `independent-assets` mode.
- One global `flock`'d pacing budget per engagement, so parallelism cannot become request volume.
- Audit across rotations (`cbh audit`, not `grep`), with a row written even when the process is
  killed (`"interrupted": true`).
- A content-addressed response corpus, so "did anything change?" is a hash comparison.
- Class-specific proof oracles (§3.7) — the single biggest defence against confident false positives.
- Refutation as a first-class wave role, not an afterthought.
- MCP supervision with handshake replay and a crash-loop stop.
- Browser session persistence per engagement and per account.
- Funnel path resolution answered from the record when a path 404s.
- A guard against the specific destructive shell shapes that have already fired here.
- Permission/classifier denials recorded with remedies instead of escalated to the operator mid-hunt.
- Skill routing in frontmatter (`TRIGGER`/`SKIP`) plus a graph (`cbh skill-graph`) instead of a
  dispatcher.
- Multi-harness portability of the 68 skills (plain Agent Skills; orchestration is Claude-Code-specific).

---

## 7. Open problems — this is where help is wanted

Each item below is a real, current cost. For each, the question the researcher should take to the
internet is stated explicitly.

### 7.1 Token economy — the dominant cost

Measured facts:
- One 2026-12-07 session: 108 worker lanes, ~2 800 tool calls. The orchestrator-only sections of
  `AGENTS.md` were ~3 300 tokens of *every one* of those calls, because the project doctrine file is
  re-read into every agent's context on every call. Splitting them into `docs/orchestrator.md` was the
  fix; the structural problem remains.
- Across four sessions, workers re-ran the same orientation commands: `cbh client` 433 times,
  `ls leads/ primitives/` 584 times, the project index 90 times — ~75 KB of output each, about **19 %
  of all worker input tokens**.
- A 243M-token session spent its whole budget on a host census and bookkeeping: 362 GETs, 0 findings.
- A cited antipattern from another framework: 145.1M tokens over 41 subagents, **97 % of input tokens
  re-submitted** as an identical per-spawn prefix. The response here was to move doctrine into role
  files instead of briefs.
- A lean-vs-full worker prompt A/B found lean tied full at one third fewer tokens; the operator rolled
  it back for other reasons.

**Research questions.** How do other agent frameworks handle per-call context cost — context
compaction strategies, prompt-cache-aware prompt layout, retrieval instead of re-reading, structured
hand-backs, shared scratchpads between sibling agents? What is current best practice for splitting
"doctrine every agent needs" from "doctrine only the orchestrator needs"? Are there published numbers
on orchestrator/worker token splits to compare against?

### 7.2 Orchestration and crew economics

6 concurrent lanes, one global request budget, so extra workers queue. Known pathologies: lanes killed
at 60–77 tool calls against a brief that said ~40 (and their work lost with them); a worker with no
tool call for ~5 minutes is dead and its slot must be reclaimed; a background job outliving its
hand-back revived a finished worker and held its slot for 106 minutes; one session emitted 125 hunter
lanes to 1 refuter.

**Research questions.** What scheduling/supervision patterns do other multi-agent systems use for
budget enforcement per worker, liveness detection, slot reclamation, and work-stealing? Is there a
better model than "one lead per lane" for work whose cost is dominated by a shared rate limit rather
than by CPU?

### 7.3 Browser automation is the biggest remaining capability gap

- `browser_click` and `browser_evaluate` are structurally ungated (§4.3) — a click that fires a
  cross-origin XHR is invisible to the gate. Fixing this honestly probably means reading the
  browser's own network events (CDP) rather than guessing from tool arguments.
- One browser per profile means one browser lane per engagement; everything else falls back to curl,
  which cannot render.
- Recorded failures: 27 `browser_click` timeouts, 27 `browser_run_code_unsafe` tracebacks, 23
  `browser_navigate` failures. A server-induced 302 escapes both Playwright's `context.route` and the
  audit — the only record is in the proxy.
- "A code-only sink is not closed until a browser has tried it" is doctrine, and the browser lane is
  the scarcest resource, so this is a throughput bottleneck on the highest-value class of work (DOM
  XSS, postMessage, storage-fed sinks).

**Research questions.** Current best practice for CDP-level request interception as a policy layer
(not just observation); patterns for multiplexing many authenticated browser contexts safely; how
other security tools attribute an in-page action to the request it caused; Playwright MCP's own
roadmap for per-request hooks.

### 7.4 MCP robustness

The Caido MCP has died silently once for 13 hours. The wrapper now supervises, but: there is no
health probe between calls, the crash-loop threshold (5 in 10 min) is a guess, and the handshake
replay swallows a duplicate `initialize` answer — which is a workaround, not a protocol feature.

**Research questions.** Does the MCP specification or SDK now offer session resumption, heartbeats, or
reconnection semantics that would replace the hand-rolled supervisor? What do other MCP hosts do about
a stdio server that exits mid-session? Are there published patterns for gating MCP tool calls by
policy (an "MCP firewall") that are better than a PreToolUse hook plus an inline stdio shim?

### 7.5 Error and refusal ledger

2 380 recorded errors in 165 distinct signatures. Top signatures: 791 non-zero exits from one
terminal-command tool, 502 `Bash` non-zero exits, 235 tracebacks, 169 missing paths, 90 gate
refusals, 72 `command not found`, 44 timeouts. Separately, 86 classifier denials in a single census,
59 of them `Agent` spawns that never started.

**Research question.** Nothing here is mysterious individually; the question is what a *good* triage
loop over an agent's own error ledger looks like — clustering, auto-remediation proposals, regression
detection — and whether anyone publishes tooling for it.

### 7.6 Proof oracles with no rule yet

`class_proof.py` covers XSS, SQLi, SSRF/XXE, RCE, LFI, IDOR, CSRF and open redirect. Everything else
is reported as `not checked`. Unserved classes include: cache poisoning, request smuggling, race
conditions, business-logic/invariant violations, SSTI, deserialization, subdomain takeover, CORS,
WebSocket, header injection, mass assignment.

**Research question.** For each of those classes, what does a *platform triager* actually accept as
proof of impact? Disclosed reports, triage guidelines, VRT/CVSS notes — the goal is to write an oracle
per class that is strict enough to kill a weak claim and loose enough to pass a real one.

### 7.7 Evidence packaging

Current rule: one finding, one self-contained folder; the platform text cites only 3–4 attachments
(impact screenshot, control screenshot, precondition screenshot, one concatenated wire file); the rest
goes to an uncited artifact record with a redacted `INDEX.md` carrying `sha256[:12]` where a redacted
value *was* the proof. This came from a report with 25 attachments that a triager would not read.

**Research question.** What do high-acceptance researchers and platform triage teams say about report
packaging — attachment count, video vs screenshot, how to prove equality/inequality of a redacted
identifier, what makes a report triage fast?

### 7.8 Missing local tooling

No `pip`, `pipx`, `docker` or `cargo` on this box. So: no `semgrep` (31 call sites in our own skills —
one whole skill's static baseline does not run), no `trufflehog`, no `arjun`/`paramspider`/`x8`/`uro`,
no `jwt_tool`, no `bbot`, no `whois` (RDAP over HTTPS stands in; `.ru`/`.su`/`.рф` have no RDAP and
need a registry `dig` plus an NXDOMAIN control).

**Research question.** Single-binary or pure-stdlib substitutes for each of those, installable without
a package manager. Especially: a Go/Rust static-analysis binary that could replace `semgrep` for
JS/TS, and a credential *validator* (not just a finder) to replace `trufflehog`.

### 7.9 Knowledge freshness

681 disclosed reports are baked into the skills and 155 into the precedent engine, refreshed by hand.
A CVE ledger (`/cve`, `scripts/cve_watch.py` + a systemd timer) produces keyword matches that must be
fingerprinted before they are believed.

**Research question.** What public, machine-readable sources exist for newly disclosed bug-bounty
reports and web-app CVEs with enough structure to refresh a skill corpus automatically? How do other
projects keep a technique corpus current without hand-curation?

### 7.10 Measuring whether any of this works

`cbh yield` (requests per day vs items produced, dry streak since the last finding), `cbh
program-quality` (acceptance/duplicate/N-A rates, time to verdict), `cbh adoption` (which skills
actually load), `cbh learn`, and `scripts/decision_replay.py` / `scripts/replay_compare.py` — which
replay every gate decision over the real corpus against a previous commit and diff the *briefs and
verdicts*, firing no requests, because a change to a gate is a change to what a worker is told next.

**Research question.** This is the weakest-evidence area of the whole system. What evaluation
methodology do other autonomous-security projects use — benchmarks, labelled corpora, A/B of
methodology vs no methodology, regression suites over past engagements? Anything published on
measuring an agentic hunter's *yield* rather than its *coverage* is directly useful.

---

## 8. Where to look in the repo

| Question | File |
|---|---|
| The doctrine every agent carries | `AGENTS.md` |
| The orchestrator's half | `docs/orchestrator.md` |
| Phase/skill architecture, with diagrams | `docs/architecture.md` |
| Every mechanism's history, incident and rationale | `docs/workspace-reference.md` (629 lines) |
| CLI reference and "when to use which" | `docs/cbh-cli.md` (525 lines) |
| Proxy setup, provenance, gate specifics, HTTPQL | `docs/caido.md` |
| Account-aware browser lanes | `docs/browser-run.md` |
| Gated scanner wrapper | `docs/bbscan.md` |
| Porting the skills to other agent CLIs | `docs/multi-harness.md` |
| Hook config and installer | `docs/setup/hooks.json`, `docs/setup/apply-hooks.py` |
| What is on PATH and what policy still forbids | `skills/bb-local-toolkit/SKILL.md` (generated) |
| The refusal ledger | `hunt-memory/permission-gaps.md`, `cbh gaps` |

Regression tests after touching `engine/` or `scripts/*-gate.py`:
`python3 -m unittest discover -s tests`. Before touching `lead_queue`, `stop_gate`, `evidence`,
`class_proof`, `refute` or `autohunt`, also run `python3 scripts/replay_compare.py` — the suite proves
the code does what it was written to do; only the replay shows whether a lane, a brief or a verdict
moved.

---

## 9. How to send ideas back

Useful: a named source (URL), what it changes here (file or mechanism), and what it would cost. The
best contributions will be of the form *"your `<mechanism>` has a known failure mode X; project Y
solved it this way; here is the link"*.

Not useful: a proposal that needs broad scanning, that routes around a refusal, that fetches a program
page mid-hunt, or that trades a proof oracle for speed. Those are the parts of the design that are
load-bearing.
