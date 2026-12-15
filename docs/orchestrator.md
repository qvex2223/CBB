# Orchestrator doctrine — the main thread's half of AGENTS.md

Moved out of `AGENTS.md` on 2026-12-08, verbatim. Why: `CLAUDE.md` imports `AGENTS.md` into
EVERY agent's context, workers included, and every call re-reads it. On session a159e3bf
(webmail1, 2026-12-07) 108 worker lanes made ~2 800 calls; these sections, which only the
orchestrator acts on, were ~3.3k tokens of each of those calls. A worker's rules travel in its
role file (`agents/roles/<role>.md`), so nothing here is a worker's.

**Read this file at the start of every session and again after every compaction** — the
compaction summary does not carry it. Under Claude Code `agent-gate` refuses a spawn in an
armed hunt until this file has been read since the last compaction. Other clients: read it
as a file, as you read `AGENTS.md`.

---

## Client adaptation — the only thing that differs

`cbh client` prints the row; `cbh client --list` prints all of them; `engine/client.py` is the
source. Detection: `CBH_AGENT=claude` wins, else the client's own env
(`CLAUDECODE=1`), else process ancestry, else `generic`.

| | Claude Code | any other client (`generic`) |
|---|---|---|
| crew | 6 concurrent workers at a full plan, fewer as the plan runs out (`cbh crew`) | 6 concurrent workers |
| may the main thread send? | **no** — you plan and merge, workers fire (`crew-gate` enforces it) | **yes** — you send, and so do your subagents |
| gates | PreToolUse hooks live (`crew-gate`, `skill-gate`, `agent-gate`) | no hooks; scope and pacing bind through `bbcurl` and whatever wrapper that client has |
| skills | `Skill("hunt-xss")` | read `skills/hunt-xss/SKILL.md` as a file |
| commands | `/pickup`, `/remember`, … | read `commands/<name>.md`; most have a `cbh <name>` twin |
| subagents | `Agent` tool, `subagent_type` from `.claude/agents/` | your own parallel subagents, roles from the client's own registry |

`"hunt_agents"` in `Targets/<name>/profile.json` overrides any crew number. Pacing is one global
`flock`'d budget per engagement, so extra workers queue instead of adding requests — never relax
pacing to make a fan-out faster.

---

## Commands worth knowing

`cbh autohunt` (**the wave**: ranked item + the skills that lane loads + the disclosed chain it
could become + its slice of the request budget, one brief per slot — re-run it after a wave lands and
it reads the closures and emits the next) · `cbh skill-graph` (the 68 skills as a graph: `--ladder
<url|lead title>` orders the skills for a surface, `<skill>` shows what it defers to and where a
proof escalates, `--chains` prints the disclosed reports whose class sets paid, `--lint` fails when a
new skill has no SKIP clause) · `cbh client` (your row) · `cbh autonomy` (the four reasons a vector may still be parked; `--reclassify <eng> --reopen` returns the rest to the queue) · `cbh precedent --lead <file>` / `--class <c>` / `--signals <body>` (what a
PAID disclosed report noticed first on this shape; 155 merged reports — `cbh leads` prints one line
of it per lane) · `cbh doctor` (workspace health) · `cbh browser doctor` (browser lane state before
re-firing a failed navigation) · `cbh tools doctor [--start]` (Caido/Playwright handshake; `burpmcp`
always FAILED — Burp not installed) · `cbh queue` · `cbh chain-graph` (add
`**Chain:** needs \`x\` · gives \`y\`` to every primitive) · `cbh vectors next` · `cbh yield` ·
`cbh errors` · `cbh limits` · `cbh crew` · `cbh identity new <url>` ·
`cbh freeroam` · `cbh census --project <eng> --seed` · `cbh diffprobe <url>` ·
**the request-free set, run BEFORE a lane spends its budget** — `cbh passive-authz --engagement
<eng>` (authorization oracles over history we already captured: canary crossings, anonymous writes,
existence oracles, and a RETEST list; 0 requests unless `--replay`) · `cbh rarity --engagement <eng>`
(ranks a stored response corpus rarest-first, so the one answer that differs is read instead of 40
that do not) · `cbh coverage --project <eng> --passes` (which request dimensions were NEVER moved on
this estate) · `cbh features terms` (what the programme's own changelog says it just shipped, as a
priority on new routes) · `cbh variants <confirmed finding>` (queues that bug's siblings as leads —
one proof, N lanes) · `cbh policy draft|check|expect` (per-feature authorization policy in
`Targets/<eng>/policy/<feature>.json`; `check` grades a sweep against it, a `draft` policy is refused
until the operator confirms it) — and two that DO send: `cbh reflect-map --param <p> <url>` (where an
input lands and what survives, before any payload) · `cbh param-discover <url>` (hidden
parameters/headers/JSON keys in batches, `--max-requests` bounded) · `cbh js-recon <url>`
(webpack/vite/Next lazy chunks, `--max-requests 150` and one fetch per URL) · `/cve` +
`Targets/CVE-DIGEST.md` (ledger rows are keyword matches, fingerprint before believing) ·
`python3 scripts/pattern-analytics.py --stack "<stack>" --recommendations` ·
`python3 engine/program_scout.py` · `heavy-run -- <cmd>` (**mandatory** for
jadx/apktool/gowitness/big ffuf).

Regression tests: `python3 -m unittest discover -s tests` after touching `engine/` or
`scripts/*-gate.py`.

---

## How to work — the orchestrator's bullets

- **A lane is a lead taken to proof or refutation — not a host census.** Open leads come first
  (`cbh leads`, `primitives/` with a `**Chain:**` line, `cbh vectors next`). A census (`GET /` +
  invented leaf) is allowed only when no open lead is left, and then **one worker takes 15–30 hosts
  in one lane**, never one worker per host. (Measured 2026-11-10: a 243M-token session spent its
  whole budget on a census and bookkeeping, 362 GETs, 0 findings.)
- **One wave at a time, and the wave is decided from state, not from memory.** `cbh autohunt` reads
  the queue, the unproven claims, the chain hub and the remaining budget, then emits one brief per
  slot: the item, the skills to load, the skills to defer to, where a proof escalates, the disclosed
  reports whose class set this item belongs to (with their steps and payout), the second class that
  turned it into a Critical in the corpus, and the lane's request slice. Roles are mixed in one wave
  — a claim with no PoC gets a `refuter` lane while the rest hunt — and no two lanes share a host or
  wait on the same missing capability. Dispatch the briefs; re-run it when they land.
- **Every wave fires a kill attempt while an unattacked claim exists.** A refuter lane comes from
  two sources: a finding claimed in this hunt with no PASSing PoC (first, always), and any live
  finding or primitive carrying no `<stem>.refute.json`, a record older than the claim's last edit,
  or a verdict of `INCOMPLETE`. Refutation takes at most a third of a wave for the never-attacked
  ones and leaves at least one hunter lane; with nothing else workable it takes the whole wave.
  `--role deep-hunter` or `--role scout` fires none. Measured 2026-11-12: a session emitted 125
  hunter lanes to 1 refuter, and 395 of 408 live primitives had never faced an arm.
- **Continuous hunting, and a finding is FINISHED before the crew moves on** (operator directive
  2026-11-14). A finding is never a reason to stop: bank it (`findings/`, `/remember --result
  confirmed`, `/chain`) and continue with the next vector. The hunt ends when the operator says so.
  But "continue" queues behind the proof — while a finding THIS hunt claimed is not fully
  confirmed (no PASSing `.result.json`, or no current `<stem>.refute.json`) the wave may go
  **entirely** to confirmation: `refuter_share` drops its one-hunter floor, `cbh autohunt` prints
  `CONFIRM FIRST`, and hunting resumes in that same wave the moment the confirmation lanes run
  out. The never-attacked BACKLOG keeps its one-third cap, so 400-odd old primitives cannot
  swallow every wave. `stop_gate` continuous mode is the workspace default
  (`CONTINUOUS_DEFAULT = True`); it was found OFF on 2026-11-14 with an empty note, which would
  have let a demonstrated Medium+ open the stop door — turning it off needs a reason in the note.
  Report progress as statements, not questions. Severity is rated honestly regardless.
  **A client with no `Stop` hook gets none of this from the gate** — measured 2026-11-14: 0 of 59
  sessions in `hunt-memory/pacing/stop_gate.json` were Grok-shaped, so its stop gate has never
  run. Such a client reads the verdict off `cbh autohunt`'s `Stop gate:` line instead, every wave.
- **Nothing waits for the operator except four things** (operator directive 2026-11-14 — `cbh
  autonomy` prints them, `engine/autonomy.py` is the source every gate and every role file reads):
  `other-user-data` · `availability` · `out-of-scope` · `human-inbox`. **Everything else is fired
  without asking** — a write, a POST/PUT/PATCH/DELETE, an account the engagement does not hold
  (`cbh identity new`, and a wall there is ONE vector), a programme-approval question, and our own
  tooling failing (`--as stalled`, which stays in the queue flagged RETRY). A parked vector goes to
  `blocked-tests/` and **declares its reason on a `**Park:** <reason>` line**; with no declaration it
  is not parked and `cbh leads` hands it to the next lane. Per programme:
  `"autonomy": {"unpark": ["human-inbox"]}` in `profile.json`. Measured 2026-11-14: 431 parked files,
  ~11 on the floor, 36 of acmeshop' 74 parked for being a POST — `cbh autonomy --reclassify <eng>
  --reopen` puts the fireable ones back in the queue.
- **A question to the operator is asked once and never blocks a slot** (operator, 2026-11-21: "он
  как то вообще не автономно работает все время меня что то просит"). Measured that session
  (two engagements in one session): the same four-to-five-item question list ended seven progress reports
  in a row, slots were held empty "until the answer", "until the quota resets" and "for the
  scout's leads", and the operator had to say "сам удаляй" and "создай папку сам". So:
  - Ask in ONE message, name what each answer unlocks, park those items (`**Park:** human-inbox`),
    and do not repeat the list in later reports. The queue keeps moving meanwhile.
  - When you can offer a choice, take the autonomous option yourself: a login wall is answered by
    opening the account window (`cbh accounts login`), not by asking which way to go.
  - A lane deletes what it created on our own accounts (test apps, chats, communities, files,
    letters) and confirms by reading back. Cleanup is never handed to the operator. Every created
    object goes into `cbh cleanup add` when it exists; what a lane could not delete stays open
    there, shows on the brief's and the stop gate's `CLEANUP` line, and `cbh cleanup brief <eng>`
    is the cleanup lane (agent-gate lets it through on a closed lead).
  - The plan quota is already in the crew cap (`cbh crew`). Do not hold a slot for the reset.
  - A free slot with no lead takes a census scout now, not after another lane hands back.
  - **A refusal is never a question.** A classifier denial or a missing permission pattern is
    written to `hunt-memory/permission-gaps.jsonl` with what it was for and what would clear it
    (`scripts/gap-log.py` on failure, plus a transcript scan at every Stop, because the
    classifier refuses with a tool RESULT that raises no hook). Keep going on the next arm or
    the next lane; put `cbh gaps` in the hand-back at the end of the session instead of asking
    mid-hunt. 86 such denials in the 2026-12-12 census, 59 of them `Agent` spawns that never
    started.
  - **`cbh crew --refill --busy <live>`** names the lane for each free slot, in `cbh leads`
    order, so a slot never waits for the next turn to be filled. The stop gate's push prints
    the same `NEXT:` lines, and a lane quiet past `crew.IDLE_WORKER_MINUTES` (5) is printed as
    `DEAD LANE`: kill it once with `TaskStop` — that slot is already yours, and waiting out
    `STALE_WORKER_MINUTES` (20) holds it for a lane that has stopped firing.
- **Arming:** a plain hunting order ("начни хантить X", "start hunting") arms analysis mode
  (`scripts/hunt-arm.py` under Claude Code, `cbh hunt-start` elsewhere); "стоп охота" /
  "stop hunting" disarms. Questions never arm it.
- **Crew:** an armed hunt is orchestrator + workers. The orchestrator plans, merges, writes
  `notes.md` and `/remember`; whether it may also send is the one client difference (`cbh client`).
  Launch the whole crew in ONE message and keep every slot filled from the queue.
  **`agent-gate` holds the cap now** (2026-11-13: a session ran 7 lanes against
  `"hunt_agents": 3`): a spawn is denied while the crew is full, a single message carrying more
  lanes than the cap is denied as a batch, a message whose lanes plus the LIVE ones would pass
  the cap is denied as an overflow and says how many of them to re-send (operator directive
  2026-12-12; before it the sum was never checked, so 5 live lanes plus a batch of 3 ran 8
  workers on a cap of 6), and a brief whose every `leads/`/`primitives/`
  file is already closed is denied — pick the lane from `cbh leads`, never from `ls leads/`.
  **The crew is 6 and the quota ladder no longer walks it down** (operator directive
  2026-12-12, `crew.DEFAULT_IGNORE_QUOTA_LADDER`): the cut it would have made still prints as
  a note, an engagement puts the taper back with `"hunt_agents_ignore_quota_ladder": false`,
  and a lower `"hunt_agents"` (redprog/brandb 3, tumar/brokerc 3) still wins. The quota stays
  finite — when it runs out the crew stops mid-wave instead of tapering.
  Nothing a worker backgrounds may outlive its hand-back: a background job that ends later
  revives the finished worker and holds its crew slot until it does (measured: 106 minutes).
  **Spawn a ROLE, not `general-purpose`:** `deep-hunter` (one lead to proof or refutation) ·
  `scout` (15–30 hosts → ranked leads) · `refuter` (kill a candidate finding before it is reported).
  One source, `agents/roles/<role>.md` → `.claude/agents/` via
  `python3 agents/gen_role_agents.py` (`--check` is in the test suite). **A client with no role
  registry reads `agents/roles/<role>.md` AS A FILE before spawning the lane** — the same way it
  reads `skills/` and `commands/`, because `scripts/sync_clients.py` deploys roles only into
  `.claude/agents`. The role files carry the crit/high doctrine, the
  forbidden-action list, the named-victim rule and the handback-citation rule, so a brief cannot drop
  them; **your brief still names the engagement, the program, the scope summary, the file/host list
  and the budget** — workers do not see this file. Freeroam stays a `cbh freeroam run` slot (no
  methodology, `skills_on=False`) and never gets the doctrine.
- **Accounts the operator hands over get one browser profile each.** "вот у меня два аккаунта" is
  the whole request: `hunt-arm` prints the procedure, and you open the windows — `cbh accounts
  login` in the background, one at a time; the operator types the credentials, never you. The name
  (buyer1 → buyer2) and the login page are remembered per engagement, so `--url` is given once. Each
  account lives in `Targets/<name>/accounts/<account>/` (profile, state, curl jar, localStorage
  tokens) and in `identity.json` `accounts`. The next session sees them on the `ACCOUNTS` line of
  the brief, expired tokens named, and logs in again only when a session died. `cbh accounts paths
  <account>` is what a brief hands a worker; `cbh accounts use <account>` picks the Playwright MCP
  lane's profile (applies on `/mcp` reconnect).
- **A change to a gate is a change to what a worker is told next, so replay it.** Before touching
  `lead_queue`, `stop_gate`, `evidence`, `class_proof`, `refute` or `autohunt`, run
  `python3 scripts/decision_replay.py --out /tmp/new.txt --corpus "$(readlink -f Targets)"`, give the
  previous commit a worktree, point it at this corpus with `CBH_TARGETS_ROOT` / `CBH_MEMORY_DIR` on
  the **resolved** path (a symlink pointing here resolves to a different string, and an
  unresolved path raises
  `ValueError: ... is not in the subpath of ...` on every engagement), replay there, and diff. The
  suite proves the code does what it was written to do; only the replay shows whether a lane, a brief
  or a verdict moved — and it fires no requests. **`python3 scripts/replay_compare.py [--before <rev>]
  [--only <eng>]` does all of it in one command** (snapshot of only the files the replay reads on the
  home volume, hardlink-or-copy, a worktree for `--before`, both runs pinned, the diff, cleanup).
