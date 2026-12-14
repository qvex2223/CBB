#!/usr/bin/env python3
"""
hunt-arm — UserPromptSubmit hook. Turns plain language into an armed hunt.

The push half of this workspace (skill gate, grind nudge, stop gate) only runs while
analysis mode is **armed**, and until now the only things that armed it were a slash
command or a `hunt-*` skill (`scripts/skill-track.py` -> `hunt_mode.arm`). That left a
hole exactly where the operator actually works: "начни хантить bluemart" is an order to
hunt, but it loads no skill, so the session stayed *idle* — the stop gate never fired
and the session was free to quit after three requests. Measured shape of that failure
in this workspace's own corpus: 3678 audited requests against 2 rows in
`patterns.jsonl`.

So this hook reads the operator's own words:

  * hunt intent (`хантить`, `охоть`, `ищи баги`, `start hunting`, `go deep`, ...)
      -> `hunt_mode.arm()`, plus the standing orders printed to stdout, which
         Claude Code injects as context for that turn.
  * stand-down intent (`стоп охота`, `хватит хантить`, `stop hunting`, ...)
      -> `hunt_mode.disarm()`. The operator's stop is never blocked, and it has to
         be sayable in the same language the hunt was started in.

Questions are not orders: a prompt that reads as a question ("как работает хант?")
never arms the gate, because arming it means the session cannot end until a Medium+
is proven or the ledger is exhausted.

Opt out for one shell: `CBH_HUNT_ARM=off`.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "engine"))

# Intent to hunt. Russian first — that is what the operator writes.
ARM_RE = re.compile(
    r"хант|охот|охоть|"
    r"(?:ищи|ищем|найди|искать|поищи|копай|пробей|пробивай)\s+(?:баг|уязв|дыр|что)|"
    r"начин\w*\s+(?:хант|охот|иск|тест)|"
    r"продолж\w*\s+(?:хант|охот|иск|тест)|"
    r"пентест|багбаунти|баг\s*баунти|"
    r"\bhunt(?:ing)?\b|\bbug\s*bount|\bgo\s+deep\b|\bpentest\b|\brecon\b|"
    r"\bkeep\s+hunting\b|\bstart\s+(?:the\s+)?hunt\b",
    re.I)

# Intent to stop. Must name the hunt: "stop caveman" is not standing down.
DISARM_RE = re.compile(
    r"(?:стоп|останов\w*|прекрат\w*|хватит|заверш\w*|пауза)\W{0,12}"
    r"(?:хант|охот|иск\w*|тест\w*)|"
    r"(?:хант|охот)\w*\W{0,12}(?:стоп|хватит|останов\w*)|"
    r"\bstop\s+(?:the\s+)?hunt|\bstand\s+down\b|\bhalt\s+the\s+hunt\b|"
    r"\bstop\s+hunting\b",
    re.I)

QUESTION_RE = re.compile(
    r"^\s*(?:как|почему|зачем|что\b|чем\b|какой|какие|какая|где|когда|сколько|"
    r"можно\s+ли|а\s+если|объясни|расскажи|покажи|напомни|"
    r"why|how|what|which|where|when|can\s+i|do(?:es)?\s|is\s+there|explain|tell\s+me)",
    re.I)

# Text the operator pasted (an advisory digest, a log, a report) is material, not an
# order. Claude Code delivers it wrapped in <pasted_content id=…> … </pasted_content id=…>.
# Measured 2026-11-20: a pasted security digest containing "recon" and "hunt-loop" armed
# the stop gate on a prompt whose own words asked only for an opinion. Only the
# operator's own words are read for arm/disarm intent; an unclosed block is cut to the end.
_PASTE_BLOCK_RE = re.compile(
    r"<pasted_content\b[^>]*>.*?</pasted_content\b[^>]*>", re.S | re.I)
_PASTE_OPEN_RE = re.compile(r"<pasted_content\b[^>]*>.*\Z", re.S | re.I)


# Text the harness puts into the prompt is not the operator's either: a background-task
# notification ("Launch an observed headless hunt session on <engagement>" completed), a
# system reminder, the output of a `!` command. Measured 2026-11-20: a task notification
# recorded it as the engagement of a session that was building the toolkit, and the
# stop gate then ordered it to spawn six workers.
_HARNESS_BLOCK_RE = re.compile(
    r"<(task-notification|system-reminder|bash-stdout|bash-stderr|bash-input|"
    r"local-command-stdout|local-command-stderr|command-message|command-args)\b[^>]*>"
    r".*?</\1>", re.S | re.I)


def operator_words(prompt: str) -> str:
    """The prompt with every pasted block and every harness-inserted block removed."""
    text = _HARNESS_BLOCK_RE.sub(" ", prompt or "")
    return _PASTE_OPEN_RE.sub("", _PASTE_BLOCK_RE.sub(" ", text))


# The exception: a paste whose FIRST line is a hunting order. The operator keeps a
# standing hunt template and pastes it ("Начни хантить standoff365/acmeshop.\n\nПорядок:
# …"); stripping it left a hunting order unarmed on 2026-11-20 and the orchestrator had
# to arm by hand. Only an imperative at the very start of the paste's first line counts,
# so a digest that mentions "recon" mid-sentence still arms nothing. A paste never
# disarms: a pasted "stop hunting" is somebody else's words.
PASTED_ORDER_RE = re.compile(
    r"^\W{0,4}(?:начни|начинай|начнём|начнем|продолжай|продолжи|продолжим|хантим|"
    r"start|keep|continue|resume)\s+(?:\S+\s+){0,2}?(?:хант\w*|охот\w*|hunt\w*)",
    re.I)
_PASTE_BODY_RE = re.compile(
    r"<pasted_content\b[^>]*>(.*?)(?:</pasted_content\b[^>]*>|\Z)", re.S | re.I)


def pasted_orders(prompt: str) -> str:
    """The first line of every paste that opens with a hunting order."""
    out = []
    for body in _PASTE_BODY_RE.findall(prompt or ""):
        first = next((ln.strip() for ln in body.splitlines() if ln.strip()), "")
        if PASTED_ORDER_RE.match(first):
            out.append(first)
    return "\n".join(out)


# The operator handing over accounts: "вот у меня два аккаунта, я залогинюсь", "есть
# второй аккаунт", "I have two accounts". The agent opens one login window per account
# and remembers it (engine/accounts.py); the operator types the credentials. On
# 2026-11-20 the same request cost four turns: a `!`-run window printed nothing, an
# interrupt closed it, and profiles were named by hand.
ACCOUNT_RE = re.compile(
    r"(?<![\w])(?:у\s+меня|есть|вот|даю|дам|держи|добавь|ещё|еще|втор\w*|нов\w*|"
    r"дв[аеу]\w*|тр[иёе]\w*|\d)\W{0,3}(?:\w+\W{1,3}){0,3}?"
    r"(?:аккаунт\w*|акк\w*|учетк\w*|учётк\w*|учетн\w+\s+запис\w*|логин\w*)|"
    r"\b(?:i\s+have|here\s+are|got|another|second|two|three|\d)\s+(?:\w+\s+){0,2}?accounts?\b",
    re.I)


# Negations and hypotheticals: "у меня нет аккаунта", "если я ему даю несколько аккаунтов"
# (a request to build this feature, not a handover).
_ACCOUNT_NEG_RE = re.compile(
    r"(?<![\w])(?:нет\w*|не\s+у\s+меня|нема|если|когда|бы|no|don'?t|do\s+not|if|when)(?![\w])",
    re.I)


def hands_over_accounts(prompt: str) -> bool:
    """The operator offers accounts — not a question, not "у меня нет аккаунта"."""
    if QUESTION_RE.match(prompt or ""):
        return False
    for m in ACCOUNT_RE.finditer(prompt or ""):
        window = prompt[max(0, m.start() - 25):m.end()]
        if not _ACCOUNT_NEG_RE.search(window):
            return True
    return False


def _program_flag(ev: dict) -> tuple[str, object]:
    try:
        from hunt_mode import engagement_dir  # type: ignore
        eng = engagement_dir(ev.get("session_id", ""), str(ev.get("cwd") or ""))
    except Exception:  # noqa: BLE001
        eng = None
    if eng is None:
        return " --program <platform/program>", None
    try:
        from paths import targets_root  # type: ignore
        rel = str(Path(eng).resolve().relative_to(Path(targets_root()).resolve()))
    except Exception:  # noqa: BLE001
        rel = Path(eng).name
    return f" --program {rel}", eng


def account_handover_text(ev: dict) -> str:
    """The procedure, or '' outside an engagement (a toolkit-development session that
    talks ABOUT accounts must not be told to open login windows)."""
    flag, eng = _program_flag(ev)
    if eng is None:
        return ""
    known, url_known = "", False
    if eng is not None:
        try:
            import accounts  # type: ignore
            known = accounts.summary_line(Path(eng))
            url_known = bool(accounts.remembered_login(Path(eng))[0])
        except Exception:  # noqa: BLE001
            pass
    url = "" if url_known else " --url <the in-scope login page>"
    return (
        "ACCOUNT HANDOVER — the operator logs in to each account in a window YOU open; "
        "never ask for a password, phone or code, never type them yourself.\n"
        f"  For each account, ONE AT A TIME: Bash `cbh accounts login{flag}{url}` with "
        "`run_in_background: true` (a `!` run shows nothing until it ends, and an "
        "interrupt closes the window). Name omitted = the next free one (buyer1 -> buyer2); "
        "give `--role seller|admin|…` when it is not a plain user.\n"
        "  Say in one line which account the window is for, then wait for the task "
        "notification. Exit 0 = profile, state, curl jar and localStorage saved and "
        "remembered for every later session; then open the next one. Exit 1 = no login "
        "within the wait (`--wait`, 15 min): say so once and re-open on the operator's word.\n"
        "  After the last one: `cbh accounts list`; prove each session with ONE server "
        "read-back in a worker lane, using `cbh accounts paths <name>`. "
        "The engagement's ACCOUNT-RULES.md, if any, binds every new account too."
        + (f"\n  Already registered: {known}" if known else ""))


def _client() -> str:
    """Which agent CLI drives this session — ONE implementation, engine/client.py."""
    try:
        import sys as _s
        from pathlib import Path as _P
        _s.path.insert(0, str(_P(__file__).resolve().parent.parent / "engine"))
        import client as _C  # type: ignore
        return _C.detect()
    except Exception:  # noqa: BLE001 - detection must never block a hunt
        explicit = (os.environ.get("CBH_AGENT") or "").strip().lower()
        if explicit:
            return explicit
        return "claude" if os.environ.get("CLAUDECODE") == "1" else "generic"


def _client_map() -> str:
    if _client() == "claude":
        return ""
    try:
        import sys as _s
        from pathlib import Path as _P
        _s.path.insert(0, str(_P(__file__).resolve().parent.parent / "engine"))
        from hunt_start import CLIENT_MAP  # type: ignore
        return CLIENT_MAP.format(client=_client()) + "\n\n"
    except Exception:  # noqa: BLE001
        return ""


def _spawn_line() -> str:
    """How to spawn a worker. Always the `Agent` tool under Claude Code: it is the shape
    the operator knows, each worker's transcript is openable in the UI, and `agent-gate`
    denies the background-process path for that reason (directive 2026-10-30)."""
    if _client() != "claude":
        return ("Spawn them as your own parallel subagents, all in ONE message, each with "
                "the full brief.")
    return ("Spawn them with the `Agent` tool — each one is visible and openable in the "
            "UI. Send all of them in ONE message so they run concurrently.")


def _crew_line(ev: dict) -> str:
    """How many workers THIS engagement's budget feeds — computed, not a constant.

    The old text said "Cap is 3 concurrent workers" for every programme, whether it
    publishes 30 rps or is still on the 10-second default. engine/crew.py derives it.
    """
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
        from crew import orders_line  # type: ignore
        try:
            from hunt_mode import engagement_dir  # type: ignore
            eng = engagement_dir(ev.get("session_id", ""), str(ev.get("cwd") or ""))
        except Exception:  # noqa: BLE001
            eng = None
        return orders_line(start=str(eng) if eng else (ev.get("cwd") or ""))
    except Exception:  # noqa: BLE001
        return ("Crew size: 3 concurrent workers (crew sizing unavailable; the safe fallback, "
                "measured in-process cap).")


ORDERS = """\
HUNT MODE ARMED — standing orders for this session (engine/stop_gate.py continuous mode):

Context: authorized testing of a published bug-bounty program the operator has joined;
scope and program rules are in the engagement's scope.md / CLAUDE.md and enforced by
engine/scope.py. Harness or classifier denials are respected, never routed around.

1. One engagement. `/pickup <target>` first; read its CLAUDE.md + scope.md + notes.md
   before firing anything. Never start from zero on a target that already has notes.
2. Fan out from the first minute — you ORCHESTRATE, you do not hunt alone. `/parallel`
   is the default shape of a hunt, not an option: you hold the plan, the merge and the
   ledger; the workers fire the requests. {SPAWN}
   Default crew (`"hunt_agents"` in profile.json overrides the size).
   Spawn the ROLE agents, not `general-purpose`: `subagent_type: "deep-hunter"` (one lead
   to proof or refutation), `"scout"` (15-30 hosts to ranked leads), `"refuter"` (kill a
   candidate finding before it is reported). They are generated for both clients from
   `agents/roles/` by `agents/gen_role_agents.py`, and they already carry the
   forbidden-action list, the named-victim rule and the handback-citation rule — in session
   a0053cc0 all 138 spawns were `general-purpose` and the hand-written briefs named a victim
   in 15 of 138 and the forbidden actions in 15 of 138. Your brief still names the
   engagement, the lead file, the host list and the budget. Freeroam stays a `cbh freeroam
   run` slot (no methodology, `skills_on=False`, its naive-only items are the leads
   methodology would have missed). Every slot beyond those is another `deep-hunter` on the
   next ranked vector (`cbh vectors next`); refill a slot the moment its worker hands back.
   {CREW}
   SEND THE WHOLE WAVE IN ONE MESSAGE, and treat a failed spawn as a slot to re-send, not
   as a lane that is gone: `API error (status 403 Forbidden): permission-denied` is a
   server-side flake (6 of 10 spawns on 2026-11-18, and every brief text of that day first
   failed and then succeeded BYTE-IDENTICAL), so re-send THAT slot's identical call at once,
   up to six times, without serialising the rest of the wave behind it. The wave is
   dispatched only when as many lanes are running as there are briefs.
   NEVER hand the turn back when a lane lands: re-run `cbh autohunt` and dispatch the next
   wave yourself. Reporting and waiting for permission is how a hunt stalls — measured
   2026-11-18 on intigriti/pwmanager, two stalls, 17 minutes the first time, on a client
   whose `Stop gate:` line said KEEP HUNTING both times.
   `/remember` as each result lands, never at the end of the batch.
3. Requests go through `CBH_PROJECT=<name> bbcurl` (scope + pacing + mandatory headers
   + audit). `mcp__caido__*` only for wire-level questions. Bare `curl` is a gate bypass
   and cannot back a report. Pacing is global per engagement and `flock`'d, so the crew
   queues behind one budget — never relax pacing to make a fan-out faster.
4. The hunt runs until the operator ends it. A proven Medium+ is banked, then work
   continues: write it to `findings/` with its `.result.json`,
   `/remember --result confirmed`, `/chain` it, then the next vector.
   `vectors.py rotate` -> `revisit` -> `next` -> next in-scope host -> fresh `/recon` + `/cve`.
   BUT "continue" QUEUES BEHIND THE PROOF (operator directive 2026-11-14): while a finding
   THIS hunt claimed has no PASSing `.result.json` or no current `<stem>.refute.json`,
   `cbh autohunt` prints `CONFIRM FIRST` and the wave may go ENTIRELY to confirmation —
   finish the finding before the crew opens new surface. The escape from a confirmation
   lane that cannot close is `cbh triage <f> --demote` (a KILL is answered by demoting the
   claim, never by arguing with the gate), not leaving it unconfirmed and hunting on.
   Read the verdict off `cbh autohunt`'s `Stop gate:` line every wave: under Claude Code a
   Stop hook also enforces it, and under any other client that line is the only mechanism
   there is (`cbh client` says which you are).
5. Test accounts: `cbh identity new <url>` + self-register via Playwright (temp mail,
   temp SMS), without asking the operator for personal data. Blocked by CAPTCHA /
   government ID / provider down -> that is ONE vector, not the lane: write it under
   `blocked-tests/` and continue on the unauthenticated surface.
5b. NOTHING WAITS FOR THE OPERATOR EXCEPT THE FOUR (operator directive 2026-11-14,
   `cbh autonomy`). A write, a POST/PUT/PATCH/DELETE, an account the engagement does not
   hold, a programme-approval question and our own tooling failing are LANES — fire them,
   on our own account, in scope, minimally. A vector is parked only for `other-user-data`,
   `availability`, `out-of-scope` or `human-inbox`, and only when its `blocked-tests/` file
   DECLARES which, on a `**Park:** <reason>` line. No declaration = not parked, and
   `cbh leads` hands it to the next lane. `cbh autonomy --reclassify <eng> --reopen` puts
   the legacy pile back in the queue (431 files were parked on reasons nobody asked about).
6. Lanes come from `cbh leads` (open leads/primitives ranked by payout and staleness; a lead
   needing an account is marked REGISTER FIRST, not held back). Every lane ends with `cbh leads close <file> --as
   proven|refuted|exhausted|blocked|stalled`. `blocked` = one of `cbh autonomy`'s four reasons,
   declared on the file (leaves the queue, waits for the operator); `stalled` = OUR tooling did
   not finish the lane (stays in the queue, flagged RETRY). Never write a dead worker or a busy browser as
   `blocked` — that emptied an engagement's queue on 2026-11-11; `cbh leads reopen <file>
   --note "why"` undoes it. Only ONE browser lane at a time per engagement (Chromium allows one
   browser per profile; the rest of the crew fires `bbcurl`).
   Every outcome gets `/remember`, including `--result rejected`. Before any report:
   `/poc-run` -> `/refute` -> `cbh dedup` -> `/validate`.
7. Severity is never inflated to clear the gate. A Low stays a Low; a confirmed
   primitive with no demonstrated impact belongs in `primitives/`, not `findings/`.
8. The crit/high doctrine is CARRIED BY THE ROLE (`agents/roles/<role>.md`, deployed to
   `.claude/agents/`), so do NOT paste it into a brief — that re-sends an identical prefix
   per spawn, which is the Strix antipattern (97% of its input tokens were re-submitted
   context across 41 subagents). `cbh doctrine` prints it for you.
   NEVER into a Freeroam brief — that slot's value is carrying no methodology at all.
   Every lane also starts from paid precedent: `cbh precedent --lead <file>` (155 disclosed
   reports, query derived from the file — `cbh report-intel` went unused for a whole six-day
   hunt because it needed a dataset path and an invented query). `cbh leads` already prints
   one precedent line per NEXT row; `cbh precedent --signals <captured body>` asks which
   disclosed opening a response you are holding resembles.
   Its short form: compose before closing a Low (`vectors.py consumers <class>`), read
   bodies not statuses (act on bbcurl `SIGNAL`s), same operation via a second interface,
   identities first, build the oracle before "blind", `cbh refute` every finding.
   After `/pickup`: `cbh census --project <eng> --seed` (offline) puts sibling interfaces,
   server-side fetchers and secret leads into the ledger; `cbh diffprobe <url>` (via a
   worker, ~14 paced GETs) is the parser-differential first move on any new host.
Stop the hunt by saying so ("стоп охота" / "stop hunting")."""


def caido_line(engagement: str = "") -> str:
    """Bring the proxy up before the hunt, and say what happened.

    Operator directive 2026-10-16: never print "start Caido" at the operator again.
    `caido-up.sh` is idempotent, so arming twice cannot start two instances; a
    failure is reported and does not block the hunt, because `bbcurl` is the request
    path and Caido is only the wire-level tool.
    """
    if (os.environ.get("CBH_CAIDO_AUTOSTART") or "").strip().lower() in ("0", "off", "no", "false"):
        return ""
    script = HERE / "caido-up.sh"
    if not script.is_file():
        return ""
    try:
        p = subprocess.run(["bash", str(script), "--quiet"],
                           capture_output=True, text=True, timeout=40)
    except Exception as e:  # noqa: BLE001
        return f"CAIDO: could not be started ({e}). bbcurl still works; no wire capture."
    if p.returncode == 0:
        return ("CAIDO: up on 127.0.0.1:8080 (started for you — mcp__caido__* is live)."
                + _caido_project_line(engagement))
    detail = (p.stderr or p.stdout or "").strip().splitlines()
    return ("CAIDO: DOWN — " + (detail[0] if detail else "unknown error")
            + ". Hunt through bbcurl; no redirect-chain/cookie evidence until it is up.")


def _caido_project_line(engagement: str = "") -> str:
    """Keep Caido on the ONE shared project every programme records into (`bughunter`).

    Operator directive 2026-11-18: one project for every programme, not one per engagement.
    Before this nothing chose the project, so whatever was current got the traffic. The
    history is shared, so a reader filters by host (`req.host.cont:"<domain>"`). Never blocks
    the hunt: an error is a line. `engagement` is accepted for the callers and unused.
    """
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
        import caido_project  # type: ignore
        r = caido_project.ensure()
    except Exception as e:  # noqa: BLE001
        return f"\nCAIDO PROJECT: not checked ({e})."
    if r.get("ok"):
        return (f"\nCAIDO PROJECT: `{r['want']}` (shared by every programme — filter history "
                f"by host: HTTPQL `req.host.cont:\"<domain>\"`).")
    return (f"\nCAIDO PROJECT: NOT `{r['want']}` — current is `{r.get('current', '?')}`. "
            f"{r.get('why', '')} Run `python3 engine/caido_project.py --ensure`.")


def main() -> int:
    if (os.environ.get("CBH_HUNT_ARM") or "").strip().lower() in ("0", "off", "no", "false"):
        return 0
    try:
        ev = json.loads(sys.stdin.read() or "{}")
    except Exception:  # noqa: BLE001
        return 0
    prompt = operator_words(ev.get("prompt") or "")[:4000]
    session = ev.get("session_id", "")
    if not prompt.strip() and not pasted_orders(_HARNESS_BLOCK_RE.sub(" ", ev.get("prompt") or "")):
        return 0

    try:
        from hunt_mode import arm, armed, disarm  # type: ignore
    except Exception:  # noqa: BLE001
        return 0

    if hands_over_accounts(prompt):
        try:
            text = account_handover_text(ev)
            if text:
                print(text)
                print("")
        except Exception:  # noqa: BLE001
            pass

    if DISARM_RE.search(prompt):
        try:
            disarm(session)
            print("HUNT MODE DISARMED by the operator. The stop gate stands down; "
                  "bank what is proven, then report.")
        except Exception:  # noqa: BLE001
            pass
        return 0

    order = pasted_orders(_HARNESS_BLOCK_RE.sub(" ", ev.get("prompt") or ""))
    own_order = bool(ARM_RE.search(prompt)) and not QUESTION_RE.match(prompt)
    if not own_order and not order:
        return 0
    try:
        was = armed(session, ev.get("transcript_path", "") or "")
        try:
            from hunt_mode import engagement_in_text  # type: ignore
            named = engagement_in_text(prompt + "\n" + order)
        except Exception:  # noqa: BLE001
            named = None
        arm(session, "prompt: hunt intent" if own_order else "pasted order: " + order[:120],
            project_dir=named)
        if not was:
            print(_client_map() + ORDERS.replace("{SPAWN}", _spawn_line())
                        .replace("{CREW}", _crew_line(ev)))
            line = caido_line(os.environ.get("CBH_PROJECT", ""))
            if line:
                print("")
                print(line)
    except Exception:  # noqa: BLE001
        pass
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:  # noqa: BLE001
        sys.exit(0)
