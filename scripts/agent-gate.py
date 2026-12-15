#!/usr/bin/env python3
"""
agent-gate — PreToolUse hook: a worker is an `Agent` subagent, not a background shell.

Operator directive 2026-10-30 ("сделай что бы всегда через Agent запускались"): a worker
spawned as its own process is a separate session, so the operator cannot open its chat —
only `claude --resume <id>` reaches it, and on 2026-10-30 three such background shells
ran in one hunt beside the in-process subagents. An `Agent` subagent is visible and
openable in the UI, and `scripts/crew-gate.py` already denies the orchestrator's own
requests, so the worker path has to be the one the operator can watch.

So this hook runs on `Bash` and denies the worker-spawn commands, printing the
`Agent(...)` call to use instead. `--status`/`--health`/`--show-log` are reads, not
spawns, and stay allowed.

The gate used to do the opposite as well: until 2026-11-13 every worker had to run on a
second provider, which an in-process subagent cannot do, so the `Agent`
tool itself was denied on the main thread. That provider is gone — the crew runs on this
plan — and with it that half of the gate: `Agent` and `Task` now pass untouched.

Since 2026-11-13 it also sizes the crew, because the brief does not. In the Brandb hunt
the engagement's `profile.json` said `"hunt_agents": 3` and the session ran **7**
concurrent lanes: lanes were spawned one per message, so nothing ever compared the
number of live workers against the cap. Extra workers do not add requests — pacing is
one `flock`'d budget per engagement, so they queue on it (one worker logged exactly
that) and they do spend context, which is what truncates a hand-back. So an `Agent`
spawn is denied while the crew is full, and a single message carrying more lanes than
the cap is denied as a batch.

And it reads the brief for the funnel files it names: briefing a lane that is already
closed costs a whole lane. One such brief went out in the same hunt — the orchestrator
picked the file off `ls leads/` instead of `cbh leads`, and the lead had been closed
REFUTED hours earlier. A `stalled` closure is exempt: that one is OUR tooling failing,
it stays in the queue, and re-running it is the point.

Not gated:
  * a worker spawning something (hook input carries `agent_id`, or CBH_AGENT_ROLE=worker)
  * a client whose subagents are its own, not in-process (engine/client.py row)
  * anything outside an armed hunt — crew size is a hunt rule, and `Explore`/`Plan`
    agents during ordinary work are not a crew
Escape hatch, audited: CBH_AGENT_GATE=off, or `# agent-gate: override <reason>`
appended to the Bash command. For an `Agent` spawn the equivalent is an explicit
`agent-gate: override <reason>` line inside the prompt.
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))

DEFAULT_ALLOW = {"statusline-setup"}

ROLE_BY_TYPE = {
    # The crew roles, generated into .claude/agents/ by agents/gen_role_agents.py. A role
    # spawn carries the forbidden-action list and the named-victim rule in its definition
    # instead of in whatever the brief remembered.
    "deep-hunter": "hunter",
    "scout": "scout",
    "refuter": "review",   # the role key for "try to disprove it"
    "Explore": "scout",
    "general-purpose": "general",
    "claude": "general",
    "Plan": "general",
    "caveman:cavecrew-investigator": "scout",
    "caveman:cavecrew-reviewer": "review",
}


def _event() -> dict:
    try:
        return json.loads(sys.stdin.read() or "{}")
    except Exception:  # noqa: BLE001
        return {}


def _deny(reason: str) -> int:
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }))
    return 0


def _audit(kind: str, ev: dict) -> None:
    try:
        from memory import Memory  # type: ignore
        ti = ev.get("tool_input") or {}
        Memory().audit({
            "source": "agent-gate",
            "event": kind,
            "tool": ev.get("tool_name", ""),
            "subagent_type": ti.get("subagent_type", "") if isinstance(ti, dict) else "",
            "description": (ti.get("description", "") if isinstance(ti, dict) else "")[:200],
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
    except Exception:  # noqa: BLE001
        pass


# A Bash command that SPAWNS a worker as its own process. `--status`/`--health`/
# `--show-log` read the provider or a past run and are not spawns.
#
# The token has to sit at a COMMAND position, not anywhere in the line: the first
# version matched the string itself, so `grep -n "cbh worker" CLAUDE.md` was denied
# as a spawn (seen immediately, 2026-10-30). So each `;`/`&&`/`|`/newline segment is
# read separately and only a segment whose executable is a spawner counts.
WORKER_SPAWN_RE = re.compile(r"(?:\bcbh\s+worker\b|\bclaude\s+(?:-p|--print)\b)")
WORKER_READ_RE = re.compile(r"--(?:status|health|show-log|help)\b")
OVERRIDE_RE = re.compile(r"#\s*agent-gate:\s*override\s+(\S.*)$", re.M)
SEGMENT_RE = re.compile(r"(?:&&|\|\||[;|&\n()])")
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# Wrappers that take the real command as their tail. `timeout` also takes a duration,
# which `_executable` drops with the generic "skip a non-command token" rule.
WRAPPERS = {"timeout", "nohup", "setsid", "env", "stdbuf", "nice", "command", "exec",
            "sudo", "time", "xargs"}
SPAWNERS = {"cbh", "python", "python3", "bash", "sh", "zsh", "claude"}


def _executable(segment: str) -> str:
    """The segment's executable, past env assignments and wrapper words."""
    for tok in segment.split():
        if ASSIGN_RE.match(tok) or tok.startswith("-") or tok.replace(".", "").isdigit():
            continue
        base = tok.rsplit("/", 1)[-1]
        if base in WRAPPERS:
            continue
        return base
    return ""


def spawns_worker(cmd: str) -> bool:
    for seg in SEGMENT_RE.split(cmd or ""):
        if not WORKER_SPAWN_RE.search(seg) or WORKER_READ_RE.search(seg):
            continue
        if _executable(seg) in SPAWNERS:
            return True
    return False


def bash_deny_text() -> str:
    return (
        "AGENT GATE: a worker is spawned with the ordinary `Agent` tool, not as its own "
        "process. An `Agent` subagent is visible and openable in the UI, while a "
        "background `claude -p` (or `cbh worker`) is a separate session the operator can "
        "only reach with `claude --resume <id>` (operator directive 2026-10-30).\n"
        "    Agent(subagent_type=\"deep-hunter|scout|refuter\", description=\"<short label>\",\n"
        "          prompt=\"<the full brief - goal, what is already ruled out, which "
        "files to read, exact scope, what to report back>\")\n"
        "Send every lane in ONE message so they run concurrently; crew size from "
        "`cbh crew` (6 at a full plan, fewer as the plan runs out).\n"
        "Reads are not spawns: `--status` / `--health` / `--show-log` pass.\n"
        "Override (audited): `# agent-gate: override <reason>` on the command, or "
        "CBH_AGENT_GATE=off."
    )


def _strip_heredocs(cmd: str) -> str:
    """A brief that merely MENTIONS `cbh worker` inside a heredoc is not a spawn."""
    try:
        from skill_signals import strip_heredocs  # type: ignore
        return strip_heredocs(cmd)
    except Exception:  # noqa: BLE001
        return cmd


def gate_bash(ev: dict) -> int:
    cmd = (ev.get("tool_input") or {}).get("command") or ""
    if not isinstance(cmd, str) or not WORKER_SPAWN_RE.search(cmd):
        return 0
    cmd = _strip_heredocs(cmd)
    if not spawns_worker(cmd):
        return 0
    if OVERRIDE_RE.search(cmd):
        _audit("override-bash", ev)
        return 0
    _audit("deny-bash", ev)
    return _deny(bash_deny_text())


AGENT_OVERRIDE_RE = re.compile(r"agent-gate:\s*override\s+(\S.*)", re.I)
FUNNEL_PATH_RE = re.compile(r"(?:^|[\s(`'\"])((?:leads|primitives|findings)/[^\s)`'\"]+\.md)")
# Live-worker detection lives in engine/crew.py now: the stop gate needs the same answer.


def _crew_limit(cwd: str) -> tuple[int, str, str]:
    """(cap, where it comes from, engagement name) — `engine/crew.py` decides, not this."""
    try:
        import crew  # type: ignore
        plan = crew.plan(start=cwd or "")
    except Exception:  # noqa: BLE001
        return (0, "", "")
    eng = plan.get("engagement") or ""
    if not eng:
        return (0, "", "")
    try:
        cap = int(plan.get("agents") or 0)
    except (TypeError, ValueError):
        cap = 0
    return (cap, str(plan.get("source") or ""), str(eng))


def _live_workers(ev: dict) -> list[str]:
    import crew  # type: ignore
    return crew.live_workers(ev)


def _live_rows(ev: dict) -> list[dict]:
    """[{"desc", "idle_min"}] — the same lanes, with how long each has been quiet."""
    try:
        import crew  # type: ignore
        return crew.live_worker_rows(ev)
    except Exception:  # noqa: BLE001
        return []


def _lane_rows(ev: dict) -> list[str]:
    """One line per live lane, with the idle minutes that say whether it is still working."""
    rows = _live_rows(ev)
    if not rows:
        return [f"    {d}" for d in _live_workers(ev)[:8]]
    out = []
    for r in rows[:8]:
        try:
            import crew  # type: ignore
            floor = crew.IDLE_WORKER_MINUTES
        except Exception:  # noqa: BLE001
            floor = 5
        tail = (f"  [quiet {r['idle_min']:.0f} min — DEAD, kill it once (TaskStop) and give "
                "the slot a different lane]" if r["idle_min"] >= floor
                else f"  [quiet {r['idle_min']:.0f} min]")
        out.append(f"    {r['desc']}{tail}")
    return out


def _batch_size(ev: dict) -> int:
    """How many `Agent` calls the assistant's current message carries, this one included.

    The transcript already holds the message whose tool calls are being approved, so the
    whole batch is visible here while the siblings' own hooks have not run yet. Without
    this, a crew of six sent in ONE message passes six times over: every sibling is
    pending, none is running, and the cap is compared against zero.
    """
    tp = ev.get("transcript_path") or ""
    if not tp:
        return 1
    try:
        lines = Path(tp).read_text(errors="replace").splitlines()
    except OSError:
        return 1
    for line in reversed(lines):
        try:
            row = json.loads(line)
        except Exception:  # noqa: BLE001
            continue
        if row.get("type") != "assistant":
            continue
        content = (row.get("message") or {}).get("content") or []
        n = sum(1 for b in content if isinstance(b, dict)
                and b.get("type") == "tool_use" and b.get("name") in ("Agent", "Task"))
        return max(1, n)
    return 1


HUNTER_REFUTER_RATIO = 6


def _spawn_counts(tp: str) -> dict:
    """{subagent_type: n} over every `Agent`/`Task` call this session's transcript holds.

    The current message is included: its calls are already in the transcript when the
    hook runs (see `_batch_size`), so the spawn being judged is counted once, here.
    """
    counts: dict = {}
    seen: set = set()          # tool_use ids already counted
    if not tp:
        return counts
    try:
        lines = Path(tp).read_text(errors="replace").splitlines()
    except OSError:
        return counts
    for line in lines:
        try:
            row = json.loads(line)
        except Exception:  # noqa: BLE001
            continue
        if row.get("type") != "assistant":
            continue
        for b in (row.get("message") or {}).get("content") or []:
            if isinstance(b, dict) and b.get("type") == "tool_use" \
                    and b.get("name") in ("Agent", "Task"):
                # A retried call and a resumed/replayed transcript write the same
                # tool_use id in more than one assistant row: 6 real lanes read as 7,
                # and the ratio denied a lane that was inside it.
                key = b.get("id")
                if key:
                    if key in seen:
                        continue
                    seen.add(key)
                t = str((b.get("input") or {}).get("subagent_type") or "").strip().lower()
                counts[t] = counts.get(t, 0) + 1
    return counts


def _ratio_limit() -> int:
    raw = os.environ.get("CBH_HUNTER_REFUTER_RATIO", "").strip().lower()
    if raw in ("off", "false", "no"):
        return 0
    if not raw:
        return HUNTER_REFUTER_RATIO
    try:
        # `0` is off, and so is a negative: `max(1, int(raw))` turned -3 into the
        # STRICTEST setting there is, which is the opposite of what anyone types it for.
        return max(0, int(raw))
    except ValueError:
        return HUNTER_REFUTER_RATIO


def hunter_refuter_gap(ev: dict, eng_dir, cap: int = 0) -> str:
    """Deny text when a new deep-hunter would push hunters past RATIO per refuter while
    claims on disk wait for a kill attempt; "" otherwise.

    One session ran 125 hunters for 1 refuter. The wave builder already reserves a refuter
    share, but a hand-written spawn never passes through the wave builder, so the share
    lived in a function nobody had to call. Nothing to refute means nothing to deny.
    """
    ti = ev.get("tool_input") or {}
    if str(ti.get("subagent_type") or "").strip().lower() != "deep-hunter":
        return ""
    ratio = _ratio_limit()
    if not ratio or eng_dir is None:
        return ""
    counts = _spawn_counts(str(ev.get("transcript_path") or ""))
    hunters = counts.get("deep-hunter", 0)
    refuters = counts.get("refuter", 0)
    if hunters <= ratio * (refuters + 1):
        return ""
    try:
        import stop_gate  # type: ignore
        waiting = stop_gate.unrefuted(Path(eng_dir), limit=3)
    except Exception:  # noqa: BLE001
        return ""
    if not waiting:
        return ""
    # Naming a remedy the crew cap refuses is a deadlock on paper: with the crew full the
    # refuter this text asks for is denied by the cap, and only a TaskStop frees a slot.
    try:
        live_lanes = len(_live_workers(ev))
    except Exception:  # noqa: BLE001
        live_lanes = 0
    live_cap = int(cap or 0)
    rows = "\n".join(f"    {Path(w['file']).relative_to(eng_dir) if str(w['file']).startswith(str(eng_dir)) else w['file']}"
                      f"  —  {w.get('why') or 'no kill attempt'}" for w in waiting)
    return (
        f"AGENT GATE: this session has spawned {hunters} deep-hunter lane(s) for {refuters} "
        f"refuter(s), past {ratio} per refuter, and these claims wait for a kill attempt:\n"
        + rows + "\n"
        + (f"The crew is full ({live_lanes} of {live_cap} lanes), so a refuter cannot start "
           "either: stop one hunter lane (TaskStop) and give that slot to the refuter.\n"
           if live_lanes and live_cap and live_lanes >= live_cap else "")
        + "Spawn a refuter on the first one before the next hunter:\n"
        "    Agent(subagent_type=\"refuter\", description=\"refuter: <claim>\", "
        "prompt=\"Engagement <name>. Try to kill <file>: `cbh refute <file>`, then report "
        "KILLED / MIS-FRAMED / SURVIVED.\")\n"
        "Ratio: CBH_HUNTER_REFUTER_RATIO (default 6, `off` to disable). "
        "Override (audited): put `agent-gate: override <reason>` in the prompt."
    )


ORCH_DOCTRINE = "docs/orchestrator.md"


def _doctrine_read(tp: str) -> bool:
    """True when the main thread has read docs/orchestrator.md since its last compaction.

    The orchestrator's half of the doctrine left AGENTS.md on 2026-12-08 (AGENTS.md is
    re-read on every worker call; those sections are the orchestrator's alone), so it is no
    longer in the context by default, and a compaction summary does not carry a file that
    was read. A Read of the file or any Bash command naming it counts. No transcript, or one
    that cannot be read, counts as read: a gate that cannot see must not block a wave.
    """
    if not tp:
        return True
    try:
        lines = Path(tp).read_text(errors="replace").splitlines()
    except OSError:
        return True
    if not any(line.strip() for line in lines):
        return True
    for line in reversed(lines):
        if '"compact_boundary"' in line:
            try:
                row = json.loads(line)
            except Exception:  # noqa: BLE001
                row = {}
            if row.get("type") == "system" and row.get("subtype") == "compact_boundary":
                return False
        if "orchestrator.md" not in line or '"tool_use"' not in line:
            continue
        try:
            row = json.loads(line)
        except Exception:  # noqa: BLE001
            continue
        if row.get("type") != "assistant":
            continue
        for b in (row.get("message") or {}).get("content") or []:
            if not (isinstance(b, dict) and b.get("type") == "tool_use"):
                continue
            ti = b.get("input") or {}
            if b.get("name") == "Read" and str(ti.get("file_path", "")).endswith(ORCH_DOCTRINE):
                return True
            if b.get("name") == "Bash" and ORCH_DOCTRINE in str(ti.get("command", "")):
                return True
    return False


def _closed_leads(prompt: str, eng_dir: Path) -> list[tuple[str, str]]:
    """[(path, verdict)] for every funnel file the brief names that is already closed.

    `stalled` is not closed for this purpose — `engine/lead_queue.py` keeps it in the
    queue on purpose, because our own tooling is what did not finish.
    """
    out: list[tuple[str, str]] = []
    try:
        import lead_queue as LQ  # type: ignore
    except Exception:  # noqa: BLE001
        return out
    seen: set[str] = set()
    for rel in FUNNEL_PATH_RE.findall(prompt or ""):
        if rel in seen:
            continue
        seen.add(rel)
        path = eng_dir / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        if not LQ._is_closed(text) or LQ._is_stalled(text):
            continue
        # `_banners` yields the verdict payload itself (one string), already lower-cased
        # and stripped of emphasis — the first one that starts with a closure word is the
        # verdict `cbh leads close` wrote, since close() inserts at the FIRST status line.
        verdict = ""
        for banner in LQ._banners(text):
            if banner.startswith(LQ.CLOSURE_WORDS):
                verdict = banner[:60]
                break
        out.append((rel, verdict or "closed"))
    return out


# A brief that names a funnel file which does not exist sends the lane after nothing:
# 44 worker results in session a88836f2 were `No such file or directory`, and the 19 paths
# behind them were capability slugs turned into paths, files renamed by `--demote`, and
# near-spellings (engine/funnel_resolve.py). Only a STRONG resolution refuses — the record
# names the item the brief meant — and a path the brief is asking the lane to CREATE is
# left alone.
CREATE_CTX_RE = re.compile(
    r"(?i)(?:\bNEW\b:?|\bwrite\b|\bcreate\b|\bsave\b|\bbank\b|\bdraft\b|\bmake\b|\bopen a\b)"
    r"[^\n]{0,60}$")


def _wrong_paths(prompt: str, eng_dir: Path) -> list[str]:
    """Funnel paths the brief is BUILT on that do not exist, with what the record meant.

    Denies only when NOT ONE leads/primitives/findings path in the brief exists — the lane's
    own target is wrong, and the worker would open on `No such file`. When some paths
    exist and others are stale citations, the spawn goes through and the SubagentStart
    hook (scripts/lane-start-context.py) hands the worker the resolutions instead: a deny
    there would cost the orchestrator a re-spawn for a lane that can already work.
    """
    try:
        import funnel_resolve as FR  # type: ignore
    except Exception:  # noqa: BLE001
        return []
    refs = [m for m in FR.REF_RE.finditer(prompt or "")
            if m.group(1).startswith(("leads/", "primitives/", "findings/"))]
    if any((eng_dir / m.group(1)).exists() for m in refs):
        return []
    out, seen = [], set()
    for m in FR.REF_RE.finditer(prompt or ""):
        rel = m.group(1)
        if rel in seen or not rel.startswith(("leads/", "primitives/", "findings/")):
            continue
        seen.add(rel)
        if (eng_dir / rel).exists():
            continue
        if CREATE_CTX_RE.search(prompt[max(0, m.start() - 80):m.start()]):
            continue
        found = FR.resolve(eng_dir, rel)
        if FR.strong(found):
            out.append(FR.describe(rel, found))
    return out


def gate_agent(ev: dict) -> int:
    ti = ev.get("tool_input") or {}
    if not isinstance(ti, dict):
        return 0
    prompt = str(ti.get("prompt") or "")
    if AGENT_OVERRIDE_RE.search(prompt):
        _audit("override-agent", ev)
        return 0
    cwd = str(ev.get("cwd") or "")
    try:
        from hunt_mode import armed  # type: ignore
        if not armed(ev.get("session_id", ""), ev.get("transcript_path", "")):
            return 0
    except Exception:  # noqa: BLE001
        return 0

    if os.environ.get("CBH_ORCH_DOCTRINE_GATE", "").lower() not in ("off", "0", "false") \
            and not _doctrine_read(str(ev.get("transcript_path") or "")):
        _audit("deny-agent-doctrine-unread", ev)
        return _deny(
            "AGENT GATE: the orchestrator's half of the doctrine has not been read in this "
            "context (never, or not since the last compaction). It left AGENTS.md on "
            "2026-12-08 so that workers stop paying for it on every call; you still need it "
            "to plan the wave — crew cap, refuter share, CONFIRM FIRST, parking, questions.\n"
            f"    cat {ORCH_DOCTRINE}\n"
            "then re-send this spawn. Override (audited): put `agent-gate: override <reason>` "
            "in the prompt."
        )

    try:
        from hunt_mode import engagement_dir  # type: ignore
        eng_here = engagement_dir(ev.get("session_id", ""), cwd)
    except Exception:  # noqa: BLE001
        eng_here = None
    # The session's engagement, not just the cwd: from the repo root the cap resolved to
    # nothing and any number of lanes went through (2026-11-20).
    cap, source, eng_name = _crew_limit(str(eng_here) if eng_here else cwd)
    eng_dir = None
    try:
        import lead_queue as LQ  # type: ignore
        eng_dir = LQ.resolve_engagement(eng_name) if eng_name else None
    except Exception:  # noqa: BLE001
        eng_dir = None

    # A refuter attacks the CLAIM, it does not re-fire the lead: `exhausted` says the
    # hunt for more is over, not that the primitive on disk survived an attack. `cbh
    # autohunt` emits refuter lanes for never-attacked primitives whatever their closure,
    # and this check denied them (2026-11-20, twice; the one sent through an
    # override KILLED the primitive).
    is_refuter = str(ti.get("subagent_type") or "").strip().lower() == "refuter"
    # A cleanup lane removes what a closed lane created on our own accounts; it re-fires
    # nothing. 2026-11-21: this check denied one, and a public test article
    # was handed to the operator to delete by hand.
    is_cleanup = "CLEANUP LANE" in prompt
    if eng_dir is not None and prompt and not is_refuter and not is_cleanup:
        closed = _closed_leads(prompt, eng_dir)
        if closed and len(closed) == len(set(FUNNEL_PATH_RE.findall(prompt))):
            rows = "\n".join(f"    {rel}  —  closed {verdict}" for rel, verdict in closed)
            _audit("deny-agent-closed-lead", ev)
            return _deny(
                "AGENT GATE: every funnel file this brief names is already closed, so the "
                "lane would re-fire settled work:\n" + rows + "\n"
                "Lanes come from `cbh leads` (ranked, with the holds subtracted), not from "
                "`ls leads/`: the queue prints the closure, the file's own banner does not "
                "reach a brief. If the closure is wrong, reopen it on the record first —\n"
                "    cbh leads reopen <file> --note \"why it is not settled\"\n"
                "A `stalled` closure is exempt and never reaches this message; `blocked` is "
                "held back for the operator on purpose.\n"
                "Override (audited): put `agent-gate: override <reason>` in the prompt."
            )

    gap = hunter_refuter_gap(ev, eng_dir, cap)
    if gap:
        _audit("deny-agent-refuter-share", ev)
        return _deny(gap)

    if eng_dir is not None and prompt:
        wrong = _wrong_paths(prompt, eng_dir)
        if wrong:
            _audit("deny-agent-wrong-path", ev)
            return _deny(
                "AGENT GATE: this brief names funnel files that do not exist, and the record "
                "says which item was meant — the lane would spend its first calls on "
                "`No such file`:\n" + "\n".join(wrong) + "\n"
                "Re-send with the real path. A capability slug is what an item GIVES on its "
                "`**Chain:**` line, never a file of its own. To name a file the lane should "
                "CREATE, say so next to it (`write primitives/<slug>.md`, `NEW: …`).\n"
                "Override (audited): put `agent-gate: override <reason>` in the prompt."
            )

    if cap > 0:
        live = _live_workers(ev)
        batch = _batch_size(ev)
        if batch > cap:
            _audit("deny-agent-batch", ev)
            return _deny(
                f"AGENT GATE: this message carries {batch} lanes and the crew cap is {cap} "
                f"({source or 'engine/crew.py'}) on `{eng_name}`. Send {cap}, keep the rest in "
                "the queue and refill a slot as each lane hands back.\n"
                "More workers do not mean more requests: pacing is ONE flock'd budget per "
                "engagement, so the extra lanes queue on it while still spending the context "
                "that truncates a hand-back. Raise the cap in `profile.json` "
                "(\"hunt_agents\") if the operator wants it raised — never in a brief.\n"
                "Override (audited): put `agent-gate: override <reason>` in the prompt."
            )
        if len(live) + batch > cap > len(live):
            # The cap was only compared against a FULL crew and against the batch on its
            # own, so 5 live lanes plus a batch of 3 passed all three gates and ran 8
            # workers on a cap of 6 (the shape of the 2026-11-13 incident, from the other
            # side). Partial overflow is not a refusal of the refill — it names how many
            # of the lanes in this message the free slots can take.
            free = cap - len(live)
            rows = "\n".join(_lane_rows(ev))
            _audit("deny-agent-overflow", ev)
            return _deny(
                f"AGENT GATE: {len(live)} lane(s) are running, this message carries {batch} "
                f"more and the crew cap is {cap} ({source or 'engine/crew.py'}) on "
                f"`{eng_name}` — {free} slot(s) are free:\n" + rows + "\n"
                f"Re-send the TOP {free} by `cbh leads` score and keep the rest queued; refill "
                "each slot as a lane hands back. A lane marked DEAD above is a slot you "
                "already have: kill it once (TaskStop), then this message fits.\n"
                "Override (audited): put `agent-gate: override <reason>` in the prompt."
            )
        if len(live) >= cap:
            rows = "\n".join(_lane_rows(ev))
            _audit("deny-agent-cap", ev)
            return _deny(
                f"AGENT GATE: {len(live)} workers are still running and the crew cap is {cap} "
                f"({source or 'engine/crew.py'}) on `{eng_name}`:\n" + rows + "\n"
                "Wait for one to hand back, then fill that slot from `cbh leads` / "
                "`cbh autohunt`. A lane that has fired nothing for ~5 minutes is dead: kill it "
                "once (TaskStop), give the slot a different lane, and note it — check "
                "`hunt-memory/audit.jsonl` before believing it died at the target.\n"
                "Override (audited): put `agent-gate: override <reason>` in the prompt."
            )
    return 0


def _own_subagents() -> bool:
    """True for a client whose workers are its own processes, not in-process `Agent`s.

    This gate's recipe is the `Agent` tool, so it has nothing to offer such a client and
    must not deny its only spawn path. `engine/client.py` holds that row.
    """
    try:
        import client as _C  # type: ignore
        return _C.detect() != "claude"
    except Exception:  # noqa: BLE001
        return os.environ.get("CLAUDECODE") != "1"


def main() -> int:
    ev = _event()
    tool = ev.get("tool_name") or ""
    if tool not in ("Bash", "Agent", "Task"):
        return 0
    if os.environ.get("CBH_AGENT_GATE", "").lower() in ("off", "0", "false"):
        _audit("override", ev)
        return 0
    if _own_subagents():
        return 0
    if ev.get("agent_id") or (os.environ.get("CBH_AGENT_ROLE", "").lower() == "worker"):
        return 0                     # a worker's own helper is not the orchestrator's crew
    if tool in ("Agent", "Task"):
        return gate_agent(ev)
    return gate_bash(ev)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:  # noqa: BLE001
        raise SystemExit(0)
