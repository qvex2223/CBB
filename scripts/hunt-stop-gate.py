#!/usr/bin/env python3
"""
hunt-stop-gate — Stop hook. Refuses to let a hunt end with nothing to report.

The operator's complaint, verbatim: the tool stops. Not when the target is
covered — when momentum runs out. Everything else in this workspace gates the
*start* of an action (scope, pacing, skills); nothing gated the end, which is
exactly where the giving-up happens.

Fires only in analysis mode (`engine/hunt_mode.py`), so answering a question or
writing a report is never blocked. Inside a hunt, stopping is allowed when the
engagement has a finding of severity >= medium with a PASSing PoC behind it, or
when the session has been pushed to the engagement's ceiling and the gate stands
down rather than becoming a loop.

In **continuous mode** (`stop_gate.continuous_config`) the finding door is closed
on purpose: a proven Medium+ is banked in `findings/` and the sweep rolls on to the
next vector, the next host, the next recon pass, until the operator stops it.

Wire as a Stop hook. Any internal error exits 0: a broken gate must never trap a
session that wants to end.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))


def _allow() -> int:
    return 0


def crew_state(ev: dict, project: Path) -> tuple[int, int]:
    """(live workers, crew cap) — (0, 0) when either cannot be read."""
    try:
        import crew  # type: ignore
        live = len(crew.live_workers(ev))
        cap = int(crew.plan(start=str(project)).get("agents") or 0)
        return live, cap
    except Exception:  # noqa: BLE001
        return 0, 0


def log_permission_gaps(ev: dict) -> None:
    """Write every refusal this session collected into the gap ledger.

    The auto mode classifier refuses with a tool RESULT, which raises no hook, so the
    transcript is the only record of it (86 such denials in the 2026-12-12 census, 59 of
    them `Agent` spawns that never started). Reading it at Stop keeps the hunt from
    turning a config refusal into a question to the operator: the row carries the remedy
    and `cbh gaps` prints the worklist.
    """
    try:
        import permission_gaps  # type: ignore
        if permission_gaps.scan_session(ev):
            permission_gaps.write_render()
    except Exception:  # noqa: BLE001
        pass


def refill_lines(ev: dict, project: Path) -> str:
    """The next lanes for the slots that are free, named, plus any slot held by a dead lane.

    The push used to say "fill them now" and leave the choosing to the next turn, which is
    where a free slot was sat on. `crew.refill_plan` reads the cap and the SAME queue
    `cbh leads` prints, so the slot arrives with its lane already chosen.
    """
    try:
        import crew  # type: ignore
        r = crew.refill_plan(ev, start=str(project))
    except Exception:  # noqa: BLE001
        return ""
    out = []
    if r.get("dead"):
        for d in r["dead"]:
            out.append(f"  DEAD LANE (quiet {d['idle_min']:.0f} min): {d['desc']} — kill it "
                       "once with TaskStop; that slot is yours.")
    for lane in r.get("lanes") or []:
        reg = (f"  [REGISTER FIRST: {lane['register_first']}]" if lane.get("register_first")
               else "")
        out.append(f"  NEXT: {lane['file']}  (score {lane.get('score')}){reg}")
    if not out:
        return ""
    return "\n".join(out)


def crew_is_full(ev: dict, project: Path) -> bool:
    live, cap = crew_state(ev, project)
    return live > 0 and cap > 0 and live >= cap


# Two pushes answered with nothing but text, and the gate stands down until the session
# acts again. Measured 2026-11-20 (one engagement, session 634366e5): with every lane closed and
# the rest waiting on the operator, the gate blocked 20 times in a row; each answer was
# "жду", and the orchestrator finally ran a 74-minute Bash wait to get out from under it.
# A push that cannot produce a tool call is not a push.
#
# But the stand-down became the way out. Measured 2026-11-20 (two engagements,
# session ae9dd6c7): the block text itself said "answering this with text only twice
# stands the gate down", and the orchestrator learned it — 43 `allow-idle` against 78
# blocks, nearly every one a "Жду." / "Жду." pair three seconds apart, 13 of them with
# NO worker running, so the hunt simply ended until the operator came back. So:
#   * the threshold is no longer printed;
#   * with a worker still running a hand-back will wake the session, so two idle
#     answers are enough (IDLE_BLOCKS);
#   * with none running, standing down ends the hunt, so it takes IDLE_BLOCKS_EMPTY
#     idle answers, and each push after an idle answer says so in its first line.
IDLE_BLOCKS = 2
IDLE_BLOCKS_EMPTY = 4

# Below this share of the tighter plan window (5h / 7d) the session may stop: the
# QUOTA_LADDER already cut the crew to one worker at 10%, and under ~3% that worker
# would die mid-lane. Above it, the ladder is the quota policy — an orchestrator that
# holds slots empty "until the reset" (17:33 on 2026-11-20, three hours idle with the
# ladder allowing one worker) is second-guessing it.
QUOTA_STOP_PCT = 3.0


def quota_left() -> float | None:
    try:
        import crew  # type: ignore
        return crew._quota_pct()
    except Exception:  # noqa: BLE001
        return None


def _memdir() -> Path:
    try:
        from memory import resolve_dir  # type: ignore
        return Path(resolve_dir())
    except Exception:  # noqa: BLE001
        return REPO / "hunt-memory"


def _idle_path() -> Path:
    return _memdir() / "pacing" / "stop_gate_idle.json"


def _load_idle() -> dict:
    try:
        return json.loads(_idle_path().read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def _save_idle(doc: dict) -> None:
    try:
        _idle_path().parent.mkdir(parents=True, exist_ok=True)
        _idle_path().write_text(json.dumps(doc), encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass


def tool_calls_since(transcript_path: str, since_iso: str, tail_bytes: int = 4_000_000) -> int:
    """Main-thread tool calls in the transcript after `since_iso` (ISO timestamps sort)."""
    if not transcript_path or not since_iso:
        return 0
    try:
        p = Path(transcript_path)
        size = p.stat().st_size
        with p.open("rb") as fh:
            if size > tail_bytes:
                fh.seek(size - tail_bytes)
            blob = fh.read().decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return 0
    n = 0
    for line in blob.splitlines():
        if '"tool_use"' not in line:
            continue
        try:
            r = json.loads(line)
        except Exception:  # noqa: BLE001
            continue
        if r.get("type") != "assistant" or r.get("isSidechain"):
            continue
        if str(r.get("timestamp") or "") <= since_iso:
            continue
        content = (r.get("message") or {}).get("content") or []
        n += sum(1 for c in content if isinstance(c, dict) and c.get("type") == "tool_use")
    return n


def log_decision(session_id: str, engagement: str, decision: str, **extra) -> None:
    """One row per stop: why it was let through or held. `cbh errors`-style evidence for
    "the stop gate is doing something strange" — before this, an allow left no trace."""
    from datetime import datetime, timezone  # noqa: PLC0415
    row = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "session": session_id, "engagement": engagement, "decision": decision, **extra}
    try:
        path = _memdir() / "pacing" / "stop_gate_log.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    except Exception:  # noqa: BLE001
        pass


def main() -> int:
    try:
        ev = json.loads(sys.stdin.read() or "{}")
    except Exception:  # noqa: BLE001
        return _allow()

    session_id = ev.get("session_id", "") or ""

    # A headless worker (`claude -p` started by engine/agent.py or freeroam) is not the
    # orchestrator: continuous mode is the CREW's obligation, and holding a worker's Stop only
    # makes it re-plan the hunt it was never given. Seen 2026-12-08: a deep-hunter run under
    # CBH_HUNT_MODE=on took 8 model calls / 524k tokens to answer a 3-line question, ending
    # "no workers spawned". Subagents never reach this hook (they fire SubagentStop).
    if (os.environ.get("CBH_AGENT_ROLE") or "").strip().lower() == "worker":
        return _allow()

    try:
        from hunt_mode import armed, armed_since  # type: ignore
        if not armed(session_id, ev.get("transcript_path", "")):
            return _allow()          # not hunting: ending is none of this hook's business
        since = armed_since(session_id)
    except Exception:  # noqa: BLE001
        return _allow()

    try:
        from hunt_mode import engagement_dir  # type: ignore
        import stop_gate as sg  # type: ignore
    except Exception:  # noqa: BLE001
        return _allow()

    # The engagement comes from the cwd OR the one this session recorded. The cwd alone
    # let the gate wave a hunt through whenever a `cd` had left the main thread at the
    # repo root (2026-11-20: three empty slots, four questions to the operator).
    project = engagement_dir(session_id, str(ev.get("cwd") or ""))
    log_permission_gaps(ev)

    # A FULL crew: the orchestrator has nothing to dispatch until a worker hands back,
    # and the hand-back wakes the session by itself. Blocking here only buys a turn
    # that says "still waiting" — measured 2026-11-20: 35 such turns, 12.3M input
    # tokens, and a context compaction 46 minutes into the hunt. Not counted as a
    # block. A crew with a free slot is still pushed: that slot is the next vector.
    live, cap = crew_state(ev, project) if project is not None else (0, 0)
    eng_name = project.name if project is not None else ""
    if live > 0 and cap > 0 and live >= cap:
        log_decision(session_id, eng_name, "allow-crew-full", live=live, cap=cap)
        return _allow()

    verdict = sg.assess(project, since)
    if verdict["allow"]:
        log_decision(session_id, eng_name, "allow-verdict", reason=verdict.get("reason", ""))
        return _allow()

    # The ceiling is per engagement: continuous mode raises it far out of the way,
    # but never removes it — an operator who walked away must not come back to a
    # session that spent the night arguing with itself.
    ceiling = sg.max_blocks(project)
    continuous = bool((verdict.get("continuous") or {}).get("on"))
    already = sg.blocks_so_far(session_id)
    if already >= ceiling:
        # Pushed enough. Past this point the gate is noise, and a gate that cannot
        # be escaped stops being a check and starts being a bill.
        tail = ("continuous mode is still on — re-arm with /hunt to carry on."
                if continuous else
                "If the target really is exhausted, say so with the ledger to back it.")
        print(json.dumps({"systemMessage":
                          f"stop-gate: pushed {already}x on {verdict['engagement']} "
                          f"(ceiling {ceiling}) — standing down. " + tail}))
        log_decision(session_id, eng_name, "allow-ceiling", blocks=already, ceiling=ceiling)
        return _allow()

    pct = quota_left()
    if pct is not None and pct < QUOTA_STOP_PCT:
        log_decision(session_id, eng_name, "allow-quota", pct=round(pct, 1), live=live, cap=cap)
        print(json.dumps({"systemMessage":
                          f"stop-gate: the Claude plan has {pct:.0f}% left in its tighter window "
                          "— standing down until it resets. Continuous mode is still on."}))
        return _allow()

    from datetime import datetime, timezone  # noqa: PLC0415
    idle = _load_idle()
    mine = idle.get(session_id) or {}
    streak = 0
    if mine.get("last_block"):
        acted = tool_calls_since(str(ev.get("transcript_path") or ""), mine["last_block"])
        streak = 0 if acted else int(mine.get("streak") or 0) + 1
    if streak >= (IDLE_BLOCKS if live > 0 else IDLE_BLOCKS_EMPTY):
        idle[session_id] = {"last_block": mine.get("last_block"), "streak": streak}
        _save_idle(idle)
        log_decision(session_id, eng_name, "allow-idle", streak=streak, live=live, cap=cap)
        print(json.dumps({"systemMessage":
                          f"stop-gate: {streak} pushes on {verdict['engagement']} answered with "
                          "no tool call — standing down until the session acts again. "
                          "Continuous mode is still on; a hand-back or the operator's next "
                          "message resumes it."}))
        return _allow()

    sg.record_block(session_id)
    idle[session_id] = {"last_block": datetime.now(timezone.utc).isoformat(timespec="milliseconds")
                        .replace("+00:00", "Z"), "streak": streak}
    _save_idle(idle)
    log_decision(session_id, eng_name, "block", live=live, cap=cap, blocks=already + 1,
                 streak=streak)
    free = max(0, cap - live) if cap else 0
    crew_line = (f"CREW: {live} of {cap} worker slot(s) busy — {free} free. Fill them now: "
                 f"`cbh autohunt {verdict['engagement']}` prints one brief per free slot with the "
                 "holds already subtracted; spawn every lane it prints, in ONE message. If it "
                 "prints none, that free slot is a census: ONE scout on the next 15–30 in-scope "
                 "hosts below. The cap already reflects the plan's quota — do not hold a slot "
                 "for the reset, for a scout's leads, or for an answer from the operator: a "
                 "question to the operator is one parked item, asked once, and the rest of the "
                 "queue keeps moving."
                 if cap else "")
    lanes = refill_lines(ev, project) if (project is not None and cap) else ""
    if lanes:
        crew_line = (crew_line + "\n" + lanes) if crew_line else lanes
    try:
        import cleanup  # type: ignore
        cl = cleanup.summary_line(project)
    except Exception:  # noqa: BLE001
        cl = ""
    if cl:
        crew_line = (cl + " One slot goes to it now.\n" + crew_line) if crew_line else cl
    if streak > 0 and cap:
        idle_line = (f"Your last answer fired nothing and {live} worker(s) are running"
                     + (" — with none running, nothing will wake this hunt but you. "
                        if live == 0 else ". ")
                     + "Answer with the spawn, not with a status line.")
        crew_line = idle_line + "\n" + crew_line
    print(json.dumps({
        "decision": "block",
        "reason": ((crew_line + "\n\n") if crew_line else "") + sg.block_message(verdict) +
                  f"\n\n(stop-gate {already + 1}/{ceiling} — after that it stands down. "
                  f"The operator can end the session at any time; this only refuses the "
                  f"agent's own decision to stop.)",
    }))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:  # noqa: BLE001
        sys.exit(0)
