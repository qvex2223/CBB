#!/usr/bin/env python3
"""
lane-budget — PreToolUse hook: a worker lane writes its record before it runs out of turns.

A worker that reaches its turn ceiling mid-vector ends without a word in `hosts/`,
`leads/` or its report: whatever it learned dies with the transcript. The ceiling itself
is not visible to the worker, so nothing in a role file can make it stop in time.
This hook counts the tool calls of each worker lane (by Claude Code's `agent_id`, or
CBH_LANE_ID for CLI workers) and acts at two points:

  * checkpoint (default 80 % of the budget) — ONE deny, whatever the tool, whose reason
    tells the lane to write its record now (hosts/<host>.md, leads/primitives/findings,
    a three-line state of the vector) and then go on. The very next call is allowed: the
    deny is a message, not a stop.
  * ceiling (100 %) — only when CBH_LANE_HARD=1: calls that fire a request are denied
    (crew-gate's own `fires_request`), so the lane can still write and report but sends
    nothing new. Off by default: a hard stop on sends is a decision for the operator.

The orchestrator is never counted (no agent_id, no CBH_AGENT_ROLE=worker).

Budget: CBH_LANE_BUDGET=<tool calls> (default 120), CBH_LANE_CHECKPOINT=<0..1> (0.8).
Off: CBH_LANE_BUDGET=off. Counters live in <memory>/lane-budget/<lane>.json and are
pruned after a day. This hook changes no gate, scope or pacing decision: it only adds a
deny of its own, once, and (opt-in) at the ceiling.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))

# A brief states ~40 tool calls, and the lanes killed on 2026-11-11 were at 77, 63 and 61
# with their work lost. At 120 the checkpoint lands at 96 — after every one of those
# deaths, so the reminder would never have fired. 60 puts it at 48, just past the stated
# brief, which is where a lane still has calls left to write its record with.
DEFAULT_BUDGET = 60
DEFAULT_CHECKPOINT = 0.8
# A lane cannot see its own counter, and the budget in its brief is a number it read once.
# Every PROGRESS_EVERY calls the hook hands it one line of fact — calls used of the budget,
# minutes since its first call — as `additionalContext`, so the lane decides for itself
# whether to go deeper or write up. No order in it: the checkpoint deny is the only nudge.
# Off: CBH_LANE_PROGRESS_EVERY=0. Cost: one ~25-token line per 5 calls (a 2 800-call
# session adds ~560 lines across all its lanes).
DEFAULT_PROGRESS_EVERY = 5
PRUNE_AFTER = 24 * 3600
_SAFE = re.compile(r"[^A-Za-z0-9_.-]")


def _event() -> dict:
    try:
        return json.loads(sys.stdin.read() or "{}")
    except Exception:  # noqa: BLE001
        return {}


def lane_id(ev: dict, env=None) -> str:
    env = os.environ if env is None else env
    aid = str(ev.get("agent_id") or "").strip()
    if aid:
        return aid
    if (env.get("CBH_AGENT_ROLE") or "").strip().lower() == "worker":
        return (env.get("CBH_LANE_ID") or f"worker-{os.getppid()}").strip()
    return ""


def budget(env=None) -> tuple[int, float] | None:
    env = os.environ if env is None else env
    raw = (env.get("CBH_LANE_BUDGET") or "").strip().lower()
    if raw in ("off", "0", "false", "no"):
        return None
    try:
        total = int(raw) if raw else DEFAULT_BUDGET
    except ValueError:
        total = DEFAULT_BUDGET
    try:
        frac = float(env.get("CBH_LANE_CHECKPOINT") or DEFAULT_CHECKPOINT)
    except ValueError:
        frac = DEFAULT_CHECKPOINT
    frac = min(max(frac, 0.1), 1.0)
    return max(total, 1), frac


def state_dir(env=None) -> Path:
    env = os.environ if env is None else env
    explicit = env.get("CBH_LANE_BUDGET_DIR")
    if explicit:
        d = Path(explicit)
    else:
        try:
            from memory import resolve_dir  # type: ignore
            d = resolve_dir() / "lane-budget"
        except Exception:  # noqa: BLE001
            d = Path.home() / ".cbh" / "lane-budget"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _prune(d: Path, now: float) -> None:
    for p in d.glob("*.json"):
        try:
            if now - p.stat().st_mtime > PRUNE_AFTER:
                p.unlink()
        except OSError:
            pass


def bump(d: Path, lane: str, now: float | None = None) -> dict:
    """Count one call for `lane`; return its state. flock'd so parallel calls don't race."""
    import fcntl
    now = time.time() if now is None else now
    path = d / (_SAFE.sub("_", lane)[:120] + ".json")
    with open(path, "a+", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        fh.seek(0)
        try:
            st = json.loads(fh.read() or "{}")
        except ValueError:
            st = {}
        st["calls"] = int(st.get("calls") or 0) + 1
        st.setdefault("started", now)
        st["last"] = now
        fh.seek(0)
        fh.truncate()
        fh.write(json.dumps(st))
        fh.flush()
        fcntl.flock(fh, fcntl.LOCK_UN)
    return st


def mark(d: Path, lane: str, key: str) -> None:
    """Set one flag on the lane's state. Under the SAME flock `bump` takes: a bare
    read-modify-write here raced a parallel `bump` and threw its increment away, which
    let the checkpoint fire twice (the flag was written onto a stale copy)."""
    import fcntl
    path = d / (_SAFE.sub("_", lane)[:120] + ".json")
    try:
        fh = open(path, "a+", encoding="utf-8")
    except OSError:
        return
    with fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        fh.seek(0)
        try:
            st = json.loads(fh.read() or "{}")
        except ValueError:
            st = {}
        st[key] = True
        fh.seek(0)
        fh.truncate()
        fh.write(json.dumps(st))
        fh.flush()
        fcntl.flock(fh, fcntl.LOCK_UN)


def _fires_request(ev: dict) -> bool:
    try:
        spec = importlib.util.spec_from_file_location("crew_gate", REPO / "scripts" / "crew-gate.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        return bool(mod.fires_request(ev))
    except Exception:  # noqa: BLE001
        return False


def _deny(reason: str) -> int:
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}))
    return 0


def checkpoint_text(calls: int, total: int) -> str:
    return (
        f"LANE BUDGET CHECKPOINT: {calls} of about {total} tool calls used. This is not a stop. "
        "Before the next call, write your record so nothing is lost if the lane ends early: "
        "append what you sent and saw to hosts/<host>.md; write any lead/primitive/finding you "
        "hold as its own file; add three lines to your report — vector, state (proven / refuted "
        "/ open), next request. Then repeat the call you were about to make."
    )


def ceiling_text(calls: int, total: int) -> str:
    return (
        f"LANE BUDGET SPENT: {calls} of {total} tool calls. No new requests from this lane "
        "(CBH_LANE_HARD=1). Write the record and return your report; the orchestrator decides "
        "whether a fresh lane continues the vector."
    )


def progress_every(env=None) -> int:
    env = os.environ if env is None else env
    raw = (env.get("CBH_LANE_PROGRESS_EVERY") or "").strip()
    try:
        return max(0, int(raw)) if raw else DEFAULT_PROGRESS_EVERY
    except ValueError:
        return DEFAULT_PROGRESS_EVERY


def progress_text(calls: int, total: int, started: float, now: float) -> str:
    mins = max(0, int((now - started) // 60))
    over = f", {calls - total} past it" if calls > total else ""
    return f"lane: {calls} of ~{total} tool calls used{over}; {mins} min since its first call."


def evaluate(ev: dict, env=None, d: Path | None = None,
             now: float | None = None) -> tuple[str | None, str | None]:
    """(deny reason, progress line) for one call; either may be None."""
    env = os.environ if env is None else env
    lane = lane_id(ev, env)
    if not lane:
        return None, None
    b = budget(env)
    if b is None:
        return None, None
    total, frac = b
    d = d or state_dir(env)
    now = time.time() if now is None else now
    _prune(d, now)
    st = bump(d, lane, now)
    calls = st["calls"]
    if calls >= max(1, int(total * frac)) and not st.get("checkpointed"):
        mark(d, lane, "checkpointed")
        return checkpoint_text(calls, total), None
    hard = (env.get("CBH_LANE_HARD") or "").strip().lower() in ("1", "on", "true", "yes")
    if hard and calls > total and _fires_request(ev):
        return ceiling_text(calls, total), None
    every = progress_every(env)
    if every and calls % every == 0:
        return None, progress_text(calls, total, float(st.get("started") or now), now)
    return None, None


def decide(ev: dict, env=None, d: Path | None = None, now: float | None = None) -> str | None:
    """Return the deny reason, or None to allow."""
    return evaluate(ev, env, d, now)[0]


def main() -> int:
    ev = _event()
    reason, progress = evaluate(ev)
    if reason:
        return _deny(reason)
    if progress:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": progress}}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:  # noqa: BLE001 — a broken counter must never block a lane
        raise SystemExit(0)
