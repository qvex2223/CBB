#!/usr/bin/env python3
"""
crew — how many workers this engagement's own budget can actually feed.

Operator instruction 2026-10-29: "при ханте одной программы запускалось макс
количество агентов, но в разумном количестве". Until now the number was a constant
in prose — "Cap is 3 concurrent workers" in scripts/hunt-arm.py — the same 3 for a
programme that publishes 30 rps and for one still on the 10-second default. One of
those two numbers was always wrong.

The arithmetic, all of it measured in this workspace:

  * `engine/pacing.py::wait_turn` holds its flock ACROSS the sleep, and
    `max_concurrency` is not read in that path at all. So the whole engagement —
    every worker, every concurrent session — shares one serialised budget:

        ceiling_rps = 1 / min_interval_seconds

  * a worker turns over at p50 24 s (measured 2026-10-29 over n=6242 worker turns) and
    fires roughly 1-3 requests per turn, so one worker sustains about
    WORKER_RPS = 0.08 req/s.

  * therefore `ceiling_rps / WORKER_RPS` workers saturate the budget. Past that a
    worker adds no requests at all: it only queues on the flock and spends credits.

Two ceilings then clamp that, and both are measured rather than chosen:

  * MAX_WORKERS = 6 — the ceiling when workers are separate `claude -p` processes
    (`cbh worker`), where the compaction limit below does not apply; each one still
    spends the plan and the orchestrator still merges every result by hand. Where
    workers are in-process `Agent` subagents nothing reaches it: IN_PROCESS_CAP is the
    crew cap and `scripts/agent-gate.py` denies the overflow path.
  * IN_PROCESS_CAP = 3 — in-process `Agent` subagents share THIS session's context
    window, and past three, compaction truncates a worker mid-run while the merge
    silently reads half an answer. That is the ledger-era measurement and it stands.

Finally the quota: the crew spends the same 5-hour plan window the orchestrator needs,
so when that window runs low the crew shrinks instead of draining it and stalling
ordinary work too.

    cbh crew                 # the number for the engagement resolved from cwd/$CBH_PROJECT
    cbh crew --project standoff365/yolk
    cbh crew --json
"""
from __future__ import annotations

import time

import argparse
import json
import os
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

WORKER_RPS = 0.08          # one worker's sustained request rate (p50 24s/turn)
MAX_WORKERS = 6            # separate `cbh worker` processes
IN_PROCESS_CAP = 3         # in-process `Agent` subagents: context compaction
HARD_MAX = 12              # an explicit operator override is still bounded
# Operator directive 2026-11-20: every engagement starts at 6 workers unless its
# profile.json sets "hunt_agents", and the plan's remaining quota walks that number down
# (QUOTA_LADDER). The orchestrator fills every free slot; the number of slots is what
# shrinks. Was 3 flat (directive 2026-11-10). None = derive from the pacing budget.
DEFAULT_HUNT_AGENTS: int | None = 6
# Operator directive 2026-11-10: a client with no crew-gate runs 6 of its own subagents,
# regardless of profile.json and of this plan's quota.
NON_CLAUDE_AGENTS = 6
# (percent of the plan left, at most this many workers) — read top-down, first match.
# The percent is the WORSE of the 5-hour and the 7-day window: either one running out
# stops the orchestrator too.
# None on the top rung = no cut: with half the plan left an operator's "hunt_agents": 8
# stands as written.
QUOTA_LADDER = ((50, None), (40, 5), (30, 4), (20, 3), (10, 2), (0, 1))
# Operator directive 2026-12-12 ("нужно что бы всегда по 6 агентов работало"): the ladder
# no longer walks the crew down on its own. It still PRINTS the cut it would have made, so
# the quota is visible; an engagement that wants the taper back sets
# "hunt_agents_ignore_quota_ladder": false in its own profile.json. The ladder was what
# made a crew of 6 run as 5 and then 4 as the week filled up (363 AGENT GATE denials,
# census 2026-12-12), with the orchestrator reading the cut as "the slot is taken".
# The quota is still finite: when it runs out the crew stops mid-wave rather than tapering.
DEFAULT_IGNORE_QUOTA_LADDER = True
CRITICAL_QUOTA_PCT = 10    # below this the crew is one


def _engagement(project: str = "", start: str = ""):
    """`start` is the directory to resolve from — a hook knows the session's cwd,
    which is not the hook process's own cwd."""
    from pacing import Engagement, find_project_dir  # type: ignore
    if project:
        from paths import targets_root  # type: ignore
        p = Path(targets_root()) / project
        if not p.is_dir():
            raise SystemExit(f"cbh crew: no engagement at {p}")
        return Engagement(p)
    return Engagement(find_project_dir(Path(start) if start else None))


def _quota_windows() -> dict:
    """{"5h": pct_left, "7d": pct_left} for the windows the statusline cache knows.

    A window whose `resets_at` has passed is reported full: the cache is only refreshed
    when the statusline renders, and a stale "95% used" from before the reset must not
    cut the crew to one.
    """
    try:
        import limits  # type: ignore
        rl = limits.claude_plan_limits().get("rate_limits") or {}
    except Exception:  # noqa: BLE001 - an unreadable quota must not block a hunt
        return {}
    import time  # noqa: PLC0415
    out = {}
    for key, label in (("five_hour", "5h"), ("seven_day", "7d")):
        w = rl.get(key) or {}
        used = w.get("used_percentage")
        if used is None:
            continue
        resets = w.get("resets_at")
        if isinstance(resets, (int, float)) and resets < time.time():
            out[label] = 100.0
        else:
            out[label] = max(0.0, 100.0 - float(used))
    return out


def _quota_pct() -> float | None:
    """Percent of the plan still left in the tighter window, or None when unknown.

    It is the same plan the orchestrator needs, so a low reading shrinks the crew:
    the workers and this session draw on one counter.
    """
    w = _quota_windows()
    return min(w.values()) if w else None


def quota_ceiling(pct: float | None) -> int | None:
    """The most workers the remaining quota allows (QUOTA_LADDER), None = no limit known."""
    if pct is None:
        return None
    for floor, n in QUOTA_LADDER:  # n None = no cut at this level
        if pct >= floor:
            return n
    return 1


def _client() -> str:
    """Which agent CLI drives this session — ONE implementation, engine/client.py."""
    try:
        import client as _C  # type: ignore
        return _C.detect()
    except Exception:  # noqa: BLE001 - detection must never block a hunt
        explicit = (os.environ.get("CBH_AGENT") or "").strip().lower()
        if explicit:
            return explicit
        return "claude" if os.environ.get("CLAUDECODE") == "1" else "generic"


def _in_process_workers() -> bool:
    """True when a worker is an in-process `Agent` subagent sharing this context.

    That is what makes IN_PROCESS_CAP binding: three is where compaction starts
    truncating a worker mid-run. A client that spawns its own separate subagents is not
    bound by it, and `engine/client.py` holds that row.
    """
    try:
        import client as _C  # type: ignore
        return _C.detect() == "claude"
    except Exception:  # noqa: BLE001
        return os.environ.get("CLAUDECODE") == "1"


def plan(project: str = "", credits_pct: float | None = -1.0,
         start: str = "") -> dict:
    eng = _engagement(project, start)
    if eng.project_dir is None:
        return {"engagement": None, "agents": 1, "in_process_cap": 1,
                "reason": "no engagement resolved — nothing to size a crew against"}

    interval = eng.min_interval
    ceiling_rps = (1.0 / interval) if interval > 0 else float("inf")
    budget_useful = (MAX_WORKERS if ceiling_rps == float("inf")
                     else max(1, int(ceiling_rps / WORKER_RPS)))

    override = eng.profile.get("hunt_agents")
    try:
        override = int(override) if override is not None else None
    except (TypeError, ValueError):
        override = None

    notes: list[str] = []
    default_used = False
    if _client() != "claude":
        # The engagement's own number still wins. Root AGENTS.md: `"hunt_agents"` in
        # profile.json OVERRIDES any crew number — and this branch returned
        # NON_CLAUDE_AGENTS before it was consulted, so for every non-Claude client the
        # override was silently dropped. It happened to be invisible while both numbers
        # were 6; set an engagement to 3 to protect a fragile target and that client would
        # still have run 6. The number is also a safety knob, not only a speed one.
        agents = NON_CLAUDE_AGENTS if override is None else max(1, min(HARD_MAX, override))
        routed = _in_process_workers()
        if override is None:
            notes.append(f"client {_client()}: always {NON_CLAUDE_AGENTS} subagents, "
                         "no quota-based cut")
            source = f"{_client()}: always {NON_CLAUDE_AGENTS} (operator directive 2026-11-10)"
        else:
            notes.append(f"client {_client()}: no quota-based cut, and the engagement's own "
                         f'"hunt_agents": {override} outranks the client default of '
                         f"{NON_CLAUDE_AGENTS}")
            source = f'"hunt_agents": {override} in profile.json (operator override)'
        if agents > budget_useful:
            notes.append(f"the budget only feeds {budget_useful}: the extra "
                         f"{agents - budget_useful} will queue on the flock without "
                         "adding a single request")
        return {"engagement": eng.name, "agents": agents, "in_process_cap": agents,
                "min_interval_seconds": interval, "ceiling_rps": ceiling_rps,
                "budget_useful": budget_useful, "credits_left_pct": None,
                "source": source,
                "notes": notes, "in_process": routed, "client": _client()}
    if override is None and DEFAULT_HUNT_AGENTS:
        override, default_used = DEFAULT_HUNT_AGENTS, True
    if override is not None:
        agents = max(1, min(HARD_MAX, override))
        source = (f"default {override} (operator directive 2026-11-20; set \"hunt_agents\" "
                  "in profile.json to change)" if default_used
                  else f'"hunt_agents": {override} in profile.json (operator override)')
        if agents > budget_useful:
            notes.append(f"the budget only feeds {budget_useful}: the extra "
                         f"{agents - budget_useful} will queue on the flock without "
                         "adding a single request")
    else:
        agents = min(budget_useful, MAX_WORKERS)
        source = (f"derived: ceiling {ceiling_rps:.2f} req/s "
                  f"(1/{interval}s) / {WORKER_RPS} req/s per worker = {budget_useful}, "
                  f"capped at {MAX_WORKERS}")

    # Operator directive 2026-10-30: every worker is spawned with the `Agent` tool, so
    # the in-process cap IS the crew cap — the old "run the rest as `cbh worker`" overflow
    # went out with the second provider (2026-11-13) and is denied by
    # scripts/agent-gate.py. Past the cap, rotate roles through the queue.
    # An explicit "hunt_agents" is the operator accepting the compaction risk
    # (operator instruction 2026-11-10: speed over the in-process cap).
    routed = _in_process_workers()
    if routed and agents > IN_PROCESS_CAP and isinstance(override, int) and override > 0:
        notes.append(f"operator override above the in-process cap of {IN_PROCESS_CAP}: "
                     "keep each worker's hand-back short (counts + verdict + file paths) "
                     "so compaction cannot truncate the merge")
    elif routed and agents > IN_PROCESS_CAP:
        notes.append(f"subagents run in-process in this session, so the crew is capped at "
                     f"{IN_PROCESS_CAP} (the budget would feed {agents}); cover the rest by "
                     "rotating roles through the queue")
        agents = IN_PROCESS_CAP

    pct = _quota_pct() if credits_pct == -1.0 else credits_pct
    # A client with its own subagents was already returned above, unthrottled: the
    # operator wants no quota-based cut there (2026-11-10).
    ceiling = quota_ceiling(pct)
    # Operator directive 2026-11-23 ("сделай 6 в этой сесии и не уменьшай", with the weekly
    # window about to reset so the quota is spend-it-or-lose-it): an engagement may opt out
    # of the ladder with "hunt_agents_ignore_quota_ladder": true in its profile.json. It is
    # per-engagement on purpose — editing QUOTA_LADDER itself would silently raise the crew
    # on every other engagement and every later session, which is not what was asked. The
    # ladder still prints, so the cut it WOULD have made stays visible in the note.
    ignore_ladder = eng.profile.get("hunt_agents_ignore_quota_ladder")
    ladder_source = '"hunt_agents_ignore_quota_ladder" in profile.json (operator directive 2026-11-23)'
    if ignore_ladder is None:
        ignore_ladder = DEFAULT_IGNORE_QUOTA_LADDER
        ladder_source = ("the workspace default DEFAULT_IGNORE_QUOTA_LADDER (operator "
                         "directive 2026-12-12: always 6; set "
                         '"hunt_agents_ignore_quota_ladder": false in profile.json to '
                         "taper this engagement with the quota)")
    if ceiling is not None and ceiling < agents and ignore_ladder:
        notes.append(f"quota ladder would allow {ceiling}, overridden to {agents} by "
                     + ladder_source
                     + "; the quota is still finite - when it runs "
                     "out the crew stops mid-wave rather than tapering")
        ceiling = None
    if ceiling is not None and ceiling < agents:  # None: top rung or quota unknown
        windows = _quota_windows() if credits_pct == -1.0 else {}
        where = " · ".join(f"{k} {v:.0f}%" for k, v in windows.items()) or f"{pct:.0f}%"
        notes.append(f"Claude plan left: {where} -> at most {ceiling} worker(s) "
                     f"(quota ladder; {agents} with a full plan)"
                     + (" so a hunt does not drain the quota" if pct < CRITICAL_QUOTA_PCT
                        else ""))
        agents = ceiling

    return {"engagement": eng.name, "agents": agents,
            "in_process_cap": (agents if routed and override and agents > IN_PROCESS_CAP
                               else min(agents, IN_PROCESS_CAP)),
            "min_interval_seconds": interval, "ceiling_rps": ceiling_rps,
            "budget_useful": budget_useful, "credits_left_pct": pct,
            "source": source, "notes": notes, "in_process": routed}


def orders_line(project: str = "", start: str = "") -> str:
    """The sentence scripts/hunt-arm.py injects into an armed hunt."""
    try:
        p = plan(project, start=start)
    except Exception:  # noqa: BLE001
        return ("Crew size: 3 concurrent workers (crew sizing unavailable, falling back "
                "to the measured in-process cap).")
    if p.get("engagement") is None:
        n = (NON_CLAUDE_AGENTS if _client() != "claude"
             else DEFAULT_HUNT_AGENTS or IN_PROCESS_CAP)
        return (f"Crew size: {n} concurrent workers by default (operator directive "
                "2026-11-10) — after `/pickup <target>`, run `cbh crew` for that engagement's "
                f"number and launch all of them in ONE message; refill each slot as it frees.")
    out = [f"Crew size for {p['engagement']}: {p['agents']} concurrent worker(s) — "
           f"{p['source']}."]
    if p.get("client", "claude") != "claude":
        out.append(f"Spawn all {p['agents']} as your own parallel subagents, in one message, "
                   "and refill each slot from the queue the moment it hands back.")
    elif p.get("in_process") and p["agents"] > IN_PROCESS_CAP:
        out.append(f"Spawn all {p['agents']} with the `Agent` tool, in one message, and keep "
                   "every slot filled from the queue (operator override above the "
                   f"in-process cap of {IN_PROCESS_CAP}).")
    else:
        out.append(f"Spawn every one with the `Agent` tool (cap {IN_PROCESS_CAP}: past that, "
                   "compaction truncates one mid-run and the merge reads half an answer).")
    for n in p["notes"]:
        out.append(n[0].upper() + n[1:] + ".")
    out.append("More coverage beyond this number = rotate roles through the queue, not "
               "more agents.")
    return " ".join(out)


def brief_line(project: str = "", start: str = "") -> str:
    try:
        p = plan(project, start=start)
    except Exception:  # noqa: BLE001
        return ""
    if p.get("engagement") is None:
        return ""
    extra = " (all via the `Agent` tool)" if p.get("in_process") else ""
    return (f"CREW SIZE: {p['agents']} worker(s) for {p['engagement']}{extra}  ·  "
            f"budget {p['ceiling_rps']:.1f} req/s  ·  detail `cbh crew`")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="cbh crew",
        description="how many workers this engagement's pacing budget can actually feed")
    ap.add_argument("--project", default="", help="engagement name, may be nested")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--refill", action="store_true",
                    help="which lanes the free slots take, in queue order "
                         "(--busy N: how many slots are already filled)")
    ap.add_argument("--busy", type=int, default=0,
                    help="live lanes right now; only the free slots get a lane named")
    a = ap.parse_args(argv)
    if a.refill:
        r = refill_plan({}, a.project)
        if r.get("engagement") is None:
            print("no engagement resolved — nothing to refill")
            return 1
        cap = int(r["cap"])
        free = max(0, cap - max(0, a.busy))
        if a.json:
            print(json.dumps({**r, "live": a.busy, "free": free,
                              "lanes": r["lanes"][:free]}, ensure_ascii=False, indent=1,
                             default=str))
            return 0
        print(f"{r['engagement']}: cap {cap}, {a.busy} busy -> {free} free slot(s)")
        if not free:
            print("  crew full — nothing to dispatch until a lane hands back")
            return 0
        for lane in r["lanes"][:free]:
            reg = (f"  [REGISTER FIRST: {lane['register_first']}]"
                   if lane.get("register_first") else "")
            print(f"  NEXT  {lane['file']}  (score {lane.get('score')}){reg}")
        short = free - len(r["lanes"][:free])
        if short > 0:
            print(f"  {short} free slot(s) with no lead left: that slot is a census — ONE "
                  "scout on the next 15-30 in-scope hosts")
        if r.get("needs_account"):
            print(f"  ({r['needs_account']} item(s) wait on an account — `cbh leads` names "
                  "which, and a programme that allows self-registration gets ONE lane for it)")
        return 0
    p = plan(a.project)
    if a.json:
        print(json.dumps(p, ensure_ascii=False, indent=1, default=str))
        return 0
    if p.get("engagement") is None:
        print(p["reason"])
        return 1
    print(f"engagement        {p['engagement']}")
    print(f"min_interval      {p['min_interval_seconds']}s  ->  ceiling "
          f"{p['ceiling_rps']:.2f} req/s for the WHOLE engagement")
    print(f"worker rate       {WORKER_RPS} req/s each (p50 24s/turn, 1-3 requests)")
    print(f"budget feeds      {p['budget_useful']} worker(s)")
    if p["credits_left_pct"] is not None:
        w = _quota_windows()
        detail = " · ".join(f"{k} {v:.0f}%" for k, v in w.items())
        print(f"Claude plan left     {p['credits_left_pct']:.0f}% (the tighter window"
              f"{': ' + detail if detail else ''}) -> ladder allows "
              f"{quota_ceiling(p['credits_left_pct']) or 'the full crew'}")
    tail = ("all as the client's own subagents" if p.get("client", "claude") != "claude"
            else "all via the `Agent` tool")
    print(f"=> crew           {p['agents']}  ({tail})")
    print(f"   {p['source']}")
    for n in p["notes"]:
        print(f"   note: {n}")
    return 0


# A worker whose transcript has not moved in this long is not a live lane whatever its
# meta file says: a killed agent's meta keeps neither `finished` nor `stoppedByUser`
# (measured 2026-11-13 — two lanes killed at the session's end look exactly like this).
STALE_WORKER_MINUTES = 20


# A lane that has fired nothing for this long is not working: root AGENTS.md calls it dead
# and says to kill it once and give the slot a different lane. It still COUNTS as live
# until STALE_WORKER_MINUTES, because only the operator's own session can kill it — the
# number is what the gate prints next to the lane so the slot is not sat on for 20 minutes.
IDLE_WORKER_MINUTES = 5


def live_worker_rows(ev: dict) -> list[dict]:
    """[{"desc", "idle_min"}] for every worker of this session still running.

    Same source and same staleness rule as `live_workers`, plus how long each lane's
    transcript has been quiet: a slot held by a lane that stopped firing is a slot the
    orchestrator must take back, and it cannot see that from a description alone.
    """
    tp = ev.get("transcript_path") or ""
    sid = ev.get("session_id") or ""
    if not tp or not sid:
        return []
    subagents = Path(tp).parent / sid / "subagents"
    if not subagents.is_dir():
        return []
    now = time.time()
    rows: list[dict] = []
    for meta_path in sorted(subagents.glob("*.meta.json")):
        try:
            meta = json.loads(meta_path.read_text())
        except Exception:  # noqa: BLE001
            continue
        if meta.get("finished") or meta.get("stoppedByUser"):
            continue
        jsonl = meta_path.with_name(meta_path.name.replace(".meta.json", ".jsonl"))
        try:
            idle = (now - jsonl.stat().st_mtime) / 60.0
        except OSError:
            continue
        if idle > STALE_WORKER_MINUTES:
            continue
        rows.append({"desc": str(meta.get("description") or meta_path.stem)[:60],
                     "idle_min": round(idle, 1)})
    return rows


def refill_plan(ev: dict, project: str = "", start: str = "") -> dict:
    """What the orchestrator must do with the slots it is NOT using.

    Reads the cap from `plan()` and the live lanes from `live_worker_rows()`, then names
    the next lanes from the SAME queue `cbh leads` prints, so a free slot arrives with the
    lane already chosen. `dead` is the subset of live lanes quiet past IDLE_WORKER_MINUTES:
    their slots are free in practice and the orchestrator must kill them once (TaskStop)
    rather than wait out STALE_WORKER_MINUTES.
    """
    out: dict = {"cap": 0, "live": 0, "free": 0, "dead": [], "lanes": [], "engagement": None}
    try:
        p = plan(project, start=start)
    except Exception:  # noqa: BLE001
        return out
    if p.get("engagement") is None:
        return out
    rows = live_worker_rows(ev)
    cap = int(p.get("agents") or 0)
    out.update(engagement=p["engagement"], cap=cap, live=len(rows),
               free=max(0, cap - len(rows)),
               dead=[r for r in rows if r["idle_min"] >= IDLE_WORKER_MINUTES])
    want = out["free"] + len(out["dead"])
    if want <= 0:
        return out
    # `lead_queue.scan()` IS what `cbh leads` prints — one ranking, so a free slot and the
    # queue cannot disagree about which lane is next (engine/funnel.py's rule, same as
    # capability.py's one count).
    try:
        import lead_queue  # type: ignore
        eng_dir = lead_queue.resolve_engagement(project) if project else None
        if eng_dir is None:
            from pacing import Engagement, find_project_dir  # type: ignore
            eng_dir = Engagement(find_project_dir(Path(start) if start else None)).project_dir
        q = lead_queue.scan(eng_dir) if eng_dir else {}
    except Exception:  # noqa: BLE001
        q = {}
    for item in list(q.get("open") or [])[:want]:
        if isinstance(item, dict):
            out["lanes"].append({"file": item.get("file"), "score": item.get("score"),
                                 "register_first": item.get("register_first"),
                                 "title": str(item.get("title") or "")[:80]})
    out["needs_account"] = len(q.get("needs_account") or [])
    return out


def live_workers(ev: dict) -> list[str]:
    """The descriptions of this session's workers that are still running.

    Read from the per-agent `*.meta.json` the client writes beside the transcript, which
    is the only record that says whether a worker ENDED: `finished` after a hand-back,
    `stoppedByUser` after a kill. A transcript that has not been appended to for
    STALE_WORKER_MINUTES is treated as ended whatever its meta says, so one crashed lane
    cannot wedge the crew for the rest of the session.
    """
    tp = ev.get("transcript_path") or ""
    sid = ev.get("session_id") or ""
    if not tp or not sid:
        return []
    subagents = Path(tp).parent / sid / "subagents"
    if not subagents.is_dir():
        return []
    now = time.time()
    live: list[str] = []
    for meta_path in sorted(subagents.glob("*.meta.json")):
        try:
            meta = json.loads(meta_path.read_text())
        except Exception:  # noqa: BLE001
            continue
        if meta.get("finished") or meta.get("stoppedByUser"):
            continue
        jsonl = meta_path.with_name(meta_path.name.replace(".meta.json", ".jsonl"))
        try:
            if (now - jsonl.stat().st_mtime) > STALE_WORKER_MINUTES * 60:
                continue
        except OSError:
            continue
        live.append(str(meta.get("description") or meta_path.stem)[:60])
    return live


if __name__ == "__main__":
    sys.exit(main())
