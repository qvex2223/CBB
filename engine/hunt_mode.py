#!/usr/bin/env python3
"""
hunt_mode.py — is this session actually hunting, or just talking?

The skill gate was unconditional, and that was wrong. Forcing `hunt-business-logic`
before a one-off `bbcurl` fired to answer "wait, does that endpoint still 401?" buys
nothing: the operator asked a question, not for a hunt. The gate belongs on *analysis*
— the part where hand-rolling curl instead of loading the skill actually costs bugs.

So the gate is armed, not always-on:

  armed   — a hunt entry point ran this session (`/hunt`, `/autopilot`, `/recon`,
            `/chain`, `/pickup`, `hunt-dispatch`, `bb-methodology`, or any `hunt-*`
            skill), **or the operator said so in plain language** — since 2026-10-15
            `scripts/hunt-arm.py` (UserPromptSubmit) arms on "начни хантить" /
            "start hunting" and disarms on "стоп охота" / "stop hunting", because an
            order to hunt that loads no skill used to leave the stop gate asleep.
            Blocking is live: probing a payment flow loads the payment skill.
  idle    — default. Questions, follow-ups, reading a finding, one-off checks. The
            gate allows everything; nudges stay quiet.

Arming is per session and sticky until the session ends or someone disarms it, so a
question asked in the middle of a hunt does not silently unarm the gate.

CLI:
    python3 engine/hunt_mode.py status [--session <id>]
    python3 engine/hunt_mode.py on     [--session <id>] [--reason ...]
    python3 engine/hunt_mode.py off    [--session <id>]
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# Skills whose presence means "a hunt started". Anything named hunt-* counts too
# (see `is_entry_point`) — loading hunt-idor by hand is starting a hunt.
ENTRY_SKILLS = {
    "hunt", "autopilot", "recon", "chain", "pickup", "surface",
    "hunt-dispatch", "bb-methodology", "bug-bounty", "web2-recon",
}

# Skills that are analysis-of-a-finding, not hunting. Loading /validate to answer
# "is this reportable?" must not arm the gate.
NEUTRAL_SKILLS = {
    "validate", "triage", "report", "remember", "view", "scope", "intel",
    "triage-validation", "report-writing", "bugcrowd-reporting",
    "evidence-hygiene", "memory-gc",
}


def _base() -> Path:
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from memory import resolve_dir  # type: ignore
        return resolve_dir()
    except Exception:  # noqa: BLE001
        return Path(__file__).resolve().parent.parent.parent / "hunt-memory"


def _path(session_id: str) -> Optional[Path]:
    if not session_id:
        return None
    d = _base() / "sessions"
    d.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", session_id)[:80]
    return d / f"mode-{safe}.json"


def is_entry_point(skill: str) -> bool:
    name = (skill or "").split(":")[-1].strip()
    if name in NEUTRAL_SKILLS:
        return False
    return name in ENTRY_SKILLS or name.startswith("hunt-")


def arm(session_id: str, reason: str = "", project_dir=None) -> None:
    p = _path(session_id)
    if not p:
        return
    prev = _state(session_id)
    if not prev.get("armed"):
        doc = {
            "armed": True,
            "reason": reason or "hunt entry point",
            "since": datetime.now(timezone.utc).isoformat(),
        }
        if prev.get("engagement"):
            doc["engagement"] = prev["engagement"]
        p.write_text(json.dumps(doc))
    # already armed: the original reason/timestamp stay; a named engagement still lands
    if project_dir is not None:
        remember_engagement(session_id, project_dir)


def _state(session_id: str) -> dict:
    p = _path(session_id)
    if not p or not p.exists():
        return {}
    try:
        doc = json.loads(p.read_text())
        return doc if isinstance(doc, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def _targets_root() -> Optional[Path]:
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from paths import targets_root  # type: ignore
        return Path(targets_root()).resolve()
    except Exception:  # noqa: BLE001
        return None


def remember_engagement(session_id: str, project_dir) -> None:
    """Record which engagement this session is hunting, so a hook can find it again.

    Every gate used to resolve the engagement from the hook's cwd alone, and the cwd of a
    Claude Code session is wherever the last `cd` left it. Measured 2026-11-20 (session
    9a2b3aba): while the main thread stood inside the engagement folder the stop gate
    blocked 66 times, and the moment a `cd` returned it to the repo root the stop gate,
    the skill gate, the crew gate and the crew cap all resolved no engagement and let
    everything through; the hunt stopped with three empty slots.
    """
    p = _path(session_id)
    if not p or project_dir is None:
        return
    root = _targets_root()
    try:
        here = Path(project_dir).resolve()
        name = str(here.relative_to(root)) if root and root in here.parents else str(here)
    except Exception:  # noqa: BLE001
        return
    doc = _state(session_id)
    _touch_last_engagement(name, session_id)
    if doc.get("engagement") == name:
        return
    doc["engagement"] = name
    try:
        p.write_text(json.dumps(doc))
    except Exception:  # noqa: BLE001
        pass


LAST_ENGAGEMENT_FILE = "last-engagement.json"
LAST_ENGAGEMENT_HOURS = 24


def _touch_last_engagement(name: str, session_id: str) -> None:
    """Every hook call resolves the engagement; rewrite the pointer only when it names
    another engagement or is over ten minutes old."""
    path = _base() / "sessions" / LAST_ENGAGEMENT_FILE
    now = datetime.now(timezone.utc)
    try:
        doc = json.loads(path.read_text())
        if (doc.get("engagement") == name and
                (now - datetime.fromisoformat(doc["at"])).total_seconds() < 600):
            return
    except Exception:  # noqa: BLE001
        pass
    try:
        path.write_text(json.dumps({"engagement": name, "session": session_id,
                                    "at": now.isoformat()}))
    except Exception:  # noqa: BLE001
        pass


def last_engagement(max_hours: float = LAST_ENGAGEMENT_HOURS) -> Optional[Path]:
    """The engagement any session on this box recorded most recently, if it is fresh.

    For the one consumer that starts before a session has armed anything: the Playwright
    MCP server. One engagement at a time is the workspace rule, so the latest one is the
    one a new session will hunt; a stale pointer (> max_hours) is ignored.
    """
    try:
        doc = json.loads((_base() / "sessions" / LAST_ENGAGEMENT_FILE).read_text())
        at = datetime.fromisoformat(doc["at"])
        if (datetime.now(timezone.utc) - at).total_seconds() > max_hours * 3600:
            return None
        name = str(doc.get("engagement") or "")
    except Exception:  # noqa: BLE001
        return None
    root = _targets_root()
    cand = Path(name) if Path(name).is_absolute() else (root / name if root else None)
    return cand if cand is not None and cand.is_dir() else None


def recorded_engagement(session_id: str) -> Optional[Path]:
    """The engagement folder this session recorded, if it still exists."""
    name = str(_state(session_id).get("engagement") or "")
    if not name:
        return None
    cand = Path(name)
    if not cand.is_absolute():
        root = _targets_root()
        if root is None:
            return None
        cand = root / name
    return cand if cand.is_dir() else None


def engagement_dir(session_id: str = "", cwd: str = "") -> Optional[Path]:
    """The engagement a hook should act on: the cwd (or $CBH_PROJECT) first, then the one
    this session recorded. A cwd hit is recorded, so a later `cd ..` does not lose it."""
    here = None
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from pacing import find_project_dir  # type: ignore
        here = find_project_dir(Path(cwd) if cwd else None)
    except Exception:  # noqa: BLE001
        here = None
    # A nested program with no profile.json of its own resolves to its platform hub in
    # find_project_dir; the nearest folder holding scope.md is the engagement.
    root = _targets_root()
    if here is not None and root is not None and not (here / "scope.md").is_file():
        start = Path(cwd).resolve() if cwd else Path.cwd().resolve()
        for d in [start, *start.parents]:
            if d == root or root not in d.parents:
                break
            if (d / "scope.md").is_file():
                here = d
                break
    if here is not None:
        remember_engagement(session_id, here)
        return here
    return recorded_engagement(session_id)


def engagement_in_text(text: str) -> Optional[Path]:
    """The one engagement a hunting order names ("начни хантить standoff365/acmeshop")."""
    root = _targets_root()
    if root is None or not text:
        return None
    low = text.lower()
    found = set()
    for scope in root.glob("**/scope.md"):
        eng = scope.parent
        if "_TEMPLATE" in eng.parts or ".trash" in eng.parts:
            continue
        rel = str(eng.relative_to(root)).lower()
        if rel in low or re.search(rf"(?<![\w.-]){re.escape(eng.name.lower())}(?![\w-])", low):
            found.add(eng)
    # "standoff365/acmeshop" also names the hub folder "standoff365"; keep the deepest.
    found = {e for e in found if not any(e in o.parents for o in found)}
    return next(iter(found)) if len(found) == 1 else None


def disarm(session_id: str) -> None:
    p = _path(session_id)
    if not p:
        return
    p.write_text(json.dumps({
        "armed": False,
        "since": datetime.now(timezone.utc).isoformat(),
    }))


def armed_since(session_id: str = "") -> Optional[float]:
    """Unix time this session entered analysis mode, if the mode file says so.

    The stop gate needs it to ask "did THIS hunt produce anything", rather than
    accepting a finding from three weeks ago as proof that today went well.
    """
    p = _path(session_id)
    if not p or not p.exists():
        return None
    try:
        doc = json.loads(p.read_text())
        if not doc.get("armed"):
            return None
        stamp = doc.get("since")
        if stamp:
            return datetime.fromisoformat(stamp).timestamp()
        return p.stat().st_mtime
    except Exception:  # noqa: BLE001
        return None


def armed(session_id: str = "", transcript_path: str = "") -> bool:
    """True when this session is in analysis mode.

    Env override `CBH_HUNT_MODE=on|off` wins, for a shell that has no session id.
    """
    env = os.environ.get("CBH_HUNT_MODE", "").strip().lower()
    if env in ("on", "1", "true"):
        return True
    if env in ("off", "0", "false"):
        return False

    p = _path(session_id)
    if p and p.exists():
        try:
            state = json.loads(p.read_text())
            if state.get("armed"):
                return True
            if state.get("armed") is False:
                return False  # explicit disarm beats the transcript
        except Exception:  # noqa: BLE001
            pass

    # Second witness: the state file is missing after a resume, but the transcript
    # still shows the hunt that started. Same tail trick as skill_signals.
    if _armed_from_transcript(transcript_path):
        return True

    # Third witness, for sessions that predate this file: skills-<sid>.json was
    # already being written before hunt mode existed, and a session with hunt-idor
    # in it was hunting. Without this, an in-flight hunt started before the change
    # — or any session whose transcript the hook did not pass — silently loses the
    # gate, which is the one failure mode worth spending a file read on.
    try:
        from skill_signals import skills_loaded  # type: ignore
        return any(is_entry_point(s) for s in skills_loaded(session_id, ""))
    except Exception:  # noqa: BLE001
        return False


def _armed_from_transcript(transcript_path: str, tail_bytes: int = 10_000_000) -> bool:
    if not transcript_path:
        return False
    p = Path(transcript_path)
    if not p.exists():
        return False
    try:
        size = p.stat().st_size
        with p.open("rb") as fh:
            if size > tail_bytes:
                fh.seek(size - tail_bytes)
            blob = fh.read().decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return False
    for m in re.finditer(r'"skill"\s*:\s*"([^"]+)"', blob):
        if is_entry_point(m.group(1)):
            return True
    return False


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="hunt_mode")
    ap.add_argument("action", choices=["status", "on", "off"])
    ap.add_argument("--session", default=os.environ.get("CLAUDE_SESSION_ID", ""))
    ap.add_argument("--reason", default="")
    a = ap.parse_args(argv)

    if a.action == "on":
        arm(a.session, a.reason or "manual")
    elif a.action == "off":
        disarm(a.session)

    state = "ARMED (analysis mode — skill gate enforces)" if armed(a.session) \
        else "idle (questions/ad-hoc — skill gate allows)"
    print(f"hunt mode: {state}")
    if not a.session:
        print("  no session id: pass --session or set CBH_HUNT_MODE=on|off")
    return 0


if __name__ == "__main__":
    sys.exit(main())
