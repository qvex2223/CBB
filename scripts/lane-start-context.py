#!/usr/bin/env python3
"""lane-start-context — SubagentStart hook: what a new lane should know before its first call.

Claude Code hands a SubagentStart hook's `additionalContext` to the SUBAGENT itself, so this
reaches the worker without blocking a spawn and without touching the orchestrator's batch.
It adds two things, each only when there is something to say:

  1. Funnel paths in the brief that do not exist, resolved from the record
     (engine/funnel_resolve.py) — the 44 `No such file` results of session a88836f2 were
     capability slugs, `--demote` renames and near-spellings.
  2. Hosts this lane shares with lanes already running in this session. 2026-11-30: one lane
     stalled because a sibling held the same host's browser profile, and another edited the
     very item a new lane had just been dispatched on. Hosts that EVERY lane names (shared
     login/mint infrastructure) are not reported.

Input: agent_id, agent_type, session_id, transcript_path, cwd. The brief is read from the
lane's own transcript (`<session>/subagents/agent-<id>.jsonl`, first user message), waited
for briefly. Never blocks; any error exits 0 with no output.
"""
from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))

ROLES = {"deep-hunter", "scout", "refuter"}
HOST_RE = re.compile(r"(?<![\w.@/-])((?:[a-z0-9-]+\.)+(?:ru|com|net|org|io|kz|su|pro|team|cloud|app|dev|me|tech))\b", re.I)
WAIT_S = 3.0


def _first_user_text(jsonl: Path) -> str:
    try:
        with jsonl.open(errors="replace") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except Exception:  # noqa: BLE001
                    continue
                if row.get("type") != "user":
                    continue
                c = (row.get("message") or {}).get("content")
                if isinstance(c, str):
                    return c
                if isinstance(c, list):
                    return "\n".join(b.get("text", "") for b in c if isinstance(b, dict))
    except OSError:
        pass
    return ""


def _brief(subagents: Path, agent_id: str) -> str:
    jsonl = subagents / f"agent-{agent_id}.jsonl"
    deadline = time.time() + WAIT_S
    while time.time() < deadline:
        t = _first_user_text(jsonl)
        if t:
            return t
        time.sleep(0.2)
    return ""


def _hosts(text: str) -> set[str]:
    """The hosts a brief is ABOUT: named 3+ times, or in its opening (the lane statement).

    A brief names many hosts in passing — login hops, citations of other items — and
    reporting every one of those as a collision buried the real ones.
    """
    from collections import Counter
    text = text or ""
    counts = Counter(h.lower() for h in HOST_RE.findall(text))
    head = {h.lower() for h in HOST_RE.findall(text[:800])}
    hs = {h for h, n in counts.items() if n >= 3} | head
    # a bare parent (`webmail.example`) beside its own subdomains is the estate, not a host
    return {h for h in hs if not any(o != h and o.endswith("." + h) for o in hs)}


def main() -> int:
    ev = json.loads(sys.stdin.read() or "{}")
    if str(ev.get("agent_type") or "") not in ROLES:
        return 0
    tp, sid, aid = ev.get("transcript_path") or "", ev.get("session_id") or "", ev.get("agent_id") or ""
    if not (tp and sid and aid):
        return 0
    subagents = Path(tp).parent / sid / "subagents"
    brief = _brief(subagents, aid)
    if not brief:
        return 0
    notes: list[str] = []

    # 1. funnel paths that do not exist
    eng = None
    try:
        from hunt_mode import engagement_dir  # type: ignore
        eng = engagement_dir(sid, str(ev.get("cwd") or ""))
    except Exception:  # noqa: BLE001
        eng = None
    if eng:
        import funnel_resolve as FR  # type: ignore
        seen: set[str] = set()
        for m in FR.REF_RE.finditer(brief):
            rel = m.group(1)
            if rel in seen or (Path(eng) / rel).exists():
                continue
            seen.add(rel)
            found = FR.resolve(Path(eng), rel)
            if found:
                notes.append(FR.describe(rel, found))
        if notes:
            notes.insert(0, "Funnel paths your brief names that do not exist — use these instead:")

    # 2. hosts shared with lanes still running
    mine = _hosts(brief)
    if mine:
        try:
            import crew  # type: ignore
            stale = crew.STALE_WORKER_MINUTES * 60
        except Exception:  # noqa: BLE001
            stale = 20 * 60
        now = time.time()
        others: list[tuple[str, set[str]]] = []
        for meta_path in sorted(subagents.glob("*.meta.json")):
            if meta_path.name == f"agent-{aid}.meta.json":
                continue
            try:
                meta = json.loads(meta_path.read_text())
            except Exception:  # noqa: BLE001
                continue
            if meta.get("finished") or meta.get("stoppedByUser"):
                continue
            jl = meta_path.with_name(meta_path.name.replace(".meta.json", ".jsonl"))
            try:
                if now - jl.stat().st_mtime > stale:
                    continue
            except OSError:
                continue
            others.append((str(meta.get("description") or meta_path.stem)[:60],
                           _hosts(_first_user_text(jl))))
        if others:
            everywhere = set.intersection(*[h for _, h in others]) if len(others) >= 3 else set()
            rows = []
            for desc, hs in others:
                shared = sorted((mine & hs) - everywhere)
                if shared:
                    rows.append(f"    {', '.join(shared[:5])}  —  running lane \"{desc}\"")
            if rows:
                notes.append("Hosts you share with lanes already running — do not change shared "
                             "state there (object access, privacy toggles, sessions, the browser "
                             "profile) without checking their record first; if a browser lane holds "
                             "the host, fire your bbcurl arms first:\n" + "\n".join(rows))
    if not notes:
        return 0
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "SubagentStart",
                                             "additionalContext": "\n\n".join(notes)}}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:  # noqa: BLE001
        sys.exit(0)
