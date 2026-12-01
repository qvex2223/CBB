#!/usr/bin/env python3
"""path-hint — PostToolUse / PostToolUseFailure on Bash: a missing funnel file, resolved.

When a command reports `<tier>/<slug>.md: No such file or directory` for a lead,
primitive, finding, blocked-test or host log, this hook answers in the same turn with what
the record holds instead (engine/funnel_resolve.py): the file `--demote` renamed it to, the
item whose `**Chain:**` line GIVES that slug, a near-spelling, or where it is cited.

Session a88836f2 (2026-11-30): 44 worker results were exactly this error, and each lane
then spent further calls finding out the brief had named a capability slug or a renamed
file. A hint changes nothing the agent did; it never blocks, and any internal error exits 0.
Delivery: stderr + exit 2, the same channel scripts/mcp-hint.py uses.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))

MISSING_RE = re.compile(
    r"(?P<path>[^\s:'\"`]*(?:leads|primitives|findings|blocked-tests|hosts)/[A-Za-z0-9._/-]+?\.md)"
    r"['\"`]?:?\s*(?:No such file or directory|cannot access|can't read)", re.I)
MISSING_RE2 = re.compile(
    r"(?:cannot access|can't read|cannot open)\s+['\"`]?"
    r"(?P<path>[^\s:'\"`]*(?:leads|primitives|findings|blocked-tests|hosts)/[A-Za-z0-9._/-]+?\.md)", re.I)
MAX_PATHS = 6


def _text(v) -> str:
    if isinstance(v, str):
        return v
    if isinstance(v, dict):
        return "\n".join(_text(x) for x in v.values())
    if isinstance(v, list):
        return "\n".join(_text(x) for x in v)
    return ""


def _engagement(ev: dict, path: str) -> tuple[Path | None, str]:
    """(engagement dir, path relative to it)."""
    p = Path(path)
    m = re.search(r"(.*/Targets/(?:[^/]+/)*?)((?:leads|primitives|findings|blocked-tests|hosts)/.+)$",
                  str(p if p.is_absolute() else Path(str(ev.get("cwd") or ".")) / p))
    if m and Path(m.group(1)).is_dir() and (Path(m.group(1)) / "scope.md").exists():
        return Path(m.group(1)), m.group(2)
    try:
        from hunt_mode import engagement_dir  # type: ignore
        eng = engagement_dir(ev.get("session_id", ""), str(ev.get("cwd") or ""))
    except Exception:  # noqa: BLE001
        eng = None
    rel = re.search(r"((?:leads|primitives|findings|blocked-tests|hosts)/.+)$", path)
    return (Path(eng) if eng else None), (rel.group(1) if rel else path)


def main() -> int:
    ev = json.loads(sys.stdin.read() or "{}")
    if ev.get("tool_name") != "Bash":
        return 0
    body = _text(ev.get("tool_response")) + "\n" + str(ev.get("tool_error") or "")
    if "No such file" not in body and "cannot access" not in body and "can't read" not in body:
        return 0
    paths = list(dict.fromkeys(m.group("path") for rx in (MISSING_RE, MISSING_RE2)
                               for m in rx.finditer(body)))[:MAX_PATHS]
    if not paths:
        return 0
    import funnel_resolve as FR  # type: ignore
    notes = []
    for raw in paths:
        eng, rel = _engagement(ev, raw)
        if eng is None:
            continue
        found = FR.resolve(eng, rel)
        if found:
            notes.append(FR.describe(rel, found))
    if not notes:
        return 0
    print("PATH HINT — the record names these differently:\n" + "\n".join(notes), file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:  # noqa: BLE001 - a broken hint must never block the session
        sys.exit(0)
