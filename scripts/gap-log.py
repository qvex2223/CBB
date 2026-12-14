#!/usr/bin/env python3
"""gap-log — a refusal becomes a ledger row with its remedy, never a question.

Operator standing order 2026-12-12: the hunt runs unattended. `cbh autonomy` already
says only four things wait for a human; a config refusal is not one of them. So a
refused action is written to `hunt-memory/permission-gaps.jsonl` with what it was for
and what would clear it, and the lane moves on.

Wired on PostToolUseFailure (every tool) and PostToolUse:Bash (a non-zero exit, which
is where our own gates refuse). The auto mode classifier's denials arrive as a tool
RESULT and raise no hook at all — those are picked up by the transcript scan that
`scripts/hunt-stop-gate.py` runs at every Stop.

Never blocks, never fails a tool: every exception exits 0.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))


def main() -> int:
    try:
        ev = json.loads(sys.stdin.read() or "{}")
    except Exception:  # noqa: BLE001
        return 0
    try:
        import permission_gaps  # type: ignore
        permission_gaps.record(ev)
    except Exception:  # noqa: BLE001
        pass
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:  # noqa: BLE001
        sys.exit(0)
