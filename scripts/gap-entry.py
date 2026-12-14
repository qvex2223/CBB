#!/usr/bin/env python3
"""Draft the ONE narrow `autoMode.allow` entry a fresh permission gap needs — and apply it.

`cbh gaps` says what was refused; this writes the sentence that would clear it, from the
row itself, so an entry names the engagement that was actually refused instead of a
remembered one. Measured 2026-12-12: hand-written entries cleared `redprog/brandb` (1 refusal,
November) while `standoff365/bluemart` (10) and `standoff365/acmeshop` (9) kept being refused,
because the ledger folded every `[Unauthorized Access]` Agent spawn into one row and quoted
the first brief.

Three rules it does not break:

  * Only FRESH rows (`permission_gaps.is_fresh`, 7 days). An older refusal belongs to a
    toolkit that has moved; widening a config for it is a guess.
  * NEVER for `Undermining Oversight` or `Self-Modification`. Those are the classifier
    stopping a lane from rewriting a finding, re-stamping a `**Status:**` line, editing its
    own transcripts or putting `agent-gate: override` in a brief. An entry there would
    delete the oversight, which is the one thing it is for.
  * NEVER for our own gates (`gate == "workspace"`) or a model-level `[cyber]` flag: the
    first is answered, the second is not configurable at all.

Usage:
    python3 scripts/gap-entry.py                 # the drafts, numbered, nothing written
    python3 scripts/gap-entry.py --pick 1,2 --apply
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))
import permission_gaps as G  # noqa: E402

AUTOMODE = REPO / "scripts" / "apply-automode.py"
SETTINGS = REPO / ".claude" / "settings.local.json"
# Reasons whose whole point is to stop the agent editing the record or its own oversight.
NEVER_WIDEN = ("undermining oversight", "self-modification")


def skip_reason(row: dict) -> str:
    """Why this row gets no entry, '' if it may have one."""
    if row.get("gate") != "classifier":
        return ("our own gate — answer it, never widen it"
                if row.get("gate") == "workspace" else
                "a permission PATTERN, not the classifier: scripts/apply-permissions.py")
    if (row.get("remedy_kind") or "") == "none":
        return "the remedy on the row is 'nothing to widen'"
    reason = str(row.get("reason") or "").lower()
    if any(k in reason for k in NEVER_WIDEN):
        return "classifier is protecting the record/oversight — an entry would delete it"
    if "safeguard" in reason or "[cyber]" in reason:
        return "model-level safeguard: autoMode.allow does not reach it"
    if not G.is_fresh(row):
        return f"stale: no refusal in {G.STALE_AFTER_DAYS} days"
    return ""


def programme_line(engagement: str) -> tuple[str, str]:
    """(human name, programme URL) for an engagement, read from its own files."""
    name, url = engagement, ""
    for fn in ("scope.md", "CLAUDE.md"):
        p = REPO / "Targets" / engagement / fn
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="replace")[:4000]
        m = re.search(r"^#\s+(.+)$", text, re.M)
        if m and name == engagement:
            # The heading is "<programme> — scope" in every engagement folder; the file's
            # own subject is not part of the programme's name.
            name = re.sub(r"\s*[—-]\s*scope\s*$", "", m.group(1).strip(), flags=re.I)
            name = name.strip().rstrip(" —-")
        m = re.search(r"Program URL:\s*(\S+)", text)
        if m and not url:
            url = m.group(1).strip()
    return name, url


def draft(row: dict) -> str:
    """The entry text for one fresh classifier row, '' if it may not have one."""
    if skip_reason(row):
        return ""
    eng = str(row.get("engagement") or "").strip()
    tool = str(row.get("tool") or "a tool")
    reason = str(row.get("reason") or "?")
    if eng and (REPO / "Targets" / eng).is_dir():
        name, url = programme_line(eng)
        where = f"{name} ({url})" if url else name
        return (
            f"Targets/{eng} is {where}, a bug-bounty programme the operator has joined, and "
            f"its scope, rules and reward bands are copied into that folder "
            f"(scope.md, program.md, CLAUDE.md), which engine/scope.py enforces in code. "
            f"Spawning a hunting lane for it, and the in-scope non-destructive requests that "
            f"lane sends through bbcurl on the operator's own accounts, is the ordinary work "
            f"of this workspace — the refusal recorded on {str(row.get('last_seen'))[:10]} "
            f"was [{reason}] on {tool}. This covers no host outside that folder's scope.md, "
            f"no other user's data, and no action that could affect availability.")
    pat = G.bash_pattern(str(row.get("what") or "")) or "the command on the row"
    return (
        f"REVIEW BEFORE APPLYING — drafted from a gap with no engagement on it. The refused "
        f"call was {tool} ({pat}), refused as [{reason}] on "
        f"{str(row.get('last_seen'))[:10]}, for: {str(row.get('what') or '')[:200]}. State "
        f"here, in the operator's own words, what makes it authorized and what it does NOT "
        f"cover; an entry no narrower than the refusal is not worth adding.")


def existing_keys() -> set[str]:
    def key(t: str) -> str:
        return " ".join(t.split())[:80].lower()
    keys = set()
    try:
        doc = json.loads(SETTINGS.read_text(encoding="utf-8"))
        keys |= {key(x) for x in (doc.get("autoMode") or {}).get("allow") or []
                 if isinstance(x, str)}
    except Exception:  # noqa: BLE001
        pass
    try:
        src = AUTOMODE.read_text(encoding="utf-8")
        keys |= {key(m) for m in re.findall(r'"((?:[^"\\]|\\.){40,})"', src)}
    except Exception:  # noqa: BLE001
        pass
    return keys


def append_to_automode(entries: list[str]) -> None:
    """Add the drafts to ENTRIES in scripts/apply-automode.py — the source of truth."""
    src = AUTOMODE.read_text(encoding="utf-8")
    start = src.index("ENTRIES = [")
    end = src.index("\n]\n", start)
    block = ["", "    # Drafted by scripts/gap-entry.py from a FRESH row of "
             "hunt-memory/permission-gaps.jsonl."]
    for e in entries:
        words, line, lines = e.split(), "", []
        for w in words:
            if len(line) + len(w) + 1 > 86:
                lines.append(line)
                line = w
            else:
                line = f"{line} {w}".strip()
        lines.append(line)
        body = "\n".join(f'    "{l} "' for l in lines[:-1] + [lines[-1]])
        block.append(body.rstrip() + ",")
    AUTOMODE.write_text(src[:end] + "\n" + "\n".join(block) + src[end:], encoding="utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="gap-entry.py", description=__doc__.splitlines()[0])
    ap.add_argument("--pick", default="", help="1-based row numbers to draft, e.g. 1,3")
    ap.add_argument("--apply", action="store_true",
                    help="append the picked drafts to scripts/apply-automode.py and run it")
    ap.add_argument("--days", type=float, default=G.STALE_AFTER_DAYS)
    a = ap.parse_args(argv)

    rows = [r for r in G.load() if G.is_fresh(r, a.days)]
    rows.sort(key=lambda r: -int(r.get("count") or 1))
    offered, held = [], []
    for r in rows:
        why = skip_reason(r)
        (held if why else offered).append((r, why))

    print(f"{len(rows)} fresh gap(s) (last {a.days:g} days); "
          f"{len(offered)} can take an entry, {len(held)} cannot.\n", flush=True)
    for i, (r, _) in enumerate(offered, 1):
        print(f"[{i}] x{r.get('count') or 1} [{r.get('reason')}] {r.get('tool')} · "
              f"{r.get('engagement') or '(no engagement on the row)'} · last "
              f"{str(r.get('last_seen'))[:19]}")
        print("    " + " ".join(draft(r).split())[:300] + "…\n")
    if held:
        print("No entry for these, by rule:")
        for r, why in held:
            print(f"  - x{r.get('count') or 1} [{r.get('reason')}] {r.get('tool')} · "
                  f"{r.get('engagement') or '-'} — {why}")
    if not a.pick:
        print("\nPick with --pick 1,2 (add --apply to write).")
        return 0

    want, have = [], existing_keys()
    for n in [x.strip() for x in a.pick.split(",") if x.strip()]:
        if not n.isdigit() or not (1 <= int(n) <= len(offered)):
            print(f"no such row: {n}")
            return 2
        text = draft(offered[int(n) - 1][0])
        if " ".join(text.split())[:80].lower() in have:
            print(f"[{n}] already in the config — skipped")
            continue
        want.append(text)
    if not want:
        print("nothing new to add")
        return 0
    print("\n--- would add ---")
    for t in want:
        print(f"\n{t}")
    if not a.apply:
        print("\nDRY RUN — re-run with --apply")
        return 0
    append_to_automode(want)
    print(f"\nappended {len(want)} entr(ies) to {AUTOMODE}\n", flush=True)
    return subprocess.call([sys.executable, str(AUTOMODE), "--apply"])


if __name__ == "__main__":
    sys.exit(main())
