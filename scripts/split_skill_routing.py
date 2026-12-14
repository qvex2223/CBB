#!/usr/bin/env python3
"""Split each skill's long TRIGGER/SKIP `description:` into a short `description:` and a full `routing:`.

Why: the client puts every skill's `description` into EVERY model call of EVERY agent. On
session a159e3bf (webmail1, 2026-12-07) the 68 descriptions were 44 KB of the 57 KB skill
listing, re-read on 3 115 calls — while the routing code (`engine/skill_graph.py`,
`cbh classify`, `cbh/data/skill_index.json`) is what actually matches TRIGGER terms. So the
full text moves to `routing:` (read by the code, never sent to the model) and `description:`
keeps the first TRIGGER clause plus the names the SKIP clause defers to.

Idempotent. Once a SKILL.md has `routing:`, its `description:` is re-derived from it on every
run (edit `routing:`, never `description:`, then re-run). `--check` lists what would
change and exits 1 if anything would. `--dry-run` prints the new descriptions.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SKILLS = REPO / "skills"
DESC_LINE = re.compile(r"^description:[ \t]*(.*)$", re.M)
ROUTING_LINE = re.compile(r"^routing:[ \t]*(.*)$", re.M)
TRIG_MAX = 170
SKIP_MAX = 110


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1]
    return v.replace('\\"', '"')


def _quote(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def short_description(full: str, names: list[str]) -> str:
    m = re.search(r"TRIGGER\s*[—\-:]\s*(.*?)(?=\bSKIP\s*[—\-:]|$)", full, re.S)
    s = re.search(r"\bSKIP\s*[—\-:]\s*(.*)$", full, re.S)
    if not m:
        return full if len(full) <= TRIG_MAX + 60 else full[:TRIG_MAX].rsplit(" ", 1)[0] + "…"
    trig = m.group(1).strip().rstrip(".")
    if len(trig) > TRIG_MAX:
        cut = trig[:TRIG_MAX]
        for sep in ("; ", ". ", ", "):
            i = cut.rfind(sep)
            if i >= 60:
                cut = cut[:i]
                break
        else:
            cut = cut.rsplit(" ", 1)[0]
        trig = cut.rstrip(",;. ") + "…"
    out = f"TRIGGER — {trig}" + ("" if trig.endswith("…") else ".")
    if s:
        seen: list[str] = []
        for n in re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)+|[a-z]+(?=\b)", s.group(1)):
            if n in names and n not in seen:
                seen.append(n)
        if seen:
            out += " SKIP — cases owned by " + ", ".join(seen) + " go there."
        else:
            # No sibling named: keep the SKIP's own first clause, so the model still sees when
            # NOT to load it (bb-methodology, bb-parallel-roles, hunt-misc, security-arsenal).
            clause = re.split(r";\s|\.\s|\.$|\s\(", s.group(1).strip().strip('"'), maxsplit=1)[0].strip()
            if len(clause) > SKIP_MAX:
                clause = clause[:SKIP_MAX].rsplit(" ", 1)[0].rstrip(",;. ") + "…"
            if clause:
                out += f" SKIP — {clause}" + ("" if clause.endswith("…") else ".")
    return out


def plan() -> dict[Path, str]:
    names = sorted(d.name for d in SKILLS.iterdir() if (d / "SKILL.md").is_file())
    changes: dict[Path, str] = {}
    for n in names:
        p = SKILLS / n / "SKILL.md"
        text = p.read_text(encoding="utf-8")
        if not text.startswith("---"):
            continue
        end = text.index("\n---", 3)
        fm, rest = text[:end], text[end:]
        m = DESC_LINE.search(fm)
        if not m:
            continue
        r = ROUTING_LINE.search(fm)
        if r:
            # Already split: the description is DERIVED from routing; re-derive it so an
            # edit to routing (or to this function) cannot leave a stale description behind.
            q = _quote(short_description(_unquote(r.group(1)), names))
            if q != m.group(1):
                changes[p] = fm[:m.start()] + f"description: {q}" + fm[m.end():] + rest
            continue
        raw = m.group(1)
        full = _unquote(raw)
        short = short_description(full, names)
        if len(short) >= len(full):
            continue
        new_fm = fm[:m.start()] + f"description: {_quote(short)}\nrouting: {raw}" + fm[m.end():]
        changes[p] = new_fm + rest
    return changes


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    ch = plan()
    if a.check:
        for p in ch:
            print(f"would rewrite: {p.relative_to(REPO)}")
        return 1 if ch else 0
    for p, t in ch.items():
        if a.dry_run:
            m = DESC_LINE.search(t)
            print(f"{p.parent.name}: {len(m.group(1))} {m.group(1)}")
        else:
            p.write_text(t, encoding="utf-8")
    if not a.dry_run:
        print(f"rewrote {len(ch)} skill(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
