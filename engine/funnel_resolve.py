#!/usr/bin/env python3
"""Where does a funnel path that does not exist actually point?

Session a88836f2 (2026-11-30, 79 lanes): 44 worker tool results were `No such file or
directory` on a `primitives/<slug>.md` the orchestrator's brief had named. 19 distinct
paths, and almost none were typos:

  * a CAPABILITY slug turned into a path — `account-mail-ru-pii-read-from-o2-token` is what
    `primitives/o2-token-is-unscoped-and-not-audience-bound.md` *gives* on its `**Chain:**`
    line, never a file of its own;
  * a file `cbh triage --demote` had renamed (`<slug>-<epoch>.md`);
  * a near-spelling of the real slug (`mail-html-sanitizer-contract` for
    `mail-reader-client-sanitizer-contract`);
  * a slug that only lives as a citation inside other items.

`resolve(eng, rel)` answers with what the record holds, strongest first. agent-gate uses the
STRONG kinds to refuse a brief before a lane is spent on a wrong path; scripts/path-hint.py
hands every kind to a worker the moment its own `wc`/`sed`/`cat` reports the path missing.

    python3 engine/funnel_resolve.py <engagement-dir> primitives/<slug>.md
"""
from __future__ import annotations

import difflib
import re
import sys
from pathlib import Path

TIERS = ("leads", "primitives", "findings", "blocked-tests", "hosts")
REF_RE = re.compile(r"(?<![\w/.-])((?:leads|primitives|findings|blocked-tests|hosts)/[A-Za-z0-9._/-]+?\.md)\b")
# kinds that name the item the author meant, with no judgement left to make
STRONG = ("renamed", "folder-form", "other-tier", "capability")


def _items(eng: Path) -> list[Path]:
    out: list[Path] = []
    for t in TIERS:
        d = eng / t
        if d.is_dir():
            out.extend(p for p in d.rglob("*.md") if "/recon/" not in str(p))
    return out


def _gives(text: str) -> list[str]:
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import capability  # type: ignore
        return capability.chain_parts(text)[1]
    except Exception:  # noqa: BLE001
        m = re.findall(r"^\**Chain:\**.*?gives\s+(.*)$", text, re.M | re.I)
        return re.findall(r"`([^`]+)`", m[-1]) if m else []


def resolve(eng: Path, rel: str, limit: int = 3) -> list[tuple[str, str]]:
    """[(kind, answer)] for a funnel path, strongest kind first; [] when it exists or is unknown."""
    rel = rel.strip().lstrip("./")
    if (eng / rel).exists():
        return []
    parts = rel.split("/")
    tier, name = parts[0], parts[-1]
    stem = name[:-3] if name.endswith(".md") else name
    if tier not in TIERS or not stem:
        return []
    out: list[tuple[str, str]] = []
    items = _items(eng)
    rels = [str(p.relative_to(eng)) for p in items]

    # 1. demoted/renamed: <stem>-<digits>.md in the same tier
    ren = [r for r in rels if r.startswith(f"{tier}/") and
           re.fullmatch(re.escape(stem) + r"-\d{6,}\.md", r.split("/")[-1])]
    out += [("renamed", r) for r in ren[:limit]]
    # 2. folder form
    for cand in (f"{tier}/{stem}/README.md", f"{tier}/{stem}/{stem}.md"):
        if (eng / cand).exists():
            out.append(("folder-form", cand))
    # 3. same slug in another tier
    for t in TIERS:
        if t != tier and (eng / t / f"{stem}.md").exists():
            out.append(("other-tier", f"{t}/{stem}.md"))
    # 4. a capability slug: which item's CURRENT chain line gives it
    givers, citers = [], []
    for p, r in zip(items, rels):
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        if stem in _gives(text):
            givers.append(r)
        elif stem in text:
            citers.append(r)
    out += [("capability", r) for r in givers[:limit]]
    # 5. spelled close to a real item in the same tier
    same = [r for r in rels if r.startswith(f"{tier}/")]
    if not out:
        out += [("near-name", r) for r in difflib.get_close_matches(rel, same, n=limit, cutoff=0.72)]
    # 6. only ever cited inside other items
    out += [("cited-in", r) for r in citers[:limit]]
    return out


def describe(rel: str, found: list[tuple[str, str]]) -> str:
    if not found:
        return f"{rel}: no such item, and nothing in the record names it — a new file, or a wrong slug."
    words = {
        "renamed": "was renamed (cbh triage --demote) to",
        "folder-form": "is a folder-form item:",
        "other-tier": "lives in another tier:",
        "capability": "is a CAPABILITY slug, not a file — the item that gives it is",
        "near-name": "does not exist; the closest real item is",
        "cited-in": "only appears as a citation inside",
    }
    lines = [f"{rel}:"]
    for kind in dict.fromkeys(k for k, _ in found):
        targets = ", ".join(a for k, a in found if k == kind)
        lines.append(f"    {words[kind]} {targets}")
    return "\n".join(lines)


def strong(found: list[tuple[str, str]]) -> bool:
    return any(k in STRONG for k, _ in found)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 2:
        print(__doc__.strip().splitlines()[-1].strip())
        return 2
    eng = Path(argv[0])
    for rel in argv[1:]:
        print(describe(rel, resolve(eng, rel)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
