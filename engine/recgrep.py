#!/usr/bin/env python3
"""recgrep — search the engagement's own record without flooding the context.

`cbh recgrep <pattern> [path ...]`

Why: on session a159e3bf (webmail1, 2026-12-07) the record a lane must consult —
`hosts/<host>.md` scan-logs up to 353 KB, a 1.5 MB `notes.md`, the funnel tiers — was 7 M of
the 10.7 M characters of worker tool output, against ~1 M for every request fired at the
target. The usual shape was `grep -n -i -- '<route>' hosts/<host>.md | head -30`: the scan-log
rows are table lines of 1-3 KB each, so thirty of them hit the client's 30 000-character
output cap, and 97 outputs were cut there. Each of those stays in the lane's context and is
re-read on every later call.

What this does instead: one hit per matching line, the line cut to a window around the
match (`--width`, default 240), at most `--max` hits (default 40), and when there are more,
a per-file count so the next query can be narrowed. Nothing is hidden silently: the header
says how many lines matched and how many were printed. `--full <file>:<line>` prints one
whole line when the window is not enough.

Default paths are the record: hosts/, notes.md, leads/, primitives/, findings/,
blocked-tests/. Read-only; sends nothing.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

RECORD = ["hosts", "notes.md", "leads", "primitives", "findings", "blocked-tests"]
SUFFIXES = {".md", ".txt", ".json", ".jsonl", ".yaml", ".yml"}


def _engagement(explicit: str = "") -> Path | None:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        import lead_queue as LQ  # type: ignore
        return LQ.resolve_engagement(explicit or "")
    except Exception:  # noqa: BLE001
        return None


def _files(root: Path, paths: list[str]) -> list[Path]:
    out: list[Path] = []
    for p in paths or RECORD:
        q = Path(p)
        if not q.is_absolute():
            q = root / p
        if q.is_file():
            out.append(q)
        elif q.is_dir():
            out.extend(sorted(f for f in q.rglob("*")
                              if f.is_file() and f.suffix in SUFFIXES))
    return out


def _window(line: str, m: re.Match, width: int) -> str:
    line = line.rstrip("\n")
    if len(line) <= width:
        return line
    start = max(0, m.start() - width // 3)
    end = min(len(line), start + width)
    start = max(0, end - width)
    return ("…" if start else "") + line[start:end] + ("…" if end < len(line) else "")


def search(root: Path, pattern: str, paths: list[str], *, fixed: bool = False,
           case: bool = False, width: int = 240, limit: int = 40) -> tuple[list[str], dict, int]:
    flags = 0 if case else re.I
    rx = re.compile(re.escape(pattern) if fixed else pattern, flags)
    shown: list[str] = []
    per_file: dict[str, int] = {}
    total = 0
    for f in _files(root, paths):
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = os.path.relpath(f, root)
        for n, line in enumerate(text.splitlines(), 1):
            m = rx.search(line)
            if not m:
                continue
            total += 1
            per_file[rel] = per_file.get(rel, 0) + 1
            if len(shown) < limit:
                shown.append(f"{rel}:{n}: {_window(line, m, width)}")
    return shown, per_file, total


def full_line(root: Path, spec: str) -> str:
    path, _, num = spec.rpartition(":")
    f = Path(path) if Path(path).is_absolute() else root / path
    lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
    return lines[int(num) - 1]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cbh recgrep", description=__doc__.splitlines()[0])
    ap.add_argument("pattern", nargs="?", default="", help="regex (case-insensitive); -F for a literal")
    ap.add_argument("paths", nargs="*", help="files/dirs relative to the engagement (default: the record)")
    ap.add_argument("-F", "--fixed", action="store_true", help="pattern is a literal string")
    ap.add_argument("-s", "--case-sensitive", action="store_true")
    ap.add_argument("--width", type=int, default=240, help="characters of each line to print")
    ap.add_argument("--max", type=int, default=40, help="hits to print")
    ap.add_argument("--engagement", default="", help="default: CBH_PROJECT, else the folder you are in")
    ap.add_argument("--full", default="", help="print one whole line: <file>:<line>")
    a = ap.parse_args(argv)
    root = _engagement(a.engagement)
    if root is None:
        print("recgrep: no engagement resolved — set CBH_PROJECT or pass --engagement",
              file=sys.stderr)
        return 2
    if a.full:
        print(full_line(root, a.full))
        return 0
    if not a.pattern:
        ap.error("a pattern is required")
    try:
        shown, per_file, total = search(root, a.pattern, a.paths, fixed=a.fixed,
                                        case=a.case_sensitive, width=a.width, limit=a.max)
    except re.error as e:
        print(f"recgrep: bad regex ({e}); use -F for a literal", file=sys.stderr)
        return 2
    print(f"# {total} matching line(s) in {len(per_file)} file(s); showing {len(shown)}, "
          f"each cut to {a.width} chars (`--full <file>:<line>` for one whole line)")
    print("\n".join(shown))
    if total > len(shown):
        rest = sorted(per_file.items(), key=lambda kv: -kv[1])
        print(f"# {total - len(shown)} more — narrow the pattern or the path. Hits per file:")
        print("  " + " · ".join(f"{k} {v}" for k, v in rest[:15])
              + (f" · …{len(rest) - 15} more file(s)" if len(rest) > 15 else ""))
    return 0 if total else 1


if __name__ == "__main__":
    raise SystemExit(main())
