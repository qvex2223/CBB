#!/usr/bin/env python3
"""yield_report — requests spent vs what came out of them, per engagement per day.

Written 2026-10-20. Bluemart ran 22 waves and ~2 800 requests before anyone wrote down
"0 Medium+"; a per-day line would have said it at wave 5. This reads only local
files: audit.jsonl (requests) and the mtimes of files in leads/, primitives/,
findings/ (what the requests produced).

Since 2026-12-14 it also reads the model's side: tokens per day from the Claude Code
transcripts, attributed to an engagement by the row's cwd (the nearest folder holding
scope.md, under Targets/) or, for a session that attributed NO row that way, by the
engagement that session recorded (`hunt_mode.recorded_engagement`; read only, nothing is
written). A session whose own cwd rows name two engagements is split between them, not
credited to one.
Requests are not the main cost of a hunt — tokens are — so the headline is finding files
per million tokens beside finding files per thousand requests. A session nothing can tie
to an engagement is left out, never guessed. Duplicated rows (one message id written
twice) are counted once, the same rule as `engine/limits.py`.

usage: yield_report.py [<engagement name>] [--days N]
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))
TIERS = ("leads", "primitives", "findings")
DRY_REQUESTS = 300       # this many requests with no new finding file is a warning


def _day(ts) -> str | None:
    try:
        if isinstance(ts, (int, float)):
            return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).strftime("%Y-%m-%d")
    except Exception:  # noqa: BLE001
        return None


def requests_by_day(memdir: Path):
    out = defaultdict(lambda: defaultdict(int))
    p = memdir / "audit.jsonl"
    if not p.is_file():
        return out
    with p.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                r = json.loads(line)
            except Exception:  # noqa: BLE001
                continue
            d = _day(r.get("timestamp"))
            if d:
                out[r.get("engagement") or "?"][d] += 1
    return out


def _born(f: Path) -> str:
    """When the file was created: date in its name, else birth time, else mtime.

    mtime alone lies — appending one line to an old primitive moves it to today.
    """
    import re
    m = re.match(r"(\d{4}-\d{2}-\d{2})", f.name)
    if m:
        return m.group(1)
    head = "\n".join(f.read_text(encoding="utf-8", errors="replace").splitlines()[:15])
    m = re.search(r"\b(20\d{2}-\d{2}-\d{2})\b", head)
    if m:
        return m.group(1)
    st = f.stat()
    ts = getattr(st, "st_birthtime", None) or st.st_mtime
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")


def outputs_by_day(eng_dir: Path):
    """{day: {tier: n}} — what each day produced, counted by `engine/funnel.py`.

    The `f.stem != f.parent.name` rule this used dropped every folder-form item whose
    write-up is `<slug>/README.md` or `<slug>/finding.md` — the shape `cbh triage
    --demote` leaves behind — so an engagement holding findings printed "findings per 1M
    tokens: 0.00". `funnel.tier_items` is the one definition of what an item is, read by
    `lead_queue` and `stop_gate` both; a count that disagrees with the queue is a bug by
    construction.
    """
    out = defaultdict(lambda: defaultdict(int))
    try:
        import funnel  # type: ignore
    except Exception:  # noqa: BLE001
        funnel = None
    for tier in TIERS:
        d = eng_dir / tier
        if not d.is_dir():
            continue
        if funnel is not None:
            for f in funnel.tier_items(d):
                # Platform drafts sit in the tier beside the items on older engagements.
                if f.name.startswith(("SUBMIT-", "REPORT-", "ANNEX-")):
                    continue
                out[_born(f)][tier] += 1
            continue
        for f in sorted(list(d.glob("*.md")) + list(d.glob("*/*.md"))):
            if f.name.startswith(("SUBMIT-", "REPORT-", "ANNEX-")):
                continue
            if f.parent != d and f.stem != f.parent.name:
                continue  # an extra .md inside an item folder is not a second item
            out[_born(f)][tier] += 1
    return out


def _tok(usage: dict) -> int:
    return sum(int(usage.get(k) or 0) for k in (
        "input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"))


def _eng_of_cwd(cwd: str, root: Path | None) -> Path | None:
    """The engagement folder a transcript row was written from, or None.

    The nearest ancestor of `cwd` that holds `scope.md`, under `root` when `root` names
    this tree. A transcript records the cwd of the machine it ran on, and `root` comes
    from `paths.targets_root()`: when the two disagree (a worktree, a moved checkout, a
    copy of the record) EVERY row failed the `rroot not in d.parents` test and the whole
    cwd rule silently turned off, leaving a figure built entirely from the per-session
    fallback. So a cwd outside `root` is still read, on its own `Targets/<name>/scope.md`
    shape, and only a path with neither mark is unattributable.
    """
    if not cwd:
        return None
    try:
        start = Path(cwd).resolve()
    except OSError:
        return None
    rroot = None
    if root is not None:
        try:
            rroot = root.resolve()
        except OSError:
            rroot = None
    under_root = rroot is not None and (start == rroot or rroot in start.parents)
    for d in [start, *start.parents]:
        if under_root and d == rroot:
            return None
        if (d / "scope.md").is_file():
            if under_root:
                return d
            # Outside the configured root: take it only where the record's own shape
            # says it is an engagement — a `Targets` component above it, or a
            # `profile.json` beside the scope file.
            if (d / "profile.json").is_file() or "Targets" in [q.name for q in d.parents]:
                return d
            return None
        if not under_root and d.parent == d:
            return None
    return None


def tokens_by_day(projects: Path | None = None, root: Path | None = None, recorded=None,
                  since: str = ""):
    """{engagement_name: {day: tokens}} from the transcripts under `projects`."""
    out = defaultdict(lambda: defaultdict(int))
    if projects is None:
        try:
            from limits import PROJECTS as projects  # type: ignore
        except Exception:  # noqa: BLE001
            return out
    if root is None:
        try:
            from paths import targets_root  # type: ignore
            root = targets_root()
        except Exception:  # noqa: BLE001
            root = None
    if recorded is None:
        try:
            from hunt_mode import recorded_engagement as recorded  # type: ignore
        except Exception:  # noqa: BLE001
            recorded = lambda _sid: None  # noqa: E731
    if not Path(projects).is_dir():
        return out
    seen: set = set()
    by_session: dict = {}
    has_cwd: set = set()        # sessions that attributed at least one row by cwd
    pending: list = []          # (sid, day, tokens) rows no cwd could place
    for f in Path(projects).rglob("*.jsonl"):
        try:
            fh = f.open(encoding="utf-8", errors="replace")
        except OSError:
            continue
        with fh:
            for line in fh:
                if '"usage"' not in line:
                    continue
                try:
                    d = json.loads(line)
                except Exception:  # noqa: BLE001
                    continue
                if d.get("type") != "assistant":
                    continue
                msg = d.get("message") or {}
                usage = msg.get("usage") if isinstance(msg, dict) else None
                if not isinstance(usage, dict):
                    continue
                key = msg.get("id") or d.get("uuid")
                if key:
                    if key in seen:
                        continue
                    seen.add(key)
                day = _day(d.get("timestamp"))
                if not day or (since and day < since):
                    continue
                eng = _eng_of_cwd(str(d.get("cwd") or ""), root)
                sid = str(d.get("sessionId") or "")
                if eng is not None:
                    if sid:
                        has_cwd.add(sid)
                    out[Path(eng).name][day] += _tok(usage)
                elif sid:
                    # Held back: the recorded engagement is used only for a session that
                    # NEVER attributed a row by cwd. Crediting it per row handed a whole
                    # session to one name although its own cwd rows named two
                    # engagements — "never guessed" in the docstring, guessed in the code.
                    pending.append((sid, day, _tok(usage)))
    for sid, day, tok in pending:
        if sid in has_cwd:
            continue
        if sid not in by_session:
            try:
                by_session[sid] = recorded(sid)
            except Exception:  # noqa: BLE001
                by_session[sid] = None
        eng = by_session[sid]
        if eng is None:
            continue
        out[Path(eng).name][day] += tok
    return out


def per_million(found: int, tokens: int) -> str:
    return f"{found / (tokens / 1e6):.2f}" if tokens else "-"


def _leaf(name: str) -> str:
    """`standoff365/bluemart` and `bluemart` name one engagement.

    Engagements nest (`Targets/<platform>/<program>/`), so CBH_PROJECT, `cbh yield` and
    the audit rows all carry the path form, while every key here is the leaf folder name.
    A path-form argument matched nothing and printed `no data` on a record with 1259
    audit rows.
    """
    return str(name or "").strip().strip("/").split("/")[-1]


def _pick(mapping: dict, name: str) -> dict:
    """The one engagement's rows out of a {name: {day: n}} map, either spelling."""
    leaf = _leaf(name)
    if name in mapping:
        return mapping[name]
    merged: dict = defaultdict(int)
    for k, v in mapping.items():
        if _leaf(k) == leaf:
            for day, n in v.items():
                merged[day] += n
    return merged


def _engagement_dirs():
    from paths import targets_root
    root = targets_root()
    out = {}
    for d in root.glob("**/profile.json"):
        if "_TEMPLATE" in d.parts:
            continue
        out[d.parent.name] = d.parent
        try:
            out[str(d.parent.relative_to(root))] = d.parent
        except ValueError:
            pass
    return out


def report(name: str, days: int = 14, tokens=None):
    from paths import memory_dir
    reqs = _pick(requests_by_day(memory_dir()), name)
    eng = _engagement_dirs().get(name) or _engagement_dirs().get(_leaf(name))
    outs = outputs_by_day(eng) if eng else {}
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    toks = _pick(tokens or {}, name)
    rows = []
    for day in sorted(set(reqs) | set(outs) | set(toks)):
        if day < cutoff:
            continue
        o = outs.get(day, {})
        rows.append({"day": day, "requests": reqs.get(day, 0), "tokens": toks.get(day, 0),
                     **{t: o.get(t, 0) for t in TIERS}})
    return rows


def dry_streak(rows):
    """Requests since the last day that produced a finding file."""
    n = 0
    for r in reversed(rows):
        if r["findings"]:
            break
        n += r["requests"]
    return n


def brief_line(name: str) -> str:
    rows = report(name, days=30)
    if not rows:
        return ""
    total = sum(r["requests"] for r in rows)
    f = sum(r["findings"] for r in rows)
    p = sum(r["primitives"] for r in rows)
    dry = dry_streak(rows)
    line = f"YIELD (30d): {total} requests → {f} finding file(s), {p} primitive(s)"
    if dry >= DRY_REQUESTS:
        line += (f" · DRY: {dry} requests since the last new finding — "
                 "change host or class, not payload (`cbh yield " + name + "`)")
    return line


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    days = 14
    if "--days" in argv:
        days = int(argv[argv.index("--days") + 1])
    names = [a for a in argv if not a.startswith("--") and not a.isdigit()]
    if not names:
        from pacing import find_project_dir
        d = find_project_dir()
        names = [d.name] if d else sorted(requests_by_day(__import__("paths").memory_dir()))
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    tokens = {} if "--no-tokens" in argv else tokens_by_day(since=since)
    for name in names:
        rows = report(name, days, tokens)
        print(f"\n{name}" + (f"  · dry streak {dry_streak(rows)} requests" if rows else "  · no data"))
        if rows:
            print(f"  {'day':<11}{'requests':>9}{'Mtok':>8}{'leads':>7}{'prims':>7}{'finds':>7}")
            for r in rows:
                print(f"  {r['day']:<11}{r['requests']:>9}{r['tokens'] / 1e6:>8.1f}{r['leads']:>7}"
                      f"{r['primitives']:>7}{r['findings']:>7}")
            tk = sum(r["tokens"] for r in rows)
            rq = sum(r["requests"] for r in rows)
            fd = sum(r["findings"] for r in rows)
            print(f"  findings per 1M tokens: {per_million(fd, tk)}  ·  per 1000 requests: "
                  f"{(fd / (rq / 1000)):.2f}" if rq else
                  f"  findings per 1M tokens: {per_million(fd, tk)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
