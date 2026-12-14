#!/usr/bin/env python3
"""Search the request audit trail — the live log AND every rotation.

`grep -c X hunt-memory/audit.jsonl` reads one generation. On 2026-11-30 a rotation landed
mid-lane and four lanes reported the audit as "under-recording" (8 rows for 19 requests):
the other rows were in audit.jsonl.1. This reads them all, in time order.

    cbh audit <substring> [--engagement webmail1] [--since 2026-11-30T11:40] [--until …]
                          [--source bbcurl] [--count] [--limit 50] [--json]

The substring is matched against the row's urls (and its command, for gate rows). Every row
printed says which file it came from.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from memory import audit_files  # noqa: E402


def rows(memdir=None):
    for f in reversed(audit_files(memdir)):          # oldest generation first
        with f.open(encoding="utf-8", errors="ignore") as fh:
            for n, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(r, dict):
                    r["_file"], r["_line"] = f.name, n
                    yield r


def _ts(value: str):
    """Parse an audit timestamp or a --since/--until bound into an aware datetime.

    These were compared as plain STRINGS until 2026-12-12, and a bound written
    the obvious way silently dropped rows: a lane built `--since` from
    `date -u +%Y-%m-%dT%H:%M:%SZ`, and because "Z" sorts after ".", every row
    inside that same second ("…:45.637563+00:00") compared as EARLIER than the
    bound and was skipped. The lane read 34 rows for 36 requests and could not
    tell an under-recording audit from a bad bound. A bound with an offset
    ("+05:00") was wrong the same way, in whole hours.

    Naive values are read as UTC, which is what every writer here emits.
    Anything unparseable returns None and the caller falls back to the old
    string compare, so a partial bound keeps behaving as a prefix.
    """
    value = value.strip()
    if not value:
        return None
    if value.endswith(("Z", "z")):
        value = value[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _before(ts: str, bound: str) -> bool:
    """Is this row's timestamp earlier than the bound? Times first, text second."""
    a, b = _ts(ts), _ts(bound)
    if a is not None and b is not None:
        return a < b
    return ts < bound


def match(r: dict, a) -> bool:
    if a.engagement and a.engagement.split("/")[-1] != str(r.get("engagement") or "").split("/")[-1]:
        return False
    if a.source and r.get("source") != a.source:
        return False
    ts = str(r.get("timestamp") or "")
    if a.since and _before(ts, a.since):
        return False
    if a.until and not _before(ts, a.until):
        return False
    if a.needle:
        hay = " ".join(map(str, (r.get("urls") or []))) + " " + str(r.get("command") or "")
        if a.needle not in hay:
            return False
    return True


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cbh audit", description=__doc__.split("\n\n")[0])
    ap.add_argument("needle", nargs="?", default="", help="substring of a url (or gate command)")
    ap.add_argument("--engagement", default="")
    ap.add_argument("--since", default="", help="ISO timestamp prefix, UTC (e.g. 2026-11-30T11:40)")
    ap.add_argument("--until", default="")
    ap.add_argument("--source", default="", help="bbcurl, poc_runtime, mcp-gate, crew-gate, …")
    ap.add_argument("--count", action="store_true")
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--memory-dir", default="")
    a = ap.parse_args(argv)
    hits = [r for r in rows(a.memory_dir or None) if match(r, a)]
    if a.count:
        files = {}
        for r in hits:
            files[r["_file"]] = files.get(r["_file"], 0) + 1
        print(f"{len(hits)} row(s)" + (f"  ({', '.join(f'{k}: {v}' for k, v in files.items())})" if files else ""))
        return 0
    for r in hits[-a.limit:]:
        if a.json:
            print(json.dumps(r, ensure_ascii=False))
            continue
        url = (r.get("urls") or [r.get("command") or ""])[0]
        print(f"{str(r.get('timestamp', ''))[:19]}  {str(r.get('source', '')):<10} "
              f"{str(r.get('http_code', '-')):>4}  {str(url)[:120]}  [{r['_file']}:{r['_line']}]")
    print(f"{len(hits)} row(s) across {len(audit_files(a.memory_dir or None))} file(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
