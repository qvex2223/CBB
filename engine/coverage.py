#!/usr/bin/env python3
"""
coverage.py — the negative space: what was actually varied, not what was swept.

A path sweep that returned 200 is not coverage (this workspace already learned
that one the hard way — it was an nginx SPA fallback). Coverage is **which
dimension of a request was ever changed while the others were held still**:
a second input value, another method, credentials removed, another principal,
a garbage value. Until one of those moved, an endpoint has been *observed*, not
*tested*.

This module answers that question from artefacts the workspace already keeps —
`hunt-memory/audit.jsonl` (every fired request) and the response corpus — and,
when a manifest is supplied, joins the answer onto it so the gaps land on named
operations instead of on a URL list.

It fires nothing and assumes nothing: an endpoint with one capture is reported
as `1 request, 1 body, 0 dimensions varied`, which is exactly as informative as
it sounds.

CLI:
    python3 engine/coverage.py --engagement telco
    python3 engine/coverage.py --engagement telco --manifest manifest.json --format md
    python3 engine/coverage.py --engagement telco --gap second-input
    python3 engine/coverage.py --project Targets/h1/acme --record-pass p2 \\
        --since 2026-12-01T10:00Z --until 2026-12-01T12:00Z --model m2 --seed 7
    python3 engine/coverage.py --project Targets/h1/acme --passes --format md
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.parse
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

SCHEMA_VERSION = "1.0"

# Dimensions. Each is answered from the audit row alone, which is the point:
# if the request line does not show the variation, it did not happen.
DIMENSIONS = [
    "second-input",       # same path, different query/body value
    "method",             # more than one method on the same path
    "auth-absent",        # a capture with no Authorization and no Cookie
    "auth-present",       # a capture carrying credentials
    "principal-contrast", # both of the above on the same path
    "identity-header",    # an identity-bearing header was sent
    "override-header",    # X-Original-URL / X-Rewrite-URL / X-Forwarded-*
    "content-type",       # more than one Content-Type on the same path
    "garbage-input",      # a value that is not a plausible real id
    "body-present",       # a request with a body
]

IDENTITY_HEADERS = re.compile(
    r"(?i)^(x-msisdn|x-subscriber-id|x-user-id|x-user-role|x-forwarded-user|"
    r"x-forwarded-email|x-auth-request-user|x-remote-user|x-tenant|x-org-id)$")
OVERRIDE_HEADERS = re.compile(
    r"(?i)^(x-original-url|x-rewrite-url|x-forwarded-uri|x-forwarded-path|"
    r"x-original-host|x-forwarded-host)$")
GARBAGE = re.compile(
    r"(?i)^(0|-1|null|undefined|true|false|\{\{.*\}\}|<script>.*|' or 1=1--|"
    r"00000000-0000-0000-0000-000000000000|test|example|foo|bar)$")


def _memdir(explicit: Optional[Path] = None) -> Path:
    if explicit:
        return Path(explicit)
    import os
    env = os.environ.get("CBH_MEMORY_DIR")
    if env:
        return Path(env)
    here = Path(__file__).resolve().parent.parent
    for cand in (here / "hunt-memory", Path.cwd() / "hunt-memory"):
        if cand.exists():
            return cand
    return Path.home() / ".cbh" / "hunt-memory"


def _audit_rows(engagement: str = "", memdir: Optional[Path] = None,
                limit: int = 20000) -> List[dict]:
    path = _memdir(memdir) / "audit.jsonl"
    if not path.exists():
        return []
    rows: List[dict] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        # An exact match when an engagement is named. The old test also kept rows whose
        # engagement was None or "" -- the ungated requests -- which attributed every
        # ungated request to EVERY engagement, so a coverage table for one target listed
        # another target's paths. Ungated rows belong to the "(all)" view only.
        if engagement and row.get("engagement") != engagement:
            continue
        rows.append(row)
    return rows


def _path_key(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    p = parts.path or "/"
    # collapse obvious ids so /users/1 and /users/2 land on one row
    p = re.sub(r"/\d+", "/{id}", p)
    p = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "{id}",
               p, flags=re.I)
    return p.rstrip("/") or "/"


DATA_FLAGS = ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode",
              "--form", "-F", "--json")


def _argv_of(row: dict) -> List[str]:
    """The curl argv a bbcurl audit row carries, or []."""
    argv = row.get("req")
    if isinstance(argv, list):
        return [a for a in argv if isinstance(a, str)]
    return []


def _headers_of(row: dict) -> Dict[str, str]:
    """Headers of the request, from a poc_runtime row's dict OR a bbcurl argv.

    Reading only `row["headers"]` meant every bbcurl request looked header-less, so
    the auth-present and identity-header dimensions could never fire for the transport
    that sends almost all of this workspace's traffic — a coverage table that reported
    "never auth-contrasted" for endpoints that were, in fact, fired both ways.
    """
    out: Dict[str, str] = {}
    raw = row.get("headers") or {}
    if isinstance(raw, dict):
        out.update({str(k): str(v) for k, v in raw.items()})
    argv = _argv_of(row)
    for i, a in enumerate(argv):
        nxt = argv[i + 1] if i + 1 < len(argv) else ""
        if a in ("-H", "--header") and ":" in nxt:
            k, _, v = nxt.partition(":")
            out[k.strip()] = v.strip()
        elif a in ("-b", "--cookie") and nxt and not nxt.startswith("-"):
            # a jar file or an inline cookie string: either way the request carries one
            out.setdefault("Cookie", nxt)
        elif a in ("-u", "--user") and nxt:
            out.setdefault("Authorization", "basic")
    return out


def _method_of(row: dict) -> str:
    m = (row.get("method") or "").upper()
    if m:
        return m
    argv = _argv_of(row)
    for i, a in enumerate(argv):
        if a in ("-X", "--request") and i + 1 < len(argv):
            return argv[i + 1].upper()
    if any(a in DATA_FLAGS for a in argv):
        return "POST"
    if "-I" in argv or "--head" in argv:
        return "HEAD"
    return "GET" if argv else ""


NO_INPUT = "__no_params__"


def _values_of(row: dict, url: str = "") -> Tuple[str, ...]:
    """The request's input values, for the second-input dimension.

    A request with no parameters still has an input shape — it is the empty one.
    Without a sentinel for that case, "no query" would collapse to zero values
    and a later request with a query would look like the first input rather than
    the second, which is exactly the coverage question being asked.
    """
    if not isinstance(url, str) or not url:
        url = row.get("url") or row.get("command") or ""
    if not isinstance(url, str):
        return (NO_INPUT,)
    parts = urllib.parse.urlsplit(url)
    q = [f"{k}={v}" for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)]
    body = row.get("body") or row.get("data") or ""
    if not body:
        # bbcurl keeps the payload in the argv, so a POSTed JSON-RPC body was invisible
        # here and every call to one endpoint looked like the same single input.
        argv = _argv_of(row)
        for i, a in enumerate(argv):
            if a in DATA_FLAGS and i + 1 < len(argv):
                body = argv[i + 1]
                break
    if isinstance(body, str) and body.strip():
        q.append("body:" + body.strip()[:200])
    return tuple(sorted(q)) if q else (NO_INPUT,)


def summarize(engagement: str = "", memdir: Optional[Path] = None,
              manifest: Optional[dict] = None) -> dict:
    rows = _audit_rows(engagement, memdir)
    per_path: Dict[str, dict] = {}

    for row in rows:
        # `poc_runtime` rows carry a single `url`; `bbcurl` rows carry `urls`, a list of
        # every URL on the command line. Reading only `url` silently dropped every
        # bbcurl request -- i.e. nearly all traffic this workspace ever fires -- and the
        # table was built from the handful of poc_runtime rows instead.
        for url in _urls_of(row):
            _accumulate(per_path, row, url)

    return _finish(per_path, rows, engagement, manifest)


def _urls_of(row: dict) -> List[str]:
    out: List[str] = []
    one = row.get("url")
    if isinstance(one, str) and one.startswith("http"):
        out.append(one)
    many = row.get("urls")
    if isinstance(many, list):
        for u in many:
            if isinstance(u, str) and u.startswith("http") and u not in out:
                out.append(u)
    return out


def _accumulate(per_path: Dict[str, dict], row: dict, url: str) -> None:
    if True:
        key = _path_key(url)
        rec = per_path.setdefault(key, {
            "path": key,
            "host": urllib.parse.urlsplit(url).hostname or "",
            "requests": 0,
            "methods": set(),
            "values": set(),
            "content_types": set(),
            "headers_seen": set(),
            "has_auth": False,
            "has_no_auth": False,
            "has_identity_header": False,
            "has_override_header": False,
            "has_body": False,
            "status": set(),
            "body_sha256": set(),
        })
        rec["requests"] += 1
        method = _method_of(row)
        if method:
            rec["methods"].add(method)
        vals = _values_of(row, url)
        rec["values"].update(vals)
        hdrs = _headers_of(row)
        for hk, hv in hdrs.items():
            rec["headers_seen"].add(hk.lower())
            if hk.lower() == "content-type":
                rec["content_types"].add(hv.split(";")[0].strip().lower())
            if IDENTITY_HEADERS.match(hk):
                rec["has_identity_header"] = True
            if OVERRIDE_HEADERS.match(hk):
                rec["has_override_header"] = True
            if hk.lower() in ("authorization", "cookie", "x-api-key", "x-auth-token"):
                rec["has_auth"] = True
        if not any(h.lower() in ("authorization", "cookie", "x-api-key", "x-auth-token")
                   for h in hdrs):
            rec["has_no_auth"] = True
        body = row.get("body") or row.get("data")
        if isinstance(body, str) and body.strip():
            rec["has_body"] = True
        for v in vals:
            for piece in v.split("=", 1):
                if GARBAGE.match(piece.strip().strip('"')):
                    rec["has_garbage"] = True
                    break
        st = row.get("status") or row.get("status_code")
        if st is not None:
            rec["status"].add(st)
        sha = row.get("body_sha256")
        if sha:
            rec["body_sha256"].add(sha)


def _dims_of(rec: dict) -> List[str]:
    """The dimensions one accumulated path record varied, in DIMENSIONS order."""
    dims = []
    if len(rec["values"]) >= 2:
        dims.append("second-input")
    if len(rec["methods"]) >= 2:
        dims.append("method")
    if rec["has_auth"]:
        dims.append("auth-present")
    if rec["has_no_auth"]:
        dims.append("auth-absent")
    if rec["has_auth"] and rec["has_no_auth"]:
        dims.append("principal-contrast")
    if rec.get("has_identity_header"):
        dims.append("identity-header")
    if rec.get("has_override_header"):
        dims.append("override-header")
    if len(rec["content_types"]) >= 2:
        dims.append("content-type")
    if rec.get("has_garbage"):
        dims.append("garbage-input")
    if rec["has_body"]:
        dims.append("body-present")
    return dims


def _finish(per_path: Dict[str, dict], rows: List[dict], engagement: str,
            manifest: Optional[dict]) -> dict:
    # Also count corpus-only distinct bodies when the audit row lacks the hash.
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import responses as R  # type: ignore
        for rec in per_path.values():
            try:
                distinct = R.distinct(R.rows(url_substr=rec["path"], engagement=engagement))
                for d in distinct:
                    if isinstance(d, str) and len(d) == 64:
                        rec["body_sha256"].add(d)
            except Exception:
                pass
    except Exception:
        pass

    out_rows = []
    for rec in per_path.values():
        dims = _dims_of(rec)
        never = [d for d in DIMENSIONS if d not in dims]
        out_rows.append({
            "path": rec["path"], "host": rec["host"],
            "requests": rec["requests"],
            "methods": sorted(rec["methods"]),
            "distinct_inputs": len(rec["values"]),
            "distinct_bodies": len(rec["body_sha256"]),
            "status": sorted(str(s) for s in rec["status"]),
            "dimensions_varied": dims,
            "dimensions_never_varied": never,
            "verdict": _verdict(rec, dims),
        })

    out_rows.sort(key=lambda r: (-r["requests"], r["path"]))

    # Join onto the manifest when given: name the operations, not just paths.
    if manifest:
        by_path = {_path_key(o.get("path") or ""): o for o in (manifest.get("operations") or [])}
        for r in out_rows:
            op = by_path.get(_path_key(r["path"])) or by_path.get(r["path"])
            if op:
                r["operation_id"] = op.get("id")
                r["risk_hints"] = list(op.get("risk_hints") or [])

    gaps = {
        "never-second-input": [r["path"] for r in out_rows
                               if "second-input" not in r["dimensions_varied"]],
        "never-method-swapped": [r["path"] for r in out_rows
                                 if "method" not in r["dimensions_varied"]],
        "never-auth-contrasted": [r["path"] for r in out_rows
                                  if "principal-contrast" not in r["dimensions_varied"]],
        "never-garbage": [r["path"] for r in out_rows
                          if "garbage-input" not in r["dimensions_varied"]],
        "single-capture": [r["path"] for r in out_rows if r["requests"] <= 1],
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "engagement": engagement or "(all)",
        "counts": {
            "paths": len(out_rows),
            "requests": sum(r["requests"] for r in out_rows),
            "paths_with_second_input": len(out_rows) - len(gaps["never-second-input"]),
            "paths_with_one_body_only": sum(1 for r in out_rows if r["distinct_bodies"] <= 1),
        },
        "dimensions": DIMENSIONS,
        "rows": out_rows,
        "gaps": gaps,
    }


def _verdict(rec: dict, dims: List[str]) -> str:
    if rec["requests"] <= 1:
        return "OBSERVED — one request is not a test"
    if not dims:
        return "UNTESTED — many requests, no dimension ever moved"
    if "second-input" not in dims:
        return "SHALLOW — nothing was ever given a second value"
    if len(rec["body_sha256"]) <= 1 and rec["requests"] >= 6:
        return "STUB-SHAPED — many requests, one distinct body"
    return "VARIED"


# ---------------------------------------------------------------------------
# Independent passes
# ---------------------------------------------------------------------------
# One agent's sweep is one sample of the surface. Two passes with a different seed,
# prompt or model miss different things, so coverage is the UNION over passes and the
# useful stop question is "did the newest pass add anything the earlier ones had not?"
#
# A pass record is one JSON line in `Targets/<name>/passes.jsonl`:
#
#   {"pass": "p2", "status": "complete", "seed": "...", "prompt": "...", "model": "...",
#    "started": "<iso>", "finished": "<iso>",
#    "findings": ["<key>", ...],          # finding/primitive/lead identities it produced
#    "coverage": ["<path>|<dimension>", ...]}  # cells it varied (see DIMENSIONS)
#
# `record_pass()` writes one from what is on disk: audit rows tagged with the pass id
# (`CBH_PASS=<id>` in the worker's environment puts `pass_id` on every audit row; not
# `pass`, which memory's PII scrubber masks as a password key) or, when no
# row carries a tag, rows inside the pass's time window; and funnel items that name the
# pass (`Pass: <id>`) or, failing that, were written inside the window. Nothing here
# fires a request. Records with any other status (running, aborted) never count.
PASSES_FILE = "passes.jsonl"
PASS_TAG_RE = re.compile(r"(?im)^\W{0,4}pass\W{0,4}[:=]\s*`?([A-Za-z0-9_.-]+)")
_URL_RE = re.compile(r"https?://[^\s)>\]\"'`]+")


def coverage_cells(result: dict) -> List[str]:
    """`path|dimension` for every dimension a `summarize()`-shaped result varied."""
    cells = set()
    for r in result.get("rows") or []:
        for d in r.get("dimensions_varied") or []:
            cells.add(f"{r.get('host', '')}{r['path']}|{d}")
    return sorted(cells)


def cells_from_rows(rows: List[dict]) -> List[str]:
    """Coverage cells straight from audit rows, without the corpus join."""
    per_path: Dict[str, dict] = {}
    for row in rows:
        for url in _urls_of(row):
            _accumulate(per_path, row, url)
    cells = set()
    for rec in per_path.values():
        dims = _dims_of(rec)
        for d in dims:
            cells.add(f"{rec['host']}{rec['path']}|{d}")
    return sorted(cells)


def finding_key(path: Path) -> str:
    """A pass-independent identity for a funnel item: `<class>|<host><path-template>`.

    Two passes that find the same bug name their files differently, so the file name
    cannot be the key. The class (declared, else guessed by the shared vocabulary) and
    the first URL's host + id-collapsed path are what two write-ups of one bug share.
    When neither is readable the item's own name is the key, which only undercounts
    overlap (a duplicate looks new) — the direction that keeps the gate shut, not open.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    cls = ""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import class_proof  # type: ignore
        cls, _src = class_proof.classify(text, path.stem)
    except Exception:  # noqa: BLE001
        cls = ""
    m = _URL_RE.search(text)
    if cls and m:
        url = m.group(0).rstrip(".,;:")
        host = urllib.parse.urlsplit(url).hostname or ""
        return f"{cls}|{host}{_path_key(url)}"
    try:
        import funnel  # type: ignore
        name = funnel.item_name(path)
    except Exception:  # noqa: BLE001
        name = path.stem
    return f"item|{name}"


def _iso(value) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, (int, float)):
        from datetime import datetime, timezone
        return datetime.fromtimestamp(float(value), timezone.utc).isoformat()
    return str(value)


def _ts(value) -> Optional[float]:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    from datetime import datetime, timezone
    try:
        d = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp()


def pass_snapshot(project_dir: Path, pass_id: str, since=None, until=None,
                  memdir: Optional[Path] = None) -> dict:
    """What one pass produced, read from disk: its finding keys and coverage cells."""
    engagement = project_dir.name
    rows = _audit_rows(engagement, memdir, limit=100000)
    tagged = [r for r in rows if str(r.get("pass_id") or "") == pass_id]
    lo, hi = _ts(since), _ts(until)
    if tagged:
        chosen, how_rows = tagged, "tag"
    else:
        chosen = []
        for r in rows:
            if r.get("pass_id"):
                continue  # another pass's row is never this one's
            t = _ts(r.get("timestamp"))
            if t is None or (lo is not None and t < lo) or (hi is not None and t > hi):
                continue
            chosen.append(r)
        how_rows = "window" if (lo is not None or hi is not None) else "none"
        if how_rows == "none":
            chosen = []
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import funnel  # type: ignore
        items = funnel.items(project_dir)
    except Exception:  # noqa: BLE001
        items = []
    named, windowed = [], []
    for f in items:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        tags = set(PASS_TAG_RE.findall(text))
        if pass_id in tags:
            named.append(f)
        elif not tags and (lo is not None or hi is not None):
            mt = f.stat().st_mtime
            if (lo is None or mt >= lo) and (hi is None or mt <= hi):
                windowed.append(f)
    picked = named or windowed
    return {"findings": sorted({finding_key(f) for f in picked}),
            "coverage": cells_from_rows(chosen),
            "attribution": {"rows": how_rows, "rows_used": len(chosen),
                            "items": "tag" if named else ("window" if windowed else "none")}}


def passes_path(project_dir: Path) -> Path:
    return Path(project_dir) / PASSES_FILE


def record_pass(project_dir: Path, pass_id: str, *, seed: str = "", prompt: str = "",
                model: str = "", since=None, until=None, status: str = "complete",
                findings: Optional[Iterable[str]] = None,
                coverage: Optional[Iterable[str]] = None,
                memdir: Optional[Path] = None) -> dict:
    """Append one pass record. Explicit `findings`/`coverage` win over the disk read."""
    snap = pass_snapshot(project_dir, pass_id, since, until, memdir)
    # A pass that measured NOTHING is not a completed pass. With no `--since`/`--until`
    # window and no `pass_id` tag on any row or item, the snapshot attributes nothing
    # ("rows": "none", "items": "none") and the record would read as a pass that added
    # nothing — which is exactly the saturation signal `stop_gate.pass_gate` stops a hunt
    # on (measured 2026-12-15: three such records made `saturated: True` with zero
    # requests attributed). Recording it as `unattributed` keeps it out of `load_passes`.
    if (status == "complete" and findings is None and coverage is None
            and snap["attribution"]["rows"] == "none"
            and snap["attribution"]["items"] == "none"):
        status = "unattributed"
    rec = {"pass": pass_id, "status": status, "seed": seed, "prompt": prompt,
           "model": model, "started": _iso(since), "finished": _iso(until),
           "findings": sorted(set(findings)) if findings is not None else snap["findings"],
           "coverage": sorted(set(coverage)) if coverage is not None else snap["coverage"],
           "attribution": snap["attribution"]}
    # Six lanes finish passes at once and this ledger is one file: appended under a lock
    # and fsynced, so two records cannot interleave mid-line (a record carrying its
    # findings and coverage lists is well past the 4 KiB a bare O_APPEND keeps atomic).
    import filelock  # noqa: PLC0415
    filelock.append_line(passes_path(project_dir),
                         json.dumps(rec, ensure_ascii=False, sort_keys=True))
    return rec


def load_passes(project_dir: Path) -> List[dict]:
    """Completed pass records in the order they finished. A re-recorded id replaces
    its earlier record (last line wins), so fixing a record never double-counts it."""
    p = passes_path(project_dir)
    if not p.is_file():
        return []
    by_id: Dict[str, Tuple[int, dict]] = {}
    for n, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(rec, dict) or not rec.get("pass"):
            continue
        by_id[str(rec["pass"])] = (n, rec)
    done = [(n, r) for n, r in by_id.values()
            if str(r.get("status") or "complete").lower() == "complete"]
    done.sort(key=lambda nr: (_ts(nr[1].get("finished")) or float("inf"), nr[0]))
    return [r for _n, r in done]


def pass_union(records: List[dict]) -> dict:
    """Union of findings and coverage over passes, and what each pass added."""
    seen_f: set = set()
    seen_c: set = set()
    per = []
    for rec in records:
        f = {str(x) for x in (rec.get("findings") or [])}
        c = {str(x) for x in (rec.get("coverage") or [])}
        new_f = sorted(f - seen_f)
        new_c = sorted(c - seen_c)
        seen_f |= f
        seen_c |= c
        per.append({"pass": rec.get("pass"), "seed": rec.get("seed", ""),
                    "model": rec.get("model", ""), "prompt": rec.get("prompt", ""),
                    "findings": len(f), "coverage": len(c),
                    "new_findings": new_f, "new_coverage": len(new_c),
                    "adds": bool(new_f or new_c)})
    best_single = max((p["findings"] for p in per), default=0)
    return {"passes": len(per), "findings_union": sorted(seen_f),
            "coverage_union": len(seen_c), "best_single_pass_findings": best_single,
            "union_gain_over_best_pass": len(seen_f) - best_single,
            "per_pass": per, "last_adds": bool(per and per[-1]["adds"])}


def passes_markdown(u: dict, engagement: str = "") -> str:
    out = [f"# Independent passes — {engagement or '(engagement)'}", "",
           f"{u['passes']} completed pass(es); union: {len(u['findings_union'])} finding key(s), "
           f"{u['coverage_union']} coverage cell(s). Best single pass: "
           f"{u['best_single_pass_findings']} finding key(s); the union adds "
           f"{u['union_gain_over_best_pass']}.", "",
           "| # | pass | model | seed | findings | new findings | new cells | adds |",
           "|---|---|---|---|---|---|---|---|"]
    for i, p in enumerate(u["per_pass"], 1):
        out.append(f"| {i} | {p['pass']} | {p['model'] or '—'} | {p['seed'] or '—'} | "
                   f"{p['findings']} | {len(p['new_findings'])} | {p['new_coverage']} | "
                   f"{'yes' if p['adds'] else 'no'} |")
    return "\n".join(out) + "\n"


def to_markdown(result: dict) -> str:
    out = [f"# Coverage — {result['engagement']}", "",
           f"{result['counts']['paths']} paths, {result['counts']['requests']} requests. "
           f"{result['counts']['paths_with_second_input']} paths ever saw a second input; "
           f"{result['counts']['paths_with_one_body_only']} never changed their answer.", "",
           "A request is not a test. The table is the negative space: what has never "
           "been varied while everything else was held still.", ""]
    out.append("| path | req | bodies | varied | never | verdict |")
    out.append("|---|---|---|---|---|---|")
    for r in result["rows"][:60]:
        varied = ", ".join(r["dimensions_varied"]) or "—"
        never = ", ".join(r["dimensions_never_varied"][:3]) + ("…" if len(r["dimensions_never_varied"]) > 3 else "")
        out.append(f"| `{r['path']}` | {r['requests']} | {r['distinct_bodies']} | {varied} | {never} | {r['verdict']} |")
    out.append("")
    for name, paths in result["gaps"].items():
        if not paths:
            continue
        out.append(f"## Gap: {name} ({len(paths)})")
        out.append("")
        for p in paths[:25]:
            out.append(f"- `{p}`")
        out.append("")
    return "\n".join(out) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement", default="", help="limit to one engagement")
    ap.add_argument("--manifest", type=Path, default=None,
                    help="join results onto an api_manifest.json")
    ap.add_argument("--dir", type=Path, default=None, help="hunt-memory directory")
    ap.add_argument("--format", choices=("json", "md"), default="json")
    ap.add_argument("--gap", default="",
                    choices=("", "second-input", "method", "auth-contrast", "garbage", "single-capture"),
                    help="print only this gap list")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--project", type=Path, default=None,
                    help="engagement dir for --passes/--record-pass (Targets/<platform>/<name>)")
    ap.add_argument("--passes", action="store_true",
                    help="print the union over completed independent passes (passes.jsonl)")
    ap.add_argument("--record-pass", default="", metavar="ID",
                    help="append a completed pass record for ID, read from audit + funnel")
    ap.add_argument("--since", default="", help="--record-pass: pass start (ISO time)")
    ap.add_argument("--until", default="", help="--record-pass: pass end (ISO time)")
    ap.add_argument("--seed", default="", help="--record-pass: the pass's seed")
    ap.add_argument("--model", default="", help="--record-pass: the pass's model")
    ap.add_argument("--prompt", default="", help="--record-pass: the pass's prompt variant")
    args = ap.parse_args(argv)

    if args.passes or args.record_pass:
        project = args.project
        if project is None:
            try:
                sys.path.insert(0, str(Path(__file__).resolve().parent))
                from pacing import find_project_dir  # type: ignore
                project = find_project_dir()
            except Exception:  # noqa: BLE001
                project = None
        if project is None:
            print("no engagement: pass --project Targets/<platform>/<name>", file=sys.stderr)
            return 2
        project = Path(project)
        if args.record_pass:
            rec = record_pass(project, args.record_pass, seed=args.seed, prompt=args.prompt,
                              model=args.model, since=args.since or None,
                              until=args.until or None, memdir=args.dir)
            print(f"{passes_path(project)}: pass {rec['pass']} — {len(rec['findings'])} "
                  f"finding key(s), {len(rec['coverage'])} cell(s) "
                  f"(rows by {rec['attribution']['rows']}, items by {rec['attribution']['items']})")
            if rec["status"] == "unattributed":
                print(f"  status: unattributed — nothing was attributed to {rec['pass']}: no "
                      f"audit row and no funnel item carries `pass: {rec['pass']}`, and no "
                      f"--since/--until window was given. It does NOT count toward the "
                      f"independent passes. Export CBH_PASS={rec['pass']} in the lane, or "
                      f"re-record with --since/--until.", file=sys.stderr)
            if not args.passes:
                return 0
        u = pass_union(load_passes(project))
        text = passes_markdown(u, project.name) if args.format == "md" else \
            json.dumps(u, indent=2, ensure_ascii=False) + "\n"
        sys.stdout.write(text)
        return 0

    manifest = None
    if args.manifest:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    result = summarize(args.engagement, memdir=args.dir, manifest=manifest)

    if args.gap:
        key = {"second-input": "never-second-input",
               "method": "never-method-swapped",
               "auth-contrast": "never-auth-contrasted",
               "garbage": "never-garbage",
               "single-capture": "single-capture"}[args.gap]
        text = "".join(p + "\n" for p in result["gaps"][key])
    else:
        text = to_markdown(result) if args.format == "md" else \
            json.dumps(result, indent=2, ensure_ascii=False) + "\n"

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"{args.out}: {result['counts']['paths']} paths")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
