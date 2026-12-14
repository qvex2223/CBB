#!/usr/bin/env python3
"""denial_scan.py — read every refusal we already captured, offline, zero requests.

A 4xx is not an empty response. H1 #3862641 ($15k, disclosed 2026-12-04) was refused
with `422 You do not have the appropriate access` and returned the private report in
the same body; `responses.wire_signals` now flags that shape LIVE, but only for
requests fired after 2026-12-12. Every refusal already in the corpus went unread.

This re-reads them. Two oracles, in this order:

  1. `wire_signals` on the stored body — the named one (credential/PII keys, an
     object or a list of objects inside the refusal).
  2. The group OUTLIER — the oracle that needs no key list at all. Refusals of one
     (engagement, host, status) family are a constant: the RGW error body is the same
     251 bytes for every missing key once `RequestId` is stripped, a Spring 401 is the
     same stub. A refusal that is three times its family's median, or the only body
     of its hash in a family that otherwise answers with one, is answering a
     DIFFERENT question — which is what `auth-boundary-can-be-body-length-not-status`
     says from the other direction.

Reads `hunt-memory/audit.jsonl` and EVERY rotation (a scan of one generation sees
about 1/6 of the record), plus the stored bodies. Sends nothing, writes nothing.

    cbh denial-scan                         # every engagement, outliers and signals
    cbh denial-scan --project acmeshop   # one engagement
    cbh denial-scan --all --min-bytes 400   # every 4xx over 400 B, not only outliers
    cbh denial-scan --json
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

import responses  # type: ignore  # noqa: E402

try:
    import audit_query  # type: ignore
except Exception:  # noqa: BLE001
    audit_query = None  # type: ignore

OUTLIER_FACTOR = 3.0          # >= 3x the family median is a different answer
OUTLIER_FLOOR = 256           # and never flag noise: a 60 B stub vs a 20 B stub
FAMILY_MIN = 3                # a "family" needs 3 refusals before a median means anything
# A host usually has MORE than one refusal constant: an API stub of 57 bytes AND an
# SPA catch-all page of 1 006 640 bytes, both answering every unknown path. Measured
# 2026-12-12: digital.acmeshop.example produced 24 "17660x the family median" rows that
# were all the same Next.js 404 document. So sizes are clustered first and a cluster
# with CLUSTER_MIN members is read as a second constant of that family, not as a find.
CLUSTER_TOL = 0.02            # within 2% of each other is the same answer
CLUSTER_ABS = 64              # ... or within 64 bytes, for small stubs
CLUSTER_MIN = 3               # 3 near-identical sizes make a constant
# A key the WHOLE family carries is the envelope, not a leak. cloud.webmail.example answers
# every error with {"email":"<ours>","body":"folder","status":406} — 336 refusals, all
# of them carrying `email`, none of them a disclosure. So a key is only counted when
# the family does NOT always have it.
# Measured at both granularities and unioned: cloud.webmail.example carries `email` in 430 of
# its 725 distinct bodies (0.59) across the host and in 0.6+ of the 403 family alone,
# so one threshold at one level decided it by a hair either way. A key enveloped at
# EITHER level is an envelope; the row still prints, it just scores nothing for it.
ENVELOPE_SHARE = 0.5
ENVELOPE_MIN_BODIES = 3
SIGNAL_BYTES_MIN = 160        # a one-line envelope is not a serialized object


def _host(row: Dict) -> str:
    for url in (list(row.get("urls") or []) + [row.get("url_effective") or ""]):
        if not url:
            continue
        h = urlsplit(url).hostname
        if h:
            return h
    return "?"


def _url(row: Dict) -> str:
    urls = list(row.get("urls") or [])
    return urls[0] if urls else str(row.get("url_effective") or "")


def _code(row: Dict) -> int:
    try:
        return int(str(row.get("http_code") or 0) or 0)
    except (TypeError, ValueError):
        return 0


def _bytes(row: Dict) -> int:
    for k in ("body_bytes", "size_download"):
        try:
            v = int(row.get(k) or 0)
        except (TypeError, ValueError):
            continue
        if v:
            return v
    return 0


def load_rows(memdir: Optional[Path] = None, project: str = "",
              since: str = "", skipped: Optional[Dict] = None) -> List[Dict]:
    """Every audited 4xx that has a stored body, across all rotations.

    A MULTI-URL bbcurl call is dropped: one audit row then carries one `http_code`
    (curl's last) and one capture that is every response concatenated, so the status
    cannot be attributed to the body. Measured 2026-12-12: the highest-scoring hit of
    the first whole-corpus run was a three-URL batch whose 106 KB of subscription
    content came from the 200, while the row said 404. That is this scanner reading
    our own audit model wrong, not a server returning data on a refusal.
    """
    out: List[Dict] = []
    if audit_query is None:
        return out
    for r in audit_query.rows(memdir):
        if not (400 <= _code(r) < 500):
            continue
        if not r.get("body_sha256"):
            continue
        if project and r.get("engagement") != project:
            continue
        # `timestamp`, not `ts`: that is the field every writer here emits, and reading
        # the wrong name made --since a no-op that silently kept everything.
        if since and str(r.get("timestamp") or r.get("ts") or "") < since:
            continue
        if len(r.get("urls") or []) > 1:
            if skipped is not None:
                skipped["multi_url"] = skipped.get("multi_url", 0) + 1
            continue
        out.append(r)
    return out


def families(rows_: List[Dict]) -> Dict[tuple, List[Dict]]:
    fam: Dict[tuple, List[Dict]] = defaultdict(list)
    for r in rows_:
        fam[(r.get("engagement") or "?", _host(r), _code(r))].append(r)
    return fam


_HTML_HEAD = ("<!doctype html", "<html", "<?xml", "<!DOCTYPE HTML")


def kind_of(body: str) -> str:
    """json | html | text — an HTML error document is the one shape that is almost
    never the leak. A branded 403 page (20 495 B on every itintegrator host) and a
    Next.js catch-all 404 (1 MB) are both big and both say nothing, so they are ranked
    BELOW any structured refusal. `--all` still prints them."""
    head = body.lstrip()[:200].lower()
    if head.startswith("{") or head.startswith("["):
        return "json"
    if any(head.startswith(h.lower()) for h in _HTML_HEAD) or "<html" in head:
        return "html"
    return "text"


def clusters(sizes: List[int]) -> List[List[int]]:
    """Group near-identical body sizes. Each group is one answer the family gives."""
    out: List[List[int]] = []
    for size in sorted(sizes):
        if out and (size - out[-1][-1] <= CLUSTER_ABS
                    or (out[-1][-1] and (size - out[-1][-1]) / out[-1][-1] <= CLUSTER_TOL)):
            out[-1].append(size)
        else:
            out.append([size])
    return out


def _cluster_of(size: int, groups: List[List[int]]) -> List[int]:
    for g in groups:
        if g[0] <= size <= g[-1]:
            return g
    return [size]


def _body(eng: str, sha: str, memdir: Optional[Path], cache: Dict) -> str:
    if sha not in cache:
        try:
            cache[sha] = responses.body_of(responses.load(eng, sha, memdir))
        except Exception:  # noqa: BLE001
            cache[sha] = ""
    return cache[sha]


def _signals(code: int, body: str, size: int) -> List[Dict]:
    if not body:
        return []
    try:
        sigs = responses.wire_signals({"http_code": code},
                                      body.encode("utf-8", "replace"), size)
    except Exception:  # noqa: BLE001
        return []
    return [s for s in sigs if s.get("signal") != "body-on-redirect"]


def envelope_keys(eng: str, code: int, members: List[Dict], memdir: Optional[Path],
                  cache: Dict) -> set:
    """Keys this family carries in most of its DISTINCT bodies: its error envelope."""
    shas = {r.get("body_sha256") or "" for r in members}
    shas.discard("")
    if len(shas) < ENVELOPE_MIN_BODIES:
        return set()
    counts: Dict[str, int] = defaultdict(int)
    for sha in shas:
        body = _body(eng, sha, memdir, cache)
        for s in _signals(code, body, len(body)):
            for k in (s.get("keys") or []):
                counts[k] += 1
    return {k for k, n in counts.items() if n / len(shas) >= ENVELOPE_SHARE}


def scan(rows_: List[Dict], memdir: Optional[Path] = None, every: bool = False,
         min_bytes: int = 0) -> List[Dict]:
    """One record per refusal worth reading, newest first within a family."""
    hits: List[Dict] = []
    cache: Dict[str, str] = {}
    fams = families(rows_)
    by_host: Dict[tuple, List[Dict]] = defaultdict(list)
    for (eng_, host_, code_), members_ in fams.items():
        by_host[(eng_, host_)] += members_
    env_cache: Dict[tuple, set] = {}
    for key, members in fams.items():
        eng, host, code = key
        if (eng, host) not in env_cache:
            env_cache[(eng, host)] = envelope_keys(eng, code, by_host[(eng, host)],
                                                   memdir, cache)
        envelope = env_cache[(eng, host)] | envelope_keys(eng, code, members, memdir, cache)
        sizes = [_bytes(r) for r in members if _bytes(r)]
        median = statistics.median(sizes) if sizes else 0
        groups = clusters(sizes)
        shas = [r.get("body_sha256") for r in members]
        dominant = max(set(shas), key=shas.count) if shas else ""
        dom_share = shas.count(dominant) / len(shas) if shas else 0.0
        seen: set = set()
        reported_clusters: set = set()
        for r in members:
            sha = r.get("body_sha256") or ""
            size = _bytes(r)
            if size < min_bytes:
                continue
            group = _cluster_of(size, groups)
            constant = len(group) >= CLUSTER_MIN
            why: List[str] = []
            if (len(members) >= FAMILY_MIN and median and size >= OUTLIER_FLOOR
                    and size >= median * OUTLIER_FACTOR and not constant):
                why.append(f"{size / median:.0f}x family median ({median:.0f} B)")
            if (len(members) >= FAMILY_MIN and dom_share >= 0.6 and sha != dominant
                    and size >= OUTLIER_FLOOR and not constant):
                why.append(f"only body of its hash ({shas.count(sha)} of {len(members)})")
            if constant and not every:
                # One row per second-constant cluster, so a 24-member SPA 404 page is
                # named once and never as 24 separate outliers.
                ck = (id(group), bool(0))
                if ck in reported_clusters:
                    continue
                reported_clusters.add(ck)
            # The stored capture is banner + header block(s) + body; grading the
            # headers as a body is how a `Set-Cookie` reads as denial data.
            body = _body(eng, sha, memdir, cache)
            sigs = _signals(code, body, size)
            kind = kind_of(body) if body else "?"
            keys_left = sorted({k for s in sigs for k in (s.get("keys") or [])} - envelope)
            if sigs and not keys_left and size < SIGNAL_BYTES_MIN:
                sigs = []
            if not (why or sigs or every):
                seen.add(sha)
                continue
            if sha in seen and not why:
                continue
            seen.add(sha)
            hits.append({
                "engagement": eng, "host": host, "status": code, "bytes": size,
                "family": len(members), "median": int(median), "sha256": sha[:12],
                "url": _url(r), "ts": r.get("timestamp") or r.get("ts") or "",
                "signals": [s.get("signal") for s in sigs],
                "keys": keys_left[:6],
                "envelope_keys": sorted(envelope)[:6],
                "rows_in_body": max([s.get("rows") or 0 for s in sigs] or [0]),
                "why": why,
                "cluster": len(group),
                "kind": kind,
                "score": (3 * len([s for s in sigs
                                   if keys_left or (s.get("rows") or 0) >= 2]))
                         + (2 if keys_left else 0)
                         + (2 if why else 0) + (1 if size > 4096 else 0)
                         - (2 if len(group) >= CLUSTER_MIN else 0)
                         - (2 if kind == "html" and not sigs else 0),
            })
    hits.sort(key=lambda h: (-h["score"], -h["bytes"]))
    if not every:
        hits = [h for h in hits if h["score"] > 0]
    return hits


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="cbh denial-scan", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--project", default="", help="one engagement (audit `engagement` field)")
    ap.add_argument("--since", default="", help="ISO timestamp lower bound")
    ap.add_argument("--all", dest="every", action="store_true",
                    help="report every 4xx body, not only outliers and signals")
    ap.add_argument("--min-bytes", type=int, default=0, help="skip refusals under N bytes")
    ap.add_argument("--limit", type=int, default=30)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--memdir", default="")
    a = ap.parse_args(argv)
    memdir = Path(a.memdir) if a.memdir else None

    project = a.project
    if project:
        # `cbh creds --project standoff365/webmail1` and `--project webmail1` must mean the
        # same thing here: the audit row holds the LEAF name, so resolve the path first.
        try:
            import accounts  # type: ignore
            eng = accounts.engagement_dir(project)
            if eng is not None:
                project = eng.name
        except Exception:  # noqa: BLE001
            pass
    skipped: Dict = {}
    rows_ = load_rows(memdir, project, a.since, skipped)
    hits = scan(rows_, memdir, a.every, a.min_bytes)
    if a.json:
        print(json.dumps({"refusals": len(rows_), "families": len(families(rows_)),
                          "hits": hits[:a.limit]}, indent=2))
        return 0
    print(f"denial-scan — {len(rows_)} audited 4xx with a stored body, "
          f"{len(families(rows_))} (engagement, host, status) families"
          + (f", project {project}" if project else ""))
    if skipped.get("multi_url"):
        print(f"  {skipped['multi_url']} multi-URL batch row(s) skipped: one status, "
              f"one concatenated capture — status cannot be attributed to the body")
    if not rows_:
        print("  nothing stored: no 4xx with a body hash in the audit trail "
              "(CBH_NO_RESPONSE_STORE set, or the rotations aged out)")
        return 0
    if not hits:
        print("  no refusal departs from its family and none carries a signal — "
              "every 4xx here is its family's constant")
        return 0
    print()
    for h in hits[:a.limit]:
        head = (f"  [{h['score']}] {h['engagement']}/{h['host']} {h['status']} "
                f"{h['bytes']} B {h.get('kind', '?')}")
        print(head + f"  fam {h['family']} med {h['median']} B  {h['sha256']}"
              + (f"  [constant: {h['cluster']} near-identical]"
                 if h.get("cluster", 0) >= CLUSTER_MIN else ""))
        if h["signals"]:
            print(f"        signal: {', '.join(h['signals'])}"
                  + (f"  keys: {', '.join(h['keys'])}" if h["keys"] else "")
                  + (f"  rows: {h['rows_in_body']}" if h["rows_in_body"] else ""))
            if h.get("envelope_keys"):
                print(f"        envelope (whole family carries these, not a leak): "
                      f"{', '.join(h['envelope_keys'])}")
        for w in h["why"]:
            print(f"        outlier: {w}")
        print(f"        {h['url'][:140]}")
    if len(hits) > a.limit:
        print(f"  … {len(hits) - a.limit} more (--limit)")
    print()
    print("Next per row: `cbh spec <url>` for the request that produced it, then fire the "
          "SAME request as a second identity and with an invented id. Content that follows "
          "the id means the refusal IS the read; identical content means the body is a "
          "constant and the row is noise.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
