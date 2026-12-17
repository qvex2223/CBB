#!/usr/bin/env python3
"""request_free.py — the request-free passes as ONE cached snapshot the hunt actually reads.

Why this exists, measured on `standoff365/webmail1` (session a7d5ea91, 2026-12-15):

    `cbh passive-authz` ran 25 times, `coverage` 15, `variants` 7, `rarity` 3,
    `features` 2 — 54 runs against 959 Bash calls (5.6%) — and left NOTHING on disk:
    0 `leads/passive-*`, 0 `leads/variant-*`, no `passes.jsonl`, no `policy/`.
    `--emit-leads` was never passed. Of the three sending modules, `reflect-map` was
    named in 7 worker briefs and run 0 times, `param-discover` 1 and 0, `js-recon` 5
    briefs for 3 of the day's 2602 requests.

`engine/lead_queue.py` already carries the cure for exactly this shape: `cbh report-intel`
was named in 103 worker briefs of session a0053cc0 and run zero times, because it needed an
argument — so the queue started printing its OUTPUT, unasked, on the lane's own row. A
command named in prose is not used; an answer already on the screen is.

So the passes run ONCE per snapshot and their answers are attached to the lane that needs
them. The hot path stays cheap: `cbh leads` runs in ~1.1 s and is called ~200 times a
session, while the passes cost ~12.5 s and 560 MB together (measured: passive-authz 6.39 s
/ 560 MB, coverage 3.80 s, rarity 2.10 s, features 0.08 s, variants 0.07 s on a 12 846
exchange trail). `load()` therefore NEVER builds: it reads the snapshot or returns None,
and the caller prints the one-line refresh command. `build()` is explicit — `cbh
request-free --refresh`, `cbh hunt-start`, and the hunt-nudge hook between waves.

A stale snapshot is named as stale, never silently served as current: the key is the audit
trail's row count and newest timestamp, so a snapshot taken before 400 requests says so.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

import filelock  # noqa: E402

SCHEMA_VERSION = 1

# What a snapshot keeps. Bounded on purpose: this file is read on the hot path and its
# rows are printed into worker briefs, where every line costs the lane context.
MAX_FINDINGS = 40
MAX_RETEST = 25
MAX_RARITY = 30
MAX_NEVER_MOVED = 40
MAX_TERMS = 12

# Over this, the snapshot is old enough that the queue says so on the header line.
STALE_AFTER_SECONDS = 24 * 3600
# Or this many audited requests have been fired since it was taken.
STALE_AFTER_REQUESTS = 150


def enabled() -> bool:
    return os.environ.get("CBH_REQUEST_FREE", "").strip().lower() not in ("off", "0", "no",
                                                                          "false")


def _leaf(engagement: str) -> str:
    return (engagement or "").strip("/").split("/")[-1]


def _memdir() -> Path:
    import memory  # noqa: PLC0415

    return Path(memory.Memory().dir)


def snapshot_path(engagement: str, memdir: Optional[Path] = None) -> Path:
    base = Path(memdir) if memdir else _memdir()
    return base / "request-free" / f"{_leaf(engagement)}.json"


# ------------------------------------------------------------------ the key
def _audit_key(engagement: str, memdir: Optional[Path] = None) -> dict:
    """How much trail the snapshot was taken over: rows and the newest timestamp."""
    import coverage as CV  # noqa: PLC0415

    try:
        rows = CV._audit_rows(_leaf(engagement), Path(memdir) if memdir else None)
    except Exception:  # noqa: BLE001 - a missing trail is an empty key, not a crash
        return {"rows": 0, "newest": ""}
    newest = ""
    for r in rows:
        for k in ("timestamp", "ts", "time"):
            v = r.get(k)
            if isinstance(v, str) and v > newest:
                newest = v
                break
    return {"rows": len(rows), "newest": newest}


def staleness(snap: Optional[dict], engagement: str, memdir: Optional[Path] = None) -> dict:
    """Is this snapshot still the record? Says WHY, so a lane is never misled by it."""
    if not snap:
        return {"state": "missing", "why": "no snapshot yet"}
    key = _audit_key(engagement, memdir)
    was = snap.get("key") or {}
    fired = max(0, int(key.get("rows") or 0) - int(was.get("rows") or 0))
    age = max(0.0, time.time() - float(snap.get("built_epoch") or 0))
    # Relative to what the engagement has already fired, not an absolute 150. On paywallet the
    # flat floor read STALE after 150 of 2600 requests and never came back: the banner was red
    # for the whole session, so it stopped carrying information, while the only cure it named
    # was a refresh the lanes had (rightly) banned. A record built over N rows is still the
    # record until a fair share of N is newer than it.
    floor = max(STALE_AFTER_REQUESTS, int(0.25 * int(was.get("rows") or 0)))
    if fired >= floor:
        return {"state": "stale", "why": f"{fired} request(s) fired since it was taken",
                "age_seconds": age, "requests_since": fired, "stale_after": floor}
    if age >= STALE_AFTER_SECONDS:
        return {"state": "stale", "why": f"taken {age / 3600:.1f}h ago",
                "age_seconds": age, "requests_since": fired, "stale_after": floor}
    return {"state": "fresh", "why": "", "age_seconds": age, "requests_since": fired,
            "stale_after": floor}


# ------------------------------------------------------------------ building
def _route(url: str) -> str:
    try:
        import recall  # noqa: PLC0415

        return recall.route_of(url)
    except Exception:  # noqa: BLE001
        return url


def _passive(engagement: str, memdir: Optional[Path]) -> dict:
    import passive_authz as PA  # noqa: PLC0415

    eng_dir = _engagement_dir(engagement)
    pmap = PA.load_principal_map(eng=eng_dir) if eng_dir else {}
    xs = PA.collect(["audit"], engagement=_leaf(engagement),
                    memdir=Path(memdir) if memdir else None, pmap=pmap)
    res = PA.scan(xs, pmap)
    # Keep every field the lead writer needs (`object`, `class`, `route`, the first three
    # evidence rows), and nothing else: a finding's full evidence list is the bulk of the
    # pass's output and this file is read on the queue's hot path.
    findings = [{"kind": f["kind"], "method": f["method"], "url": f["url"],
                 "object": f.get("object", f["url"]),
                 "route": f.get("route") or _route(f["url"]), "why": f["why"],
                 "rank": f.get("rank"), "class": f.get("class", ""),
                 "actor": f.get("actor"), "victim": f.get("victim"),
                 "replay": bool(f.get("replay")),
                 "public_object": bool(f.get("public_object")),
                 # `emit`'s read-shaped guard reads this field. Dropping it made that guard
                 # always-false -- harmless only while a read-shaped row tops out below
                 # EMIT_MIN_RANK, which is one constant away from being untrue.
                 "read_shaped": bool(f.get("read_shaped")),
                 "evidence": [{k: e.get(k) for k in ("ref", "method", "principal", "status", "sha")}
                              for e in (f.get("evidence") or [])[:3]]}
                # Sorted before the cut: `MAX_FINDINGS` used to truncate in LIST order, so 40
                # rows of one kind could hide every other oracle in the engagement.
                for f in sorted(res.get("findings") or [],
                                key=lambda r: -(r.get("rank") or 0))][:MAX_FINDINGS]
    retest = [{"method": r["method"], "route": r["route"], "principal": r["principal"],
               "url": r.get("url", ""), "ref": r.get("ref", "")}
              for r in res.get("retest") or []][:MAX_RETEST]
    return {"exchanges": res.get("exchanges", 0), "findings": findings, "retest": retest,
            "principals": list(res.get("principals") or [])}


def _rarity(engagement: str) -> List[dict]:
    import response_rank as RR  # noqa: PLC0415
    import responses  # noqa: PLC0415

    root = responses.store_root(engagement)
    if not root.exists():
        return []
    urls = RR.corpus_urls(engagement)
    obs: List[dict] = []
    for p in RR.expand([root]):
        try:
            obs += RR.load(p, urls)
        except (OSError, ValueError):
            continue
    out = []
    for r in RR.rank(obs, top=MAX_RARITY):
        url = r.get("url") or ""
        out.append({"url": url, "route": _route(url) if url else "",
                    "describe": RR.describe(r), "rarity_rank": r.get("rarity_rank")})
    return out


def _coverage(engagement: str, memdir: Optional[Path]) -> dict:
    import coverage as CV  # noqa: PLC0415

    res = CV.summarize(_leaf(engagement), Path(memdir) if memdir else None)
    never: Dict[str, List[str]] = {}
    rows = []
    for r in res.get("rows") or []:
        gap = r.get("dimensions_never_varied") or []
        if not gap:
            continue
        rows.append({"path": r["path"], "host": r.get("host", ""), "requests": r["requests"],
                     "never": gap, "verdict": r.get("verdict", "")})
        never.setdefault(r.get("host", ""), [])
        for d in gap:
            if d not in never[r.get("host", "")]:
                never[r.get("host", "")].append(d)
    rows.sort(key=lambda r: -r["requests"])
    return {"rows": rows[:MAX_NEVER_MOVED], "never_by_host": never,
            "paths": (res.get("counts") or {}).get("paths", 0)}


def _features(engagement: str) -> List[dict]:
    import feature_signal as FS  # noqa: PLC0415

    eng = _engagement_dir(engagement)
    files = FS.changelog_files(eng) if eng else FS.changelog_files()
    if not files:
        return []
    rows = FS.terms(FS.load_entries(files))
    ranked = sorted(rows.items(), key=lambda kv: -(kv[1].get("weight") or 0))
    return [{"term": rec.get("word") or stem, "weight": rec.get("weight"),
             "entry": (rec.get("entry") or "")[:120], "date": str(rec.get("date") or "")}
            for stem, rec in ranked[:MAX_TERMS]]


def _engagement_dir(engagement: str) -> Optional[Path]:
    """`Targets/<platform>/<slug>` for a name given in either form."""
    root = Path(__file__).resolve().parent.parent / "Targets"
    if not engagement:
        return None
    direct = root / engagement
    if direct.is_dir():
        return direct
    hits = [p for p in root.glob(f"*/{_leaf(engagement)}") if p.is_dir()]
    return hits[0] if len(hits) == 1 else None


def build(engagement: str, memdir: Optional[Path] = None, *, write: bool = True) -> dict:
    """Run every request-free pass once. Sends nothing."""
    started = time.time()
    snap = {"schema_version": SCHEMA_VERSION, "engagement": engagement,
            "built_epoch": started, "key": _audit_key(engagement, memdir), "errors": {}}
    for name, fn in (("passive", lambda: _passive(engagement, memdir)),
                     ("rarity", lambda: _rarity(engagement)),
                     ("coverage", lambda: _coverage(engagement, memdir)),
                     ("features", lambda: _features(engagement))):
        try:
            snap[name] = fn()
        except Exception as e:  # noqa: BLE001 - one failed pass must not lose the other three
            snap[name] = {} if name in ("passive", "coverage") else []
            snap["errors"][name] = f"{type(e).__name__}: {e}"
    snap["built_seconds"] = round(time.time() - started, 2)
    snap["built"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started))
    if write:
        filelock.write_atomic(snapshot_path(engagement, memdir),
                              json.dumps(snap, ensure_ascii=False, indent=1) + "\n")
    return snap


def load(engagement: str, memdir: Optional[Path] = None) -> Optional[dict]:
    """Read the snapshot. NEVER builds: this is called on `cbh leads`'s hot path."""
    p = snapshot_path(engagement, memdir)
    if not p.is_file():
        return None
    try:
        snap = json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    if not isinstance(snap, dict):
        return None
    # A snapshot written by a NEWER schema is not read at all: its fields may mean something
    # else, and a wrong RECORD line on a lane is worse than none.
    if int(snap.get("schema_version") or 0) != SCHEMA_VERSION:
        return None
    return snap


_ID_SEG_RE = re.compile(r"/\d+")
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def _collapse_ids(route: str) -> str:
    """A route in `coverage._path_key`'s shape, so the two can be compared at all."""
    return _UUID_RE.sub("{id}", _ID_SEG_RE.sub("/{id}", route)).rstrip("/")


# ------------------------------------------------------------------ per-lane answers
def hints(snap: Optional[dict], routes: set, host: str) -> List[dict]:
    """What the record already answers about THIS lead's routes, from the snapshot."""
    if not snap:
        return []
    out: List[dict] = []
    routes = {str(r).rstrip("/") for r in (routes or set()) if r}

    def _sect(key, inner=None):
        """A section of the snapshot, coerced: a malformed file answers "no hints"."""
        v = snap.get(key)
        if inner is not None:
            v = (v if isinstance(v, dict) else {}).get(inner)
        return v if isinstance(v, list) else []

    # ROUTE match for an oracle, host match only for a host-level gap. A host fallback on the
    # oracles put a RECORD line on 25 of 25 lanes on the first live run: `account.webmail.example/login`
    # was offered to every lead that merely mentions that host, which is the noise this is
    # meant to replace, not add to.
    for f in _sect("passive", "findings"):
        if isinstance(f, dict) and str(f.get("route") or "").rstrip("/") in routes:
            out.append({"signal": "passive-oracle",
                        "detail": f"[{f.get('kind') or '?'}] {f.get('method') or '?'} "
                                  f"{f.get('route') or f.get('url') or ''} — {f.get('why') or ''}",
                        "ref": "cbh passive-authz"})
            break
    for r in _sect("passive", "retest"):
        if isinstance(r, dict) and str(r.get("route") or "").rstrip("/") in routes:
            out.append({"signal": "passive-retest",
                        "detail": f"{r.get('method') or '?'} {r.get('route')} captured for "
                                  f"{r.get('principal') or '?'} only — "
                                  f"a second identity is the whole lane",
                        "ref": r.get("ref") or "cbh passive-authz"})
            break
    for r in _sect("rarity"):
        if isinstance(r, dict) and str(r.get("route") or "").rstrip("/") in routes:
            out.append({"signal": "rarity", "detail": r.get("describe", ""),
                        "ref": "cbh rarity"})
            break
    for r in _sect("coverage", "rows"):
        if not isinstance(r, dict):
            continue
        # A coverage row's `path` is compared as a PATH, never as a substring: `"/" in
        # "notes.webmail.example/"` is true for every route, and the first live wave printed the one
        # root-path row as the record for all six lanes.
        path = (r.get("path") or "").rstrip("/")
        r_host = str(r.get("host") or "")
        if not path or not r_host:
            continue
        # HOST-QUALIFIED, both halves. `rt.endswith(path)` was here until 2026-12-16 and was
        # host-blind: measured over every open item of standoff365/webmail1, 81 of 152
        # never-moved hints were about ANOTHER host's path (`/api/v1/tokens` of
        # `vk.webmail.example` offered to `webmail.example`, `auth.webmail.example` and a lead about
        # `cbhbd7731.example.com`). A record line naming a route the lane cannot reach is
        # exactly the noise this wire exists to replace.
        want = f"{r_host}{path}"
        # `coverage._path_key` collapses `/users/17` to `/users/{id}`, so the lane's own
        # route is collapsed the same way before the comparison or the row never matches.
        if not any(rt == want or _collapse_ids(rt) == want for rt in routes):
            continue
        never = r.get("never") if isinstance(r.get("never"), list) else []
        out.append({"signal": "never-moved",
                    "detail": f"{want}: {', '.join(str(x) for x in never[:4])} never varied "
                              f"in {r.get('requests', '?')} request(s)",
                    "ref": "cbh coverage --passes"})
        break
    return out


def line(rows: List[dict]) -> str:
    if not rows:
        return ""
    head = rows[0]
    more = f" (+{len(rows) - 1} more)" if len(rows) > 1 else ""
    return f"{head['signal']}: {head['detail']}{more}"


# ------------------------------------------------------------------ the senders, filled in
# A command named without its arguments is not run (report-intel: 103 briefs, 0 runs). These
# are printed with the lane's OWN url and parameter, so running them is a paste.
CLASS_SENDERS = {
    "xss": ("reflect-map", "where the marker lands and which characters survive, before a payload"),
    "dom": ("reflect-map", "where the marker lands in the DOM, before a payload"),
    "html-injection": ("reflect-map", "which characters survive the encoder"),
    "ssti": ("reflect-map", "whether the template renders the marker at all"),
    "open-redirect": ("reflect-map", "which of our bytes reach the Location header"),
    "idor": ("param-discover", "the object parameters this route takes and nobody published"),
    "missing_authorization": ("param-discover", "an undeclared parameter that skips the check"),
    "business-logic": ("param-discover", "the fields the client never sends"),
    "mass-assignment": ("param-discover", "writable keys the API does not document"),
    "info-leak": ("js-recon", "the lazy chunks that name routes this estate never served us"),
    "source-leak": ("js-recon", "chunks, source maps and call-site endpoints"),
}


def sender_for(cls: str, url: str, param: str = "") -> str:
    """The one bounded sending command for this lane, arguments filled in.

    Nothing is printed for a bare host root: `cbh param-discover https://notes.webmail.example/` asks
    the question about the landing page, not about the lane's route, and a brief that names a
    command whose argument is wrong is worse than one that names none.
    """
    pick = CLASS_SENDERS.get((cls or "").lower())
    if not pick or not url:
        return ""
    from urllib.parse import urlsplit as _sp  # noqa: PLC0415

    if len((_sp(url).path or "/").strip("/")) < 1 and not _sp(url).query:
        return ""
    cmd, why = pick
    # The url comes out of a LEAD FILE, which an agent wrote and `emit_leads` writes
    # unattended, and this string is printed for a worker to paste into a shell.
    # `lead_precheck.URL_RE` admits `;`, `&&` and `|`, so the argument is shell-quoted:
    # `https://h/x?a=1&&touch /tmp/pwned` was reaching the brief verbatim.
    from shlex import quote as _q  # noqa: PLC0415

    if cmd == "reflect-map":
        p = param or "q"
        return f"`cbh reflect-map --param {_q(p)} {_q(url)}` — {why}"
    if cmd == "param-discover":
        return f"`cbh param-discover {_q(url)}` — {why}"
    return f"`cbh js-recon {_q(url)} --max-requests 150` — {why}"


# ------------------------------------------------------------------ emission
# What emission will write without being asked. `--emit-leads` was never passed by hand in a
# whole session, so refreshing writes the leads — but a pass whose precision was measured at
# 18% must not be able to fill the queue: the floor keeps the kinds whose oracle is specific,
# and the cap keeps a bad day to five files. `--emit-all` lifts both, deliberately.
EMIT_MIN_RANK = 90
EMIT_CAP = 5
# A lead is a question a lane can answer, and an ANON-WRITE row asks a question whose control
# passes by construction: the request carried no credential, so `cbh refute`'s
# `credentials-removed` arm cannot distinguish a missing authorization from a public endpoint
# (AGENTS.md names this trap). Measured on paywallet: every one of the five that took a lane
# came back "no victim". What CAN be emitted is an oracle naming two principals -- one
# principal's object reaching another -- which is a crossing a second identity settles.
# The rest stay in the snapshot as RECORD lines on the lanes they belong to.
def _has_victim(f: dict) -> bool:
    v, a = str(f.get("victim") or ""), str(f.get("actor") or "")
    return bool(v) and bool(a) and v != a


def emit(engagement: str, snap: Optional[dict] = None, memdir: Optional[Path] = None,
         *, dry_run: bool = False, all_of_them: bool = False) -> dict:
    """Write the leads the passes found, rank-floored and capped unless `all_of_them`."""
    import passive_authz as PA  # noqa: PLC0415

    eng = _engagement_dir(engagement)
    if eng is None:
        return {"written": [], "why": f"engagement folder for {engagement!r} not found"}
    snap = snap or load(engagement, memdir)
    if not snap:
        return {"written": [], "why": "no snapshot"}
    found = list((snap.get("passive") or {}).get("findings") or [])
    if not all_of_them:
        kept, seen = [], set()
        for f in sorted(found, key=lambda r: -(r.get("rank") or 0)):
            if (f.get("rank") or 0) < EMIT_MIN_RANK or f.get("read_shaped"):
                continue
            if not _has_victim(f):
                continue  # see `_has_victim`: an anonymous-write row has no second principal
            key = (f["kind"], f["method"], f.get("route"))
            if key in seen:
                continue  # one lead per (kind, method, route): 24 rows were one question
            seen.add(key)
            kept.append(f)
            if len(kept) >= EMIT_CAP:
                break
        found = kept
    res = {"findings": found, "retest": (snap.get("passive") or {}).get("retest") or []}
    if dry_run:
        return {"written": [], "would_write": len(res["findings"]) + (1 if res["retest"] else 0)}
    try:
        written = PA.emit_leads(res, eng)
    except Exception as e:  # noqa: BLE001 - a lead we could not write is reported, not lost
        return {"written": [], "why": f"{type(e).__name__}: {e}"}
    return {"written": [str(p) for p in written]}


# ------------------------------------------------------------------ CLI
def render(snap: dict, engagement: str, memdir: Optional[Path] = None) -> str:
    st = staleness(snap, engagement, memdir)
    pa = snap.get("passive") or {}
    cov = snap.get("coverage") or {}
    L = [f"request-free snapshot — {snap.get('engagement') or engagement}  "
         f"[{st['state']}{': ' + st['why'] if st['why'] else ''}]",
         f"  built    {snap.get('built', '?')} in {snap.get('built_seconds', '?')}s over "
         f"{(snap.get('key') or {}).get('rows', 0)} audit row(s)",
         f"  passive  {len(pa.get('findings') or [])} oracle(s), "
         f"{len(pa.get('retest') or [])} one-principal route(s) over "
         f"{pa.get('exchanges', 0)} exchange(s)",
         f"  rarity   {len(snap.get('rarity') or [])} response(s) ranked",
         f"  coverage {len(cov.get('rows') or [])} path(s) with a dimension never moved "
         f"of {cov.get('paths', 0)}",
         f"  features {len(snap.get('features') or [])} term(s)"]
    for name, why in (snap.get("errors") or {}).items():
        L.append(f"  FAILED   {name}: {why} — that pass contributes nothing to this snapshot")
    for f in (pa.get("findings") or [])[:6]:
        L.append(f"    [{f['kind']}] {f['method']} {f.get('route') or f['url']} — {f['why']}")
    for r in (pa.get("retest") or [])[:4]:
        L.append(f"    RETEST {r['method']} {r['route']}  only {r['principal']}")
    return "\n".join(L)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cbh request-free",
                                 description=__doc__.split("\n\n")[0])
    ap.add_argument("--engagement", default=os.environ.get("CBH_PROJECT", ""),
                    help="engagement name or path (default: $CBH_PROJECT)")
    ap.add_argument("--refresh", action="store_true", help="run the passes and write the snapshot")
    ap.add_argument("--emit", action="store_true", help="write the leads it found (implied by --refresh)")
    ap.add_argument("--no-emit", action="store_true",
                    help="accepted and ignored: a refresh has not written leads since 2026-12-17")
    ap.add_argument("--emit-all", action="store_true",
                    help=f"write every finding, not the top {EMIT_CAP} at rank >= {EMIT_MIN_RANK}")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if not a.engagement:
        ap.error("no engagement: pass --engagement or export CBH_PROJECT")
    snap = build(a.engagement) if a.refresh else load(a.engagement)
    if snap is None:
        print(f"request-free: no snapshot for {a.engagement} — "
              f"`cbh request-free --engagement {a.engagement} --refresh` builds one "
              f"(~12s, 0 requests)", file=sys.stderr)
        return 1
    # `--refresh` NEVER emits. Measured on standoff365/paywallet 2026-12-16/17 (session
    # 4e2fca49): a bare `--refresh` wrote six `passive-anon-write-*` leads, the class band put
    # them FIRST in the queue at 300 000, five took a lane and every one closed REFUTED or
    # EXHAUSTED ("204 is an ack, not a write", "no victim"), ~107 audit rows spent. The
    # orchestrator's answer was a standing rule repeated in eight hand-backs -- "do not run
    # `cbh request-free --refresh` mid-hunt" -- which took the whole snapshot out of the hunt.
    # Writing into the queue is now something the operator asks for by name.
    if a.emit or a.emit_all:
        out = emit(a.engagement, snap, all_of_them=a.emit_all)
        if out.get("why"):
            print(f"emit: nothing written — {out['why']}", file=sys.stderr)
        else:
            print(f"emit: {len(out['written'])} lead file(s) written")
            for p in out["written"][:8]:
                print(f"  {p}")
    if a.json:
        print(json.dumps(snap, indent=1, ensure_ascii=False))
        return 0
    print(render(snap, a.engagement))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
