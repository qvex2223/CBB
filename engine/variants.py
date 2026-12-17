#!/usr/bin/env python3
"""variants.py — `cbh variants`: a confirmed bug's siblings, queued as leads.

A bug that is confirmed on one endpoint is evidence about the CODE, not about the URL:
the same handler usually serves `/v1` and `/v2`, the mobile API and the web API, and a
parameter the server trusted in one place is usually trusted wherever the same model
binds it. Before this module nothing carried a confirmation sideways — the funnel closed
the item `proven` and the siblings waited for a worker to rediscover them from scratch.

So when a finding is confirmed, this reads the engagement's recon manifests
(`recon/**/manifest.json`, `engine/api_manifest.py` format) and queues one lead per
sibling into `leads/`, each pointing back at the finding that justifies it:

  same-template-other-version   same route on another API version (`/v1` <-> `/v2`)
  same-template-other-host      same route on another in-manifest host
  mobile-web                    same route on the mobile/app surface vs the web one
  same-param-other-endpoint     the vulnerable parameter bound by another endpoint
  same-object-param             `/accounts/{id}` confirmed -> another endpoint taking `account_id`
  same-js-caller                another endpoint called from the same JS file
                                (only when the manifest records a caller — today's
                                recon.py does not, so this relation is dormant until it does)

Nothing is fired. A variant is a LEAD, ranked up by `lead_queue` (`**Variant-of:**`),
never a finding: the oracle that confirmed the source has to be re-fired on it.

Fan-out is bounded three ways, because a confirmed IDOR on a param called `account_id`
can otherwise enqueue half the API:
  * at most `--cap` (default 8) siblings per confirmed finding, strongest relation first;
  * no propagation from a variant that is itself `MAX_DEPTH` hops from an original
    finding, so a chain of confirmations cannot walk the whole manifest;
  * at most `MAX_OPEN` open variant leads per engagement.
Duplicates are refused by `**Variant-key:**` (class + method + host + route), so the same
sibling reached from two findings, or from a re-run, is queued once.

Hooks: `cbh leads close <file> --as proven` propagates automatically (opt out with
`CBH_NO_VARIANTS=1`); `cbh evidence <finding>` prints how many siblings WOULD be queued
when it says DEMONSTRATED, and changes nothing.

    cbh variants <finding.md> [--dry-run] [--cap 8] [--manifest m.json ...] [--force] [--json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Dict, Iterable, List, Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

DEFAULT_CAP = 8
MAX_DEPTH = 2
MAX_OPEN = 40

# Relation -> how much a sibling of a CONFIRMED bug outranks a cold lead of the same class
# in `cbh leads`. A route the same handler serves is near-certain to share the defect; a
# parameter name shared across endpoints is a weaker inference (two models can both call a
# field `account_id` and check it differently).
RELATIONS: Dict[str, float] = {
    "same-template-other-version": 2.0,
    "mobile-web": 2.0,
    "same-template-other-host": 1.8,
    "same-js-caller": 1.4,
    "same-param-other-endpoint": 1.5,
    # `/accounts/{id}` confirmed -> another endpoint taking `account_id`: the same object
    # reached through a parameter. Inferred from the route's noun, so weaker than a name
    # the finding states.
    "same-object-param": 1.3,
}
RELATION_ORDER = list(RELATIONS)

# Parameters every API has. Propagating on these is the runaway fan-out: `id` is on every
# object route, and sharing it says nothing about sharing a handler. A finding can still
# name one explicitly with `**Param:** id`, which is then honoured.
GENERIC_PARAMS = frozenset({
    "id", "page", "limit", "offset", "q", "query", "sort", "order", "dir", "lang", "locale",
    "format", "callback", "fields", "include", "expand", "per_page", "perpage", "size",
    "search", "filter", "v", "t", "ts", "_", "cursor", "next", "from", "to", "count",
})

VERSION_SEG_RE = re.compile(r"^v\d+(?:\.\d+)?$", re.I)
MOBILE_SEGS = frozenset({"mobile", "m", "app", "android", "ios", "mapi"})
WEB_SEGS = frozenset({"web", "www", "site", "desktop"})
MOBILE_HOST_RE = re.compile(r"(?:^|[.-])(?:m|mobile|app|android|ios|mapi)(?:[.-]|$)", re.I)

URL_RE = re.compile(r"https?://[^\s`'\"<>)\]]+")
METHOD_URL_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE)\s+`?(https?://[^\s`'\"<>)\]]+)")
PARAM_DECL_RE = re.compile(r"^\*\*(?:Param|Parameter|Vulnerable param(?:eter)?):\*\*\s*`?([A-Za-z0-9_.\-\[\]]+)`?",
                           re.M | re.I)
DEPTH_RE = re.compile(r"^\*\*Variant-depth:\*\*\s*(\d+)", re.M)
KEY_RE = re.compile(r"^\*\*Variant-key:\*\*\s*`?([0-9a-f]{8,})`?", re.M)
VARIANT_OF_RE = re.compile(r"^\*\*Variant-of:\*\*\s*`?([^`\n]+)`?", re.M)
RELATION_RE = re.compile(r"^\*\*Variant-relation:\*\*\s*`?([a-z-]+)`?", re.M)


# --------------------------------------------------------------------------- endpoints

def _norm_path(path: str) -> str:
    try:
        import api_manifest  # noqa: PLC0415
        return api_manifest.normalize_path(path)
    except Exception:  # noqa: BLE001
        return re.sub(r"/\d+(?=/|$)", "/{id}", path or "/")


def _segments(path: str) -> List[str]:
    return [s for s in (path or "/").split("/") if s]


def version_of(path: str) -> str:
    for s in _segments(path):
        if VERSION_SEG_RE.match(s):
            return s.lower()
    return ""


def is_mobile(host: str, path: str) -> bool:
    if MOBILE_HOST_RE.search(host or ""):
        return True
    segs = [s.lower() for s in _segments(path)]
    return bool(segs) and segs[0] in MOBILE_SEGS


def core_template(path: str) -> str:
    """The route with what varies between sibling surfaces taken out: the version segment
    and a leading mobile/web prefix. `/mobile/api/v2/accounts/{id}` -> `/api/accounts/{id}`."""
    segs = _segments(_norm_path(path))
    if segs and segs[0].lower() in MOBILE_SEGS | WEB_SEGS:
        segs = segs[1:]
    segs = [s for s in segs if not VERSION_SEG_RE.match(s)]
    return "/" + "/".join(segs)


def endpoint(method: str, url: str) -> Optional[dict]:
    # A URL scraped out of a write-up or a corpus row is not guaranteed to parse. Measured
    # 2026-12-15 on standoff365/webmail1: one harvested URL carried an unbalanced "[", and
    # `urlsplit` raised `ValueError: Invalid IPv6 URL` out of `_existing()`, so `cbh variants`
    # died on EVERY finding in the engagement instead of skipping one malformed row. An
    # unparseable URL is not an endpoint, which is exactly what `None` already means here.
    try:
        p = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if not p.netloc:
        return None
    return {"method": (method or "GET").upper(), "host": (p.hostname or "").lower(),
            "netloc": p.netloc.lower(), "path": _norm_path(p.path or "/"),
            "params": sorted({k for k, _ in urllib.parse.parse_qsl(p.query, keep_blank_values=True)})}


def _endpoint_key(ep: dict) -> tuple:
    return (ep["method"], ep["netloc"], ep["path"])


# --------------------------------------------------------------------------- the source

def _artifact_urls(finding: Path) -> List[tuple]:
    """(method, url) pairs from the `.result.json` artifacts that back the finding."""
    out: List[tuple] = []
    try:
        import evidence  # noqa: PLC0415
        for art in evidence.collect(finding):
            if not art.name.endswith(".result.json"):
                continue
            doc = evidence._load(art) or {}
            methods = [(st.get("method") or "GET").upper()
                       for run in doc.get("runs") or [] for st in run.get("steps") or []]
            for i, url in enumerate(evidence._urls(doc)):
                if url.startswith("http"):
                    out.append((methods[i] if i < len(methods) else "GET", url))
    except Exception:  # noqa: BLE001 - the text is still read; artifacts are a bonus
        pass
    return out


def source_of(finding: Path) -> dict:
    """What a confirmed finding says about itself: its endpoints, class, param, depth."""
    text = finding.read_text(encoding="utf-8", errors="replace")
    name = finding.stem
    try:
        import funnel  # noqa: PLC0415
        name = funnel.item_name(finding)
    except Exception:  # noqa: BLE001
        pass
    # The request that proved it, when the finding says which: `GET https://…` lines and the
    # `.result.json` artifacts. Only when it names none are bare URLs read — a write-up that
    # quotes a login page or a referer must not make those the source of a fan-out.
    pairs = [(m.group(1), m.group(2).rstrip(".,;:")) for m in METHOD_URL_RE.finditer(text)]
    pairs += _artifact_urls(finding)
    if not pairs:
        pairs = [("GET", u.rstrip(".,;:")) for u in URL_RE.findall(text)]
    eps: List[dict] = []
    keys = set()
    for method, url in pairs:
        ep = endpoint(method, url)
        if ep and _endpoint_key(ep) not in keys:
            keys.add(_endpoint_key(ep))
            eps.append(ep)
    declared = [m.group(1) for m in PARAM_DECL_RE.finditer(text)]
    if declared:
        params = sorted(set(declared))
    else:
        params = sorted({p for ep in eps for p in ep["params"] if p.lower() not in GENERIC_PARAMS})
    m = DEPTH_RE.search(text)
    return {"file": finding, "name": name, "text": text, "endpoints": eps, "params": params,
            "object_params": sorted({op for ep in eps for op in object_params(ep["path"])} - set(params)),
            "class": class_of(text, name), "depth": int(m.group(1)) if m else 0}


def _singular(word: str) -> str:
    w = word.lower()
    if w.endswith("ies") and len(w) > 4:
        return w[:-3] + "y"
    if w.endswith(("sses", "xes", "ches", "shes")):
        return w[:-2]
    if w.endswith("s") and not w.endswith("ss") and len(w) > 3:
        return w[:-1]
    return w


def object_params(path: str) -> List[str]:
    """The parameter names an object id in this route usually travels under elsewhere:
    `/accounts/{id}` -> account_id, accountId. Only for a noun directly before `{id}`."""
    segs = _segments(_norm_path(path))
    out: List[str] = []
    for i, s in enumerate(segs):
        if s == "{id}" and i > 0 and re.fullmatch(r"[A-Za-z][A-Za-z_-]{2,}", segs[i - 1]) \
                and not VERSION_SEG_RE.match(segs[i - 1]):
            noun = _singular(segs[i - 1]).replace("-", "_")
            camel = re.sub(r"_([a-z])", lambda m: m.group(1).upper(), noun)
            out += [f"{noun}_id", f"{camel}Id"]
    return out


def class_of(text: str, name: str) -> str:
    """The class `cbh leads` would give this item: declared, else guessed from name + title."""
    try:
        import lead_queue  # noqa: PLC0415
        title = (text.splitlines() or [""])[0].lstrip("# ").strip()
        return lead_queue.declared_class(text) or lead_queue._class_of(name, title) or "other"
    except Exception:  # noqa: BLE001
        return "other"


# --------------------------------------------------------------------------- candidates

def manifests_of(eng: Path, extra: Iterable[Path] = ()) -> List[Path]:
    found = []
    for pat in ("recon/*/manifest.json", "recon/manifest.json", "api-manifest.json",
                "recon/*/api-manifest.json"):
        found += sorted(eng.glob(pat))
    found += [Path(p) for p in extra]
    out, seen = [], set()
    for p in found:
        rp = p.resolve()
        if rp not in seen and p.is_file():
            seen.add(rp)
            out.append(p)
    return out


def load_operations(paths: Iterable[Path]) -> List[dict]:
    ops: List[dict] = []
    for p in paths:
        try:
            doc = json.loads(Path(p).read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        for op in doc.get("operations") or []:
            if isinstance(op, dict) and op.get("path") is not None:
                ops.append(op)
    return ops


def _op_endpoint(op: dict) -> dict:
    url = op.get("url") or f"https://{op.get('host', '')}{op.get('path', '/')}"
    ep = endpoint(op.get("method") or "GET", url) or {
        "method": (op.get("method") or "GET").upper(), "host": op.get("host", ""),
        "netloc": op.get("host", ""), "path": _norm_path(op.get("path", "/")), "params": []}
    ep["path"] = _norm_path(op.get("path") or ep["path"])
    ep["inputs"] = sorted(set(op.get("parameters") or []) | set(op.get("fields") or []) | set(ep["params"]))
    meta = op.get("metadata") or {}
    callers = meta.get("js_callers") or meta.get("callers") or meta.get("found_in") or meta.get("js_source") or []
    ep["callers"] = sorted({callers} if isinstance(callers, str) else set(callers))
    ep["url"] = url
    return ep


def relation(src: dict, cand: dict, params: List[str], src_callers: set,
             obj_params: Iterable[str] = ()) -> str:
    """Why `cand` is a sibling of `src`, or "" when it is not one."""
    if _endpoint_key(src) == _endpoint_key(cand):
        return ""
    if src["method"] == cand["method"] and core_template(src["path"]) == core_template(cand["path"]):
        if is_mobile(src["host"], src["path"]) != is_mobile(cand["host"], cand["path"]):
            return "mobile-web"
        if version_of(src["path"]) != version_of(cand["path"]):
            return "same-template-other-version"
        if src["netloc"] != cand["netloc"]:
            return "same-template-other-host"
        return ""
    lowered = {i.lower() for i in cand.get("inputs") or []}
    if params and any(p.lower() in lowered for p in params):
        return "same-param-other-endpoint"
    if src_callers and src_callers & set(cand.get("callers") or []):
        return "same-js-caller"
    if any(p.lower() in lowered for p in obj_params):
        return "same-object-param"
    return ""


def variant_key(cls: str, ep: dict) -> str:
    raw = f"{cls}|{ep['method']}|{ep['netloc']}|{ep['path']}"
    return hashlib.sha256(raw.encode()).hexdigest()[:12]


def _existing(eng: Path, exclude: Optional[Path] = None) -> dict:
    """Keys already queued, the open variant count, and the (class, host, route) every
    existing item already names — a sibling somebody already wrote up is not new work,
    whether it is a finding, a manual lead, or the original a variant was derived from."""
    keys: set = set()
    open_variants = 0
    covered: set = set()
    try:
        import funnel  # noqa: PLC0415
        import lead_queue  # noqa: PLC0415
    except Exception:  # noqa: BLE001
        return {"keys": keys, "open": 0, "covered": covered}
    for tier in ("leads", "primitives", "findings"):
        for f in funnel.tier_items(eng / tier):
            if exclude is not None and f.resolve() == exclude.resolve():
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
            for m in KEY_RE.finditer(text):
                keys.add(m.group(1))
            if VARIANT_OF_RE.search(text):
                if tier == "leads" and not lead_queue._is_closed(text):
                    open_variants += 1
                continue  # a variant lead is covered by its key, not by the URL it quotes
            cls = class_of(text, funnel.item_name(f))
            for u in URL_RE.findall(text):
                ep = endpoint("GET", u.rstrip(".,;:"))
                if ep:
                    covered.add((cls, ep["netloc"], ep["path"]))
    return {"keys": keys, "open": open_variants, "covered": covered}


def candidates(src: dict, ops: List[dict]) -> List[dict]:
    """Every sibling of every source endpoint, strongest relation first, one row per op."""
    src_callers: set = set()
    cand_eps = [_op_endpoint(op) for op in ops]
    by_key = {_endpoint_key(e): e for e in cand_eps}
    for s in src["endpoints"]:
        own = by_key.get(_endpoint_key(s))
        if own:
            src_callers |= set(own.get("callers") or [])
    src_keys = {_endpoint_key(s) for s in src["endpoints"]}
    best: Dict[tuple, dict] = {}
    for cand in cand_eps:
        k = _endpoint_key(cand)
        if k in src_keys:
            continue
        for s in src["endpoints"]:
            rel = relation(s, cand, src["params"], src_callers, src.get("object_params") or ())
            if not rel:
                continue
            row = {"relation": rel, "weight": RELATIONS[rel], "endpoint": cand, "from": s}
            cur = best.get(k)
            if cur is None or (row["weight"], -RELATION_ORDER.index(rel)) > \
                    (cur["weight"], -RELATION_ORDER.index(cur["relation"])):
                best[k] = row
    rows = list(best.values())
    rows.sort(key=lambda r: (-r["weight"], RELATION_ORDER.index(r["relation"]), -_interest(r["endpoint"]),
                             r["endpoint"]["netloc"], r["endpoint"]["path"], r["endpoint"]["method"]))
    return rows


INTERESTING_SEGMENTS = frozenset("""
admin internal private staff backoffice back-office manage management console
export download dump report invoice statement payment payout refund transfer
token secret key credential password credentials auth session impersonate
user users account accounts profile owner tenant organization org role roles
permission permissions setting settings config configuration debug trace
""".split())


def _interest(ep: dict) -> int:
    """How much a sibling is worth reading first, among equals.

    `--cap` kept whichever equal-weight siblings sorted FIRST BY PATH, so a cap of 8 on a
    route with 40 siblings could keep `/aaa`..`/ccc` and drop `/admin-export` (measured
    2026-12-15). A write verb and an interesting segment break the tie before the
    alphabet does; the alphabet still decides the rest, so the order stays deterministic."""
    path = (ep.get("path") or "").lower()
    segs = {s for s in re.split(r"[^a-z0-9]+", path) if s}
    score = 2 * len(segs & INTERESTING_SEGMENTS)
    if (ep.get("method") or "GET").upper() in ("POST", "PUT", "PATCH", "DELETE"):
        score += 1
    return score


# --------------------------------------------------------------------------- writing

def _slug(text: str, limit: int = 60) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s[:limit].rstrip("-") or "x"


def _rel_to(eng: Path, f: Path) -> str:
    try:
        return str(f.resolve().relative_to(eng.resolve()))
    except ValueError:
        return str(f)


def lead_text(eng: Path, src: dict, row: dict, key: str) -> str:
    ep, frm = row["endpoint"], row["from"]
    need = ""
    try:
        import class_proof  # noqa: PLC0415
        rule = class_proof.RULES.get(src["class"])
        need = rule[0] if rule else ""
    except Exception:  # noqa: BLE001
        pass
    why = {
        "same-template-other-version": "the same route on another API version — the handler is usually shared, "
                                       "and an older version often lacks a fix",
        "same-template-other-host": "the same route served by another host in the manifest",
        "mobile-web": "the same route on the other client surface (mobile vs web)",
        "same-param-other-endpoint": f"another endpoint that binds the same parameter "
                                     f"({', '.join('`' + p + '`' for p in src['params'])})",
        "same-js-caller": "another endpoint called from the same JS file",
        "same-object-param": "another endpoint that takes the same object's id as a parameter ("
                             + ", ".join('`' + p + '`' for p in src.get("object_params") or []) + ")",
    }[row["relation"]]
    lines = [
        f"# Variant of `{src['name']}` — {row['relation']}: {ep['method']} {ep['netloc']}{ep['path']}",
        "",
        "**Status:** lead",
    ]
    try:
        import lead_queue  # noqa: PLC0415
        if src["class"] in lead_queue.known_classes():
            lines.append(f"**Class:** {src['class']}")
    except Exception:  # noqa: BLE001
        pass
    lines += [
        f"**Variant-of:** `{_rel_to(eng, src['file'])}`",
        f"**Variant-relation:** {row['relation']}",
        f"**Variant-key:** {key}",
        f"**Variant-depth:** {src['depth'] + 1}",
        "",
        f"The `{src['class']}` bug was confirmed on `{frm['method']} {frm['netloc']}{frm['path']}`. "
        f"This is {why}.",
        "",
        f"Endpoint: `{ep['method']} {ep['url']}`",
        "",
        "Re-fire the oracle that confirmed the source on THIS endpoint"
        + (f" (`{src['class']}` needs {need})" if need else "") + ". "
        "Queued by `cbh variants`; nothing was sent. Close it with "
        "`cbh leads close <this file> --as proven|refuted`.",
        "",
    ]
    return "\n".join(lines)


def propagate(eng: Path, finding: Path, *, cap: Optional[int] = None, dry_run: bool = False,
              manifests: Iterable[Path] = (), max_open: int = MAX_OPEN,
              max_depth: int = MAX_DEPTH) -> dict:
    """Queue the confirmed `finding`'s siblings as leads in `eng/leads/`. Idempotent."""
    cap = DEFAULT_CAP if cap is None else max(0, int(cap))
    src = source_of(finding)
    out = {"source": _rel_to(eng, finding), "class": src["class"], "params": src["params"],
           "source_endpoints": [f"{e['method']} {e['netloc']}{e['path']}" for e in src["endpoints"]],
           "manifests": [], "candidates": 0, "queued": [], "duplicates": 0,
           "already_covered": 0, "capped": 0, "stopped": ""}
    if src["depth"] >= max_depth:
        out["stopped"] = (f"depth cap: this finding is itself a variant {src['depth']} hop(s) from an "
                          f"original (max {max_depth}) — no further propagation")
        return out
    if not src["endpoints"]:
        out["stopped"] = "the finding names no endpoint URL, so it has no sibling to look for"
        return out
    mpaths = manifests_of(eng, manifests)
    out["manifests"] = [_rel_to(eng, p) for p in mpaths]
    rows = candidates(src, load_operations(mpaths))
    out["candidates"] = len(rows)
    have = _existing(eng, exclude=finding)
    room = max(0, max_open - have["open"])
    fresh = []
    for row in rows:
        key = variant_key(src["class"], row["endpoint"])
        if key in have["keys"]:
            out["duplicates"] += 1
            continue
        ep = row["endpoint"]
        if (src["class"], ep["netloc"], ep["path"]) in have["covered"]:
            out["already_covered"] += 1
            continue
        have["keys"].add(key)
        fresh.append((key, row))
    limit = min(cap, room)
    if len(fresh) > limit:
        out["capped"] = len(fresh) - limit
        if room < cap:
            out["stopped"] = (f"engagement cap: at most {max_open} open variant leads "
                              f"({have['open']} were already open)")
    leads = eng / "leads"
    for key, row in fresh[:limit]:
        ep = row["endpoint"]
        name = f"variant-{_slug(src['name'], 40)}-{_slug(ep['method'] + '-' + ep['path'], 50)}-{key[:6]}.md"
        rec = {"file": f"leads/{name}", "relation": row["relation"], "weight": row["weight"],
               "endpoint": f"{ep['method']} {ep['netloc']}{ep['path']}", "key": key}
        if not dry_run:
            leads.mkdir(parents=True, exist_ok=True)
            # Atomic: `cbh leads` reads this folder while other lanes write into it, and a
            # half-written lead reads as an item with no class and no chain line.
            import filelock  # noqa: PLC0415
            filelock.write_atomic(leads / name, lead_text(eng, src, row, key))
        out["queued"].append(rec)
    out["dry_run"] = dry_run
    return out


def summary(res: dict) -> str:
    verb = "would queue" if res.get("dry_run") else "queued"
    head = (f"variants: {verb} {len(res['queued'])} sibling lead(s) of `{res['source']}` "
            f"[{res['class']}]")
    extra = []
    if res.get("capped"):
        extra.append(f"{res['capped']} more held back by the cap")
    if res.get("duplicates"):
        extra.append(f"{res['duplicates']} already queued")
    if res.get("already_covered"):
        extra.append(f"{res['already_covered']} already written up")
    if extra:
        head += " (" + ", ".join(extra) + ")"
    if res.get("stopped"):
        head += f" — {res['stopped']}"
    return head


def engagement_of(item: Path) -> Optional[Path]:
    """The engagement folder that holds a funnel item (flat or folder-form)."""
    p = item.resolve()
    for parent in p.parents:
        if parent.name in ("findings", "leads", "primitives"):
            return parent.parent
    return None


def is_confirmed(finding: Path) -> tuple[bool, str]:
    """A PROVEN banner, or `evidence.check` says DEMONSTRATED (class oracle included)."""
    text = finding.read_text(encoding="utf-8", errors="replace")
    try:
        import lead_queue  # noqa: PLC0415
        if any(b.startswith(("proven", "reported")) for b in lead_queue._banners(text)):
            return True, "banner says PROVEN"
    except Exception:  # noqa: BLE001
        pass
    try:
        import evidence  # noqa: PLC0415
        rep = evidence.check(finding)
        return rep["status"] == "DEMONSTRATED", f"evidence: {rep['status']}"
    except Exception as e:  # noqa: BLE001
        return False, f"evidence check failed: {e}"


def on_proven(item: Path) -> Optional[str]:
    """The hook `lead_queue.close(..., 'proven')` calls. Never raises; returns a line or None."""
    if os.environ.get("CBH_NO_VARIANTS"):
        return None
    try:
        eng = engagement_of(item)
        if eng is None:
            return None
        res = propagate(eng, item)
        if res["queued"] or res["capped"] or res["stopped"].startswith("engagement"):
            return summary(res)
    except Exception as e:  # noqa: BLE001 - a propagation bug must not undo a close
        return f"variants: not propagated ({type(e).__name__}: {e})"
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cbh variants", description=__doc__.split("\n\n")[0])
    ap.add_argument("finding", type=Path)
    ap.add_argument("--cap", type=int, default=DEFAULT_CAP, help="max siblings per finding (default 8)")
    ap.add_argument("--dry-run", action="store_true", help="list, write nothing")
    ap.add_argument("--manifest", type=Path, action="append", default=[],
                    help="extra api_manifest JSON (recon/**/manifest.json is always read)")
    ap.add_argument("--engagement", type=Path, help="engagement folder (default: the item's own)")
    ap.add_argument("--force", action="store_true",
                    help="propagate even when the finding is not confirmed (PROVEN / DEMONSTRATED)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.finding.is_dir():
        # folder-form item: findings/<slug>/README.md (engine/funnel.py owns the rule)
        import funnel  # noqa: PLC0415
        write_up = funnel.item_write_up(a.finding)
        if write_up is None:
            print(f"{a.finding} is a folder with no single write-up "
                  f"(expected <slug>/README.md or <slug>/{a.finding.name}.md)", file=sys.stderr)
            return 2
        a.finding = write_up
    if not a.finding.is_file():
        print(f"not a file: {a.finding}", file=sys.stderr)
        return 2
    eng = a.engagement or engagement_of(a.finding)
    if eng is None:
        print("cannot tell which engagement this item belongs to: pass --engagement", file=sys.stderr)
        return 2
    ok, why = is_confirmed(a.finding)
    if not ok and not a.force:
        print(f"REFUSED: `{a.finding}` is not confirmed ({why}). A variant of an unconfirmed bug is a "
              "guess about a guess. Confirm it first, or pass --force.", file=sys.stderr)
        return 1
    res = propagate(eng, a.finding, cap=a.cap, dry_run=a.dry_run, manifests=a.manifest)
    if a.json:
        print(json.dumps(res, indent=1, ensure_ascii=False, default=str))
        return 0
    print(summary(res))
    for r in res["queued"]:
        print(f"  {r['weight']:.1f}x  {r['relation']:<28} {r['endpoint']}  -> {r['file']}")
    if not res["manifests"]:
        print("  no recon manifest found (recon/<target>/manifest.json) — nothing to look for siblings in")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
