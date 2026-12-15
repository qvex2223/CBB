#!/usr/bin/env python3
"""response_rank.py — `cbh rarity`: rank many similar responses by how rare each one is.

After James Kettle's "HTTP Anomaly Rank": when a sweep, a differential probe, a fuzz run or
a parameter search returns two hundred answers that look alike, the interesting one is
rarely the one a fixed rule flags — it is the one whose status, size class, header set or
body structure nothing else shares. `sweep.py` lists only what its blunt rules call an
anomaly, in plan-priority order, and counts the rest as `negatives` that nobody reads; an
auth-strip sweep over a public-ish API flags every JSON 200 and hands the model two hundred
equal rows. This scores every observation by self-information against the others and
gives the model the top-k, each with the features that made it rare.

Score of one response r among N (all logs base 2; I(x) = -log2(count(x)/N)):
    I(status) + I(size class) + I(content type) + I(body kind)
  + 0.5 * I(whole body-structure hash)
  + sum over headers r carries that at most half the others carry:  I(header)
  + sum over headers >=90% of the others carry and r lacks:          -log2(1 - df)
  + sum over JSON key paths r carries that at most half the others carry: I(key)
  + sum over top-level JSON keys >=90% of the others carry and r lacks:  -log2(1 - df)
A child key whose parent is rare with the same count is one novelty, not two.
Per-key and per-header terms are capped at the 3 rarest each, so one response with a
naturally wide schema cannot drown the ranking. Volatile headers (Date, Content-Length,
Set-Cookie, ETag, request ids, ...) are ignored.

Observations are ranked within a group (default: the sweep axis / the input file), because
"rare" only means something among answers to the same kind of question. A group smaller
than MIN_GROUP is merged into one pool rather than scored on three samples.

Nothing is fired here. Rarity is a reading order, never a verdict: a 404 for a retired
object is rare and harmless.

    cbh rarity sweep-out.json [more.json ...] [--top 10] [--group auto|none] [--json]
      inputs: `cbh sweep --out` JSON, `cbh diffprobe --json` output, ffuf `-of json`, HAR
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

MIN_GROUP = 8
TOP_TERMS = 3
SIZE_BASE = 1.5          # size classes grow by 50%: 100 and 130 bytes share a class, 600 does not
VOLATILE_HEADERS = frozenset({
    "date", "content-length", "set-cookie", "etag", "last-modified", "age", "expires",
    "x-request-id", "x-amzn-requestid", "x-amz-request-id", "x-amz-id-2", "x-amz-cf-id",
    "x-correlation-id", "x-trace-id", "traceparent", "tracestate", "cf-ray", "x-runtime",
    "x-response-time", "server-timing", "report-to", "nel", "x-served-by", "x-timer",
    "connection", "keep-alive", "transfer-encoding", ":status-line",
})
TAG_RE = re.compile(r"<\s*([a-zA-Z][a-zA-Z0-9-]*)")


# --------------------------------------------------------------------------- fingerprint

def _json_keys(doc) -> List[str]:
    out: set = set()

    def walk(o, p=""):
        if isinstance(o, dict):
            for k, v in o.items():
                q = f"{p}.{k}" if p else str(k)
                out.add(q)
                walk(v, q)
        elif isinstance(o, list) and o:
            walk(o[0], p + "[]")
    walk(doc)
    return sorted(out)


def _size_class(n: int) -> int:
    return int(math.log(max(0, int(n)) + 1, SIZE_BASE))


def fingerprint(status, headers: Optional[dict], body, nbytes: Optional[int] = None) -> dict:
    """The rarity features of one response. `body` may be str/bytes/None (then no structure)."""
    headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    names = sorted(h for h in headers if h not in VOLATILE_HEADERS)
    ctype = headers.get("content-type", "").split(";")[0].strip().lower()
    keys: List[str] = []
    if body is None:
        kind, struct = "unknown", ""
    else:
        stripped = body.lstrip()
        if not stripped:
            kind, struct = "empty", "empty"
        else:
            try:
                doc = json.loads(body)
                kind = "json-" + type(doc).__name__
                keys = _json_keys(doc)
                struct = "|".join(keys)
            except Exception:  # noqa: BLE001
                tags = TAG_RE.findall(body[:200_000])
                if tags and stripped.startswith("<"):
                    kind, struct = "html", " ".join(t.lower() for t in tags[:300])
                else:
                    kind = "text"
                    struct = f"lines~{_size_class(body.count(chr(10)))}"
    n = nbytes if nbytes is not None else (len(body.encode("utf-8", "replace")) if body else 0)
    return {"status": str(status), "size": _size_class(n), "bytes": n, "ctype": ctype,
            "kind": kind, "struct": hashlib.sha256(struct.encode()).hexdigest()[:12] if struct else "",
            "headers": names, "keys": keys,
            "server": headers.get("server", "")}


# --------------------------------------------------------------------------- scoring

def _info(count: int, n: int) -> float:
    return -math.log2(count / n) if count and n else 0.0


def _parent(key: str) -> str:
    """`a.b` -> `a`, `a[].b` -> `a`, `a` -> ``."""
    cut = max(key.rfind("."), key.rfind("[]"))
    parent = key[:cut] if cut > 0 else ""
    return parent[:-2] if parent.endswith("[]") else parent


def score_group(obs: List[dict]) -> List[dict]:
    """Score every observation in one group; returns new dicts with `rarity` and `why`."""
    n = len(obs)
    fps = [o["fp"] for o in obs]
    single = {f: Counter(fp[f] for fp in fps) for f in ("status", "size", "ctype", "kind", "struct", "server")}
    hdf = Counter(h for fp in fps for h in set(fp["headers"]))
    kdf = Counter(k for fp in fps for k in set(fp["keys"]))
    common_headers = [h for h, c in hdf.items() if c / n >= 0.9]
    common_keys = [k for k, c in kdf.items() if c / n >= 0.9]
    out = []
    for o in obs:
        fp = o["fp"]
        terms: List[tuple] = []
        for f, w in (("status", 1.0), ("size", 1.0), ("ctype", 1.0), ("kind", 1.0), ("server", 1.0),
                     ("struct", 0.5)):
            v = fp[f]
            bits = w * _info(single[f][v], n)
            if bits > 0.01:
                label = {"size": f"size class ~{fp['bytes']}B", "struct": "body structure"}.get(f, f"{f} {v!r}")
                terms.append((bits, f"{label} on {single[f][v]}/{n}"))
        rare_h = sorted(((_info(hdf[h], n), h) for h in set(fp["headers"]) if hdf[h] / n <= 0.5), reverse=True)
        terms += [(b, f"header {h} on {hdf[h]}/{n}") for b, h in rare_h[:TOP_TERMS]]
        missing = sorted(((-math.log2(max(1e-9, 1 - hdf[h] / n)), h) for h in common_headers
                          if h not in fp["headers"]), reverse=True)
        terms += [(b, f"lacks header {h} that {hdf[h]}/{n} carry") for b, h in missing[:TOP_TERMS]]
        mine = set(fp["keys"])
        # One novelty, one term: `bundle` and `bundle.of` (or `audit`, `audit[].at`, ...) always
        # travel together, and counting each child again let a naturally optional sub-object
        # outscore a single planted header. A child whose parent is here with the same df is
        # dropped.
        rare_k = sorted(((_info(kdf[k], n), k) for k in mine
                         if kdf[k] / n <= 0.5 and not (_parent(k) in mine and kdf[_parent(k)] == kdf[k])),
                        reverse=True)
        terms += [(b, f"json key {k} on {kdf[k]}/{n}") for b, k in rare_k[:TOP_TERMS]]
        # The mirror: a key nearly every other answer carries is missing here — the shape of
        # a different object (or an error) served under the same route. Top-level keys only,
        # since a missing parent already implies its children.
        if fp["kind"].startswith("json"):
            gone = sorted(((-math.log2(max(1e-9, 1 - kdf[k] / n)), k) for k in common_keys
                           if k not in mine and not _parent(k)), reverse=True)
            terms += [(b, f"lacks json key {k} that {kdf[k]}/{n} carry") for b, k in gone[:TOP_TERMS]]
        terms.sort(reverse=True)
        row = {k: v for k, v in o.items() if k != "fp"}
        row["rarity"] = round(sum(b for b, _ in terms), 2)
        # Bits are not comparable across groups of different size: the rarest thing in a
        # group of 2000 is worth 11 bits and the rarest in a group of 100 only 6.6, so a
        # big sweep used to push a small one off the page whatever either found. The
        # reading order uses the share of the bits that group COULD show; the bits stay
        # on the row, because they are the honest measure within one group.
        row["group_size"] = n
        row["rarity_share"] = round(row["rarity"] / math.log2(max(2, n)), 3)
        # A half-bit term is "shared by almost everyone", which explains nothing.
        row["why"] = [t for b, t in terms[:4] if b >= 0.5]
        row["status"] = fp["status"]
        row["bytes"] = fp["bytes"]
        out.append(row)
    return out


def rank(observations: Iterable[dict], top: int = 0, group: str = "auto") -> List[dict]:
    """Rank observations (each `{"fp": fingerprint(...), ...}`) rarest first.

    `group="auto"` scores within each `o["group"]`, pooling groups smaller than MIN_GROUP;
    `group="none"` scores everything as one pool. Ties keep input order."""
    obs = [dict(o, _i=i) for i, o in enumerate(observations) if o.get("fp")]
    if not obs:
        return []
    if group == "none":
        groups = {"*": obs}
    else:
        groups = defaultdict(list)
        for o in obs:
            groups[str(o.get("group", "*"))].append(o)
        small = [g for g, rows in groups.items() if len(rows) < MIN_GROUP]
        if small and len(groups) > 1:
            pool = [o for g in small for o in groups.pop(g)]
            if pool:
                groups["*small*"] = pool
    scored = [r for rows in groups.values() for r in score_group(rows)]
    if len({r.get("group_size") for r in scored}) > 1:
        scored.sort(key=lambda r: (-r["rarity_share"], -r["rarity"], r["_i"]))
    else:
        scored.sort(key=lambda r: (-r["rarity"], r["_i"]))
    for i, r in enumerate(scored, 1):
        r["rarity_rank"] = i
        r.pop("_i", None)
    return scored[:top] if top else scored


# --------------------------------------------------------------------------- inputs

def from_sweep(doc: dict, src: str = "") -> List[dict]:
    return [dict(o, source=src) for o in doc.get("observations") or [] if o.get("fp")]


def from_diffprobe(doc: dict, src: str = "") -> List[dict]:
    out = []
    for r in doc.get("results") or []:
        if r.get("fp"):
            fp = r["fp"]
        else:  # an older report: no body kept, so status / size / layer headers only
            fp = fingerprint(r.get("status"), r.get("layer") or {}, None, r.get("bytes") or 0)
        out.append({"fp": fp, "group": src or "diffprobe", "url": r.get("url"), "name": r.get("name"),
                    "verdict": r.get("verdict"), "source": src})
    return out


def from_ffuf(doc: dict, src: str = "") -> List[dict]:
    out = []
    for r in doc.get("results") or []:
        fp = fingerprint(r.get("status"), {"content-type": r.get("content-type", "")}, None,
                         r.get("length") or 0)
        fp["struct"] = f"w{_size_class(r.get('words') or 0)}l{_size_class(r.get('lines') or 0)}"
        inp = r.get("input") or {}
        out.append({"fp": fp, "group": src or "ffuf", "url": r.get("url"),
                    "input": inp.get("FUZZ") if isinstance(inp, dict) else inp, "source": src})
    return out


def from_har(doc: dict, src: str = "") -> List[dict]:
    out = []
    for e in (doc.get("log") or {}).get("entries") or []:
        resp, req = e.get("response") or {}, e.get("request") or {}
        content = resp.get("content") or {}
        text = content.get("text")
        if text is not None and content.get("encoding") == "base64":
            import base64
            try:
                text = base64.b64decode(text).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                text = None
        headers = {h.get("name", ""): h.get("value", "") for h in resp.get("headers") or []}
        out.append({"fp": fingerprint(resp.get("status"), headers, text, content.get("size")),
                    "group": src or "har", "url": req.get("url"), "method": req.get("method"), "source": src})
    return out


STATUS_LINE_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})")
CORPUS_SUFFIXES = (".txt", ".body", ".hdr")


def _split_http(text: str) -> Tuple[Optional[int], dict, Optional[str]]:
    """Split one stored response (`hunt-memory/responses/<eng>/<sha>.txt`) into
    status, headers and body. The corpus keeps the header block, a blank line and the
    body; a file with no status line is treated as a bare body."""
    head, sep, body = text.partition("\n\n")
    if not sep:
        head, sep, body = text.partition("\r\n\r\n")
    first = head.splitlines()[0] if head.strip() else ""
    m = STATUS_LINE_RE.match(first.strip())
    if not m:
        return None, {}, text
    headers = {}
    for line in head.splitlines()[1:]:
        name, colon, value = line.partition(":")
        if colon:
            headers[name.strip()] = value.strip()
    return int(m.group(1)), headers, body


def from_corpus(path: Path, url: str = "", group: str = "") -> List[dict]:
    """One stored response from the response corpus. `url` comes from the audit trail
    when the caller resolved it; the sha is the name either way."""
    status, headers, body = _split_http(path.read_text(encoding="utf-8", errors="replace"))
    sha = path.name.split(".")[0]
    return [{"fp": fingerprint(status, headers, body, len(body or "")),
             "group": group or path.parent.name or "corpus",
             "url": url or "", "name": url or sha[:12], "sha256": sha,
             "source": path.name}]


def expand(paths: Iterable[Path]) -> List[Path]:
    """A directory argument is its readable files, not an `Is a directory` error.

    `cbh rarity hunt-memory/responses/<eng>/` is the obvious call and it used to print
    `skipped: [Errno 21] Is a directory` and then rank nothing."""
    out: List[Path] = []
    for p in paths:
        if p.is_dir():
            out += sorted(f for f in p.rglob("*")
                          if f.is_file() and f.suffix.lower() in (".json", ".har", ".jsonl",
                                                                  ".ndjson") + CORPUS_SUFFIXES)
        else:
            out.append(p)
    return out


def corpus_urls(engagement: str = "", memdir: Optional[Path] = None) -> Dict[str, str]:
    """sha256 -> the URL the audit trail says that body came from (newest wins)."""
    try:
        import responses  # noqa: PLC0415
        rows = responses.rows(engagement=engagement, limit=20000, memdir=memdir)
    except Exception:  # noqa: BLE001 - a corpus with no trail still ranks, by sha
        return {}
    out: Dict[str, str] = {}
    for r in rows:
        sha = r.get("body_sha256")
        urls = r.get("urls") or []
        if sha and urls:
            out[sha] = str(r.get("url_effective") or urls[0])
    return out


def load(path: Path, urls: Optional[Dict[str, str]] = None) -> List[dict]:
    if path.suffix.lower() in CORPUS_SUFFIXES:
        sha = path.name.split(".")[0]
        return from_corpus(path, url=(urls or {}).get(sha, ""))
    doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    name = path.name
    if isinstance(doc, dict) and "observations" in doc:
        return from_sweep(doc, name)
    if isinstance(doc, dict) and isinstance(doc.get("log"), dict):
        return from_har(doc, name)
    if isinstance(doc, dict) and "results" in doc and ("commandline" in doc or "config" in doc):
        return from_ffuf(doc, name)
    if isinstance(doc, dict) and "results" in doc and "baseline_stable" in doc:
        return from_diffprobe(doc, name)
    raise ValueError(f"{path}: not a sweep --out / diffprobe --json / ffuf -of json / HAR file")


def describe(row: dict) -> str:
    what = row.get("url") or row.get("name") or row.get("input") or "?"
    tag = f"{row.get('axis', '')} " if row.get("axis") else ""
    return (f"  #{row['rarity_rank']:<3} {row['rarity']:>6.2f}b/{row.get('group_size', 0):<5} "
            f"{row['status'] if row['status'] is not None else '  -':>3} {row['bytes']:>7}B  "
            f"{tag}{what}\n         " + "; ".join(row.get("why") or ["(common on every feature)"]))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cbh rarity", description=__doc__.split("\n\n")[0])
    ap.add_argument("inputs", nargs="*", type=Path)
    ap.add_argument("--engagement", help="rank the stored response corpus of this engagement")
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--group", choices=("auto", "none"), default="auto")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    inputs = list(a.inputs)
    if a.engagement:
        import responses  # noqa: PLC0415
        inputs.append(responses.store_root(a.engagement))
    if not inputs:
        ap.error("give at least one file or directory, or --engagement <name>")
    urls = corpus_urls(a.engagement or "") if a.engagement else {}
    obs: List[dict] = []
    for p in expand(inputs):
        try:
            obs += load(p, urls)
        except (OSError, ValueError) as e:
            print(f"skipped: {e}", file=sys.stderr)
    ranked = rank(obs, top=a.top, group=a.group)
    if a.json:
        print(json.dumps(ranked, indent=1, ensure_ascii=False))
        return 0
    print(f"rarity: {len(obs)} response(s), top {len(ranked)} — a reading order, not a verdict")
    for r in ranked:
        print(describe(r))
    return 0 if obs else 1


if __name__ == "__main__":
    raise SystemExit(main())
