#!/usr/bin/env python3
"""feature_signal.py — `cbh features`: what the programme says it just shipped, as a priority.

New features carry new bugs: the code is young, the authorization model around it has had
one review, and the programme's own changelog, release notes or app-store notes say what
it is called. `recon_delta` ranked a new operation only by its `risk_hints`, so an endpoint
for a feature launched last week with no id in its path and no money word in its fields
scored 30 and never reached `recon/<target>/hunt-queue.md` (threshold 75), while the
changelog that announced it sat unread.

This reads changelog entries from LOCAL files, extracts the nouns of recent
new-feature entries, and raises the `risk_score` of added/changed operations whose
path, operation name or fields carry one of those terms:

  * entry kind: `new` (new / introducing / launch / now you can / beta ...) counts fully;
    `other` counts half; `fix` (fixed / typo / crash / performance ...) counts zero — a typo
    fix in the receipt email is not a new receipt feature;
  * recency: full weight inside `--window-days` (default 120), half weight up to twice that,
    nothing older; an undated entry counts half;
  * a term that matches more than MAX_TERM_SHARE of the manifest's operations is too generic
    (`order` on a shop) and is dropped;
  * the boost is FEATURE_BOOST x min(1, matched weight), capped at 99, and every boosted
    operation carries `feature_signal` with the terms and the entry that justified it.

Sources, in order: `<project>/recon/changelog/*`, `<recon>/<target>/changelog/*`, and
`profile.json` `"changelogs": [{"path": "..."}]`. Formats: Markdown/text, HTML, RSS/Atom,
JSON (a list of entries, or an iTunes-lookup style `releaseNotes`). Reading them sends
nothing.

Fetching a page is separate, opt-in and gated: `cbh features fetch <url> --live` goes
through RequestBroker (scope, pacing, mandatory headers, audit) and saves the page into
`recon/changelog/`. A changelog on an out-of-scope host is refused by the broker; save it
by hand instead — whether to touch that host is the operator's call.

    cbh features terms [--changelog FILE ...] [--project DIR] [--window-days 120]
    cbh features delta OLD.json NEW.json [--changelog FILE ...] [--project DIR] [--out F]
    cbh features fetch URL --live [--project DIR]
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, Iterable, List, Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

FEATURE_BOOST = 50
RISK_CAP = 99
WINDOW_DAYS = 120
MAX_TERM_SHARE = 0.25
KIND_WEIGHT = {"new": 1.0, "other": 0.5, "fix": 0.0}
SUFFIXES = (".md", ".markdown", ".txt", ".html", ".htm", ".xml", ".rss", ".atom", ".json")

NEW_RE = re.compile(r"\b(new|introduc\w*|launch\w*|now you can|you can now|now available|"
                    r"available now|added|adds|beta|preview|rolling out|meet\b|announc\w*)\b", re.I)
FIX_RE = re.compile(r"\b(fix\w*|typo|crash\w*|bug\w*|resolv\w*|performance|faster|stabilit\w*|"
                    r"minor|tweak\w*|improv\w*|security update|deprecat\w*|removed)\b", re.I)
DATE_RES = [
    (re.compile(r"\b(20\d\d)-(\d\d)-(\d\d)\b"), "ymd"),
    (re.compile(r"\b(\d{1,2})\s+(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+(20\d\d)\b", re.I), "dmy"),
    (re.compile(r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+(\d{1,2}),?\s+(20\d\d)\b", re.I), "mdy"),
]
MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug",
                                      "sep", "oct", "nov", "dec"), 1)}

# Words every changelog uses and every API has. A term must say WHAT shipped.
STOPWORDS = frozenset("""
a an and are as at be been but by can could did do does for from get got has have how if in
into is it its it's just more most my no not now of on one or our out over so some such than
that the their them then there these they this those to too up us use used using via was we
were what when where which while who why will with within without you your yours all any each
every other others own same also only very new news release released releases version update
updates updated feature features introducing introduce introduced launch launched launching
added adds add beta preview available rolling meet announce announcing announced app apps
api apis web mobile ios android user users customer customers account accounts page pages
screen screens support supports supported option options setting settings improved improve
improvement improvements fix fixed fixes bug bugs typo crash issue issues minor performance
faster better experience friend friends way ways make makes let lets able ability enjoy
today week month year time first latest bonus link links via
""".split())
VERSION_SEG_RE = re.compile(r"^v\d+(?:\.\d+)?$", re.I)


# --------------------------------------------------------------------------- terms

def stem(word: str) -> str:
    w = word.lower()
    for suf, rep in (("ies", "y"), ("sses", "ss"), ("xes", "x"), ("ches", "ch"), ("shes", "sh"),
                     ("ing", ""), ("ers", "er"), ("s", "")):
        if w.endswith(suf) and len(w) - len(suf) >= 3 and not (suf == "s" and w.endswith("ss")):
            return w[: len(w) - len(suf)] + rep
    return w


def words(text: str) -> List[str]:
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", text or "")
    return [w.lower() for w in re.split(r"[^A-Za-z0-9]+", text) if w]


def _date_of(text: str) -> Optional[dt.date]:
    for rx, kind in DATE_RES:
        m = rx.search(text or "")
        if not m:
            continue
        try:
            if kind == "ymd":
                return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            if kind == "dmy":
                return dt.date(int(m.group(3)), MONTHS[m.group(2).lower()[:3]], int(m.group(1)))
            return dt.date(int(m.group(3)), MONTHS[m.group(1).lower()[:3]], int(m.group(2)))
        except (ValueError, KeyError):
            continue
    return None


LEADING_FIX_RE = re.compile(r"^\W*(fix\w*|resolv\w*|improv\w*|patch\w*|revert\w*|"
                            r"deprecat\w*|removed|security update)\b", re.I)
BOILERPLATE_RE = re.compile(r"^\W*(release notes?|changelog|change log|what'?s new|"
                            r"updates?|news|highlights?|notes?)\W*$", re.I)


def kind_of(text: str) -> str:
    """new / fix / other.

    A line that OPENS with a fix verb is a fix whatever it says next: `Fixed: a new crash
    when opening the giftcard` was read as an announcement and weighted 1.0, so a
    three-year-old bug fix boosted the route it named as if it had just shipped."""
    if LEADING_FIX_RE.match(text):
        return "fix"
    has_new, has_fix = bool(NEW_RE.search(text)), bool(FIX_RE.search(text))
    if has_new and (not has_fix or re.search(r"\b(new|introduc\w*|launch\w*)\b", text, re.I)):
        return "new"
    return "fix" if has_fix else "other"


# --------------------------------------------------------------------------- entries

def _entries_from_lines(lines: Iterable[str], source: str) -> List[dict]:
    """Headings set the section date; each bullet or paragraph is one entry."""
    out: List[dict] = []
    section_date: Optional[dt.date] = None
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        is_heading = line.startswith("#") or bool(re.match(r"^(?:v?\d+\.\d+|20\d\d-\d\d-\d\d)", line))
        d = _date_of(line)
        if is_heading:
            if d:
                section_date = d
            text = line.lstrip("#").strip()
            if not re.sub(r"[\W\d_]+|v\d|release|version", "", text, flags=re.I).strip():
                continue  # a bare date/version heading is a section, not an entry
            if d and len(words(text)) <= 6:
                continue
        text = re.sub(r"^[-*+•]\s*", "", line.lstrip("#").strip())
        out.append({"date": d or section_date, "text": text, "source": source, "kind": kind_of(text)})
    return out


def _html_lines(text: str) -> List[str]:
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", text)
    text = re.sub(r"(?i)<h[1-6][^>]*>", "\n# ", text)
    text = re.sub(r"(?i)<(li|p|br|tr|div)[^>]*>", "\n- ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    return [html.unescape(x) for x in text.splitlines()]


def _feed_entries(text: str, source: str) -> List[dict]:
    out: List[dict] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return out
    for node in root.iter():
        tag = node.tag.rsplit("}", 1)[-1]
        if tag not in ("item", "entry"):
            continue
        parts, date = [], None
        for child in node:
            ctag = child.tag.rsplit("}", 1)[-1]
            val = (child.text or "").strip()
            if ctag in ("title", "description", "summary", "content"):
                parts.append(re.sub(r"<[^>]+>", " ", html.unescape(val)))
            elif ctag in ("pubDate", "updated", "published", "date"):
                date = _date_of(val) or _rfc822(val)
        body = " ".join(p for p in parts if p)
        if body:
            out.append({"date": date, "text": body, "source": source, "kind": kind_of(body)})
    return out


def _rfc822(val: str) -> Optional[dt.date]:
    try:
        from email.utils import parsedate_to_datetime
        return parsedate_to_datetime(val).date()
    except Exception:  # noqa: BLE001
        return None


def _json_entries(doc, source: str) -> List[dict]:
    out: List[dict] = []
    rows = doc if isinstance(doc, list) else (doc.get("results") or doc.get("entries") or [doc])
    for r in rows:
        if not isinstance(r, dict):
            continue
        body = " ".join(str(r.get(k) or "") for k in ("title", "name", "summary", "body", "text",
                                                       "description", "releaseNotes", "notes"))
        date = _date_of(str(r.get("date") or r.get("published") or r.get("currentVersionReleaseDate") or ""))
        for line in [x for x in re.split(r"\n+", body) if x.strip()] or []:
            line = re.sub(r"^[-*+•]\s*", "", line.strip())
            out.append({"date": date, "text": line, "source": source, "kind": kind_of(line)})
    return out


def load_entries(paths: Iterable[Path]) -> List[dict]:
    """Changelog entries from local files. Unreadable or unknown files are skipped."""
    out: List[dict] = []
    for p in paths:
        p = Path(p)
        if not p.is_file() or p.suffix.lower() not in SUFFIXES:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        src = p.name
        suf = p.suffix.lower()
        if suf == ".json":
            try:
                out += _json_entries(json.loads(text), src)
            except ValueError:
                pass
        elif suf in (".xml", ".rss", ".atom") or text.lstrip().startswith("<?xml"):
            out += _feed_entries(text, src)
        elif suf in (".html", ".htm") or re.match(r"\s*<(!doctype|html)", text, re.I):
            out += _entries_from_lines(_html_lines(text), src)
        else:
            out += _entries_from_lines(text.splitlines(), src)
    return out


def changelog_files(project: Optional[Path] = None, manifest: Optional[Path] = None,
                    extra: Iterable[Path] = ()) -> List[Path]:
    """Every local changelog the engagement keeps, plus the ones named explicitly."""
    found: List[Path] = []
    dirs: List[Path] = []
    if project:
        dirs.append(Path(project) / "recon" / "changelog")
    if manifest:
        dirs.append(Path(manifest).parent / "changelog")
        dirs.append(Path(manifest).parent.parent / "changelog")
    for d in dirs:
        if d.is_dir():
            found += sorted(x for x in d.iterdir() if x.suffix.lower() in SUFFIXES)
    if project:
        try:
            prof = json.loads((Path(project) / "profile.json").read_text(encoding="utf-8"))
            for c in prof.get("changelogs") or []:
                if isinstance(c, dict) and c.get("path"):
                    found.append((Path(project) / c["path"]) if not Path(c["path"]).is_absolute()
                                 else Path(c["path"]))
        except (OSError, ValueError):
            pass
    found += [Path(x) for x in extra]
    out, seen = [], set()
    for f in found:
        k = f.resolve()
        if k not in seen and f.is_file():
            seen.add(k)
            out.append(f)
    return out


def terms(entries: Iterable[dict], today: Optional[dt.date] = None,
          window_days: int = WINDOW_DAYS) -> Dict[str, dict]:
    """stem -> {weight, word, entry, kind, date}: the best (heaviest) entry per term."""
    today = today or dt.date.today()
    out: Dict[str, dict] = {}
    for e in entries:
        w_kind = KIND_WEIGHT.get(e.get("kind") or "other", 0.5)
        if w_kind <= 0:
            continue
        d = e.get("date")
        if d is None:
            w_time = 0.5
        else:
            age = (today - d).days
            w_time = 1.0 if age <= window_days else (0.5 if age <= 2 * window_days else 0.0)
        weight = w_kind * w_time
        if weight <= 0:
            continue
        if BOILERPLATE_RE.match(e["text"] or ""):
            # a section heading, not an announcement: `Release notes` made `note` a term
            # and boosted /api/v2/notes by 12 points
            continue
        for w in words(e["text"]):
            if len(w) < 4 or w.isdigit() or w in STOPWORDS:
                continue
            s = stem(w)
            if s in STOPWORDS or len(s) < 4:
                continue
            cur = out.get(s)
            if cur is None or weight > cur["weight"]:
                out[s] = {"weight": weight, "word": w, "kind": e.get("kind"),
                          "date": d.isoformat() if d else None, "entry": e["text"][:160],
                          "source": e.get("source")}
    return out


# --------------------------------------------------------------------------- matching

def op_tokens(op: dict) -> set:
    toks: set = set()
    for seg in (op.get("path") or "").split("/"):
        if not seg or seg.startswith("{") or VERSION_SEG_RE.match(seg):
            continue
        toks |= {stem(w) for w in words(seg)}
    toks |= {stem(w) for w in words(op.get("operation_name") or "")}
    for f in list(op.get("parameters") or []) + list(op.get("fields") or []):
        toks |= {stem(w) for w in words(f)}
    return {t for t in toks if len(t) >= 4 and t not in STOPWORDS}


def usable_terms(tmap: Dict[str, dict], operations: List[dict]) -> Dict[str, dict]:
    """Drop terms that match too much of the manifest to say anything."""
    if not operations:
        return dict(tmap)
    toks = [op_tokens(o) for o in operations]
    n = len(toks)
    keep = {}
    for t, info in tmap.items():
        share = sum(1 for ts in toks if t in ts) / n
        if share <= MAX_TERM_SHARE or n < 4:
            keep[t] = info
    return keep


MIN_SINGLE_TERM = 6
CORROBORATION = 0.1
MAX_CORROBORATION = 1.4


def signal_for(op: dict, tmap: Dict[str, dict]) -> Optional[dict]:
    hit = sorted(op_tokens(op) & set(tmap))
    if not hit:
        return None
    if len(hit) == 1 and len(hit[0]) < MIN_SINGLE_TERM:
        # One SHORT word in common is a coincidence, not an announcement: `card`, `item`,
        # `live` and `note` boosted /shop/cards, /support/items, /live/stream and /notes
        # off a changelog that announced gift cards and a wishlist (4 of 4 false
        # positives, 2026-12-15). Two terms, or one distinctive one.
        return None
    ws = sorted((tmap[t]["weight"] for t in hit), reverse=True)
    # The weights were SUMMED and capped at 1.0, so two half-weight (out-of-window or
    # undated) terms scored exactly as high as one fresh announcement, undoing the whole
    # recency discount. Corroboration now scales the BEST term instead of replacing it.
    weight = min(1.0, ws[0] * min(MAX_CORROBORATION, 1 + CORROBORATION * (len(ws) - 1)))
    best = max(hit, key=lambda t: tmap[t]["weight"])
    return {"terms": [tmap[t]["word"] for t in hit], "weight": round(weight, 2),
            "boost": int(round(FEATURE_BOOST * weight)), "entry": tmap[best]["entry"],
            "date": tmap[best]["date"], "source": tmap[best]["source"]}


def apply(delta: dict, tmap: Dict[str, dict], operations: Optional[List[dict]] = None) -> dict:
    """Raise risk_score of added/changed operations that name a recent feature. In place."""
    tmap = usable_terms(tmap, operations or [])
    boosted = 0
    for op in delta.get("operations_added") or []:
        sig = signal_for(op, tmap)
        if sig and sig["boost"]:
            op["risk_score_before_feature"] = op.get("risk_score", 30)
            op["risk_score"] = min(RISK_CAP, op["risk_score_before_feature"] + sig["boost"])
            op["feature_signal"] = sig
            boosted += 1
    for item in delta.get("operations_changed") or []:
        sig = signal_for(item.get("operation") or {}, tmap)
        if sig and sig["boost"]:
            item["risk_score_before_feature"] = item.get("risk_score", 30)
            item["risk_score"] = min(RISK_CAP, item["risk_score_before_feature"] + sig["boost"])
            item["feature_signal"] = sig
            boosted += 1
    delta.get("operations_added", []).sort(key=lambda x: -x["risk_score"])
    delta.get("operations_changed", []).sort(key=lambda x: -x["risk_score"])
    delta.setdefault("counts", {})["feature_boosted"] = boosted
    delta["feature_terms"] = sorted(tmap)
    return delta


# --------------------------------------------------------------------------- live fetch (opt-in)

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):  # a 302 is an answer; the hop is re-gated
        return None


_NR_OPENER = None


def _no_redirect_opener():
    global _NR_OPENER
    if _NR_OPENER is None:
        _NR_OPENER = urllib.request.build_opener(_NoRedirect)
    return _NR_OPENER


MAX_HOPS = 3


def fetch(url: str, dest_dir: Path, broker=None, opener=None, timeout: float = 20.0,
          max_hops: int = MAX_HOPS) -> Path:
    """GET one changelog page through RequestBroker and save it locally. Raises RequestBlocked
    when the broker refuses (out of scope, no scope, throttled).

    A redirect is not followed by urllib: each hop is sent back through
    `broker.before_request`, so a `Location` pointing off-scope is refused and every hop
    gets its own audit row. Until 2026-12-15 the default opener followed the chain itself
    and the audit named only the URL we asked for."""
    from request_broker import RequestBroker  # noqa: PLC0415
    broker = broker or RequestBroker.detect(source="feature_signal")
    op = opener or _no_redirect_opener()
    asked, seen = url, set()
    for hop in range(max(1, max_hops)):
        headers, _ = broker.before_request(
            url, {"Accept": "text/html,application/xml,application/json"})
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with op.open(req, timeout=timeout) as r:
                status, rh, raw = r.status, dict(r.headers), r.read(2 * 1024 * 1024)
        except urllib.error.HTTPError as e:
            status, rh, raw = e.code, dict(e.headers), e.read(65536)
        try:
            broker.record_response(url, "GET", status, raw, rh)
        except Exception as exc:  # noqa: BLE001 - the observation is kept, the gap is said
            broker.record_failed_audit(url, "GET", exc)
        loc = rh.get("Location") or rh.get("location") or ""
        if not (300 <= status < 400 and loc):
            break
        if hop == max(1, max_hops) - 1:
            raise RuntimeError(f"{asked} redirected more than {max_hops} times; nothing saved")
        from urllib.parse import urljoin
        nxt = urljoin(url, loc)
        if nxt in seen:
            raise RuntimeError(f"{asked} redirects in a loop; nothing saved")
        seen.add(nxt)
        url = nxt
    if status >= 400:
        raise RuntimeError(f"{url} answered {status}; nothing saved")
    ctype = (rh.get("Content-Type") or rh.get("content-type") or "").lower()
    suf = ".json" if "json" in ctype else ".xml" if "xml" in ctype or "rss" in ctype else \
        ".html" if "html" in ctype else ".txt"
    from urllib.parse import urlsplit
    host = re.sub(r"[^a-z0-9.-]", "_", (urlsplit(url).hostname or "host").lower())
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"{host}-{hashlib.sha256(url.encode()).hexdigest()[:8]}{suf}"
    dest.write_bytes(raw)
    return dest


# --------------------------------------------------------------------------- CLI

def _project(arg: Optional[str]) -> Optional[Path]:
    if arg:
        return Path(arg)
    try:
        from pacing import find_project_dir  # noqa: PLC0415
        p = find_project_dir()
        return Path(p) if p else None
    except Exception:  # noqa: BLE001
        return None


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(prog="cbh features", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("terms", help="the feature terms the local changelogs yield")
    d = sub.add_parser("delta", help="recon_delta with the feature signal applied")
    d.add_argument("old", type=Path)
    d.add_argument("new", type=Path)
    d.add_argument("--out", type=Path)
    for p in (t, d):
        p.add_argument("--changelog", type=Path, action="append", default=[])
        p.add_argument("--project")
        p.add_argument("--window-days", type=int, default=WINDOW_DAYS)
        p.add_argument("--today", help="pin the date (YYYY-MM-DD) for a reproducible ranking")
    f = sub.add_parser("fetch", help="GET a changelog page through RequestBroker (opt-in: --live)")
    f.add_argument("url")
    f.add_argument("--live", action="store_true", help="required: this sends one GET request")
    f.add_argument("--project")
    a = ap.parse_args(argv)
    proj = _project(a.project)
    if a.cmd == "fetch":
        if not a.live:
            print("REFUSED: fetching sends a request. Re-run with --live (it goes through RequestBroker: "
                  "scope, pacing, audit), or save the page by hand into recon/changelog/.", file=sys.stderr)
            return 2
        if proj is None:
            print("no engagement: pass --project DIR", file=sys.stderr)
            return 2
        from request_broker import RequestBlocked  # noqa: PLC0415
        try:
            dest = fetch(a.url, proj / "recon" / "changelog")
        except RequestBlocked as e:
            print(f"REFUSED by RequestBroker: {e}\nA changelog on an out-of-scope host is the operator's "
                  "call: save the page by hand into recon/changelog/.", file=sys.stderr)
            return 3
        print(f"saved {dest} ({len(load_entries([dest]))} entries)")
        return 0
    today = dt.date.fromisoformat(a.today) if a.today else None
    files = changelog_files(proj, getattr(a, "new", None), a.changelog)
    tmap = terms(load_entries(files), today, a.window_days)
    if a.cmd == "terms":
        print(f"{len(files)} changelog file(s), {len(tmap)} feature term(s)")
        for s, info in sorted(tmap.items(), key=lambda kv: (-kv[1]["weight"], kv[0])):
            print(f"  {info['weight']:.2f}  {info['word']:<18} {info['date'] or 'undated':<10}  {info['entry'][:80]}")
        return 0
    import recon_delta  # noqa: PLC0415
    new = json.loads(a.new.read_text())
    delta = recon_delta.compare(json.loads(a.old.read_text()), new)
    apply(delta, tmap, new.get("operations") or [])
    text = json.dumps(delta, indent=2, ensure_ascii=False) + "\n"
    if a.out:
        a.out.write_text(text)
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
