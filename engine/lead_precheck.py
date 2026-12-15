#!/usr/bin/env python3
"""lead_precheck.py — is this lead already dead on the record, before a lane is spent on it?

A lead costs a whole worker context and a slice of the request budget the moment
`cbh autohunt` hands it a lane. Some of those leads were answered long ago: a sibling
lead on the same route and class was closed REFUTED, a journal row says the same
arm was rejected, the route has answered every shape we sent it with one identical
body, or the same route and class is already a confirmed pattern (a duplicate, not
new money). All four answers are on disk; none needs a request. This module reads
them, once per `lead_queue.scan`, and attaches what it finds to the row.

What it does NOT do, on purpose:

  * It never closes and never hides a lead. A queue that hides leads on a signal the
    file itself does not declare is what emptied a queue on 2026-11-11 (see
    `lead_queue`). A flagged lead stays in the queue, counted, ranked down by
    `DEMOTE_FACTOR`, and its brief opens with the reason so the lane reads the
    record first and, if nothing is new, closes the lead without firing.
  * It sends nothing and writes nothing.
  * It does not judge primitives or findings. A primitive is a capability that was
    proven; a refuted sibling says nothing about it.

Signals (each one a reason with the file or record it came from):

  sibling-refuted    a CLOSED lead/primitive of this engagement, same class, closed
                     with a negative verdict (refuted / exhausted / killed / dead /
                     verified negative / not a finding), that shares a route with this
                     lead, or sits on the same host with a near-identical slug — and
                     this lead has not been edited since that closure.
  journal-rejected   a `hunt-memory/journal.jsonl` row with `result: rejected`, same
                     class, same route, newer than this lead's last edit — and NOT a
                     refutation control arm. `poc_runtime` maps a FAILing run to
                     `result: rejected`, and a refute control is written to fail: its
                     failure is what keeps the finding alive. Two such rows on
                     `turbo-pvz.bluemart.example/p-api/settings/v1/getSettings` demoted a live
                     lead on 2026-12-14 for having been refuted correctly.
  route-static       the response corpus holds >= STATIC_MIN_REQUESTS requests to one of
                     this lead's routes, in >= STATIC_MIN_SHAPES distinct shapes, and every
                     one got the same body back. Never for a class whose oracle lives in
                     the browser (XSS, DOM, postMessage, CSRF, open redirect): a static
                     HTML shell is exactly where a client-side bug lives. Never when every
                     answer was a rate limit or an outage — that is a wall, not a verdict.
  already-confirmed  a `patterns.jsonl` row (confirmed / accepted / paid) for the same
                     route and class: the lead is a duplicate of something already proven.

Opt-outs:
  * `**Precheck:** override — <what is new>` on its own line in the lead: the author
    says the record is not the whole story. The reasons are still printed; the rank is
    not touched.
  * `CBH_LEAD_PRECHECK=off` switches the whole check off, so the same corpus can be
    replayed with and without it (`scripts/decision_replay.py`).
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional

# How much of its score a flagged lead keeps. A quarter, not zero: the lead stays
# workable and still outranks nothing-at-all, but a live lead of the same band goes first.
DEMOTE_FACTOR = 0.25
STATIC_MIN_REQUESTS = 6
STATIC_MIN_SHAPES = 3
SLUG_JACCARD_MIN = 0.6
SLUG_MIN_TOKENS = 3
# A closure is a verdict about the TARGET only when it is negative. `proven`, `closed`,
# `promoted`, `duplicate`… close a lead too, but they say the hypothesis lived.
NEGATIVE_WORDS = ("refuted", "exhausted", "killed", "dead", "verified negative",
                  "not a finding", "no finding")
# Classes whose oracle is a browser, so a constant server answer proves nothing.
CLIENT_SIDE_CLASSES = frozenset({"xss", "dom", "postmessage", "csrf", "open-redirect"})
WALL_STATUSES = frozenset({0, 408, 425, 429, 502, 503, 504})
CONFIRMED_RESULTS = frozenset({"confirmed", "accepted", "paid"})
# A journal row written by a refutation control arm (`engine/refute.py` stamps the note).
# Its FAIL is the desired outcome, so it is not a rejected attempt at the lead.
CONTROL_NOTE_RE = re.compile(r"\brefute\s+control\b|\bcontrol\s+arm\b", re.I)
OVERRIDE_RE = re.compile(r"^[ \t]*\*\*Precheck:\*\*[ \t]*override\b", re.I | re.M)

URL_RE = re.compile(r"https?://[^\s`'\"<>)\]]+", re.I)
# Hosts a lead NAMES but does not test: the payload's destination. Every open-redirect,
# SSRF and CORS lead cites one, so counting them as routes made leads of one class
# siblings of each other — measured on the live record 2026-12-14, where a refuted
# `finance-lk-entry` primitive and an unrelated redirect lead "shared the route"
# `example.org/x`, which is the attacker side of both PoCs and nobody's endpoint.
#
# The engagement's own scope.md is the authority (see `Index.keep_host`); this list is
# only what stands in when a folder has no scope to read. It therefore holds just the
# hosts NO engagement could ever have in scope — an attacker stand-in, an OOB
# collaborator, loopback, link-local, the cloud metadata address. The RFC 2606
# `example.*` family is deliberately NOT here: a test fixture and a seeded sample use it
# as the TARGET, and scope.md already refuses it on a real engagement.
PAYLOAD_HOST_SUFFIXES = (".oastify.com", ".burpcollaborator.net", ".interact.sh",
                         ".oast.fun", ".oast.live", ".oast.me", ".oast.pro",
                         ".requestbin.net", ".pipedream.net", ".requestcatcher.com",
                         ".attacker.com", ".evil.com", ".localhost", ".invalid")
PAYLOAD_HOSTS = frozenset({"localhost", "attacker.com", "attacker.tld", "evil.com",
                           "evil.tld", "interact.sh", "oastify.com",
                           "burpcollaborator.net", "127.0.0.1", "0.0.0.0", "::1",
                           "169.254.169.254", "metadata.google.internal"})
PAYLOAD_IP_PREFIXES = ("127.", "169.254.", "0.")


def payload_host(host: str) -> bool:
    """True when this host is the payload's destination, not a route of the engagement."""
    h = (host or "").strip().lower().strip(".")
    if not h:
        return True
    if h in PAYLOAD_HOSTS or h.endswith(PAYLOAD_HOST_SUFFIXES):
        return True
    return any(h.startswith(pre) for pre in PAYLOAD_IP_PREFIXES)
# A path only counts inside backticks: bare `/x/y` in prose is too often a file path.
TICK_PATH_RE = re.compile(r"`(?:(?:GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+)?(/[^`\s]*)`")
LOCAL_FS_PREFIXES = ("/home/", "/tmp/", "/opt/", "/etc/", "/usr/", "/var/", "/mnt/",
                     "/proc/", "/dev/", "/root/", "/bin/", "/srv/")
# Same rule autohunt uses for a funnel file name `<host>-<slug>.md`.
FILE_HOST_RE = re.compile(r"^([a-z0-9][a-z0-9.\-]*?\.[a-z]{2,})(?:-|$)", re.I)
SLUG_STOP = frozenset({"the", "a", "an", "of", "on", "in", "to", "via", "and", "or", "for",
                       "with", "lead", "primitive", "md", "readme", "api", "v1", "v2", "v3"})


def enabled() -> bool:
    return os.environ.get("CBH_LEAD_PRECHECK", "").strip().lower() not in ("off", "0", "no",
                                                                          "false")


def overridden(text: str) -> bool:
    return bool(OVERRIDE_RE.search(text or ""))


# ------------------------------------------------------------------ small readers
def _route_of(url: str) -> str:
    import recall  # noqa: PLC0415 - one definition of a route, shared with `cbh recall`
    return recall.route_of(url)


def item_host(name: str, text: str, keep=None) -> str:
    m = FILE_HOST_RE.match(name or "")
    if m:
        return m.group(1).lower()
    keep = keep or (lambda h: not payload_host(h))
    for u in URL_RE.findall(text or ""):
        r = _route_of(u.rstrip(".,;:"))
        h = r.split("/", 1)[0] if r else ""
        # The first URL in a lead is often the payload's destination; that host is not
        # the lead's host, and two leads sharing it are not "on the same host".
        if h and keep(h):
            return h
    return ""


def item_routes(name: str, text: str, keep=None) -> set[str]:
    """Every route the item names: full URLs, and backticked paths on the item's host.

    `keep(host)` decides which hosts count — the engagement's scope when `Index` could
    load one, so a payload destination (`example.org`, an OOB collaborator) never
    becomes a route two leads are said to share.
    """
    out: set[str] = set()
    for u in URL_RE.findall(text or ""):
        r = _route_of(u.rstrip(".,;:"))
        if r:
            out.add(r.rstrip("/"))
    host = item_host(name, text)
    keep = keep or (lambda h: not payload_host(h))
    if host:
        for p in TICK_PATH_RE.findall(text or ""):
            if p.startswith(LOCAL_FS_PREFIXES) or len(p) < 2:
                continue
            r = _route_of(f"https://{host}{p}")
            if r:
                out.add(r.rstrip("/"))
    return {r for r in out
            if "/" in r and len(r.split("/", 1)[1]) > 0 and keep(r.split("/", 1)[0])}


def slug_tokens(name: str, host: str) -> set[str]:
    slug = name[len(host):] if host and name.lower().startswith(host) else name
    host_toks = set(re.split(r"[^a-z0-9]+", host.lower())) if host else set()
    toks = {t for t in re.split(r"[^a-z0-9]+", slug.lower()) if t}
    return {t for t in toks if t not in SLUG_STOP and t not in host_toks and len(t) > 1}


def _jaccard(a: set[str], b: set[str]) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def _ts(value) -> Optional[float]:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        s = str(value).strip().replace("Z", "+00:00")
        d = dt.datetime.fromisoformat(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.timestamp()
    except ValueError:
        return None


def control_row(rec: dict) -> bool:
    """A refutation control arm, whose failure argues FOR the claim, not against it."""
    for key in ("note", "notes", "summary", "detail"):
        if CONTROL_NOTE_RE.search(str(rec.get(key) or "")):
            return True
    return False


def _jsonl(path: Path) -> Iterable[dict]:
    if not path.is_file():
        return []
    rows = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict):
                rows.append(rec)
    return rows


def _memdir(memdir: Optional[Path]) -> Optional[Path]:
    if memdir:
        return Path(memdir)
    try:
        import memory  # noqa: PLC0415
        return memory.resolve_dir()
    except Exception:  # noqa: BLE001
        return None


def _norm_class(value: str) -> str:
    try:
        import memory  # noqa: PLC0415
        return memory.normalize_vuln_class(value)
    except Exception:  # noqa: BLE001
        return str(value or "").strip().lower()


def _record_route(rec: dict, default_host: str) -> str:
    ep = str(rec.get("endpoint") or "").strip()
    if not ep:
        return ""
    if ep.lower().startswith(("http://", "https://")):
        return (_route_of(ep) or "").rstrip("/")
    tgt = str(rec.get("target") or "").strip().lower()
    host = tgt if "." in tgt and "/" not in tgt and " " not in tgt else default_host
    if not host or not ep.startswith("/"):
        return ""
    return (_route_of(f"https://{host}{ep}") or "").rstrip("/")


EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _body_seen(row: dict) -> bool:
    """Did this audit row hash the body the server actually sent?

    Measured in the lab (2026-12-14): `bbcurl -o /dev/null …` records the sha256 of
    /dev/null (empty, `body_bytes: 0`) while curl reports `size_download` > 0. Six such
    rows on one route read as "one body in three shapes" and flagged a route whose
    answers in fact differed per user. A row whose hash is the empty body while bytes
    were downloaded says nothing about the body, so it does not count toward route-static.
    """
    sha = row.get("body_sha256")
    if not sha:
        return False
    if sha == EMPTY_SHA and (row.get("size_download") or 0) > 0:
        return False
    return True


# ------------------------------------------------------------------ the index
class Index:
    """Everything the check reads, loaded once per engagement scan."""

    def keep_host(self, host: str) -> bool:
        """Is this host a route of the engagement, or the payload's destination?"""
        if payload_host(host):
            return False
        if self.scope is None:
            return True
        try:
            return bool(self.scope.in_scope_host(host))
        except Exception:  # noqa: BLE001
            return True

    def __init__(self, eng: Path, memdir: Optional[Path] = None):
        import lead_queue  # noqa: PLC0415 - lazy: lead_queue imports this module
        import funnel  # noqa: PLC0415

        self.eng = eng
        # The engagement's own scope decides which hosts are routes of THIS target. No DNS
        # and no request: `in_scope_host` is a name match over scope.md. Without a scope
        # (a test fixture, a half-seeded folder) the reserved/collaborator list stands in.
        self.scope = None
        try:
            import scope as scope_mod  # noqa: PLC0415
            sc = eng / "scope.md"
            if sc.is_file():
                # `_scope_from_md` is the markdown reader (`Scope.load` reads JSON) — the
                # same call `bbcurl` and the gate proxy make.
                self.scope = scope_mod._scope_from_md(str(sc))
        except Exception:  # noqa: BLE001 - a scope we cannot read costs the hint, not the queue
            self.scope = None
        self.siblings: List[dict] = []
        for kind in ("leads", "primitives"):
            for f in funnel.tier_items(eng / kind):
                try:
                    text = f.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                banners = list(lead_queue._banners(text))  # noqa: SLF001 - the one banner reader
                if not any(b.startswith(NEGATIVE_WORDS) for b in banners):
                    continue
                name = funnel.item_name(f)
                title = (text.splitlines() or [""])[0].lstrip("# ").strip()
                cls = lead_queue.declared_class(text) or lead_queue._class_of(name, title)  # noqa: SLF001
                host = item_host(name, text, self.keep_host)
                self.siblings.append({
                    "file": str(f.relative_to(eng)), "class": cls, "host": host,
                    "routes": item_routes(name, text, self.keep_host),
                    "tokens": slug_tokens(name, host),
                    "mtime": f.stat().st_mtime,
                    "verdict": next(b for b in banners if b.startswith(NEGATIVE_WORDS))[:120]})
        md = _memdir(memdir)
        self.journal = list(_jsonl(md / "journal.jsonl")) if md else []
        self.patterns = list(_jsonl(md / "patterns.jsonl")) if md else []
        self.by_route: Dict[str, List[dict]] = {}
        if md:
            try:
                import responses  # noqa: PLC0415
                for r in responses.rows(engagement=eng.name, limit=50_000, memdir=md):
                    if not _body_seen(r):
                        continue
                    for u in r.get("urls") or []:
                        rt = (_route_of(u) or "").rstrip("/")
                        if rt:
                            self.by_route.setdefault(rt, []).append(r)
            except Exception:  # noqa: BLE001 - a broken corpus costs the hint, never the queue
                self.by_route = {}


# ------------------------------------------------------------------ the check
def _shape(row: dict) -> tuple:
    import recall  # noqa: PLC0415
    req = row.get("req") or []
    hdrs = recall._headers(req)  # noqa: SLF001
    auth = any(k in hdrs for k in recall.AUTH_HEADERS) or any(a in ("-b", "--cookie") for a in req)
    data = [req[i + 1] for i, a in enumerate(req[:-1])
            if a in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F")]
    return (recall._method(row), tuple(sorted(row.get("urls") or [])), auth, tuple(data))  # noqa: SLF001


def _status(row: dict) -> int:
    for k in ("http_code", "status"):
        v = row.get(k)
        if isinstance(v, int):
            return v
        if isinstance(v, str) and v.isdigit():
            return int(v)
    return 0


def check(idx: Index, file_rel: str, name: str, text: str, cls: str,
          mtime: float) -> List[dict]:
    """The reasons this lead looks already answered, strongest first. [] when none."""
    reasons: List[dict] = []
    host = item_host(name, text, idx.keep_host)
    routes = item_routes(name, text, idx.keep_host)
    toks = slug_tokens(name, host)
    ncls = _norm_class(cls)

    # 1. A sibling closed on the target with a negative verdict.
    for s in idx.siblings:
        if s["file"] == file_rel or _norm_class(s["class"]) != ncls:
            continue
        if mtime > s["mtime"] + 1:
            continue  # this lead was edited after the kill: it may carry what is new
        shared = sorted(routes & s["routes"])
        similar = (host and s["host"] == host and len(toks) >= SLUG_MIN_TOKENS
                   and _jaccard(toks, s["tokens"]) >= SLUG_JACCARD_MIN)
        if shared or similar:
            why = f"route {shared[0]}" if shared else \
                f"same host, slug overlap {_jaccard(toks, s['tokens']):.0%}"
            reasons.append({"signal": "sibling-refuted", "ref": s["file"],
                            "detail": f"{s['verdict']} ({why})"})

    # 2. The same arm rejected in the journal, after this lead was last written.
    if routes:
        hits = [r for r in idx.journal
                if str(r.get("result", "")).lower() == "rejected"
                and not control_row(r)
                and _norm_class(r.get("vuln_class", "")) == ncls
                and _record_route(r, host) in routes
                and (_ts(r.get("timestamp")) or 0) >= mtime]
        if hits:
            reasons.append({"signal": "journal-rejected", "ref": "hunt-memory/journal.jsonl",
                            "detail": f"{len(hits)} rejected attempt(s) on "
                                      f"{_record_route(hits[-1], host)} since this lead was written"})

    # 3. The route never moved, whatever we sent it.
    if ncls not in CLIENT_SIDE_CLASSES:
        for rt in sorted(routes):
            rows = idx.by_route.get(rt) or []
            if len(rows) < STATIC_MIN_REQUESTS:
                continue
            statuses = {_status(r) for r in rows}
            if statuses <= WALL_STATUSES:
                continue
            bodies = {r.get("body_sha256") for r in rows if r.get("body_sha256")}
            shapes = {_shape(r) for r in rows}
            if len(bodies) == 1 and len(shapes) >= STATIC_MIN_SHAPES:
                reasons.append({"signal": "route-static", "ref": f"cbh recall {rt}",
                                "detail": f"{len(rows)} request(s) in {len(shapes)} shapes, one body "
                                          f"(sha {next(iter(bodies))[:12]}), status "
                                          f"{','.join(str(s) for s in sorted(statuses))}"})
                break

    # 4. Already a confirmed pattern on this route and class.
    if routes:
        dup = [r for r in idx.patterns
               if str(r.get("result", "")).lower() in CONFIRMED_RESULTS
               and _norm_class(r.get("vuln_class", "")) == ncls
               and _record_route(r, host) in routes]
        if dup:
            reasons.append({"signal": "already-confirmed", "ref": "hunt-memory/patterns.jsonl",
                            "detail": f"{_record_route(dup[-1], host)} is already a confirmed "
                                      f"{ncls} ({len(dup)} row(s)) — likely a duplicate"})
    return reasons


def line(reasons: List[dict]) -> str:
    """One short mark for `cbh leads` / the brief."""
    if not reasons:
        return ""
    r = reasons[0]
    more = f" (+{len(reasons) - 1} more)" if len(reasons) > 1 else ""
    return f"{r['signal']}: {r['detail']} — see {r['ref']}{more}"
