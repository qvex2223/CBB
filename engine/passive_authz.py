#!/usr/bin/env python3
"""passive_authz.py — authorization oracles over traffic we already captured. Zero requests.

Every lane leaves a record of who asked what and what came back: the RequestBroker audit
trail (`hunt-memory/audit.jsonl` and its rotations, with the bodies in the response
corpus), a Caido project, a HAR export. Access-control bugs are often already sitting in
that record — two accounts and an anonymous browser touched the same object, and the
answers disagree in a way a correct application never would. Nobody re-read it, because
the oracle needs two principals side by side and every lane looks at its own requests.

This reads the record and asks five questions, without sending anything:

  CANARY-CROSS       a canary planted in account X's own data comes back in a response to
                     account Y (or to nobody). That is the IDOR oracle with no guessing:
                     the marker cannot be there unless X's object reached Y.
  EXISTENCE-ORACLE   one principal gets 403 for some ids of a route and 404 for others —
                     403 says "exists, not yours", 404 says "absent": the ids enumerate.
                     Also: two principals get 403 vs 404 on the very same object.
  WRITE-AUTHZ-SPLIT  the same principal is refused DELETE (401/403) on an object but its
                     PUT/PATCH/POST on that object answers 2xx: the write path forgot the
                     check the delete path has. Suppressed when the principal provably
                     owns the object (its own canary came back on a GET): owners editing
                     but not deleting their own object is a design, not a bug.
  ANON-WRITE         a request with no credentials changed state (POST/PUT/PATCH/DELETE
                     2xx outside login/registration/token flows). When a later read of the
                     same URL answered a different body than the read before it, the row
                     says the state change was observed.
  RETEST             (principal, route, method) triples seen for one principal only: the
                     second-principal half of the comparison was never captured. Emitted as
                     one re-test lead, never as a finding.

Opt-in, and the only part that sends anything: `--replay` (Autorize's three-way). For each
captured GET 2xx of principal A, the SAME url is fired as principal B and as anonymous
through `RequestBroker` (scope gate, pacing, mandatory headers, audit row, corpus), and the
three answers are compared. GET/HEAD only, `--limit` URLs (default 20), never a write.

Principals. An audit row names its principal in `fired_as` (bbcurl writes it from
`CBH_ACCOUNT`); a row whose redacted `req` carries no cookie/credential is anonymous, and
`fired_as` of `anonymous`/`anon`/`guest` says so explicitly. HAR and Caido carry raw
request headers: a Cookie/Authorization value is matched against `--principals FILE`
(`{"alice": ["<substring of alice's cookie or token>"]}`) and the engagement's account
jars (`accounts/<name>/cookies.txt`); an unmatched credential becomes
`unlabelled:<fingerprint>`, which still counts as one consistent principal.

Canaries. `--canaries FILE` (default `<engagement>/canaries.json`, then
`<engagement>/accounts/canaries.json`) holds `{"alice": ["marker", ...]}`. Independently,
any string shaped `cbh-c-<account>-<hex>` is read as that account's canary. NOTE: the
response corpus masks PII-keyed JSON values before storage (email, owner, username, ...),
so a canary planted in such a field is invisible in audit-sourced bodies; plant canaries in
free-text fields (bio, note, title, address line).

Leads. `--emit-leads` writes `leads/passive-<kind>-<slug>.md` (`**Source:** passive`) into
the engagement, so `cbh leads` ranks them; an existing file is never overwritten. A lead
says what was SEEN; it is a finding only after a fired request reproduces it.

    cbh passive-authz --engagement lab                       # audit trail, every rotation
    cbh passive-authz --source har:export.har --principals p.json
    cbh passive-authz --source caido --host api.example      # newest Caido project
    cbh passive-authz --engagement lab --emit-leads --json
    cbh passive-authz --engagement lab --replay --as bob,anonymous --limit 10
"""
from __future__ import annotations

import datetime as dt
import argparse
import base64
import hashlib
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

import recall  # noqa: E402
import responses  # noqa: E402

ANONYMOUS = "anonymous"
ANON_NAMES = {"anonymous", "anon", "guest", "none", "unauthenticated"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
READ_METHODS = {"GET", "HEAD"}
DENIED = {401, 403}
# Requests an anonymous caller is SUPPOSED to be able to make. A 2xx here is the flow
# working, not a missing check. GraphQL is in the list because a read query is a POST.
# Matched per PATH SEGMENT, not as a substring of the whole path. As a substring it ate
# the object routes this oracle exists for: `/api/v1/collections/7` matched `collect`,
# `/registers/3` matched `register`, `/consents/8`, `/beacons/4`, `/tokens/9` and
# `/resetting-pool/3` the same way (measured 2026-12-15) — six object routes skipped as
# "anonymous flows". A PLURAL is a collection of objects, not the flow, so `token` is a
# flow and `tokens` is not.
ANON_FLOW_SEGMENTS = frozenset("""
login log-in signin sign-in signup sign-up register registration logout log-out signout
sign-out oauth oauth2 openid oidc token session password passwd forgot otp mfa 2fa
verify verification captcha recaptcha csrf xsrf graphql consent collect telemetry
analytics beacon event events log logs rum metrics ping heartbeat
""".split())
# A segment that STARTS with one of these and continues with a separator is the same
# flow spelled longer: `reset-password`, `verify-email`, `oauth-callback`.
ANON_FLOW_PREFIXES = ("login", "signin", "signup", "logout", "oauth", "openid", "oidc",
                      "password", "forgot", "reset", "verify", "captcha", "csrf", "consent",
                      "auth", "token", "session", "otp", "mfa", "2fa", "sso")


def anon_flow(path: str) -> str:
    """The segment of `path` that names a flow an anonymous caller is meant to use, or ""."""
    for seg in (path or "").lower().split("/"):
        if not seg:
            continue
        if seg in ANON_FLOW_SEGMENTS:
            return seg
        for w in ANON_FLOW_PREFIXES:
            if seg.startswith(w) and len(seg) > len(w) and seg[len(w)] in "-_.":
                return seg
    return ""


class _AnonFlow:
    """`ANON_FLOW_RE.search(path)` kept working for every caller; the rule moved."""

    @staticmethod
    def search(path: str):
        return anon_flow(path) or None


ANON_FLOW_RE = _AnonFlow()
# A GET is replayed only when its path does not name an ACTION: some applications change
# state on GET (`/logout`, `/confirm?token=`, `/unsubscribe`), and a replay of those as
# another principal is a write. Narrower than sweep.SKIP_PATH on purpose: that list also
# skips `order`/`payment` READS, which are exactly the objects an IDOR replay is for.
REPLAY_SKIP_RE = re.compile(
    r"(?i)(logout|log-out|signout|sign-out|delete|remove|revoke|reset|unsub|cancel|"
    r"confirm|activate|deactivate|approve|otp|sms|\bpin\b|checkout|charge|top-?up|"
    r"/pay\b|transfer|withdraw|send|invite|accept|redeem|apply)")
CANARY_RE = re.compile(r"cbh-c-([a-z0-9][a-z0-9_-]{0,40}?)-([0-9a-f]{6,64})(?![0-9a-z])")
# Credential-bearing request headers (HAR/Caido). Same family the corpus redacts.
CRED_HEADER_RE = re.compile(r"^(cookie|authorization|proxy-authorization|x-api-key|"
                            r"x-auth-token|x-access-token|api-key|token|x-session)$", re.I)
CURL_CRED_FLAGS = {"-b", "--cookie", "-u", "--user", "-E", "--cert", "--key"}

KIND_RANK = {"CANARY-CROSS": 100, "REPLAY-SAME-ANSWER": 95, "ANON-WRITE": 90,
             "WRITE-AUTHZ-SPLIT": 85, "CANARY-MIXED": 70, "EXISTENCE-ORACLE": 60,
             "EXISTENCE-DIFF": 50, "RETEST": 10}
KIND_CLASS = {"CANARY-CROSS": "idor", "REPLAY-SAME-ANSWER": "idor", "ANON-WRITE":
              "missing_authorization", "WRITE-AUTHZ-SPLIT": "idor", "CANARY-MIXED": "idor",
              "EXISTENCE-ORACLE": "info-leak", "EXISTENCE-DIFF": "info-leak",
              "RETEST": "idor"}


def _gap_hours(a: Optional[str], b: Optional[str]) -> Optional[float]:
    """Hours between two ISO timestamps; None when either is missing or unparsable."""
    try:
        ta, tb = dt.datetime.fromisoformat(str(a)), dt.datetime.fromisoformat(str(b))
    except (TypeError, ValueError):
        return None
    if ta.tzinfo is None or tb.tzinfo is None:
        ta, tb = ta.replace(tzinfo=None), tb.replace(tzinfo=None)
    return abs((ta - tb).total_seconds()) / 3600.0


# --------------------------------------------------------------------------- model
def _x(source: str, ref: str, method: str, url: str, status, principal: Optional[str],
       body: str = "", sha: str = "", ts: str = "", fingerprint: str = "", sent: str = "") -> dict:
    """One captured exchange, whatever store it came from."""
    try:
        status = int(status) if status is not None and str(status).strip() else None
    except (TypeError, ValueError):
        status = None
    return {"source": source, "ref": ref, "method": (method or "GET").upper(), "url": url,
            "status": status, "principal": principal, "body": body or "",
            "sha": sha or (hashlib.sha256((body or "").encode("utf-8", "replace")).hexdigest()
                           if body else ""),
            "ts": ts, "fingerprint": fingerprint,
            # What the CALLER put on the wire (request body, when the store kept it). A
            # canary the request itself carried comes back in the answer as an echo; only
            # the URL used to be checked, so a POST that sent another account's marker in
            # its body was read as that account's object leaking.
            "sent": sent or ""}


def object_key(url: str) -> str:
    """The object a request names: scheme-less host+path (no trailing slash) + sorted query."""
    try:
        p = urlsplit(url)
    except ValueError:
        return url
    q = urlencode(sorted(parse_qsl(p.query, keep_blank_values=True)))
    return (p.hostname or "").lower() + (p.path.rstrip("/") or "/") + (f"?{q}" if q else "")


OBJECT_PARAM_RE = re.compile(r"(?i)(^|_|-)(id|ids|uuid|guid|key|ref|no|num|number|code|"
                             r"account|acct|user|username|login|email|mail|phone|msisdn|"
                             r"owner|member|order|invoice|payment|card|chat|group|thread|"
                             r"message|msg|post|album|folder|doc|file|item|object|entity|"
                             r"session|token|hash|slug|nick|handle|profile|tenant|org)$")
OBJECT_VALUE_RE = re.compile(r"(?i)^(\d{3,}|[0-9a-f]{8}-[0-9a-f-]{20,}|[0-9a-f]{16,}|"
                             r"[A-Za-z0-9_-]{12,})$")


def object_query(url: str) -> List[str]:
    """Query parameters that NAME an object (so a second principal could try to read it).

    `?lang=ru`, `?_=1699999999` and a utm tag are a query, not an object reference; the
    retest list used to treat any query string at all as one."""
    try:
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    except ValueError:
        return []
    out = []
    for k, v in pairs:
        if k.lower().startswith(("utm_", "_")):
            continue
        if OBJECT_PARAM_RE.search(k) or (v and OBJECT_VALUE_RE.match(v) and len(v) >= 6):
            out.append(k)
    return out


def _ok(s) -> bool:
    return isinstance(s, int) and 200 <= s < 300


def _is_anon(principal: Optional[str]) -> bool:
    return principal == ANONYMOUS


def _known(principal: Optional[str]) -> bool:
    """A principal we can reason about by name (not unknown, not an unmatched credential)."""
    return bool(principal) and not principal.startswith(("unlabelled:", "unknown:"))


# ------------------------------------------------------------------------ canaries
def load_canaries(path: Optional[Path]) -> Dict[str, str]:
    """marker -> account. Accepts {acct: [m..]}, {acct: m}, {"canaries": {...}},
    or [{"account": a, "marker"|"value": m}]. A missing/unreadable file is empty."""
    if not path or not Path(path).is_file():
        return {}
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if isinstance(doc, dict) and isinstance(doc.get("canaries"), (dict, list)):
        doc = doc["canaries"]
    out: Dict[str, str] = {}
    if isinstance(doc, dict):
        for acct, ms in doc.items():
            for m in ([ms] if isinstance(ms, str) else ms or []):
                if isinstance(m, dict):
                    m = m.get("marker") or m.get("value")
                if isinstance(m, str) and len(m) >= 6:
                    out[m] = str(acct)
    elif isinstance(doc, list):
        for row in doc:
            if isinstance(row, dict):
                m = row.get("marker") or row.get("value")
                a = row.get("account") or row.get("acct")
                if isinstance(m, str) and len(m) >= 6 and a:
                    out[m] = str(a)
    return out


def canaries_in(text: str, registry: Dict[str, str]) -> Dict[str, List[str]]:
    """{account: [markers found]} in a body: registry markers, then cbh-c-<acct>-<hex>."""
    found: Dict[str, List[str]] = defaultdict(list)
    if not text:
        return {}
    for marker, acct in registry.items():
        if marker in text:
            found[acct].append(marker)
    for m in CANARY_RE.finditer(text):
        marker = m.group(0)
        acct = registry.get(marker) or m.group(1)
        if marker not in found[acct]:
            found[acct].append(marker)
    return dict(found)


# ---------------------------------------------------------------------- principals
def _norm_principal(name: str) -> str:
    n = (name or "").strip()
    return ANONYMOUS if n.lower() in ANON_NAMES else n


def load_principal_map(path: Optional[Path] = None, eng: Optional[Path] = None) -> Dict[str, str]:
    """credential substring -> account, from a JSON file and the engagement's account jars.

    Substrings shorter than 8 characters are dropped: `1` would match every cookie."""
    out: Dict[str, str] = {}
    if path and Path(path).is_file():
        try:
            doc = json.loads(Path(path).read_text(encoding="utf-8"))
            for acct, subs in (doc or {}).items():
                for s in ([subs] if isinstance(subs, str) else subs or []):
                    if isinstance(s, str) and len(s) >= 8:
                        out[s] = str(acct)
        except (OSError, ValueError):
            pass
    if eng is not None:
        adir = Path(eng) / "accounts"
        for jar in adir.glob("*/cookies.txt") if adir.is_dir() else []:
            acct = jar.parent.name
            try:
                for line in jar.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("#") and not line.startswith("#HttpOnly_"):
                        continue
                    parts = line.split("\t")
                    if len(parts) >= 7 and len(parts[6].strip()) >= 8:
                        out.setdefault(parts[6].strip(), acct)
            except OSError:
                continue
    return out


def principal_from_headers(headers: Dict[str, str], pmap: Dict[str, str]) -> Tuple[str, str]:
    """(principal, credential fingerprint) from raw request headers."""
    creds = [f"{k.lower()}:{v}" for k, v in headers.items() if CRED_HEADER_RE.match(k) and v]
    explicit = headers.get("x-cbh-account") or headers.get("X-Cbh-Account")
    if not creds:
        return (_norm_principal(explicit) if explicit else ANONYMOUS), ""
    fp = hashlib.sha256("\n".join(sorted(creds)).encode()).hexdigest()[:10]
    blob = "\n".join(creds)
    # Longest substring first: a jar value that contains another account's shorter value
    # must not be attributed to the shorter one.
    for sub in sorted(pmap, key=len, reverse=True):
        if sub in blob:
            return pmap[sub], fp
    if explicit:
        return _norm_principal(explicit), fp
    return f"unlabelled:{fp}", fp


def _opaque_arg(arg: str) -> bool:
    """True when the argument does not CARRY the secret, so it cannot name a principal.

    Two shapes: the audit scrubber already replaced the value (`-b <redacted>`), or the
    value is a file name (`-b jar-vk0.txt`, `-E cert.pem`) — two lanes can share one path
    while holding different sessions, and one lane can rewrite it mid-run."""
    val = arg.split("=", 1)[1] if "=" in arg.split(":", 1)[0] else arg.partition(":")[2]
    val = val.strip()
    if not val or "<redacted>" in val.lower() or "redacted" == val.strip("<>").lower():
        return True
    if "=" in val:  # `-b "k=v"` is an inline cookie: the value IS the credential
        return False
    return bool(re.search(r"[/\\]", val) or re.search(r"\.(txt|jar|pem|crt|key|cookies?)$", val, re.I))


def principal_from_audit(row: dict) -> Optional[str]:
    """`fired_as` when present; anonymous when the recorded request carried no credential;
    None when the row cannot say (no `req`: e.g. a broker row from sweep)."""
    if row.get("fired_as"):
        return _norm_principal(str(row["fired_as"]))
    req = row.get("req")
    if not isinstance(req, list):
        return None
    # The credential VALUE is the principal. Until 2026-12-15 every credentialed row
    # answered the one constant `unlabelled:curl-credential`, so rows fired as different
    # accounts read as ONE credential that had received several accounts' canaries
    # (measured: 23 of 235 real rows in that one bucket, and a rank-70 CANARY-MIXED and a
    # rank-95 REPLAY-SAME-ANSWER made out of two correct answers).
    values, opaque = [], []
    for i, a in enumerate(req):
        arg = None
        if a in CURL_CRED_FLAGS and i + 1 < len(req):
            arg = f"{a}={req[i + 1]}"
        elif a.startswith(("--cookie=", "--user=", "--cert=", "--key=")):
            arg = a
        elif a in ("-H", "--header") and i + 1 < len(req):
            name, _, val = req[i + 1].partition(":")
            if CRED_HEADER_RE.match(name.strip()) or responses.SECRET_HEADER_RE.match(name.strip()):
                arg = f"{name.strip().lower()}:{val.strip()}"
        if arg is None:
            continue
        # `-b jar.txt` names a FILE, not a credential: two lanes can share one path while
        # holding different sessions, and one lane can rewrite it mid-run. Such a row is
        # `unknown:` — never grouped with another row, never an actor in a finding.
        (opaque if _opaque_arg(arg) else values).append(arg)
    if values:
        fp = hashlib.sha256("\n".join(sorted(values)).encode()).hexdigest()[:10]
        return f"unlabelled:{fp}"
    if opaque:
        # A credential we cannot read is not a principal: `unknown:` is excluded by
        # `_known`, so no canary-cross, canary-mixed or same-answer claim is ever built on
        # it. `bbcurl` writes `fired_as`, which is the attribution that does work.
        fp = hashlib.sha256("\n".join(sorted(opaque)).encode()).hexdigest()[:10]
        return f"unknown:{fp}"
    return ANONYMOUS


# ------------------------------------------------------------------------- sources
DATA_FLAGS = ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode",
              "--form-string", "-F", "--form", "--json")


def _sent_of_audit(row: dict) -> str:
    """The request body the audit row's argv carries, so an echo of it is not a leak."""
    req = row.get("req")
    argv = req if isinstance(req, list) else (req or "").split() if isinstance(req, str) else []
    out = []
    for i, a in enumerate(argv):
        a = str(a)
        if a in DATA_FLAGS and i + 1 < len(argv):
            out.append(str(argv[i + 1]))
        elif a.startswith("--data") and "=" in a:
            out.append(a.split("=", 1)[1])
    return " ".join(out)


def from_audit(engagement: str = "", memdir=None, since: str = "", host: str = "",
               max_rows: int = 200000) -> List[dict]:
    """Exchanges from audit.jsonl and every rotation, oldest first, bodies from the corpus."""
    import audit_query
    out: List[dict] = []
    for r in audit_query.rows(memdir):
        if engagement and str(r.get("engagement") or "").split("/")[-1] != engagement.split("/")[-1]:
            continue
        if since and audit_query._before(str(r.get("timestamp") or ""), since):
            continue
        urls = r.get("urls") or []
        if not urls or r.get("blocked") or len(urls) != 1:
            continue  # a multi-URL bbcurl batch has one status for N requests: unusable
        url = str(urls[0])
        if host and host.lower() not in (urlsplit(url).hostname or "").lower():
            continue
        status = recall._status(r)
        if status is None:
            continue
        body = ""
        if r.get("body_sha256"):
            body = responses.body_of(responses.load(str(r.get("engagement") or ""),
                                                    r["body_sha256"], memdir))
        out.append(_x("audit", f"{r['_file']}:{r['_line']}", recall._method(r), url, status,
                      principal_from_audit(r), body, r.get("body_sha256") or "",
                      str(r.get("timestamp") or ""), sent=_sent_of_audit(r)))
        if len(out) >= max_rows:
            break
    return out


def from_har(path: Path, pmap: Dict[str, str], host: str = "") -> List[dict]:
    doc = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    out = []
    for n, e in enumerate(((doc.get("log") or {}).get("entries") or [])):
        req, resp = e.get("request") or {}, e.get("response") or {}
        url = req.get("url") or ""
        if not url or (host and host.lower() not in (urlsplit(url).hostname or "").lower()):
            continue
        headers = {h.get("name", ""): h.get("value", "") for h in req.get("headers") or []
                   if isinstance(h, dict)}
        cookies = req.get("cookies") or []
        if cookies and not any(k.lower() == "cookie" for k in headers):
            headers["Cookie"] = "; ".join(f"{c.get('name')}={c.get('value')}" for c in cookies)
        principal, fp = principal_from_headers(headers, pmap)
        content = resp.get("content") or {}
        text = content.get("text") or ""
        if text and content.get("encoding") == "base64":
            try:
                text = base64.b64decode(text).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                text = ""
        post = req.get("postData") or {}
        sent = post.get("text") or ""
        if not sent and isinstance(post.get("params"), list):
            sent = "&".join(f"{q.get('name', '')}={q.get('value', '')}" for q in post["params"]
                            if isinstance(q, dict))
        out.append(_x("har", f"{Path(path).name}#{n}", req.get("method", "GET"), url,
                      resp.get("status"), principal, text, "",
                      str(e.get("startedDateTime") or ""), fp, sent=sent))
    return out


def _parse_head(head: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in head.decode("latin-1", "replace").split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def from_caido(project_dir: str, pmap: Dict[str, str], host: str = "",
               limit: int = 5000) -> List[dict]:
    """Read Caido's store in place (mode=ro, never copied) through caido_db's own join."""
    import caido_db
    store = caido_db.Store(caido_db.project_dir(project_dir))

    class F:  # caido_db.Store.rows filter
        path = method = status = None
        since_id = 0
        limit = 0
    F.host, F.limit = host or None, limit
    out = []
    for rec in reversed(store.rows(F)):  # oldest first
        qhead, _, _ = caido_db._part(store, rec, "request", False)
        rhead, body, _ = caido_db._part(store, rec, "response", True)
        principal, fp = principal_from_headers(_parse_head(qhead), pmap)
        out.append(_x("caido", f"caido:{rec['id']}", rec["method"], rec["url"], rec["status"],
                      principal, body.decode("utf-8", "replace"), "", rec.get("at") or "", fp))
    return out


# ------------------------------------------------------------------------- oracles
def _finding(kind: str, x: dict, why: str, evidence: List[dict], **extra) -> dict:
    row = {"kind": kind, "class": KIND_CLASS[kind], "rank": KIND_RANK[kind],
           "method": x["method"], "url": x["url"], "route": recall.route_of(x["url"]),
           "object": object_key(x["url"]), "why": why,
           "evidence": [{"ref": e["ref"], "method": e["method"], "status": e["status"],
                         "principal": e["principal"], "sha": (e.get("sha") or "")[:16]}
                        for e in evidence],
           "requests_sent": 0,
           "not_a_finding_until": "a fired request reproduces it; this was read from history"}
    row.update(extra)
    return row


def oracle_canary(xs: List[dict], registry: Dict[str, str]) -> List[dict]:
    out, seen = [], set()
    by_fp: Dict[str, Dict[str, dict]] = defaultdict(dict)
    for x in xs:
        p = x["principal"]
        if p is None or not x["body"]:
            continue
        found = canaries_in(x["body"], registry)
        for acct, markers in found.items():
            if any(m in x["url"] or m in (x.get("sent") or "") for m in markers):
                continue  # the caller sent the marker itself: reflection, not a leak
            if _known(p) and acct != p:
                key = ("CANARY-CROSS", object_key(x["url"]), x["method"], p, acct)
                if key in seen:
                    continue
                seen.add(key)
                who = "an anonymous caller" if _is_anon(p) else f"`{p}`"
                out.append(_finding(
                    "CANARY-CROSS", x,
                    f"{x['method']} answered {x['status']} to {who} with `{acct}`'s canary "
                    f"in the body: {acct}'s object reached another principal",
                    [x], victim=acct, actor=p, markers=markers[:3],
                    **({"class": "missing_authorization"} if _is_anon(p) else {})))
            elif p.startswith("unlabelled:"):
                by_fp[p].setdefault(acct, x)
    for p, accts in by_fp.items():
        if len(accts) >= 2:
            ev = list(accts.values())
            out.append(_finding(
                "CANARY-MIXED", ev[0],
                f"one credential ({p}) received canaries of {len(accts)} accounts "
                f"({', '.join(sorted(accts))}): at least one is not its own",
                ev, actor=p, victims=sorted(accts)))
    return out


def _owned_by(xs: List[dict], registry: Dict[str, str]) -> Dict[str, set]:
    """object -> principals whose own canary came back on a 2xx read of it."""
    own: Dict[str, set] = defaultdict(set)
    for x in xs:
        if x["method"] in READ_METHODS and _ok(x["status"]) and _known(x["principal"]):
            if x["principal"] in canaries_in(x["body"], registry):
                own[object_key(x["url"])].add(x["principal"])
    return own


def oracle_existence(xs: List[dict]) -> List[dict]:
    out = []
    # (b) one principal, one route: 403 on some ids, 404 on others
    per: Dict[tuple, Dict[int, List[dict]]] = defaultdict(lambda: defaultdict(list))
    # (a) one object: 403 for one authenticated principal, 404 for another
    obj: Dict[tuple, Dict[int, List[dict]]] = defaultdict(lambda: defaultdict(list))
    for x in xs:
        if x["principal"] is None or x["status"] not in (403, 404):
            continue
        route = recall.route_of(x["url"])
        if "{id}" not in route:
            continue
        per[(x["principal"], x["method"], route)][x["status"]].append(x)
        if not _is_anon(x["principal"]):
            obj[(object_key(x["url"]), x["method"])][x["status"]].append(x)
    for (p, method, route), st in per.items():
        forb = {object_key(x["url"]) for x in st.get(403, [])}
        gone = {object_key(x["url"]) for x in st.get(404, [])} - forb
        if forb and gone:
            ev = [st[403][0], next(x for x in st[404] if object_key(x["url"]) in gone)]
            out.append(_finding(
                "EXISTENCE-ORACLE", ev[0],
                f"`{p}` got 403 on {len(forb)} id(s) of {route} and 404 on {len(gone)} "
                "other(s): 403 = exists but not yours, 404 = absent — the ids enumerate",
                ev, actor=p, route=route, ids_403=len(forb), ids_404=len(gone)))
    for (ok_, method), st in obj.items():
        a = {x["principal"] for x in st.get(403, [])}
        b = {x["principal"] for x in st.get(404, [])}
        if a and b and (a - b) and (b - a):
            ev = [st[403][0], st[404][0]]
            why = (f"same object, 403 for {sorted(a - b)} and 404 for {sorted(b - a)}: the "
                   "authorization path differs by principal and one of them leaks existence")
            gap = _gap_hours(ev[0].get("ts"), ev[1].get("ts"))
            if gap is None or gap >= 1.0:
                # The two legs are not simultaneous: an object DELETED between them answers
                # 403 then 404 with no authorization difference at all. Said on the finding,
                # because nothing in the trail can tell the two apart afterwards.
                why += (f" — WARNING: the two legs are {('of unknown age apart' if gap is None else f'{gap:.1f}h apart')}"
                        "; re-send both as a pair before calling it an authorization difference")
            out.append(_finding(
                "EXISTENCE-DIFF", ev[0], why, ev,
                principals_403=sorted(a - b), principals_404=sorted(b - a),
                legs_hours_apart=(None if gap is None else round(gap, 2))))
    return out


def oracle_write_split(xs: List[dict], registry: Dict[str, str]) -> Tuple[List[dict], List[dict]]:
    """(findings, suppressed). Same principal, same object: DELETE refused, write 2xx."""
    own = _owned_by(xs, registry)
    grid: Dict[tuple, Dict[str, List[dict]]] = defaultdict(lambda: defaultdict(list))
    for x in xs:
        if x["principal"] is None:
            continue
        grid[(x["principal"], object_key(x["url"]))][x["method"]].append(x)
    out, suppressed = [], []
    for (p, obj), by_m in grid.items():
        dels = [x for x in by_m.get("DELETE", []) if x["status"] in DENIED]
        writes = [x for m in ("PUT", "PATCH", "POST") for x in by_m.get(m, []) if _ok(x["status"])]
        if not dels or not writes:
            continue
        reads = by_m.get("GET", [])
        read_denied = any(x["status"] in DENIED | {404} for x in reads)
        if p in own.get(obj, set()):
            suppressed.append({"kind": "WRITE-AUTHZ-SPLIT", "object": obj, "principal": p,
                               "why": f"`{p}` owns {obj} (its canary came back on a read): "
                                      "edit-but-not-delete by the owner is a design"})
            continue
        strength = "strong" if read_denied else "medium"
        out.append(_finding(
            "WRITE-AUTHZ-SPLIT", writes[0],
            f"`{p}` was refused DELETE ({dels[0]['status']}) on this object but its "
            f"{writes[0]['method']} answered {writes[0]['status']}"
            + (" — and its own GET was refused, so it does not own the object"
               if read_denied else
               " (ownership unknown: no canary read; if it owns the object this may be a design)"),
            [dels[0], writes[0]] + ([reads[0]] if reads else []), actor=p, strength=strength,
            rank=KIND_RANK["WRITE-AUTHZ-SPLIT"] if read_denied else KIND_RANK["WRITE-AUTHZ-SPLIT"] - 15))
    return out, suppressed


def oracle_anon_write(xs: List[dict]) -> List[dict]:
    out, seen = [], set()
    for i, x in enumerate(xs):
        if not _is_anon(x["principal"]) or x["method"] not in WRITE_METHODS or not _ok(x["status"]):
            continue
        if ANON_FLOW_RE.search(urlsplit(x["url"]).path):
            continue
        key = (object_key(x["url"]), x["method"])
        if key in seen:
            continue
        seen.add(key)
        # State change observed? A read of the target object before and after the write.
        target = object_key(x["url"])
        before = [y for y in xs[:i] if y["method"] == "GET" and _ok(y["status"])
                  and object_key(y["url"]) == target and y["sha"]]
        after = [y for y in xs[i + 1:] if y["method"] == "GET" and y["status"] is not None
                 and object_key(y["url"]) == target and y["sha"]]
        observed = None
        ev = [x]
        if before and after:
            changed = before[-1]["sha"] != after[0]["sha"] or not _ok(after[0]["status"])
            observed = bool(changed)
            ev += [before[-1], after[0]]
        out.append(_finding(
            "ANON-WRITE", x,
            f"no credentials, {x['method']} answered {x['status']}"
            + ("; a read of the object before and after shows the state CHANGED" if observed
               else "; the read before and after are identical — check whether it persisted"
               if observed is False else "; no before/after read captured to confirm the change"),
            ev, state_change_observed=observed,
            rank=KIND_RANK["ANON-WRITE"] + (5 if observed else -20 if observed is False else 0)))
    return out


def oracle_retest(xs: List[dict], covered: set) -> List[dict]:
    """(route, method) answered 2xx for exactly one authenticated principal."""
    seen: Dict[tuple, Dict[str, dict]] = defaultdict(dict)
    for x in xs:
        p = x["principal"]
        if p is None or _is_anon(p) or not _ok(x["status"]):
            continue
        route = recall.route_of(x["url"])
        if "{id}" not in route and not object_query(x["url"]):
            continue  # no object reference: nothing for a second principal to steal
        seen[(route, x["method"])].setdefault(p, x)
    rows = []
    for (route, method), by_p in seen.items():
        others = {x["principal"] for x in xs if x["principal"] is not None
                  and recall.route_of(x["url"]) == route and x["method"] == method}
        if len(by_p) == 1 and len(others) == 1 and (route, method) not in covered:
            p, x = next(iter(by_p.items()))
            rows.append({"route": route, "method": method, "principal": p,
                         "url": x["url"], "ref": x["ref"]})
    return rows


def scan(xs: List[dict], registry: Dict[str, str]) -> dict:
    findings = oracle_canary(xs, registry)
    findings += oracle_existence(xs)
    ws, suppressed = oracle_write_split(xs, registry)
    findings += ws
    findings += oracle_anon_write(xs)
    # An object the trail shows answered 2xx to an ANONYMOUS caller was never behind an
    # ownership boundary: a second principal reading it is not a crossing. The finding is
    # kept, because an unauthenticated 2xx on a PRIVATE record is its own (different)
    # claim, but it is marked and ranked below the ones where a boundary existed.
    public = {(object_key(x["url"]), x["method"]) for x in xs
              if _is_anon(x["principal"]) and _ok(x["status"])}
    for f in findings:
        actor = f.get("actor")
        if ((object_key(f.get("url", "")), f.get("method")) in public
                and actor and not _is_anon(actor) and f.get("class") != "missing_authorization"):
            f["public_object"] = True
            f["rank"] = max(10, int(f.get("rank", 50) / 2))
            f["why"] = (f.get("why", "") + " — NOTE: the same object answered 2xx to an anonymous "
                        "caller in this record, so ownership was not the boundary here; the claim "
                        "to prove is unauthenticated exposure of a private record, not a crossing")
    covered = {(f["route"], f["method"]) for f in findings}
    retest = oracle_retest(xs, covered)
    findings.sort(key=lambda f: (-f["rank"], f["url"]))
    principals = sorted({x["principal"] or "?" for x in xs})
    return {"exchanges": len(xs), "principals": principals,
            "with_body": sum(1 for x in xs if x["body"]),
            "findings": findings, "suppressed": suppressed, "retest": retest,
            "requests_sent": 0,
            "counts": {k: sum(1 for f in findings if f["kind"] == k)
                       for k in sorted({f["kind"] for f in findings})}}


# ------------------------------------------------------------------- replay (opt-in)
def creds_for(account: str, host: str, eng: Optional[Path] = None, env=None) -> Optional[dict]:
    """Request headers for `account` on `host`, or None when nothing is held.

    anonymous -> {} (no credential). Otherwise env CBH_SESSION_<NAME> (a Cookie header
    value) and/or CBH_TOKEN_<NAME> (a bearer), the sweep convention; then the account's
    cookie jar. Values are used for the request and never written anywhere."""
    env = os.environ if env is None else env
    if _is_anon(_norm_principal(account)):
        return {}
    key = re.sub(r"[^A-Z0-9]", "_", account.upper())
    h: Dict[str, str] = {}
    if env.get(f"CBH_SESSION_{key}"):
        h["Cookie"] = env[f"CBH_SESSION_{key}"]
    if env.get(f"CBH_TOKEN_{key}"):
        h["Authorization"] = "Bearer " + env[f"CBH_TOKEN_{key}"]
    if not h and eng is not None:
        jar = Path(eng) / "accounts" / account / "cookies.txt"
        if jar.is_file():
            pairs = []
            for line in jar.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = line.split("\t")
                if len(parts) >= 7 and not line.startswith("# "):
                    dom = parts[0].replace("#HttpOnly_", "").lstrip(".").lower()
                    if host.lower() == dom or host.lower().endswith("." + dom):
                        pairs.append(f"{parts[5]}={parts[6]}")
            if pairs:
                h["Cookie"] = "; ".join(pairs)
    return h or None


def _fire(broker, spec: dict, principal: str, insecure: bool = False, timeout: float = 25.0) -> dict:
    """sweep.fire, plus `fired_as` on the audit row so the replay itself becomes history
    the next passive scan can attribute. Scope, pacing and headers: broker.before_request."""
    import time
    import urllib.error
    import urllib.request
    import sweep
    headers, _ = broker.before_request(spec["url"], spec.get("headers"))
    req = urllib.request.Request(spec["url"], method="GET", headers=headers)
    t0 = time.time()
    try:
        with sweep._opener(insecure).open(req, timeout=timeout) as r:
            status, rh, raw = r.status, dict(r.headers), r.read(sweep.MAX_BODY)
    except urllib.error.HTTPError as e:
        status, rh, raw = e.code, dict(e.headers), e.read(sweep.MAX_BODY)
    elapsed = (time.time() - t0) * 1000
    try:
        broker.record_response(spec["url"], "GET", status, raw, rh, elapsed,
                               extra={"fired_as": principal, "passive_replay": True})
    except Exception as exc:  # noqa: BLE001 - capture failing must not lose the observation
        broker.record_failed_audit(spec["url"], "GET", exc)
    return {"status": status, "headers": rh, "body": raw.decode("utf-8", "replace"),
            "bytes": len(raw)}


def _fp(body: str) -> str:
    """Shape fingerprint of a response body, for 'did two principals get one answer'.

    NOT scrubbed: `responses.scrub_text` replaces exactly the fields that tell two users
    apart (name, e-mail, phone, IIN) with one constant, so two different profiles
    fingerprint the same and a REPLAY-SAME-ANSWER finding is manufactured out of two
    correct answers (measured 2026-12-15). `body_fingerprint` already drops volatile keys
    and folds UUIDs and long numbers, and the value never leaves this process."""
    import authorization_matrix
    return authorization_matrix.body_fingerprint(body or "")


def replay(xs: List[dict], registry: Dict[str, str], as_: List[str], *, limit: int = 20,
           eng: Optional[Path] = None, fire_fn=None, broker=None, insecure: bool = False,
           env=None) -> dict:
    """Autorize-style three-way: captured A vs the same GET as each of `as_`.

    `fire_fn(spec, principal) -> {"status","body",...}` is injected by tests; the live one
    goes through `_fire`, i.e. RequestBroker (scope, pacing, audit, corpus)."""
    if fire_fn is None:
        from request_broker import RequestBroker
        broker = broker or RequestBroker.detect(source="passive_authz")

        def fire_fn(spec, principal):  # noqa: E306
            return _fire(broker, spec, principal, insecure=insecure)
    out = {"fired": 0, "findings": [], "negatives": 0, "public": [], "skipped": [],
           "needs_input": []}
    done = set()
    picks = []
    for x in xs:
        if (x["method"] != "GET" or not _ok(x["status"]) or not _known(x["principal"])
                or _is_anon(x["principal"]) or not x["body"]):
            continue
        path = urlsplit(x["url"]).path
        if REPLAY_SKIP_RE.search(path) or ANON_FLOW_RE.search(path):
            out["skipped"].append({"url": x["url"], "why": "action-shaped path: a GET there may change state"})
            continue
        key = object_key(x["url"])
        if key in done:
            continue
        done.add(key)
        picks.append(x)
    for x in picks[:limit]:
        host = urlsplit(x["url"]).hostname or ""
        a_canary = x["principal"] in canaries_in(x["body"], registry)
        answers = {}
        for who in as_:
            who = _norm_principal(who)
            if who == x["principal"]:
                continue
            headers = creds_for(who, host, eng, env)
            if headers is None:
                out["needs_input"].append({"principal": who, "env": [
                    f"CBH_SESSION_{re.sub(r'[^A-Z0-9]', '_', who.upper())}",
                    f"CBH_TOKEN_{re.sub(r'[^A-Z0-9]', '_', who.upper())}"]})
                continue
            try:
                r = fire_fn({"method": "GET", "url": x["url"], "headers": headers, "body": None}, who)
            except Exception as e:  # noqa: BLE001 - RequestBlocked and transport errors alike
                out["skipped"].append({"url": x["url"], "principal": who, "why": str(e)[:200]})
                continue
            out["fired"] += 1
            answers[who] = r
        if not answers:
            continue
        fa = _fp(x["body"])
        same = {w for w, r in answers.items() if _ok(r["status"]) and _fp(r["body"]) == fa}
        anon_enforced = ANONYMOUS in answers and ANONYMOUS not in same
        for who, r in answers.items():
            ev = [x, _x("replay", f"replay:{who}", "GET", x["url"], r["status"], who, r["body"])]
            leaked = x["principal"] in canaries_in(r["body"], registry)
            if _ok(r["status"]) and leaked:
                out["findings"].append(_finding(
                    "CANARY-CROSS", x, f"replayed as `{who}`: {r['status']} with "
                    f"`{x['principal']}`'s canary in the body", ev, victim=x["principal"],
                    actor=who, replay=True, requests_sent=1,
                    **({"class": "missing_authorization"} if _is_anon(who) else {})))
            elif who in same and (a_canary or (not _is_anon(who) and anon_enforced)):
                out["findings"].append(_finding(
                    "REPLAY-SAME-ANSWER", x,
                    f"replayed as `{who}`: {r['status']} with the same body `{x['principal']}` got"
                    + (" — and that body carries the owner's canary" if a_canary else
                       " while anonymous was refused: authentication is checked, ownership is not"),
                    ev, victim=x["principal"], actor=who, replay=True, requests_sent=1,
                    **({"class": "missing_authorization"} if _is_anon(who) else {})))
            elif who in same:
                out["public"].append({"url": x["url"], "principal": who,
                                      "why": "same answer for every principal and no canary: "
                                             "public by design or unproven — not a lead"})
            else:
                out["negatives"] += 1
    return out


# --------------------------------------------------------------------------- leads
def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:70] or "x"


def lead_text(f: dict) -> str:
    """A lead file. Every URL-derived string is scrubbed: an audit ref is already safe, but a
    HAR/Caido URL can carry a token in its query, and leads are shared with workers."""
    url = responses.scrub_text(f["url"])
    ev = "\n".join(f"- `{responses.scrub_text(e['ref'])}`  {e['method']} as `{e['principal']}` -> {e['status']}"
                   + (f"  body_sha256 {e['sha']}…" if e.get("sha") else "") for e in f["evidence"])
    src = "passive-replay (fired through RequestBroker)" if f.get("replay") else \
        "passive — read from captured history, zero new requests"
    return (f"# Passive {f['kind']}: {f['method']} {f['route']}\n\n"
            f"**Status:** lead\n**Class:** {f['class']}\n**Source:** {src}\n\n"
            f"{f['why']}.\n\nObject: `{url}`\n\n## Evidence\n{ev}\n\n"
            "## Next\nReproduce with a fired request (bbcurl / poc_runtime) as the second "
            "principal against an object the first principal owns; read the state back for a "
            "write. Until then this is a lead, not a finding.\n")


def retest_text(rows: List[dict]) -> str:
    lines = "\n".join(f"- {r['method']} `{r['route']}` — only `{r['principal']}` "
                      f"(`{responses.scrub_text(r['ref'])}`)" for r in rows[:60])
    return ("# Passive RETEST: object routes captured for one principal only\n\n"
            "**Status:** lead\n**Class:** idor\n**Source:** passive — read from captured "
            "history, zero new requests\n\n"
            f"{len(rows)} (route, method) pair(s) answered 2xx for exactly one authenticated "
            "principal; the second-principal half of the comparison was never captured. "
            "Re-fire each as another account (or `cbh passive-authz --replay`).\n\n"
            f"## Triples\n{lines}\n")


def emit_leads(result: dict, eng: Path) -> List[Path]:
    d = Path(eng) / "leads"
    d.mkdir(parents=True, exist_ok=True)
    written = []
    for f in result["findings"]:
        obj = responses.scrub_text(f["object"]).split("?", 1)[0]
        tag = hashlib.sha256(f["object"].encode()).hexdigest()[:6]
        p = d / f"passive-{f['kind'].lower()}-{_slug(f['method'] + '-' + obj)[:60]}-{tag}.md"
        if p.exists():
            continue
        import filelock  # noqa: PLC0415
        filelock.write_atomic(p, lead_text(f))
        written.append(p)
    if result.get("retest"):
        p = d / "passive-retest-queue.md"
        if not p.exists():
            import filelock  # noqa: PLC0415
            filelock.write_atomic(p, retest_text(result["retest"]))
            written.append(p)
    return written


# ---------------------------------------------------------------------------- CLI
def _engagement_dir(name: str) -> Optional[Path]:
    try:
        import lead_queue
        return lead_queue.resolve_engagement(name)
    except Exception:  # noqa: BLE001
        return None


def collect(sources: Iterable[str], *, engagement: str = "", memdir=None, since: str = "",
            host: str = "", pmap: Optional[Dict[str, str]] = None) -> List[dict]:
    xs: List[dict] = []
    for s in sources:
        if s == "audit":
            xs += from_audit(engagement, memdir, since, host)
        elif s.startswith("har:"):
            xs += from_har(Path(s[4:]), pmap or {}, host)
        elif s == "caido" or s.startswith("caido:"):
            xs += from_caido(s[6:] if s.startswith("caido:") else "", pmap or {}, host)
        else:
            raise SystemExit(f"passive-authz: unknown source {s!r} (audit | har:FILE | caido[:DIR])")
    return xs


def render(res: dict) -> str:
    L = [f"passive-authz: {res['exchanges']} exchange(s), {res['with_body']} with a body, "
         f"principals {', '.join(res['principals'])}; requests sent: {res['requests_sent']}"]
    for f in res["findings"]:
        L.append(f"  [{f['kind']}] {f['method']} {responses.scrub_text(f['url'])}  — {f['why']}")
        for e in f["evidence"][:3]:
            L.append(f"      {e['ref']}  {e['method']} as {e['principal']} -> {e['status']}")
    for s in res.get("suppressed", []):
        L.append(f"  (suppressed {s['kind']}) {s['object']} — {s['why']}")
    if res.get("retest"):
        L.append(f"  RETEST: {len(res['retest'])} object route(s) captured for one principal only")
        for r in res["retest"][:8]:
            L.append(f"      {r['method']} {r['route']}  only {r['principal']}")
    rp = res.get("replay")
    if rp:
        L.append(f"replay: fired {rp['fired']}, findings {len(rp['findings'])}, "
                 f"public {len(rp['public'])}, clean {rp['negatives']}, "
                 f"skipped {len(rp['skipped'])}, needs_input {len(rp['needs_input'])}")
        for f in rp["findings"]:
            L.append(f"  [{f['kind']}] GET {responses.scrub_text(f['url'])}  — {f['why']}")
    return "\n".join(L)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cbh passive-authz", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement", default="", help="engagement name (audit filter, leads dir)")
    ap.add_argument("--source", action="append", default=[],
                    help="audit (default) | har:FILE | caido[:PROJECT_DIR]; repeatable")
    ap.add_argument("--canaries", default="", help="JSON {account: [markers]}")
    ap.add_argument("--principals", default="", help="JSON {account: [credential substrings]}")
    ap.add_argument("--since", default="", help="ISO timestamp (audit rows only)")
    ap.add_argument("--host", default="")
    ap.add_argument("--memory-dir", default="")
    ap.add_argument("--emit-leads", action="store_true", help="write leads/passive-*.md")
    ap.add_argument("--replay", action="store_true",
                    help="OPT-IN: re-fire captured GETs as other principals (sends requests)")
    ap.add_argument("--as", dest="as_", default="anonymous",
                    help="principals to replay as, comma-separated (default: anonymous)")
    ap.add_argument("--limit", type=int, default=20, help="replay: max distinct URLs")
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out", default="")
    a = ap.parse_args(argv)
    eng = _engagement_dir(a.engagement)
    canary_file = Path(a.canaries) if a.canaries else None
    if canary_file is None and eng is not None:
        for c in (eng / "canaries.json", eng / "accounts" / "canaries.json"):
            if c.is_file():
                canary_file = c
                break
    registry = load_canaries(canary_file)
    pmap = load_principal_map(Path(a.principals) if a.principals else None, eng)
    xs = collect(a.source or ["audit"], engagement=a.engagement, memdir=a.memory_dir or None,
                 since=a.since, host=a.host, pmap=pmap)
    res = scan(xs, registry)
    res["canary_registry"] = str(canary_file) if canary_file else None
    if a.replay:
        if eng is not None:
            try:
                import sweep
                sweep.load_env_file(eng / ".sweep-env")
            except SystemExit as e:
                print(str(e), file=sys.stderr)
                return 2
        res["replay"] = replay(xs, registry, [w for w in a.as_.split(",") if w.strip()],
                               limit=a.limit, eng=eng, insecure=a.insecure)
        res["requests_sent"] = res["replay"]["fired"]
    if a.emit_leads:
        if eng is None:
            print("passive-authz: --emit-leads needs --engagement naming one engagement",
                  file=sys.stderr)
            return 2
        both = dict(res)
        if res.get("replay"):
            both["findings"] = res["findings"] + res["replay"]["findings"]
        res["leads_written"] = [str(p) for p in emit_leads(both, eng)]
    text = json.dumps(res, indent=2, ensure_ascii=False, default=str)
    if a.out:
        Path(a.out).write_text(text + "\n", encoding="utf-8")
    if a.json:
        print(text)
    else:
        print(render(res))
        for p in res.get("leads_written", []):
            print(f"  lead written: {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
