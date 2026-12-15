#!/usr/bin/env python3
"""
param_discovery.py — hidden query-parameter, header and JSON-key discovery (x8-style).

`recon.gather_params` only knows parameters somebody already used: gau history and a
katana crawl. A `debug=1`, an `x-envoy-internal: true` or an `is_admin` key that the
handler reads but no page ever sends is invisible to it. Guessing them one name per
request costs one request per word; this module sends BATCHES (a few hundred names in
one request, each with its own random value), so a 600-word list costs a handful of
requests, and only a batch whose answer differs is split in halves until the name that
did it is isolated.

How a "different answer" is decided (deterministic, no model):
  * four baseline requests with one random junk name learn the page's noise: lines that
    vary between them (timestamps, nonces, request ids) are dynamic; digit runs and long
    hex/base64 tokens are normalised before comparing;
  * every value we sent, and every name we sent, is stripped from BOTH the probe and the
    baseline before comparing, so a page that echoes every parameter (or every header,
    or every JSON key) back does not look changed by the echo;
  * reflection is counted per value (x8): a value that appears more or fewer times than
    the junk value did is attributed to its own name directly, with no split;
  * a batch rejected for size (400/413/414/431) is halved and re-sent;
  * each candidate is confirmed alone, twice, before it is reported.

Three locations, three wordlists (`--where query,header,json`):
  * query  — common params plus S3 `response-*` overrides; GET.
  * header — debug/routing/identity headers incl. Envoy `x-envoy-*`, Akamai `Pragma`
             debug values, Fastly/Varnish debug switches; GET.
  * json   — body keys (mass-assignment / feature-flag names) on the operation's own
             method. That is a WRITE: refused unless the engagement profile sets
             `allow_write_probes` (the same gate `sweep.py` uses), and never on a
             destructive-looking path.
  `--json-variants` then probes parser differentials for known/found keys: duplicate key
  (first-wins vs last-wins), case variants, the Kelvin sign K (U+212A, which
  `str.lower()`/`toLowerCase()` fold to `k`), `-`/`_`/camelCase separator variants and a
  `\\u`-escaped spelling. A variant that is answered differently from the canonical key
  AND from no key at all is a parser-differential lead.

Every request goes through `RequestBroker` via `sweep.fire` (scope, pacing, mandatory
headers, audit, response corpus). Results can be merged into an api_manifest operation
(`parameters`, `fields`, `metadata.hidden_headers`), which `diff_matrix`'s hidden-field
axis then injects ahead of its fixed guess list.

CLI:
    python3 engine/param_discovery.py URL [--where query,header] [--batch 256]
        [--wordlist FILE] [--method POST --body '{"name":"x"}' --where json]
        [--json-variants role,is_admin] [--manifest m.json --out m.json] [--json]
"""
from __future__ import annotations

import argparse
import difflib
import json
import re
import secrets
import sys
import urllib.parse
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

# ---------------------------------------------------------------------------
# Wordlists (built in; `--wordlist` replaces one)
# ---------------------------------------------------------------------------

PARAM_WORDS = """
debug test testing dev develop development admin administrator root su sudo internal preview draft beta
staging stage sandbox mock fake demo trace verbose log logging loglevel log_level profile profiler profiling
dump show_errors errors error display_errors stacktrace stack explain sql query q search s keyword keywords term
filter filters where sort sort_by order order_by orderby dir direction limit offset page page_size pagesize per_page
size count max min start end from to since until date time timestamp ts tz lang locale language region country
currency format fmt output type mode view layout template theme skin style css js callback jsonp cb fn function
redirect redirect_uri redirect_url return return_url returnurl return_to next url uri link target dest destination
continue goto forward path file filename filepath folder dir directory document doc include load read download
upload image img src source href host hostname domain port ip address server proxy fetch feed webhook endpoint api
api_key apikey key token access_token auth auth_token authorization session sessionid session_id sid jwt secret
client_id client_secret state nonce code scope grant_type response_type id ids uid user user_id userid username
login email account account_id accountid customer customer_id org org_id organization tenant tenant_id team team_id
group group_id role roles permission permissions privilege privileges is_admin isadmin admin_mode superuser staff
is_staff owner owner_id author author_id member member_id project project_id workspace workspace_id app app_id
application version v ver api_version build release env environment config configuration settings setting option
options flag flags feature features experiment experiments variant ab enable enabled disable disabled force
override bypass skip no_cache nocache cache refresh reload reset clear purge raw full all details detail verbose_errors
expand embed include_deleted deleted archived hidden private public visibility status state step stage action act
method _method op operation cmd command exec execute run task job do func handler controller module plugin component
widget section category cat tag tags label name title description desc text message msg body content data payload
input value val field fields columns select attributes attrs props properties meta metadata extra custom params
args arguments json xml html csv pdf export import report download_url preview_url share shared share_token invite
invite_code coupon promo promo_code discount price amount total quantity qty cost fee tax currency_code plan tier
subscription trial credit credits balance points bonus referral ref referrer source_id campaign channel medium
utm_source affiliate partner vendor merchant store shop product product_id item item_id sku order_id invoice
invoice_id payment payment_id transaction transaction_id cart cart_id basket checkout shipping billing address phone
mobile msisdn otp pin password passwd pass pwd new_password old_password confirm confirm_password hash signature sig
checksum hmac salt encrypt encrypted decrypt cipher iv algorithm alg kid jku x5u nbf exp iat aud iss sub
response-content-type response-content-disposition response-cache-control response-expires
response-content-language response-content-encoding x-amz-date x-amz-expires x-id versionId uploadId partNumber
acl policy tagging website cors lifecycle replication delimiter prefix marker max-keys encoding-type
_debug __debug debug_mode debugmode dbg test_mode testmode is_test sandbox_mode maintenance safe_mode
__proto__ constructor prototype _id _rev _type _source _all _cat _search pretty human error_trace filter_path
""".split()

# "Name" (random value) or "Name: fixed value"
HEADER_WORDS = """
X-Debug
X-Debug-Mode
X-Debug-Token
X-Debug-Enabled: 1
Debug: 1
X-Trace
X-Trace-Id
X-Request-Id
X-Correlation-Id
X-B3-Sampled: 1
X-Cloud-Trace-Context
Traceparent
X-Forwarded-For
X-Forwarded-Host
X-Forwarded-Proto: http
X-Forwarded-Port
X-Forwarded-Prefix
X-Forwarded-Server
X-Forwarded-Scheme
X-Original-URL
X-Original-Host
X-Original-Forwarded-For
X-Rewrite-URL
X-Real-IP
X-Client-IP
X-Remote-IP
X-Remote-Addr
X-Host
X-HTTP-Host-Override
X-HTTP-Method-Override
X-HTTP-Method
X-Method-Override
True-Client-IP
CF-Connecting-IP
Fastly-Client-IP
Forwarded
Client-IP
X-ProxyUser-Ip
X-Custom-IP-Authorization
X-User-Id
X-User
X-User-Role
X-User-Email
X-Role
X-Roles
X-Admin: true
X-Is-Admin: true
X-Internal: true
X-Internal-Request: true
X-Api-Key
X-Api-Version
Api-Version
X-Version
Accept-Version
X-Tenant-Id
X-Org-Id
X-Account-Id
X-Auth-Request-User
X-Auth-Request-Email
X-Remote-User
X-Forwarded-User
X-Forwarded-Email
X-Forwarded-Groups
X-Authenticated-User
X-Wap-Profile
X-Feature-Flags
X-Features
X-Experiment
X-Env
X-Environment
X-Preview: true
X-Beta: true
X-Mock: true
X-Test: true
X-Testing: true
X-Bypass-Cache: 1
X-Cache-Debug: 1
X-Cache-Bypass: 1
Cache-Control: no-cache
X-Varnish-Debug: 1
Fastly-Debug: 1
Pragma: akamai-x-cache-on, akamai-x-cache-remote-on, akamai-x-check-cacheable, akamai-x-get-cache-key, akamai-x-get-true-cache-key, akamai-x-get-extracted-values, akamai-x-get-request-id, akamai-x-serial-no
X-Akamai-Debug: 1
X-Envoy-Internal: true
X-Envoy-Original-Path
X-Envoy-Original-Host
X-Envoy-Decorator-Operation
X-Envoy-Downstream-Service-Cluster
X-Envoy-Downstream-Service-Node
X-Envoy-External-Address
X-Envoy-Force-Trace: true
X-Envoy-Ip-Tags
X-Envoy-Retry-On
X-Envoy-Max-Retries
X-Envoy-Upstream-Rq-Timeout-Ms
X-Envoy-Expected-Rq-Timeout-Ms
X-Envoy-Hedge-On-Per-Try-Timeout: true
X-Envoy-Upstream-Alt-Stat-Name
X-Amzn-Trace-Id
X-Amz-Security-Token
X-Amz-Content-Sha256
X-Ms-Client-Principal-Name
X-Goog-Authenticated-User-Email
X-Istio-Attributes
X-Kong-Debug: 1
X-Middleware-Subrequest
X-Nextjs-Data: 1
X-Invoke-Path
X-Now-Route-Matches
X-Prerender-Revalidate
Purpose: prefetch
X-Purpose: preview
X-Moz: prefetch
X-Requested-With: XMLHttpRequest
X-Frame-Options-Override
X-Content-Type-Options-Override
X-Original-Method
X-Origin
Origin
Referer
""".strip().splitlines()

JSON_WORDS = """
id _id uid user_id userId owner owner_id ownerId author_id account account_id accountId tenant tenant_id tenantId
org org_id orgId organization organization_id team_id group group_id groups role roles user_role userRole permission
permissions scope scopes privilege privileges is_admin isAdmin admin is_staff isStaff staff superuser is_superuser
is_root root moderator is_moderator verified is_verified isVerified email_verified emailVerified phone_verified
approved is_approved status state active is_active enabled disabled locked banned suspended deleted is_deleted
archived hidden visibility public private plan tier subscription subscription_status trial trial_ends_at premium
is_premium paid is_paid credits credit balance points bonus quota limit rate_limit max_items price amount total
discount discount_code coupon fee tax currency refund refunded paid_at created_at updated_at deleted_at created_by
updated_by email phone username login password password_hash new_password reset_token api_key token secret
two_factor mfa_enabled otp_enabled require_mfa sso_only debug debug_mode test_mode preview beta feature features
flags feature_flags experiments config settings preferences metadata meta extra data attributes props custom
internal internal_notes notes comment type kind category parent_id redirect_url callback_url webhook_url avatar_url
image_url url link domain host ip region country locale language timezone version revision etag
""".split()

DESTRUCTIVE_PATH = re.compile(r"(?i)(delete|remove|revoke|reset|disable|destroy|purge|cancel|unsub)")
SIZE_REJECT = {400, 413, 414, 431}
MAX_URL = 6000
MAX_HEADER_BYTES = 6000


# ---------------------------------------------------------------------------
# Response comparison
# ---------------------------------------------------------------------------

_NUM_RUN = re.compile(r"\d+")
_TOKENISH = re.compile(r"\b[A-Za-z0-9+/_\-]{16,}={0,2}")
_LINE_SPLIT = re.compile(r"\n|(?<=>)|(?<=,)(?=\")")
_PUNCT = re.compile(r"[\W_]+")


def _rand(n: int = 8) -> str:
    return "zx" + secrets.token_hex(n // 2 + 1)[:n]


def strip_sent(body: str, names: Sequence[str], values: Sequence[str], ci_names: bool = False,
               pairs: Sequence[Tuple[str, str]] = ()) -> str:
    """Remove every value we sent and every name we sent (as a whole token).

    `values` are random, so every bare occurrence is ours. `pairs` carry FIXED values
    (`Fastly-Debug: 1`): a bare "1" is not ours, so only the `name: value` / `name=value`
    echo is removed for those.
    """
    out = body or ""
    for n, v in pairs:
        if n and v:
            out = re.sub(re.escape(n) + r"""["']?\s*[:=]\s*["']?""" + re.escape(v), "", out,
                         flags=re.I if ci_names else 0)
    for v in values:
        if v:
            out = out.replace(v, "")
            q = urllib.parse.quote(v, safe="")
            if q != v:
                out = out.replace(q, "")
    flags = re.I if ci_names else 0
    for n in sorted(set(names), key=len, reverse=True):
        if not n:
            continue
        out = re.sub(r"(?<![\w\-])" + re.escape(n) + r"(?![\w\-])", "", out, flags=flags)
    return out


def echo_free(body: str, pairs: Sequence[Tuple[str, str]], ci: bool = False) -> str:
    """The body with every `name=value` / `name: value` echo of what we SENT removed.

    A route that prints back the parameters it was given echoes the name as well as the
    value, so counting bare name occurrences on such a page marks every word in the
    wordlist (measured 2026-12-15 on a pure echo server: 59 false positives). With the
    pair echoes gone, a name left over is a name the page chose to print."""
    out = body or ""
    flags = re.I if ci else 0
    for n, v in pairs:
        if not n or not v:
            continue
        out = re.sub(re.escape(n) + r"""["']?\s*[:=]\s*["']?""" + re.escape(v), "", out, flags=flags)
        qv = urllib.parse.quote(v, safe="")
        if qv != v:
            out = re.sub(re.escape(n) + r"""["']?\s*[:=]\s*["']?""" + re.escape(qv), "", out, flags=flags)
    return out


def normalise(body: str) -> List[str]:
    """Lines with tokens/numbers folded and punctuation collapsed.

    Collapsing punctuation is what makes an echo of N stripped names (`; : ; : ; :`,
    `["",""]`, `<li>=</li>` x N) equal to an echo of one: only words are compared.
    """
    b = _TOKENISH.sub("T", body or "")
    b = _NUM_RUN.sub("0", b)
    out = []
    for ln in _LINE_SPLIT.split(b):
        ln = _PUNCT.sub(" ", ln).strip()
        if ln:
            out.append(ln)
    return out


class Baseline:
    """What the page looks like with one junk name, learned from four requests."""

    def __init__(self, samples: List[dict], junk: List[Tuple[str, str]], ci_names: bool):
        self.samples = samples
        self.junk = junk                      # [(name, value)] one per sample
        self.ci = ci_names
        self.statuses = {s["status"] for s in samples}
        self.reflections = [s["body"].count(v) for s, (_n, v) in zip(samples, junk)]
        self.reflect = max(set(self.reflections), key=self.reflections.count) if self.reflections else 0
        # How often the page echoes a junk NAME. `strip_sent` removes every name we sent
        # from both sides of the diff -- that is what stops an echo being read as a
        # finding -- but it also erases a route whose ONLY tell is its own name appearing
        # somewhere it otherwise never does (a menu entry, an enabled-features list).
        # Counted here, the two cases stay apart.
        self.name_counts = [echo_free(s["body"], [(n, v)], ci_names).count(n)
                            for s, (n, v) in zip(samples, junk)]
        self.name_reflect = (max(set(self.name_counts), key=self.name_counts.count)
                             if self.name_counts else 0)
        self._cache: Dict[frozenset, Tuple[set, set, set]] = {}
        self.learned: set = set()
        self.header_names = [{k.lower() for k in (s.get("headers") or {})} for s in samples]

    def lines(self, names: Sequence[str]) -> Tuple[set, set, set]:
        """(stable lines, all lines, dynamic lines) with `names` stripped as well."""
        key = frozenset(names)
        if key in self._cache:
            return self._cache[key]
        sets = []
        for s, (jn, jv) in zip(self.samples, self.junk):
            sets.append(set(normalise(strip_sent(s["body"], list(names) + [jn], [jv], self.ci))))
        stable = set.intersection(*sets) if sets else set()
        union = set.union(*sets) if sets else set()
        dyn = union - stable
        self._cache[key] = (stable, union, dyn)
        return self._cache[key]

    def diff(self, resp: dict, names: Sequence[str], values: Sequence[str],
             fixed_pairs: Sequence[Tuple[str, str]] = ()) -> frozenset:
        """Signature of how this response differs from the baseline: a set of
        ("status", code) / ("+", line) / ("-", line) / ("h+", header) items. Empty = same."""
        sig = set()
        if resp["status"] not in self.statuses:
            sig.add(("status", resp["status"]))
        stable, union, dyn = self.lines(names)
        stable = stable - self.learned
        got = set(normalise(strip_sent(resp["body"], names, values, self.ci, fixed_pairs)))
        missing = stable - got
        new = got - union - self.learned
        noise = dyn | self.learned
        if noise:
            new = {ln for ln in new if not any(difflib.SequenceMatcher(None, ln, d).ratio() >= 0.8 for d in noise)}
        sig |= {("+", ln) for ln in new} | {("-", ln) for ln in missing}
        hn = {k.lower() for k in (resp.get("headers") or {})}
        stable_h = set.intersection(*self.header_names) if self.header_names else set()
        union_h = set.union(*self.header_names) if self.header_names else set()
        sig |= {("h+", h) for h in hn - union_h} | {("h-", h) for h in stable_h - hn}
        return frozenset(sig)

    def absent(self, word: str) -> bool:
        """True when `word` appears in NO baseline body: then an occurrence is ours."""
        if not word:
            return False
        for s in self.samples:
            body = s["body"] or ""
            if (word.lower() in body.lower()) if self.ci else (word in body):
                return False
        return True

    def learn(self, sig: Sequence[tuple]) -> None:
        """Lines seen to change on their own (no name responsible) are dynamic from now on."""
        for kind, val in sig:
            if kind in ("+", "-"):
                self.learned.add(val)

    @staticmethod
    def describe(sig) -> str:
        if not sig:
            return ""
        st = [v for k, v in sig if k == "status"]
        if st:
            return f"status -> {st[0]}"
        new = sorted(v for k, v in sig if k == "+")
        gone = sorted(v for k, v in sig if k == "-")
        hdr = sorted(f"{k}{v}" for k, v in sig if k.startswith("h"))
        sample = (new or gone or hdr)[0]
        return (f"body: {len(new)} new / {len(gone)} missing line(s)" + (f", headers {','.join(hdr)}" if hdr else "")
                + f", e.g. {sample[:80]!r}")

    def changed(self, resp: dict, names: Sequence[str], values: Sequence[str],
                fixed_pairs: Sequence[Tuple[str, str]] = ()) -> Optional[str]:
        """Why this response differs from the baseline, or None."""
        return self.describe(self.diff(resp, names, values, fixed_pairs)) or None


# ---------------------------------------------------------------------------
# Request building
# ---------------------------------------------------------------------------

def _split_header_word(w: str) -> Tuple[str, Optional[str]]:
    if ":" in w:
        n, v = w.split(":", 1)
        return n.strip(), v.strip()
    return w.strip(), None


class Target:
    """One request shape, into which a batch of names is placed."""

    def __init__(self, url: str, where: str, method: str = "GET", headers: Optional[dict] = None,
                 body: Optional[dict] = None):
        self.url, self.where, self.method = url, where, method.upper()
        self.headers = dict(headers or {})
        self.body = dict(body or {})

    def build(self, pairs: Sequence[Tuple[str, str]]) -> dict:
        if self.where == "query":
            p = urllib.parse.urlsplit(self.url)
            q = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
            q += list(pairs)
            url = urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, urllib.parse.urlencode(q), p.fragment))
            return {"method": self.method, "url": url, "headers": dict(self.headers), "body": None}
        if self.where == "header":
            h = dict(self.headers)
            h.update({n: v for n, v in pairs})
            return {"method": self.method, "url": self.url, "headers": h, "body": None}
        if self.where == "json":
            obj = dict(self.body)
            obj.update({n: v for n, v in pairs})
            h = {"Content-Type": "application/json", **self.headers}
            return {"method": self.method, "url": self.url, "headers": h, "body": json.dumps(obj)}
        raise ValueError(f"unknown location {self.where}")

    def fits(self, pairs: Sequence[Tuple[str, str]]) -> bool:
        if self.where == "query":
            return len(self.build(pairs)["url"]) <= MAX_URL
        if self.where == "header":
            return sum(len(n) + len(v) + 4 for n, v in pairs) <= MAX_HEADER_BYTES and len(pairs) <= 90
        return True


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

class Discovery:
    """Batch -> confirm -> bisect -> verify.

    A batch whose answer differs is sent a second time (fresh random values); only the
    part of the difference that shows up BOTH times is kept, then two junk-only controls
    remove whatever the page also does on its own. The rest is learned as page noise
    (a rotating banner, an A/B line) and ignored from then on. A half of
    the batch is positive only if its own difference shares a line with the parent's
    signature, so noise in one half cannot steal the attribution. Each candidate is then
    sent alone twice and must reproduce part of its signature both times.
    """

    def __init__(self, target: Target, fire_fn: Callable[[dict], dict], words: Sequence[str],
                 batch_size: int = 0, verify: bool = True, max_requests: int = 2000,
                 confirm: bool = True, verify_cap: int = 60, log=print):
        self.t = target
        self.fire_fn = fire_fn
        self.words = []
        self.fixed: Dict[str, Optional[str]] = {}
        for w in words:
            n, v = _split_header_word(w) if target.where == "header" else (w, None)
            if n and n not in self.fixed:
                self.words.append(n)
                self.fixed[n] = v
        default = {"query": 256, "header": 64, "json": 512}[target.where]
        self.batch_size = batch_size or default
        self.verify = verify
        self.confirm = confirm
        self.max_requests = max_requests
        self.log = log
        self.requests = 0
        self.ci = target.where == "header"
        self.found: Dict[str, dict] = {}
        self.unstable: List[List[str]] = []
        self.noise_events = 0
        self.verify_cap = max(1, int(verify_cap))
        self.echoes_everything = False
        self.size_effect = ""
        self.unverified: List[str] = []

    def _send(self, pairs: Sequence[Tuple[str, str]]) -> dict:
        if self.requests >= self.max_requests:
            raise RuntimeError(f"request budget {self.max_requests} spent")
        self.requests += 1
        return self.fire_fn(self.t.build(pairs))

    def _pairs(self, names: Sequence[str]) -> List[Tuple[str, str]]:
        return [(n, self.fixed.get(n) or _rand()) for n in names]

    def baseline(self) -> Baseline:
        samples, junk = [], []
        for _ in range(4):
            jn = _rand(6) if self.t.where != "header" else "X-" + _rand(6)
            jv = _rand()
            samples.append(self._send([(jn, jv)]))
            junk.append((jn, jv))
        self.base = Baseline(samples, junk, self.ci)
        return self.base

    def _test(self, names: List[str]) -> Tuple[frozenset, Dict[str, str], dict]:
        """(difference signature, {name: reflection reason}, response) for one batch."""
        pairs = self._pairs(names)
        resp = self._send(pairs)
        reflected = {}
        clean = echo_free(resp["body"], pairs, self.ci)
        for n, v in pairs:
            if self.fixed.get(n):
                continue
            c = resp["body"].count(v)
            if c != self.base.reflect:
                reflected[n] = f"value reflected {c}x (junk value: {self.base.reflect}x)"
                continue
            nc = clean.count(n)
            if nc > self.base.name_reflect and self.base.absent(n):
                reflected[n] = (f"name echoed {nc}x (junk name: {self.base.name_reflect}x) and the word "
                                f"is in no baseline body")
        values = [v for n, v in pairs if not self.fixed.get(n)]
        fixed_pairs = [(n, v) for n, v in pairs if self.fixed.get(n)]
        sig = self.base.diff(resp, [n for n, _ in pairs], values, fixed_pairs)
        return sig, reflected, resp

    def _control(self) -> frozenset:
        """A fresh junk-only request: how the page differs from the baseline by itself."""
        jn = _rand(6) if self.t.where != "header" else "X-" + _rand(6)
        jv = _rand()
        resp = self._send([(jn, jv)])
        return self.base.diff(resp, [jn], [jv])

    def _confirmed(self, names: List[str], sig: frozenset) -> frozenset:
        """Re-send; keep what reproduced. Then two junk-only controls: whatever they also
        show (a banner that rotates, a line the baseline only looked stable on) is page
        noise, learned and dropped. A status change survives only if no control shows it."""
        if not self.confirm:
            return sig
        sig2, refl, _ = self._test(names)
        self._take_reflections(refl)
        keep = sig & sig2
        noise = set((sig | sig2) - keep)
        if keep:
            for _ in range(2):
                ctl = self._control()
                noise |= set(ctl)
                keep = keep - ctl
                if not keep:
                    break
        if noise:
            self.noise_events += 1
            self.base.learn(noise)
        return frozenset(keep)

    def _take_reflections(self, refl: Dict[str, str]):
        for n, r in refl.items():
            self.found.setdefault(n, {"name": n, "location": self.t.where, "why": r, "sig": frozenset()})

    def _bisect(self, names: List[str], target: frozenset):
        if len(names) == 1:
            self.found.setdefault(names[0], {"name": names[0], "location": self.t.where,
                                             "why": Baseline.describe(target), "sig": target})
            return
        mid = len(names) // 2
        hit_any = False
        for half in (names[:mid], names[mid:]):
            sig, refl, _ = self._test(half)
            self._take_reflections(refl)
            hit = sig & target
            if sig - target:
                self.base.learn(sig - target)        # not the parent's effect: noise
            if hit:
                hit_any = True
                self._bisect(half, frozenset(hit))
        if not hit_any:
            # the batch changed the answer but neither half does: interaction, a size
            # effect, or flakiness. Recorded, not guessed at.
            self.unstable.append(names)

    def _size_control(self) -> str:
        """Does a batch of THIS SIZE move the answer on its own?

        A server that refuses an oversize request with 400/413/414/431 is halved by the
        loop below. One that answers 200 with a generic error page is not: every batch
        then differs from the baseline for a reason that has nothing to do with the names
        in it, and the bisect attributes a size effect to whichever name happens to be
        last. One request of pure junk names, at the batch size, settles it."""
        junk = [(("X-" if self.t.where == "header" else "") + _rand(7), _rand())
                for _ in range(min(self.batch_size, len(self.words)))]
        if not self.t.fits(junk):
            return "reject"
        resp = self._send(junk)
        sig = self.base.diff(resp, [n for n, _ in junk], [v for _, v in junk], [])
        if resp["status"] in SIZE_REJECT and resp["status"] not in self.base.statuses:
            return "reject"      # plain length limit: halving fixes it, nothing is blind
        return "diff" if sig else ""

    def run(self) -> dict:
        self.baseline()
        if len(self.base.statuses) > 1:
            self.log(f"param-discovery: baseline status flips {sorted(self.base.statuses)} - results will be noisy")
        try:
            diffs = 0
            for _ in range(6):
                if min(self.batch_size, len(self.words)) <= 8:
                    self.size_effect = ""
                    break
                why = self._size_control()
                if not why:
                    self.size_effect = ""
                    break
                diffs += (why == "diff")
                self.batch_size //= 2
                self.size_effect = (f"a batch of that size {'moved the answer by itself' if why == 'diff' else 'was refused for its length'}; "
                                    f"batch_size halved to {self.batch_size}")
                self.log(f"param-discovery: {self.size_effect}")
            if diffs >= 4:
                # Still size-sensitive at a sixteenth of the batch: the answer moves with
                # the NUMBER of parameters, whatever they are. Batched discovery cannot
                # attribute anything on such a route; it used to spend the whole budget
                # trying (measured 2026-12-15: 1005 requests, 241 unstable batches, 0
                # findings). Say so and stop, so the lane can spend the budget elsewhere.
                self.size_effect = ("the answer moves with the NUMBER of parameters sent, not with "
                                    "their names (a junk batch alone changes it at every size tried): "
                                    "batched discovery cannot attribute anything here — use "
                                    "--batch 1, or a route-specific oracle")
                self.log(f"param-discovery: {self.size_effect}")
                return self._report([])
        except RuntimeError as e:      # budget spent on the size control itself
            self.log(f"param-discovery: {e}")
        queue = [self.words[i:i + self.batch_size] for i in range(0, len(self.words), self.batch_size)]
        try:
            while queue:
                batch = queue.pop(0)
                if not batch:
                    continue
                if not self.t.fits(self._pairs(batch)) and len(batch) > 1:
                    mid = len(batch) // 2
                    queue[:0] = [batch[:mid], batch[mid:]]
                    continue
                sig, refl, resp = self._test(batch)
                if resp["status"] in SIZE_REJECT and resp["status"] not in self.base.statuses and len(batch) > 1:
                    mid = len(batch) // 2
                    queue[:0] = [batch[:mid], batch[mid:]]      # too big for the server: halve
                    continue
                self._take_reflections(refl)
                if len(refl) >= max(4, int(0.8 * len(batch))):
                    # The route echoes EVERY name it is given. Bisecting that costs ~2N
                    # requests and discovers nothing: the reflection is the route's habit,
                    # not a parameter it knows (measured 2026-12-15: 483 words -> 974
                    # requests, every name "found").
                    if not self.echoes_everything:
                        self.echoes_everything = True
                        self.log(f"param-discovery: this route reflects every name it is sent "
                                 f"({len(refl)}/{len(batch)} in one batch) - reflection proves "
                                 f"nothing here; bisect skipped")
                    continue
                if sig:
                    sig = self._confirmed(batch, sig)
                if sig:
                    self._bisect(batch, sig)
        except RuntimeError as e:
            self.log(f"param-discovery: {e}")
        candidates = list(self.found.values())
        confirmed = []
        if self.verify and len(candidates) > self.verify_cap:
            # Two requests per candidate, so an echoing route would spend the rest of the
            # budget proving its own habit. The ones past the cap are reported unverified.
            candidates.sort(key=lambda c: (not c.get("sig"), c["name"]))
            self.unverified = [c["name"] for c in candidates[self.verify_cap:]]
            self.log(f"param-discovery: {len(candidates)} candidate(s) > verify cap "
                     f"{self.verify_cap}; {len(self.unverified)} reported UNVERIFIED")
            for c in candidates[self.verify_cap:]:
                c["confirmed"] = None
                c["why"] = (c.get("why", "") + " [not verified: over the verify cap]").strip()
                confirmed.append(c)
            candidates = candidates[:self.verify_cap]
        for c in candidates:
            if not self.verify:
                c["confirmed"] = None
                confirmed.append(c)
                continue
            ok = 0
            try:
                for _ in range(2):
                    sig, refl, _r = self._test([c["name"]])
                    ok += bool((sig & c["sig"]) if c["sig"] else (c["name"] in refl))
            except RuntimeError:
                break
            c["confirmed"] = ok == 2
            if c["confirmed"]:
                confirmed.append(c)
        out_found = [{k: v for k, v in c.items() if k != "sig"} for c in confirmed]
        return self._report(out_found, candidates)

    def _report(self, out_found: List[dict], candidates: Optional[List[dict]] = None) -> dict:
        candidates = candidates or []
        return {"location": self.t.where, "url": self.t.url, "method": self.t.method,
                "words": len(self.words), "batch_size": self.batch_size, "requests": self.requests,
                "found": out_found,
                "rejected_on_verify": [c["name"] for c in candidates if c.get("confirmed") is False],
                "unstable_batches": len(self.unstable), "noise_events": self.noise_events,
                "unverified": self.unverified, "echoes_everything": self.echoes_everything,
                "size_effect": self.size_effect,
                "baseline_reflections": self.base.reflect}


def _words_for(where: str, wordlist: Optional[Path]) -> List[str]:
    if wordlist:
        return [w.strip() for w in wordlist.read_text(encoding="utf-8").splitlines()
                if w.strip() and not w.startswith("#")]
    return {"query": PARAM_WORDS, "header": HEADER_WORDS, "json": JSON_WORDS}[where]


def write_refusal(target: Target, broker) -> Optional[str]:
    """Why this request shape may not be sent, or None. Mirrors sweep.py's gate.

    The METHOD is not the whole question: a GET carrying `{"is_admin": true}` is a write
    probe by content, and several frameworks read a body off any method (measured
    2026-12-15: nine such GETs went out with `allow_write_probes` off)."""
    body_bearing = bool(target.body) or target.where == "json"
    if target.method in ("GET", "HEAD", "OPTIONS") and not body_bearing:
        return None
    if broker is None or not getattr(broker, "allow_writes", False):
        if target.method in ("GET", "HEAD", "OPTIONS"):
            return (f"{target.method} with a JSON body is a write probe by content: set "
                    "allow_write_probes in the engagement profile to discover JSON keys")
        return (f"{target.method} is a write probe: set allow_write_probes in the engagement "
                "profile to discover JSON keys (GET-only by default)")
    if DESTRUCTIVE_PATH.search(urllib.parse.urlsplit(target.url).path):
        return "destructive-looking path: not probed even with write probes allowed"
    return None


def discover(url: str, where: str = "query", method: str = "GET", headers: Optional[dict] = None,
             body: Optional[dict] = None, broker=None, fire_fn=None, words: Optional[Sequence[str]] = None,
             batch_size: int = 0, verify: bool = True, max_requests: int = 2000, confirm: bool = True,
             log=print) -> dict:
    target = Target(url, where, method, headers, body)
    refusal = write_refusal(target, broker)
    if refusal:
        return {"location": where, "url": url, "method": method, "requests": 0, "found": [], "refused": refusal}
    if fire_fn is None:
        import sweep
        from request_broker import RequestBroker
        broker = broker or RequestBroker.detect(source="param_discovery")
        fire_fn = lambda spec: sweep.fire(broker, spec)  # noqa: E731
    d = Discovery(target, fire_fn, words if words is not None else _words_for(where, None),
                  batch_size=batch_size, verify=verify, max_requests=max_requests, confirm=confirm, log=log)
    try:
        return d.run()
    except Exception as e:  # noqa: BLE001 - RequestBlocked (scope), ThrottledHost, transport
        if type(e).__name__ in ("RequestBlocked", "ThrottledHost", "MissingRequiredHeader"):
            return {"location": where, "url": url, "method": method, "requests": d.requests, "found": [],
                    "refused": str(e)}
        raise


# ---------------------------------------------------------------------------
# JSON parser differentials
# ---------------------------------------------------------------------------

KELVIN = "K"


def key_variants(key: str) -> List[Tuple[str, str]]:
    """[(label, key spelling)] — spellings one parser may fold onto `key` and another not."""
    out: List[Tuple[str, str]] = []

    def add(label, k):
        if k != key and k not in [x for _l, x in out]:
            out.append((label, k))
    add("upper", key.upper())
    add("capitalized", key[:1].upper() + key[1:])
    if "k" in key or "K" in key:
        add("kelvin-sign", key.replace("k", KELVIN).replace("K", KELVIN))
    if "_" in key:
        add("dash", key.replace("_", "-"))
        parts = key.split("_")
        add("camel", parts[0] + "".join(p[:1].upper() + p[1:] for p in parts[1:]))
    elif "-" in key:
        add("underscore", key.replace("-", "_"))
    else:
        snake = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", key).lower()
        add("snake", snake)
    return out


def _json_raw(obj: dict, extra: List[Tuple[str, str]]) -> str:
    """Serialise with possibly repeated keys (json.dumps cannot)."""
    items = [json.dumps(k) + ":" + json.dumps(v) for k, v in obj.items()]
    items += [k_raw + ":" + json.dumps(v) for k_raw, v in extra]
    return "{" + ",".join(items) + "}"


def differential_probes(base: dict, key: str, value) -> List[Tuple[str, str]]:
    """[(label, raw JSON body)]. `canonical` and `absent` are the two references."""
    probes = [("absent", _json_raw(base, [])),
              ("canonical", _json_raw(base, [(json.dumps(key), value)]))]
    benign = base.get(key, "cbh-benign")
    probes.append(("duplicate-last-wins", _json_raw(base, [(json.dumps(key), benign), (json.dumps(key), value)])))
    probes.append(("duplicate-first-wins", _json_raw(base, [(json.dumps(key), value), (json.dumps(key), benign)])))
    escaped = '"' + "".join("\\u%04x" % ord(ch) if i == 0 else ch for i, ch in enumerate(key)) + '"'
    probes.append(("unicode-escaped", _json_raw(base, [(escaped, value)])))
    for label, k in key_variants(key):
        probes.append((label, _json_raw(base, [(json.dumps(k, ensure_ascii=False), value)])))
    return probes


def json_differentials(url: str, keys: Sequence[str], method: str = "POST", base: Optional[dict] = None,
                       value="admin", broker=None, fire_fn=None, headers: Optional[dict] = None,
                       max_requests: int = 150) -> dict:
    """Per key: which spellings are answered differently from both `canonical` and `absent`.

    Ten probes per key with no ceiling: a caller handing it the 40 keys of a JSON body
    sent 400 requests off one call. `max_requests` stops it and names the keys left."""
    target = Target(url, "json", method, headers, base)
    refusal = write_refusal(target, broker)
    if refusal:
        return {"refused": refusal, "requests": 0, "leads": []}
    if fire_fn is None:
        import sweep
        from request_broker import RequestBroker
        broker = broker or RequestBroker.detect(source="param_discovery")
        fire_fn = lambda spec: sweep.fire(broker, spec)  # noqa: E731
    base = dict(base or {})
    leads, n = [], 0
    skipped: List[str] = []
    for key in keys:
        if n + len(differential_probes(base, key, value)) > max_requests:
            skipped.append(key)
            continue
        answers = {}
        for label, raw in differential_probes(base, key, value):
            r = fire_fn({"method": method.upper(), "url": url, "body": raw,
                         "headers": {"Content-Type": "application/json", **(headers or {})}})
            n += 1
            sent_key = re.search(r'"((?:[^"\\]|\\.)*)"\s*:\s*' + re.escape(json.dumps(value)) + r"\s*}$", raw)
            names = [key, json.loads('"' + sent_key.group(1) + '"')] if sent_key else [key]
            answers[label] = (r["status"], _shape(r["body"], names))
        ref_c, ref_a = answers["canonical"], answers["absent"]
        for label, ans in answers.items():
            if label in ("canonical", "absent"):
                continue
            if ans != ref_c and ans != ref_a:
                leads.append({"key": key, "variant": label, "status": ans[0],
                              "canonical_status": ref_c[0], "absent_status": ref_a[0],
                              "kind": "PARSER-DIFFERENTIAL",
                              "why": (f"`{label}` spelling of `{key}` answered {ans[0]} with a body unlike both "
                                      f"the canonical key ({ref_c[0]}) and no key ({ref_a[0]})")})
    out = {"requests": n, "leads": leads}
    if skipped:
        out["skipped_keys"] = skipped
        out["why_skipped"] = (f"max_requests={max_requests} reached; {len(skipped)} key(s) not probed "
                              f"(raise --max-requests or pass fewer keys)")
    return out


def _shape(body: str, names: Sequence[str] = ()) -> str:
    """Body with numbers/tokens normalised and the key spellings we sent removed, so a
    timestamp or an echo of the received key names is not a differential."""
    return "\n".join(normalise(strip_sent(body or "", list(names), [])))


# ---------------------------------------------------------------------------
# Manifest feed
# ---------------------------------------------------------------------------

def merge_into_manifest(manifest: dict, results: Sequence[dict], diff: Optional[dict] = None) -> int:
    """Add discovered names to the matching operation(s); returns how many ops changed.

    query  -> `parameters`; json -> `fields` and `metadata.hidden_fields` (the
    diff_matrix hidden-field axis injects these first); header -> `metadata.hidden_headers`.
    """
    import api_manifest as AM
    changed = 0
    for res in results:
        if not res.get("found"):
            continue
        p = urllib.parse.urlsplit(res["url"])
        path = AM.normalize_path(p.path)
        ops = [o for o in manifest.get("operations") or []
               if o.get("path") == path and (o.get("host") or "") == (p.hostname or "")
               and (res["location"] != "json" or o.get("method") == res.get("method"))]
        if not ops:
            op = AM.make_operation(res.get("method") or "GET", urllib.parse.urlunsplit(p._replace(query="")),
                                   "param-discovery")
            manifest.setdefault("operations", []).append(op)
            ops = [op]
        names = [f["name"] for f in res["found"]]
        for op in ops:
            meta = op.setdefault("metadata", {})
            if res["location"] == "query":
                op["parameters"] = sorted(set(op.get("parameters") or []) | set(names))
            elif res["location"] == "json":
                op["fields"] = sorted(set(op.get("fields") or []) | set(names))
                meta["hidden_fields"] = sorted(set(meta.get("hidden_fields") or []) | set(names))
            elif res["location"] == "header":
                meta["hidden_headers"] = sorted(set(meta.get("hidden_headers") or []) | set(names))
            meta.setdefault("hidden_discovery", []).extend(
                {"name": f["name"], "location": res["location"], "why": f["why"]} for f in res["found"])
            op["risk_hints"] = AM.risk_hints(op.get("path", ""), op.get("method", "GET"),
                                             [*(op.get("fields") or []), *(op.get("parameters") or [])],
                                             op.get("secured"))
            changed += 1
    if diff and diff.get("leads"):
        for lead in diff["leads"]:
            for op in manifest.get("operations") or []:
                if op.get("metadata", {}).get("hidden_fields") is not None or lead["key"] in (op.get("fields") or []):
                    op.setdefault("metadata", {}).setdefault("parser_differentials", []).append(lead)
                    break
    return changed


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("url")
    ap.add_argument("--where", default="query", help="comma list of query,header,json")
    ap.add_argument("--method", default="GET")
    ap.add_argument("--body", default="", help="JSON object the json location adds keys to")
    ap.add_argument("--batch", type=int, default=0)
    ap.add_argument("--wordlist", type=Path)
    ap.add_argument("--max-requests", type=int, default=2000)
    ap.add_argument("--no-verify", action="store_true")
    ap.add_argument("--json-variants", default="", help="comma list of keys to probe for parser differentials")
    ap.add_argument("--manifest", type=Path, help="api_manifest to merge the results into")
    ap.add_argument("--out", type=Path, help="write the (merged) manifest or the raw result here")
    ap.add_argument("--json", action="store_true", help="print the raw result as JSON")
    a = ap.parse_args(argv)
    from request_broker import RequestBroker
    broker = RequestBroker.detect(source="param_discovery")
    body = json.loads(a.body) if a.body else {}
    results = []
    for where in [w.strip() for w in a.where.split(",") if w.strip()]:
        method = a.method if where == "json" else "GET"
        res = discover(a.url, where, method, body=body, broker=broker,
                       words=_words_for(where, a.wordlist), batch_size=a.batch,
                       verify=not a.no_verify, max_requests=a.max_requests)
        results.append(res)
        if res.get("refused"):
            print(f"{where}: refused - {res['refused']}")
            continue
        print(f"{where}: {res['words']} name(s) in {res['requests']} request(s); found "
              f"{', '.join(f['name'] for f in res['found']) or 'nothing'}")
        for f in res["found"]:
            print(f"  {f['name']}: {f['why']}")
    diff = None
    if a.json_variants:
        diff = json_differentials(a.url, [k for k in a.json_variants.split(",") if k], a.method, body, broker=broker)
        if diff.get("refused"):
            print(f"json-variants: refused - {diff['refused']}")
        else:
            print(f"json-variants: {diff['requests']} request(s), {len(diff['leads'])} lead(s)")
            for lead in diff["leads"]:
                print(f"  [{lead['kind']}] {lead['why']}")
    if a.manifest:
        # Read-modify-write of a file other lanes also merge into: under the lock, or the
        # last writer silently drops every parameter a sibling found in the meantime.
        import filelock  # noqa: PLC0415
        counted = {}

        def _merge(manifest):
            counted["n"] = merge_into_manifest(manifest, results, diff)
            return manifest

        target = a.out or a.manifest
        if target == a.manifest:
            filelock.update_json(a.manifest, _merge)
        else:
            manifest = json.loads(a.manifest.read_text())
            counted["n"] = merge_into_manifest(manifest, results, diff)
            filelock.write_atomic(target, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        print(f"manifest: {counted.get('n', 0)} operation(s) updated")
    elif a.out:
        import filelock  # noqa: PLC0415
        filelock.write_atomic(a.out, json.dumps({"results": results, "differentials": diff},
                                                indent=2, ensure_ascii=False))
    if a.json:
        print(json.dumps({"results": results, "differentials": diff}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
