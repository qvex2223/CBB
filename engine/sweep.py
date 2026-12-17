#!/usr/bin/env python3
"""
sweep.py — fire the differential plan and judge it, with no model in the loop.

`diff_matrix.plan()` already says what to compare (baseline vs probe per axis) but
nothing executed it, so every comparison cost a model turn and most never happened.
This runs the rows through `RequestBroker` — scope, pacing, mandatory headers, audit
and the response corpus all apply, same as bbcurl — then classifies each pair with
fixed rules. The model reads only the anomalies.

Safety, in order of strictness:
  * scope and pacing come from the broker; an out-of-scope URL raises, never fires
  * a probe whose method can change state (anything but GET/HEAD/OPTIONS) is skipped
    unless the engagement profile sets `allow_write_probes: true`; destructive-looking
    paths (delete/remove/revoke/...) are skipped even then
  * rows with unresolved `{{PLACEHOLDER}}`s are listed under `needs_input`, never sent
    with the literal braces; credentials come from env `CBH_<NAME>` (`{{TOKEN_A}}` ->
    `CBH_TOKEN_A`)
  * hard cap on rows per run (`--limit`, default 40), stops on 3 consecutive transport
    failures

CLI:
    python3 engine/sweep.py manifest.json [--axes a,b] [--hosts h1,h2] [--limit 40] [--dry-run]
                           [--canary-a ACCOUNT --canary-b ACCOUNT]

principal-swap is judged by ownership, not by "did the body change": A's canary (from
`cbh accounts seed`, or env CBH_CANARY_A/B) in B's answer is CANARY-CROSSED; B getting
A's answer byte-for-byte is PRINCIPAL-SAME-ANSWER; B getting its own row is clean.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

import diff_matrix  # noqa: E402
import policy as policy_mod  # noqa: E402
import response_rank  # noqa: E402
from request_broker import RequestBlocked, RequestBroker  # noqa: E402

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
PLACEHOLDER = re.compile(r"\{\{([A-Z0-9_]+)\}\}")
MAX_BODY = 256 * 1024
ERROR_MARKERS = re.compile(
    r"(?i)(traceback \(most recent|stack trace|at [\w.$]+\([\w.]+\.java:\d+\)|"
    r"sqlstate|syntax error at|ora-\d{4,5}|you have an error in your sql|"
    r"unhandled exception|nullpointerexception|internal server error.{0,40}(file|line))")
DESTRUCTIVE = diff_matrix.ACTION_WORDS


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):  # a 302 is an answer, not a detour
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)
_INSECURE_OPENER = None


def _opener(insecure: bool):
    """Verified TLS by default. `--insecure` is per-run and still scope-gated: the broker
    rejects an out-of-scope URL before any socket opens."""
    global _INSECURE_OPENER
    if not insecure:
        return _OPENER
    if _INSECURE_OPENER is None:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        _INSECURE_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    return _INSECURE_OPENER


def resolve(spec: dict, env=None) -> tuple[Optional[dict], List[str]]:
    """Substitute {{NAME}} from CBH_NAME. Returns (spec or None, missing names)."""
    env = os.environ if env is None else env
    missing: List[str] = []

    def sub(text):
        def one(m):
            val = env.get("CBH_" + m.group(1))
            if val is None:
                missing.append(m.group(1))
                return m.group(0)
            return val
        return PLACEHOLDER.sub(one, text) if isinstance(text, str) else text

    out = {"method": spec["method"], "url": sub(spec["url"]),
           "headers": {k: sub(v) for k, v in (spec.get("headers") or {}).items()},
           "body": sub(spec.get("body"))}
    return (None if missing else out), sorted(set(missing))


def fire(broker: RequestBroker, spec: dict, timeout: float = 25.0, insecure: bool = False) -> dict:
    headers, _ = broker.before_request(spec["url"], spec.get("headers"))
    body = spec.get("body")
    data = body.encode() if isinstance(body, str) else None
    req = urllib.request.Request(spec["url"], data=data, method=spec["method"], headers=headers)
    t0 = time.time()
    try:
        with _opener(insecure).open(req, timeout=timeout) as r:
            status, rh, raw = r.status, dict(r.headers), r.read(MAX_BODY)
    except urllib.error.HTTPError as e:
        status, rh, raw = e.code, dict(e.headers), e.read(MAX_BODY)
    elapsed = (time.time() - t0) * 1000
    try:
        broker.record_response(spec["url"], spec["method"], status, raw, rh, elapsed)
    except Exception as exc:  # noqa: BLE001 - capture failing must not lose the observation
        broker.record_failed_audit(spec["url"], spec["method"], exc)
    return {"status": status, "headers": rh, "body": raw.decode("utf-8", "replace"),
            "bytes": len(raw), "ms": round(elapsed)}


def _keys(body: str) -> set:
    try:
        doc = json.loads(body)
    except Exception:  # noqa: BLE001
        return set()
    out: set = set()

    def walk(o, p=""):
        if isinstance(o, dict):
            for k, v in o.items():
                out.add(f"{p}.{k}" if p else k)
                walk(v, f"{p}.{k}" if p else k)
        elif isinstance(o, list) and o:
            walk(o[0], p + "[]")
    walk(doc)
    return out


# A shared answer that carries no one's data is not an ownership leak.
_TRIVIAL_BODY = re.compile(r'(?s)^\s*(\{\s*\}|\[\s*\]|null|true|false|"?ok"?|\{\s*"(ok|success|status)"\s*:\s*(true|"ok")\s*\})?\s*$', re.I)


def canaries_from_env(env=None) -> Dict[str, List[str]]:
    """CBH_CANARY_A / CBH_CANARY_B (comma-separated), the same env convention as the
    tokens; `.sweep-env` can carry them beside CBH_TOKEN_A/B."""
    env = os.environ if env is None else env
    out: Dict[str, List[str]] = {}
    for slot in ("A", "B"):
        vals = [v.strip() for v in str(env.get("CBH_CANARY_" + slot) or "").split(",") if v.strip()]
        if vals:
            out[slot] = vals
    return out


def classify_principal_swap(base: dict, probe: dict,
                            canaries: Optional[Dict[str, List[str]]] = None) -> Optional[dict]:
    """Baseline = A reads A's object; probe = B reads the SAME object id.

    This is the opposite question to identity-headers. diff_matrix's hint for the axis
    is "B must NOT see or mutate A's object; a shared answer is the bug", so:
      * A's canary anywhere in B's answer (any status)   -> CANARY-CROSSED (strong)
      * B's answer byte-identical to A's, non-trivial 2xx -> PRINCIPAL-SAME-ANSWER (lead)
      * B answered with a different body, or was denied   -> None: an owner-scoped
        endpoint returning B's own row is the SAFE answer, not a lead
    Until 2026-12-15 this axis shared the identity-headers rule and was read inverted:
    the IDOR came back None and the owner-scoped endpoint came back as the lead."""
    canaries = canaries or {}
    bs, ps = base["status"], probe["status"]
    ok = lambda s: 200 <= s < 300  # noqa: E731
    for c in canaries.get("A") or []:
        if c and c in probe["body"]:
            return {"kind": "CANARY-CROSSED", "priority_delta": 5,
                    "why": f"B's session got a {ps} carrying A's canary {c}: A's private field is readable by B"}
    for c in canaries.get("B") or []:
        if c and c in base["body"]:
            return {"kind": "CANARY-CROSSED", "priority_delta": 5,
                    "why": f"A's session got a {bs} carrying B's canary {c}: B's private field is readable by A"}
    if not (ok(bs) and ok(ps)) or base["body"] != probe["body"] or _TRIVIAL_BODY.match(probe["body"]):
        return None
    why = "B asked for A's object and got A's answer byte-for-byte"
    if canaries:
        # Canaries were planted and this answer carries none: it may be a public object
        # (a catalog row reads the same for everyone). Still a lead, ranked below.
        why += ("; no canary in it, so the object may be public by design: compare a field only "
                "A can see, or seed one with `cbh accounts seed`")
        return {"kind": "PRINCIPAL-SAME-ANSWER", "why": why, "priority_delta": -20}
    return {"kind": "PRINCIPAL-SAME-ANSWER", "why": why}


def classify(axis: str, base: dict, probe: dict, canaries: Optional[Dict[str, List[str]]] = None) -> Optional[dict]:
    """A finding-candidate for this pair, or None. Rules are deliberately blunt.

    `canaries` is {"A": [...], "B": [...]}: the markers `cbh accounts seed` planted in
    each principal's own private fields. Only the principal-swap axis reads them."""
    bs, ps = base["status"], probe["status"]
    same_body = base["body"] == probe["body"]
    ok = lambda s: 200 <= s < 300  # noqa: E731
    if ERROR_MARKERS.search(probe["body"]) and not ERROR_MARKERS.search(base["body"]):
        return {"kind": "ERROR-DISCLOSURE", "why": "probe body carries a stack trace / SQL / exception marker the baseline did not"}
    if ps >= 500 and bs < 500:
        return {"kind": "SERVER-ERROR", "why": f"probe 5xx ({ps}) where baseline was {bs}: input reached code that did not expect it"}
    if axis == "auth-strip" and ok(ps) and (ok(bs) or same_body):
        return {"kind": "AUTH-NOT-ENFORCED", "why": f"same call without credentials answered {ps}"
                + (" with the identical body" if same_body else "")}
    if axis == "method-swap" and ok(ps) and ps not in (204,):
        return {"kind": "UNEXPECTED-METHOD", "why": f"{probe.get('method','alt')} on a {base.get('method','declared')} route answered {ps}"}
    if axis == "path-version" and ok(ps) and not ok(bs):
        return {"kind": "OLD-VERSION-REACHABLE", "why": f"older API version answered {ps}; current answered {bs}"}
    if axis == "identity-headers" and ok(ps) and not same_body and ok(bs):
        return {"kind": "IDENTITY-CHANGED-ANSWER", "why": "injected identity/principal changed the body of an otherwise identical call"}
    if axis == "principal-swap":
        return classify_principal_swap(base, probe, canaries)
    if axis == "hidden-field" and ok(ps) and _keys(probe["body"]) - _keys(base["body"]):
        return {"kind": "FIELD-ACCEPTED", "why": "extra field changed the response shape: " +
                ", ".join(sorted(_keys(probe["body"]) - _keys(base["body"]))[:5])}
    if axis in ("content-type", "param-pollution", "garbage-input", "value-boundary") and ok(ps) and not ok(bs):
        return {"kind": "VALIDATION-BYPASS", "why": f"probe accepted ({ps}) where baseline was rejected ({bs})"}
    return None


AUTH_PLACEHOLDERS = {"TOKEN", "SESSION"}
HTML_RE = re.compile(r"(?is)^\s*(<!doctype html|<html)")


def _control_url(url: str) -> str:
    from urllib.parse import urlsplit, urlunsplit
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "/cbh-nx-" + str(abs(hash(p.netloc)) % 99991), "", ""))


def classify_unauth(probe: dict, control: Optional[dict]) -> Optional[dict]:
    """Credential-free call that answered with data. The control is a random sibling
    path: if it returns the same body, the host serves a catch-all shell, not data."""
    if not 200 <= probe["status"] < 300 or probe["bytes"] < 20:
        return None
    if HTML_RE.match(probe["body"]):
        return None
    if control is not None and (control["body"] == probe["body"] or control["status"] == probe["status"] and
                                abs(control["bytes"] - probe["bytes"]) < 8):
        return None
    ctype = (probe["headers"].get("Content-Type") or probe["headers"].get("content-type") or "").lower()
    if "json" not in ctype and not probe["body"].lstrip().startswith(("{", "[")):
        return None
    return {"kind": "UNAUTH-DATA", "why": f"no credentials, {probe['status']}, {probe['bytes']}B of JSON; "
            "a random sibling path on the same host answered differently, so this is not a catch-all"}


def classify_options(allow: str, declared: str) -> Optional[dict]:
    extra = sorted(m for m in ("PUT", "PATCH", "DELETE", "POST") if m in allow.upper() and m != declared)
    if declared == "GET" and extra:
        return {"kind": "METHODS-ADVERTISED", "why": f"OPTIONS Allow lists {', '.join(extra)} on a GET-declared route "
                "(write probe not fired: profile allow_write_probes is off)"}
    return None


SKIP_PATH = re.compile(r"(?i)camunda|sim\b|esim|utm|subscri|payment|topup|charge|otp|sms|\bpin\b|"
                       r"delete|register|logout|reset|checkout|order")
APIISH = re.compile(r"(?i)/(api|v\d+|rest|graphql)(/|$)")


# Axes whose verdict is an AUTHORIZATION decision a policy can state. Who is asking is read
# off the probe's own credential placeholders (diff_matrix's method-swap probe carries none,
# so it is a guest call); the object is A's — the baseline side, `{{OBJECT_ID}}`.
POLICY_AXES = ("auth-strip", "principal-swap", "method-swap")


def probe_actor(spec: dict) -> str:
    """'B', 'A' or 'guest', from the UNRESOLVED probe headers' placeholders."""
    names = set(PLACEHOLDER.findall(" ".join(str(v) for v in (spec.get("headers") or {}).values())))
    if names & {"TOKEN_B", "SESSION_B"}:
        return "B"
    if names & {"TOKEN_A", "SESSION_A", "TOKEN", "SESSION"}:
        return "A"
    return "guest"
NOT_AUTHZ = ("ERROR-DISCLOSURE", "SERVER-ERROR")


def _ok(s) -> bool:
    return isinstance(s, int) and 200 <= s < 300


def _json_keys(text) -> set:
    try:
        doc = json.loads(text) if isinstance(text, str) else None
    except Exception:  # noqa: BLE001
        return set()
    return set(doc) if isinstance(doc, dict) else set()


def judge(policy: dict, row: dict, probe_spec: dict, probe: dict, hit: Optional[dict],
          out: dict) -> Optional[dict]:
    """Re-judge one fired pair against the policy. Returns the anomaly to keep, or None.

    deny  + probe 2xx      -> POLICY-VIOLATION, whatever the bodies look like (a principal
                              swap that hands B A's object byte-for-byte is the bug, and
                              the body-diff rule cannot see it)
    deny  + probe refused  -> clean, even if the fixed rules disliked something
    allow                  -> the fixed rules' authz guess is dropped (counted); a refusal
                              is reported as a policy mismatch for the human to fix
    not covered            -> the fixed rules decide, unchanged
    Error/5xx disclosures are not authorization decisions and always survive."""
    axis = row["axis"]
    if hit is not None and (hit.get("kind") in NOT_AUTHZ or hit.get("kind") == "CANARY-CROSSED"):
        return hit  # a crossed canary is proof, whatever the policy says
    if axis == "hidden-field":
        ro = set(policy.get("read_only_fields") or [])
        injected = _json_keys(probe_spec.get("body")) - _json_keys(row["baseline"].get("body"))
        if hit is not None and hit.get("kind") == "FIELD-ACCEPTED" and ro:
            bad = sorted(injected & ro)
            if not bad:
                out["policy"]["dropped"].append({"op": row["operation_id"], "axis": axis,
                                                 "kind": hit["kind"],
                                                 "why": "injected fields are not read-only in the policy"})
                return None
            return dict(hit, why=hit["why"] + f"; policy marks {', '.join(bad)} read-only")
        return hit
    if axis not in POLICY_AXES:
        return hit
    actor = policy_mod.actor_for(policy, probe_actor(row["probe"]))
    owner = policy_mod.actor_for(policy, "A").get("name")
    verdict, rule = policy_mod.expected(policy, probe_spec["method"], row["path"], actor, owner)
    if verdict is None:
        out["policy"]["uncovered"] += 1
        return hit
    ps = probe["status"]
    if verdict == "deny":
        if _ok(ps) and not HTML_RE.match(probe.get("body") or ""):
            out["policy"]["violations"] += 1
            return {"kind": "POLICY-VIOLATION", "policy_rule": rule["id"],
                    "class": "missing_authorization" if actor.get("anonymous") else "idor",
                    "why": (f"policy {rule['id']} says {policy_mod.describe(actor)} may not "
                            f"{probe_spec['method']} {rule['route']} (owner {owner}); it answered {ps}"
                            + (f" — the fixed rule saw {hit['kind']}" if hit else
                               " — the fixed rules saw nothing here"))}
        if hit is not None:
            out["policy"]["dropped"].append({"op": row["operation_id"], "axis": axis,
                                             "kind": hit["kind"], "why": f"policy denies and the probe was refused ({ps})"})
        return None
    if hit is not None:
        # A policy states WHO may call a route, not which methods the API declares. When
        # the rule matched through `*` it never said this method exists, so an
        # UNEXPECTED-METHOD answer is still a surface fact and survives (measured
        # 2026-12-15: every method-swap finding vanished the moment a policy existed).
        if (axis == "method-swap" and hit.get("kind") == "UNEXPECTED-METHOD"
                and probe_spec["method"] not in (rule.get("methods") or [])):
            return dict(hit, why=hit["why"] + f"; policy {rule['id']} allows "
                        f"{policy_mod.describe(actor)} on this route but does not list "
                        f"{probe_spec['method']} among its methods")
        out["policy"]["dropped"].append({"op": row["operation_id"], "axis": axis, "kind": hit["kind"],
                                         "why": f"policy {rule['id']} allows {policy_mod.describe(actor)}"})
    if not _ok(ps) and ps not in (None,):
        out["policy"]["mismatch"].append({"op": row["operation_id"], "axis": axis, "status": ps,
                                          "why": f"policy {rule['id']} allows {policy_mod.describe(actor)} "
                                                 "but the server refused: the policy or the request is wrong"})
    return None


def manifest_from_audit(engagement: str, memdir=None, limit: int = 60) -> dict:
    """Operations seen on the wire, each with the method it was actually sent with.

    Building from traffic rather than assuming GET is what keeps `method-swap` honest:
    an endpoint observed answering POST is not a GET route that "also allows POST".
    Query-string URLs, non-API paths and money/SIM/OTP-looking paths are left out.
    """
    import recall
    import responses
    from urllib.parse import urlsplit
    ops: Dict[tuple, dict] = {}
    for r in responses.rows("", engagement, memdir=memdir):
        code = r.get("http_code")
        if not r.get("urls") or (code and code >= 500):
            continue
        url = r["urls"][0]
        p = urlsplit(url)
        if p.query or not APIISH.search(p.path) or SKIP_PATH.search(p.path):
            continue
        method = recall._method(r)
        key = (method, recall.route_of(url))
        op = ops.get(key)
        if op is None:
            op = ops[key] = {"id": f"a{len(ops)}", "method": method, "url": url, "host": p.hostname,
                             "path": p.path, "secured": None, "risk_hints": [], "fields": [],
                             "parameters": [], "source": "audit"}
        req = r.get("req") or []
        for i, a in enumerate(req):
            if a in ("-d", "--data", "--data-raw") and i + 1 < len(req):
                try:
                    doc = json.loads(req[i + 1])
                    if isinstance(doc, dict):
                        op["fields"] = sorted(set(op["fields"]) | set(doc))
                except Exception:  # noqa: BLE001
                    pass
    return {"schema_version": "2.0", "target": engagement, "operations": list(ops.values())[:limit]}


MAX_OBSERVATIONS = 5000
RARE_TOP = 10


def _observe(out: dict, row: dict, resp: dict, url: str, method: str, flagged: bool) -> None:
    """Keep the rarity features of every probe that answered — the anomalies AND the
    negatives — so `rare` can rank all of them, not just what `classify` flagged."""
    if len(out["observations"]) >= MAX_OBSERVATIONS:
        return
    try:
        fp = response_rank.fingerprint(resp.get("status"), resp.get("headers") or {},
                                       resp.get("body"), resp.get("bytes"))
    except Exception:  # noqa: BLE001 - a fingerprint must never cost the sweep
        return
    out["observations"].append({"fp": fp, "group": row["axis"], "axis": row["axis"],
                                "op": row["operation_id"], "url": url, "method": method,
                                "flagged": flagged})


def run(manifest: dict, *, axes=None, hosts=None, limit: int = 40, dry_run: bool = False,
        broker: Optional[RequestBroker] = None, audit_urls=None, fire_fn=None, insecure: bool = False,
        canaries: Optional[Dict[str, List[str]]] = None, policy: Optional[dict] = None,
        rare_top: int = RARE_TOP) -> dict:
    """`policy` (engine/policy.py, loaded) turns the authz axes from guesses into checks:
    see `judge`. Without one, behaviour is exactly the fixed rules."""
    broker = broker or RequestBroker.detect(source="sweep")
    fire_fn = fire_fn or (lambda spec: fire(broker, spec, insecure=insecure))
    pl = diff_matrix.plan(manifest, axes=axes, only_hosts=hosts, audit_urls=audit_urls)
    out = {"planned": len(pl["comparisons"]), "fired": 0, "anomalies": [], "negatives": 0,
           "skipped": [], "needs_input": [], "errors": [], "observations": []}
    if policy is not None:
        out["policy"] = {"features": policy.get("features") or [], "rules": len(policy.get("rules") or []),
                         "violations": 0, "dropped": [], "mismatch": [], "uncovered": 0}
    consecutive_fail = 0
    controls: Dict[str, dict] = {}
    for row in pl["comparisons"]:
        if row.get("already_fired"):
            out["skipped"].append({"op": row["operation_id"], "axis": row["axis"], "why": "already fired"})
            continue
        if out["fired"] >= limit:
            break
        probe_m = row["probe"]["method"]
        if probe_m not in SAFE_METHODS and (not broker.allow_writes or DESTRUCTIVE.search(row["path"])):
            if row["axis"] == "method-swap" and not dry_run:
                try:
                    o = fire_fn({"method": "OPTIONS", "url": row["probe"]["url"], "headers": {}, "body": None})
                    out["fired"] += 1
                    hit = classify_options(o["headers"].get("Allow") or o["headers"].get("allow") or "",
                                           row["baseline"]["method"])
                    _observe(out, row, o, row["probe"]["url"], "OPTIONS", bool(hit))
                    if hit:
                        out["anomalies"].append({"op": row["operation_id"], "axis": "method-swap", "host": row["host"],
                                                 "path": row["path"], "url": row["probe"]["url"],
                                                 "baseline_status": "-", "probe_status": o["status"],
                                                 "baseline_bytes": 0, "probe_bytes": o["bytes"],
                                                 "priority": row["priority"], **hit,
                                                 "next": "reproduce with bbcurl, then /validate; a sweep hit is a lead, not a finding"})
                    else:
                        out["negatives"] += 1
                    continue
                except RequestBlocked as e:
                    out["skipped"].append({"op": row["operation_id"], "axis": row["axis"], "why": str(e)})
                    continue
                except Exception as e:  # noqa: BLE001
                    out["errors"].append({"op": row["operation_id"], "axis": "method-swap", "error": str(e)[:200]})
                    continue
            out["skipped"].append({"op": row["operation_id"], "axis": row["axis"],
                                   "why": f"{probe_m} probe can change state (profile allow_write_probes off or destructive path)"})
            continue
        base, miss_b = resolve(row["baseline"])
        probe, miss_p = resolve(row["probe"])
        # No credentials to build the authenticated side: the unauthenticated half is
        # still a real question ("does this answer with data for nobody?").
        if (row["axis"] == "auth-strip" and probe is not None and base is None
                and set(miss_b) <= AUTH_PLACEHOLDERS and row["probe"]["method"] in SAFE_METHODS):
            if dry_run:
                out["fired"] += 1
                continue
            try:
                p = fire_fn(probe)
                ctl = controls.get(probe["url"].split("/", 3)[2])
                if ctl is None:
                    ctl = controls[probe["url"].split("/", 3)[2]] = fire_fn(
                        {"method": "GET", "url": _control_url(probe["url"]), "headers": {}, "body": None})
                out["fired"] += 1
                hit = classify_unauth(p, ctl)
                if policy is not None:
                    hit = judge(policy, row, probe, p, hit, out)
                    if hit is not None and hit.get("kind") == "POLICY-VIOLATION" and \
                            classify_unauth(p, ctl) is None:
                        # a catch-all host answers every path: the random-sibling control
                        # still decides, policy or not
                        out["policy"]["violations"] -= 1
                        hit = None
                _observe(out, row, p, probe["url"], probe["method"], bool(hit))
                if hit:
                    out["anomalies"].append({"op": row["operation_id"], "axis": "auth-strip", "host": row["host"],
                                             "path": row["path"], "url": probe["url"], "baseline_status": "-",
                                             "probe_status": p["status"], "baseline_bytes": 0, "probe_bytes": p["bytes"],
                                             "priority": row["priority"], **hit,
                                             "next": "reproduce with bbcurl, then /validate; confirm the data is not public by design"})
                else:
                    out["negatives"] += 1
            except RequestBlocked as e:
                out["skipped"].append({"op": row["operation_id"], "axis": row["axis"], "why": str(e)})
            except Exception as e:  # noqa: BLE001
                out["errors"].append({"op": row["operation_id"], "axis": "auth-strip", "error": str(e)[:200]})
            continue
        if base is None or probe is None:
            out["needs_input"].append({"op": row["operation_id"], "axis": row["axis"],
                                       "env": ["CBH_" + n for n in sorted(set(miss_b + miss_p))]})
            continue
        if dry_run:
            out["fired"] += 1
            continue
        try:
            b = fire_fn(base)
            p = fire_fn(probe)
            consecutive_fail = 0
        except RequestBlocked as e:
            out["skipped"].append({"op": row["operation_id"], "axis": row["axis"], "why": str(e)})
            continue
        except Exception as e:  # noqa: BLE001
            consecutive_fail += 1
            out["errors"].append({"op": row["operation_id"], "axis": row["axis"], "error": str(e)[:200]})
            if consecutive_fail >= 3:
                out["errors"].append({"stopped": "3 consecutive transport failures"})
                break
            continue
        out["fired"] += 1
        b["method"], p["method"] = base["method"], probe["method"]
        hit = classify(row["axis"], b, p, canaries)
        if policy is not None:
            hit = judge(policy, row, probe, p, hit, out)
        _observe(out, row, p, probe["url"], probe["method"], hit is not None)
        if hit is None:
            out["negatives"] += 1
            continue
        delta = hit.pop("priority_delta", 0)
        out["anomalies"].append({
            "op": row["operation_id"], "axis": row["axis"], "host": row["host"], "path": row["path"],
            "url": probe["url"], "baseline_status": b["status"], "probe_status": p["status"],
            "baseline_bytes": b["bytes"], "probe_bytes": p["bytes"],
            "priority": row["priority"] + delta, **hit,
            "next": "reproduce with bbcurl, then /validate; a sweep hit is a lead, not a finding"})
    out["anomalies"].sort(key=lambda a: -a["priority"])
    # The anomaly list is ordered by plan priority, so 200 equal AUTH-NOT-ENFORCED rows come
    # back in manifest order and a response nothing else resembles may not be in it at all.
    # `rare` is the second reading order: every probe that answered, rarest first.
    try:
        out["rare"] = response_rank.rank(out["observations"], top=rare_top) if rare_top else []
    except Exception:  # noqa: BLE001
        out["rare"] = []
    return out


LEDGER_CLASS = {"AUTH-NOT-ENFORCED": "missing_authorization", "UNEXPECTED-METHOD": "auth-bypass",
                "OLD-VERSION-REACHABLE": "api-misconfig", "IDENTITY-CHANGED-ANSWER": "idor",
                "CANARY-CROSSED": "idor", "PRINCIPAL-SAME-ANSWER": "idor",
                "FIELD-ACCEPTED": "api-misconfig", "VALIDATION-BYPASS": "api-misconfig",
                "ERROR-DISCLOSURE": "sqli", "SERVER-ERROR": "sqli", "POLICY-VIOLATION": "idor"}


def seed_ledger(result: dict, target: str) -> int:
    """Put each anomaly in the vector ledger so `vectors next` ranks it."""
    import vectors
    ledger = vectors.load(target)
    known = {v["id"] for v in ledger["vectors"]}
    cls = LEDGER_CLASS
    added = 0
    for a in result["anomalies"]:
        c = a.get("class") or cls.get(a["kind"], "api-misconfig")
        vid = vectors.vector_id(c, a["path"])
        if vid in known:
            continue
        v = vectors._new_vector(c, a["path"], origin="sweep", reason=f"{a['kind']}: {a['why']}")
        ledger["vectors"].append(v)
        known.add(vid)
        added += 1
    if added:
        vectors.save(ledger)
    return added


def load_env_file(path: Path) -> List[str]:
    """KEY=VALUE lines from the engagement's `.sweep-env` into CBH_<KEY> (never overriding
    the real environment). The file holds live session tokens, so a group/world-readable
    one is refused rather than read."""
    if not path.is_file():
        return []
    if path.stat().st_mode & 0o077:
        raise SystemExit(f"{path}: holds credentials but is readable by others - chmod 600 it")
    names = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip().upper().removeprefix("CBH_")
        os.environ.setdefault("CBH_" + k, v.strip().strip("\"'"))
        names.append("CBH_" + k)
    return names


def load_canaries(account_a: str = "", account_b: str = "", env=None) -> Dict[str, List[str]]:
    """Env CBH_CANARY_A/B first; then the canaries `cbh accounts seed` registered for the
    accounts named as A and B (`--canary-a buyer1`), or for the accounts seeded with
    `--slot A|B`. A missing engagement or registry is no canaries, never an error."""
    out = canaries_from_env(env)
    try:
        import accounts
        eng = accounts.engagement_dir("")
        if eng is not None:
            reg = accounts.canary_slots(eng, {"A": account_a, "B": account_b})
            for slot, vals in reg.items():
                out.setdefault(slot, [])
                out[slot] += [v for v in vals if v not in out[slot]]
    except Exception:  # noqa: BLE001 - the oracle is optional; the sweep is not
        pass
    return {k: v for k, v in out.items() if v}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("manifest", nargs="?", help="manifest.json, or audit:<engagement> to build it from traffic already sent")
    ap.add_argument("--from-audit", metavar="ENGAGEMENT", help="build the manifest from requests already sent")
    ap.add_argument("--axes", default="")
    ap.add_argument("--hosts", default="")
    ap.add_argument("--limit", type=int, default=40)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (self-signed in-scope hosts)")
    ap.add_argument("--seed", metavar="TARGET", help="add anomalies to this target's vector ledger")
    ap.add_argument("--out", help="write full JSON result here")
    ap.add_argument("--canary-a", default="", metavar="ACCOUNT",
                    help="principal A's account in `cbh accounts`: its seeded canaries are the IDOR oracle")
    ap.add_argument("--canary-b", default="", metavar="ACCOUNT", help="principal B's account, likewise")
    ap.add_argument("--policy", help="policy file or dir (engine/policy.py); default: the "
                                     "engagement's policy/ folder when it exists")
    ap.add_argument("--no-policy", action="store_true", help="judge with the fixed rules only")
    ap.add_argument("--allow-draft-policy", action="store_true",
                    help="use a policy still marked draft (a guess) — results say so")
    ap.add_argument("--rare", type=int, default=RARE_TOP,
                    help="list the N rarest responses (all probes, flagged or not); 0 = off")
    a = ap.parse_args(argv)
    if a.manifest and a.manifest.startswith("audit:"):  # `cbh sweep audit:telco` — a leading flag breaks the CLI passthrough
        a.from_audit, a.manifest = a.manifest[6:], None
    if a.from_audit:
        manifest = manifest_from_audit(a.from_audit)
    elif a.manifest:
        manifest = json.loads(Path(a.manifest).read_text())
    else:
        ap.error("give a manifest or --from-audit ENGAGEMENT")
    proj = None
    try:
        from pacing import find_project_dir
        proj = find_project_dir()
        if proj:
            got = load_env_file(Path(proj) / ".sweep-env")
            if got:
                print(f"credentials loaded: {', '.join(got)}")
    except ImportError:
        pass
    canaries = load_canaries(a.canary_a, a.canary_b)
    if canaries:
        print("canaries: " + ", ".join(f"{k}={len(v)}" for k, v in sorted(canaries.items())))
    pol = None
    if not a.no_policy:
        src = Path(a.policy) if a.policy else (Path(proj) / "policy" if proj else None)
        if src is not None and src.exists():
            try:
                pol = policy_mod.load(src, allow_draft=a.allow_draft_policy)
            except (policy_mod.PolicyError, OSError, ValueError) as e:
                if a.policy:
                    print(f"sweep: policy refused — {e}", file=sys.stderr)
                    return 2
                print(f"sweep: engagement policy not used — {e}", file=sys.stderr)
            if pol is not None:
                print(f"policy: {len(pol['rules'])} rule(s) from {src}"
                      + ("  [DRAFT — a guess, not a confirmed policy]" if pol["draft"] else ""))
        if pol is None and src is not None and not src.exists():
            # An authorization anomaly with no policy behind it is reported UNGRADED, and
            # until 2026-12-16 nothing said so: `cbh policy` was named in 0 briefs and run 0
            # times across session a7d5ea91, because no output ever asked for it. The sweep
            # is where the gap shows, so the sweep names the file to write.
            print(f"policy: none — {src} does not exist, so every PRINCIPAL-SAME-ANSWER and "
                  f"IDENTITY-HEADER-HONOURED row below is UNGRADED (is that answer allowed for "
                  f"that principal, or is it the bug?).", file=sys.stderr)
            src_arg = a.manifest or f"audit:{a.from_audit or ''}"
            print(f"        `cbh policy draft {src_arg} --out-dir {src}` writes one per "
                  f"feature from this manifest; the operator confirms it before it grades "
                  f"anything (a `draft` policy is refused by default).", file=sys.stderr)
    res = run(manifest, axes=[x for x in a.axes.split(",") if x] or None,
              hosts=[x for x in a.hosts.split(",") if x] or None,
              limit=a.limit, dry_run=a.dry_run, insecure=a.insecure, canaries=canaries, policy=pol, rare_top=a.rare)
    if a.seed and not a.dry_run:
        res["seeded"] = seed_ledger(res, a.seed)
    if a.out:
        Path(a.out).write_text(json.dumps(res, indent=2, ensure_ascii=False))
    print(f"planned {res['planned']}  fired {res['fired']}  anomalies {len(res['anomalies'])}  "
          f"clean {res['negatives']}  skipped {len(res['skipped'])}  needs_input {len(res['needs_input'])}")
    for x in res["anomalies"]:
        print(f"  [{x['kind']}] {x['axis']} {x['url']}  {x['baseline_status']}->{x['probe_status']}  {x['why']}")
    if res.get("rare") and len(res.get("observations") or []) >= response_rank.MIN_GROUP:
        print(f"rarest {len(res['rare'])} of {len(res['observations'])} responses "
              "(a reading order, not verdicts — `cbh rarity <--out file>` for more):")
        for x in res["rare"]:
            print(response_rank.describe(x) + ("" if x.get("flagged") else "  [not flagged by the rules]"))
    for x in res["needs_input"][:5]:
        print(f"  needs {', '.join(x['env'])} for {x['axis']} {x['op']}")
    if res.get("policy"):
        pp = res["policy"]
        print(f"policy: {pp['violations']} violation(s), {len(pp['dropped'])} fixed-rule hit(s) dropped "
              f"as allowed/refused, {len(pp['mismatch'])} mismatch(es), {pp['uncovered']} uncovered")
        for x in pp["mismatch"][:5]:
            print(f"  mismatch {x['op']} {x['axis']} {x['status']}: {x['why']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
