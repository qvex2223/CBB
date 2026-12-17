#!/usr/bin/env python3
"""policy.py — per-feature authorization policy: who may do what, written down once.

Every authz oracle in this toolkit has had to GUESS the expected answer. diff_matrix's
principal-swap assumes B must never see A's object (so an admin reading it is a "bug"),
sweep's auth-strip assumes nothing is public (so a public endpoint answering anonymous is a
"bug"), authorization_matrix plans every cross-principal pair as `deny`. The guesses are
where the noise comes from, and they also hide bugs: a principal-swap that returns A's
object with A's exact body looks like "nothing changed".

A policy file states the expected outcome instead, per feature:

    Targets/<eng>/policy/<feature>.json      (or .yaml/.yml when PyYAML is installed)

    {
      "feature": "documents",
      "draft": false,                       # a drafted file is refused until a human confirms
      "tiers": ["free", "pro"],             # low -> high
      "actors": {"A": {"name": "alice", "role": "user", "tier": "pro"},
                 "B": {"name": "bob",   "role": "user", "tier": "free"}},
      "rules": [
        {"route": "/api/docs/{id}",     "methods": ["GET"],          "allow": ["owner", "role:admin"]},
        {"route": "/api/docs/{id}",     "methods": ["PUT", "DELETE"], "allow": ["owner"]},
        {"route": "/api/me",            "methods": ["GET"],          "allow": ["authenticated"]},
        {"route": "/api/exports/{id}",  "methods": ["GET"],          "allow": ["owner"], "requires_tier": "pro"}
      ],
      "guest_sees": ["/api/public/*", "/api/comments"],     # GET allowed to anyone
      "tiers_unlock": {"pro": ["/api/reports/*"]},          # sugar for requires_tier
      "read_only_fields": ["owner", "role", "plan", "id"]
    }

Subjects in `allow`: `anyone` (guests included), `guest`, `authenticated`, `owner`,
`role:<r>`, `tier:<t>` (that tier or higher); `a+b` means both. A route the policy names
but a METHOD no rule lists is `deny` — the listed methods are the allow-list. A route the
policy does not name at all is `None`: not covered, and every consumer falls back to its
old guess. `{x}` matches one path segment, a trailing `*` matches the rest.

Consumers: `sweep.run(policy=...)` judges authz axes against it (a violation only where the
policy is broken; its old guesses dropped where the policy allows), `authorization_matrix
.plan(policy=...)` takes each test's expected outcome from it, and `anomaly.analyze(
policy=...)` turns its deny rules into concrete invariants and its read-only fields into
anomalies on writable calls.

    cbh policy draft manifest.json --out-dir Targets/<eng>/policy   # a guess, for a human
    cbh policy check Targets/<eng>/policy                            # validate; draft refused
    cbh policy expect Targets/<eng>/policy GET /api/docs/7 --as bob --owner alice
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

SUBJECT_RE = re.compile(r"^(anyone|guest|authenticated|owner|role:[\w.-]+|tier:[\w.-]+)$")
ALL_METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
ID_SEG = re.compile(
    r"^(\{[^}]*\}|\{\{[A-Z_]+\}\}|\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|"
    r"[0-9a-f]{24,64})$", re.I)
ADMIN_SEG = re.compile(r"(?i)^(admin|internal|backoffice|manage|staff|ops|debug|actuator)$")
READ_ONLY_GUESS = re.compile(
    r"(?i)^(id|owner(_?id)?|user_?id|tenant(_?id)?|org(_?id)?|role|roles|is_?admin|is_?staff|"
    r"permissions?|plan|tier|balance|credit|verified|email_verified|created(_at)?|"
    r"updated(_at)?|approved|paid)$")


class PolicyError(ValueError):
    pass


def _as_list(value, what: str, origin: str) -> List[str]:
    """One bare string is one item, never a list of characters.

    `"methods": "GET"` iterated into `["G", "E", "T"]` and `"guest_sees": "/a/b"` into a
    rule per character — one of which was `*`, a route that matches EVERYTHING and
    silently allowed every answer the sweep saw (measured 2026-12-15)."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        return [str(x) for x in value]
    raise PolicyError(f"{origin}: {what} is a list of strings (or one string), not "
                      f"{type(value).__name__}")


# --------------------------------------------------------------------------- load
def _read(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError as e:  # stdlib-only install: say so, never guess
            raise PolicyError(f"{path}: YAML policy needs PyYAML; write it as .json") from e
        doc = yaml.safe_load(text)
    else:
        doc = json.loads(text)
    if not isinstance(doc, dict):
        raise PolicyError(f"{path}: a policy is a mapping")
    return doc


def normalize(doc: dict, origin: str = "") -> dict:
    """Validate one feature document and expand the sugar into plain rules."""
    feature = str(doc.get("feature") or Path(origin).stem or "feature")
    where = origin or feature
    tiers = _as_list(doc.get("tiers"), "tiers", where)
    actors = doc.get("actors") or {}
    if not isinstance(actors, dict):
        raise PolicyError(f"{where}: actors is a mapping of A/B to an actor")
    # sweep asks for its placeholder sides by name: an actor filed under anything else is
    # never read, and the policy silently grades both sides as the default user.
    actors = {str(k).upper() if str(k).lower() in ("a", "b") else str(k): v
              for k, v in actors.items()}
    unknown_actors = [k for k in actors if k not in ("A", "B", "guest")]
    if unknown_actors:
        raise PolicyError(f"{where}: actors {sorted(unknown_actors)} are never read — the "
                          "sides are keyed A and B (guest needs no entry)")
    rules: List[dict] = []
    for n, r in enumerate(doc.get("rules") or []):
        if not isinstance(r, dict) or not r.get("route"):
            raise PolicyError(f"{where}: rule {n} needs a route")
        methods = [m.upper() for m in
                   (_as_list(r.get("methods"), f"rule {n} methods", where)
                    or [str(r.get("method") or "*")])]
        for m in methods:
            if m != "*" and m not in ALL_METHODS:
                raise PolicyError(f"{where}: rule {n} method {m!r} is not one of "
                                  f"{', '.join(ALL_METHODS)} or *")
        allow = [a.strip() for a in _as_list(r.get("allow"), f"rule {n} allow", where)]
        if not allow:
            # Until 2026-12-15 this rule denied EVERYBODY in silence, so every 2xx the
            # sweep saw on the route became a POLICY-VIOLATION.
            raise PolicyError(f"{where}: rule {n} ({r['route']}) has no allow list — write "
                              "who may use it (`anyone`, `guest`, `authenticated`, `owner`, "
                              "`role:<r>`, `tier:<t>`); a rule that allows nobody is not a "
                              "policy, it is a route nobody may call")
        for a in allow:
            for part in a.split("+"):
                if not SUBJECT_RE.match(part.strip()):
                    raise PolicyError(f"{origin or feature}: rule {n} subject {a!r} is not one of "
                                      "anyone, guest, authenticated, owner, role:<r>, tier:<t>")
        req_tier = r.get("requires_tier")
        if req_tier and tiers and req_tier not in tiers:
            raise PolicyError(f"{origin or feature}: rule {n} requires_tier {req_tier!r} is not in tiers")
        rules.append({"route": str(r["route"]), "methods": methods, "allow": allow,
                      "requires_tier": req_tier, "id": f"{feature}#{n}", "why": r.get("why", "")})
    # Two rules that cover the same route and method, one allowing and one not, used to be
    # resolved by whichever matched first — the most permissive answer, in silence.
    by_key: Dict[tuple, str] = {}
    for r in rules:
        for m in (ALL_METHODS if "*" in r["methods"] else r["methods"]):
            key = (r["route"], m)
            first = by_key.get(key)
            if first is not None and first != r["id"]:
                raise PolicyError(f"{where}: {r['id']} and {first} both cover {m} {r['route']} — "
                                  "one route and method, one rule; merge their allow lists")
            by_key[key] = r["id"]
    for route in _as_list(doc.get("guest_sees"), "guest_sees", where):
        # An overlay, not an ordinary rule: a more specific rule on the same path used to
        # SHADOW it (`covering_rules` keeps only the best score), so a route published as
        # guest-readable was graded as if it were not.
        rules.append({"route": str(route), "methods": ["GET", "HEAD"], "allow": ["anyone"],
                      "requires_tier": None, "id": f"{feature}#guest:{route}",
                      "why": "guest_sees", "overlay": True})
    tiers_unlock = doc.get("tiers_unlock") or {}
    if not isinstance(tiers_unlock, dict):
        raise PolicyError(f"{where}: tiers_unlock maps a tier to its routes")
    for tier, routes in tiers_unlock.items():
        if tiers and tier not in tiers:
            raise PolicyError(f"{where}: tiers_unlock names unknown tier {tier!r}")
        for route in _as_list(routes, f"tiers_unlock[{tier}]", where):
            hit = [r for r in rules if r["route"] == route]
            if not hit:  # unlocking a route nobody may otherwise use: owner-or-self access
                rules.append({"route": str(route), "methods": ["*"], "allow": ["authenticated"],
                              "requires_tier": tier, "id": f"{feature}#tier:{tier}:{route}",
                              "why": "tiers_unlock"})
            for r in hit:
                r["requires_tier"] = r["requires_tier"] or tier
    return {"feature": feature, "draft": bool(doc.get("draft")), "tiers": tiers,
            "actors": actors, "rules": rules,
            "read_only_fields": sorted(set(_as_list(doc.get("read_only_fields"),
                                                    "read_only_fields", where))),
            "origin": origin}


def load(path, allow_draft: bool = False) -> dict:
    """A file, or a directory of `<feature>.json|yaml` merged into one policy.

    A file still marked `"draft": true` is refused: it is a guess the draft helper made, and
    judging live results against a guess is the noise this module exists to remove."""
    path = Path(path)
    files = sorted(p for p in path.iterdir() if p.suffix.lower() in (".json", ".yaml", ".yml")) \
        if path.is_dir() else [path]
    if not files:
        raise PolicyError(f"{path}: no policy files")
    merged = {"features": [], "rules": [], "read_only_fields": set(), "tiers": [], "actors": {},
              "draft": False, "origin": str(path)}
    for f in files:
        p = normalize(_read(f), str(f))
        if p["draft"] and not allow_draft:
            raise PolicyError(f"{f}: still marked \"draft\": true — review every rule, then set "
                              "it to false (or use it as a guess: --allow-draft on `cbh policy`, "
                              "--allow-draft-policy on `cbh sweep`)")
        merged["features"].append(p["feature"])
        merged["rules"] += p["rules"]
        merged["read_only_fields"] |= set(p["read_only_fields"])
        merged["tiers"] = merged["tiers"] or p["tiers"]
        merged["actors"] = {**p["actors"], **merged["actors"]}
        merged["draft"] = merged["draft"] or p["draft"]
    merged["read_only_fields"] = sorted(merged["read_only_fields"])
    return merged


# ------------------------------------------------------------------------ matching
def _segs(path: str) -> List[str]:
    p = urlsplit(path).path if "://" in path else path.split("?", 1)[0]
    return [s for s in p.split("/") if s]


def route_match(template: str, path: str) -> Optional[int]:
    """Specificity score when `path` is an instance of `template`, else None."""
    t, p = _segs(template), _segs(path)
    score = 0
    for i, seg in enumerate(t):
        if seg == "*" and i == len(t) - 1:
            return score
        if i >= len(p):
            return None
        if seg.startswith("{") and seg.endswith("}"):
            score += 1
            continue
        if ID_SEG.match(p[i]) and p[i].startswith("{"):
            return None  # a template placeholder in the path never equals a literal
        if seg != p[i]:
            return None
        score += 10
    return score if len(p) == len(t) else None


def covering_rules(policy: dict, path: str) -> List[dict]:
    """Rules whose route matches, most specific route first.

    A `guest_sees` overlay always comes along when it matches: it states that the route is
    published, which a more specific rule about who may WRITE it does not contradict."""
    scored = [(route_match(r["route"], path), r) for r in policy.get("rules") or []]
    scored = [(s, r) for s, r in scored if s is not None]
    if not scored:
        return []
    best = max(s for s, r in scored if not r.get("overlay")) if \
        any(not r.get("overlay") for _s, r in scored) else max(s for s, _ in scored)
    return [r for s, r in scored if s == best or r.get("overlay")]


def _tier_ok(policy: dict, have: Optional[str], need: Optional[str]) -> bool:
    if not need:
        return True
    tiers = policy.get("tiers") or []
    if have is None:
        return False
    if need in tiers and have in tiers:
        return tiers.index(have) >= tiers.index(need)
    return have == need


def _subject_ok(policy: dict, subj: str, actor: dict, owner: Optional[str], has_object: bool):
    """True / False / None (cannot tell: owner unknown)."""
    anon = bool(actor.get("anonymous"))
    verdict = True
    for part in (s.strip() for s in subj.split("+")):
        if part == "anyone":
            ok = True
        elif part == "guest":
            ok = anon
        elif part == "authenticated":
            ok = not anon
        elif part == "owner":
            if anon:
                ok = False
            elif not has_object:
                ok = True  # a self-scoped route (/api/me): the caller is its own owner
            elif owner is None:
                return None
            else:
                ok = actor.get("name") == owner
        elif part.startswith("role:"):
            ok = not anon and actor.get("role") == part[5:]
        elif part.startswith("tier:"):
            ok = not anon and _tier_ok(policy, actor.get("tier"), part[5:])
        else:
            ok = False
        if ok is False:
            return False
    return verdict


def expected(policy: Optional[dict], method: str, path: str, actor: dict,
             owner: Optional[str] = None) -> Tuple[Optional[str], Optional[dict]]:
    """("allow" | "deny" | None, the deciding rule). None = the policy does not say."""
    if not policy:
        return None, None
    rules = covering_rules(policy, path)
    if not rules:
        return None, None
    method = method.upper()
    rules_m = [r for r in rules if "*" in r["methods"] or method in r["methods"]
               or (method == "HEAD" and "GET" in r["methods"])]
    if not rules_m:
        return "deny", rules[0]  # the route is known and this method is not on its list
    path_has_id = any(ID_SEG.match(s) for s in _segs(path))
    unknown = None
    for r in rules_m:
        # `/api/profile/{user}` names its object by a placeholder the id pattern cannot see
        # in `/api/profile/alice`: the TEMPLATE decides that the route is about an object.
        has_object = path_has_id or any(s.startswith("{") for s in _segs(r["route"]))
        for subj in r["allow"]:
            ok = _subject_ok(policy, subj, actor, owner, has_object)
            if ok is True:
                if _tier_ok(policy, actor.get("tier"), r.get("requires_tier")) or \
                        (subj == "anyone" and not r.get("requires_tier")):
                    return "allow", r
            elif ok is None:
                unknown = r
    if unknown is not None:
        return None, unknown
    return "deny", rules_m[0]


def actor_for(policy: Optional[dict], label: str) -> dict:
    """The actor behind sweep's placeholder side: A, B, or guest."""
    if str(label).lower() == "guest":
        return {"name": "guest", "anonymous": True}
    actors = (policy or {}).get("actors") or {}
    a = dict(actors.get(label) or actors.get(str(label).upper())
             or actors.get(str(label).lower()) or {})
    a.setdefault("name", label)
    a.setdefault("role", "user")
    return a


def describe(actor: dict) -> str:
    if actor.get("anonymous"):
        return "an anonymous caller"
    bits = [f"role {actor.get('role')}"] + ([f"tier {actor['tier']}"] if actor.get("tier") else [])
    return f"`{actor.get('name')}` ({', '.join(bits)})"


# --------------------------------------------------------------------------- draft
def _feature_of(path: str) -> str:
    segs = [s for s in _segs(path) if not re.match(r"^(api|rest|v\d+)$", s, re.I)
            and not ID_SEG.match(s)]
    return re.sub(r"[^a-z0-9_-]", "-", (segs[0] if segs else "root").lower())


def _template(path: str) -> str:
    return "/" + "/".join("{id}" if ID_SEG.match(s) else s for s in _segs(path))


def draft(manifest: dict, feature: str = "") -> Dict[str, dict]:
    """A GUESS per feature, from the manifest, for a human to confirm. Never used live
    until its `draft` flag is set to false."""
    groups: Dict[str, Dict[str, dict]] = {}
    fields: Dict[str, set] = {}
    for op in manifest.get("operations") or []:
        path = op.get("path") or urlsplit(op.get("url") or "").path
        if not path:
            continue
        feat = _feature_of(path)
        if feature and feat != feature:
            continue
        tpl = _template(path)
        segs = _segs(path)
        if op.get("secured") is False:
            allow, why = ["anyone"], "manifest declares it unauthenticated"
        elif any(ADMIN_SEG.match(s) for s in segs):
            allow, why = ["role:admin"], "admin/internal path segment"
        elif any(ID_SEG.match(s) for s in segs):
            allow, why = ["owner"], "object id in the path: owner-only is the usual intent"
        else:
            allow, why = ["authenticated"], "no object id: any logged-in user, self-scoped"
        key = f"{tpl}|{','.join(allow)}"
        g = groups.setdefault(feat, {})
        rule = g.setdefault(key, {"route": tpl, "methods": [], "allow": allow,
                                  "why": f"DRAFT — {why}; confirm or edit"})
        m = (op.get("method") or "GET").upper()
        if m not in rule["methods"]:
            rule["methods"].append(m)
        fields.setdefault(feat, set()).update(
            f for f in (op.get("fields") or []) + (op.get("parameters") or [])
            if isinstance(f, str) and READ_ONLY_GUESS.match(f.split(".")[-1]))
    out = {}
    for feat, rules in groups.items():
        out[feat] = {
            "feature": feat, "draft": True,
            "_review": ("Drafted from the API manifest. Every rule is a GUESS: confirm who may "
                        "call each route, add role:/tier: subjects, list what guests see, then "
                        "set draft to false. Tools refuse a draft policy."),
            "tiers": [], "actors": {"A": {"name": "A", "role": "user"},
                                    "B": {"name": "B", "role": "user"}},
            "rules": sorted(rules.values(), key=lambda r: (r["route"], r["methods"])),
            "guest_sees": [], "tiers_unlock": {},
            "read_only_fields": sorted(fields.get(feat, set()) | {"owner", "role"}),
        }
    return out


# ----------------------------------------------------------------------------- CLI
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cbh policy", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("draft", help="guess a policy per feature from a manifest (for review)")
    d.add_argument("manifest", help="manifest.json, or audit:<engagement> to build one "
                                    "from traffic already sent")
    d.add_argument("--feature", default="")
    d.add_argument("--out-dir", default="", help="write <feature>.json here (never overwrites)")
    c = sub.add_parser("check", help="validate a policy file or directory")
    c.add_argument("path")
    c.add_argument("--allow-draft", "--allow-draft-policy", action="store_true")
    e = sub.add_parser("expect", help="what the policy says about one request")
    e.add_argument("path")
    e.add_argument("method")
    e.add_argument("url")
    e.add_argument("--as", dest="as_", default="A", help="actor label from `actors`, or guest")
    e.add_argument("--role", default="")
    e.add_argument("--tier", default="")
    e.add_argument("--owner", default="")
    e.add_argument("--allow-draft", "--allow-draft-policy", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "draft":
        # `audit:<engagement>` builds the manifest from traffic already sent, exactly as
        # `cbh sweep audit:<engagement>` does. Without it a policy could only be drafted
        # where an API manifest file already existed, which is why `cbh policy` was named in
        # 0 worker briefs and run 0 times across session a7d5ea91 while the sweep reported
        # PRINCIPAL-SAME-ANSWER rows that only a policy can grade.
        if str(a.manifest).startswith("audit:"):
            import sweep as sweep_mod  # noqa: PLC0415

            manifest = sweep_mod.manifest_from_audit(str(a.manifest)[6:])
        else:
            manifest = json.loads(Path(a.manifest).read_text(encoding="utf-8"))
        docs = draft(manifest, a.feature)
        if not a.out_dir:
            print(json.dumps(docs, indent=2, ensure_ascii=False))
            return 0
        out = Path(a.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        for feat, doc in docs.items():
            f = out / f"{feat}.json"
            if f.exists():
                print(f"kept   {f} (exists; drafts never overwrite a reviewed policy)")
                continue
            f.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(f"draft  {f}  ({len(doc['rules'])} rule(s)) — review it, then set draft to false")
        return 0
    try:
        pol = load(a.path, allow_draft=a.allow_draft)
    except (PolicyError, OSError, ValueError) as err:
        print(f"policy: {err}", file=sys.stderr)
        return 1
    if a.cmd == "check":
        print(f"policy OK: {len(pol['rules'])} rule(s) over feature(s) {', '.join(pol['features'])}; "
              f"read-only fields {pol['read_only_fields'] or 'none'}"
              + ("  [DRAFT]" if pol["draft"] else ""))
        return 0
    actor = actor_for(pol, a.as_)
    if a.role:
        actor["role"] = a.role
    if a.tier:
        actor["tier"] = a.tier
    verdict, rule = expected(pol, a.method, a.url, actor, a.owner or None)
    print(f"{verdict or 'not covered'}  ({rule['id'] if rule else 'no rule'})  "
          f"{a.method.upper()} {a.url} as {describe(actor)}"
          + (f", owner {a.owner}" if a.owner else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
