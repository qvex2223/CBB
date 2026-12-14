#!/usr/bin/env python3
"""creds.py — where each credential came from and where it still answers.

The 2026-12 review of 111 AI-pentest papers says the agents break BETWEEN stages,
not on a step: stale sessions, a credential applied to a host it was never minted
for, and a plausible negative believed because nobody re-fired the positive control.
Every one of those is a lane this workspace has already lost:

  * `stored-acmecdnid-bearer-is-a-snapshot` — "4 of 4 tokens live" and every arm 401.
  * `two-identity-negative-is-vacuous-if-the-jar-was-dead` — a 78 B
    VERIFICATION_KEY_IS_INVALID is a LIVE token for the WRONG client, not a wall.
  * `refire-the-root-positive-control-at-the-end-of-a-lane` — `fail=1` means both
    "bad input" and "no session", and a jar dying mid-lane voided five arms.
  * `401-is-a-credential-FAMILY-verdict` — the three-leg baseline none/A/B.

`cbh accounts` already answers "which accounts exist" and, offline, "are the JWTs in
this state file expired". What it cannot answer is the OTHER half: which hosts this
credential has actually been accepted by, which refused it, and when it last worked.
That is in the audit trail — once a row says which identity fired it, which is what
`fired_as` is for (bbcurl and scripts/mcp-gate.py write it from CBH_ACCOUNT /
CBH_BROWSER_ACCOUNT; the field is NOT called `account`, because that key is in the
PII scrub set and the writer masked it).

Reads the engagement's `identity.json`, the per-account state files and the audit
trail across every rotation. Sends nothing, writes nothing, prints no credential
value — names, hosts, statuses and ages only.

    cbh creds                       # engagement from cwd / $CBH_PROJECT
    cbh creds --project standoff365/webmail1
    cbh creds --host cloud.webmail.example  # who answers on this host
    cbh creds --json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

import accounts  # type: ignore  # noqa: E402

try:
    import audit_query  # type: ignore
except Exception:  # noqa: BLE001
    audit_query = None  # type: ignore

STALE_HOURS = 12.0        # a state file older than this is re-fired before it is trusted
ACCEPTED = range(200, 400)


def _hosts(row: Dict) -> List[str]:
    out = []
    for url in (list(row.get("urls") or []) + [row.get("url_effective") or ""]):
        if not url:
            continue
        try:
            h = urlsplit(url).hostname
        except Exception:  # noqa: BLE001
            continue
        if h and h not in out:
            out.append(h)
    return out


def _code(row: Dict) -> int:
    try:
        return int(str(row.get("http_code") or 0) or 0)
    except (TypeError, ValueError):
        return 0


def _ts(row: Dict) -> str:
    return str(row.get("timestamp") or row.get("ts") or "")


def audit_use(engagement: str = "", memdir: Optional[Path] = None) -> Dict[str, Dict]:
    """Per identity: where it was accepted, where refused, when it last fired.

    `fired_as` is only on rows written after 2026-12-12. Rows without it are counted
    once under `"(untagged)"` so a reader never mistakes "the field is young" for
    "this credential was never used".
    """
    out: Dict[str, Dict] = defaultdict(
        lambda: {"requests": 0, "accepted": defaultdict(int), "refused": defaultdict(int),
                 "last": "", "statuses": defaultdict(int)})
    if audit_query is None:
        return out
    for r in audit_query.rows(memdir):
        if engagement and r.get("engagement") != engagement:
            continue
        name = str(r.get("fired_as") or "").strip() or "(untagged)"
        code = _code(r)
        if not code:
            continue
        rec = out[name]
        rec["requests"] += 1
        rec["statuses"][code] += 1
        ts = _ts(r)
        if ts > rec["last"]:
            rec["last"] = ts
        for h in _hosts(r):
            if code in ACCEPTED:
                rec["accepted"][h] += 1
            elif code in (401, 403, 407, 419, 440, 498):
                rec["refused"][h] += 1
    return out


# The pre-`accounts` identity file: one flat credential per engagement, written by
# `cbh identity new`. 12 of the engagements here still have one, and because it has no
# `accounts` map, `cbh accounts list` and the session brief both report "no accounts"
# for an engagement that DOES hold a credential. Those are the ones lanes burn on.
_FLAT_KEYS = ("email", "password", "token", "phone", "provider", "target", "user", "admin")


def flat_identity(eng: Path) -> Optional[Dict]:
    """The legacy flat identity.json as one row, or None. Values are never read out."""
    try:
        doc = accounts._load_identity(eng)   # noqa: SLF001 - same package, one reader
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(doc, dict) or doc.get("accounts"):
        return None
    held = [k for k in _FLAT_KEYS if doc.get(k)]
    if not held:
        return None
    return {
        "name": "(flat identity.json)", "role": str(doc.get("status") or ""),
        "source": str(doc.get("target") or doc.get("url") or doc.get("provider") or ""),
        "created": str(doc.get("created") or ""),
        "held": held,
        "verdict": "LEGACY FLAT FILE",
        "why": ("identity.json holds credential fields but no `accounts` map, so "
                "`cbh accounts`, `bbarm --account` and the browser lane cannot see it. "
                "Register it once: `cbh accounts login <name> --url <login page>` "
                "(or `cbh accounts adopt`), then every lane can name it"),
        "state": False, "tokens": "", "jwt_live": 0, "jwt_dead": 0,
        "requests": 0, "last_fired": "", "accepted_hosts": [], "refused_hosts": [],
        "browser_default": False,
    }


def rows(eng: Path, memdir: Optional[Path] = None) -> List[Dict]:
    reg = accounts.registry(eng)
    use = audit_use(eng.name, memdir)
    default = accounts.default_account(eng)
    out: List[Dict] = []
    for name in sorted(reg):
        row = reg[name] or {}
        fresh = accounts.freshness(eng, name)
        u = use.get(name) or {}
        accepted = sorted((u.get("accepted") or {}).items(), key=lambda kv: -kv[1])
        refused = sorted((u.get("refused") or {}).items(), key=lambda kv: -kv[1])
        verdict, why = _verdict(fresh, u)
        out.append({
            "name": name, "role": row.get("role") or "user",
            "browser_default": name == default,
            # Provenance: where this identity came from. Values are never read.
            "source": row.get("url") or row.get("source") or row.get("provider") or "",
            "created": row.get("created") or "",
            "state": bool(fresh.get("state")), "state_age_h": fresh.get("state_age_h"),
            "cookies": fresh.get("cookies"), "tokens": accounts.token_text(fresh),
            "jwt_live": fresh.get("jwt_live", 0), "jwt_dead": fresh.get("jwt_dead", 0),
            "requests": u.get("requests", 0), "last_fired": u.get("last", ""),
            "accepted_hosts": accepted[:8], "refused_hosts": refused[:8],
            "verdict": verdict, "why": why,
        })
    flat = flat_identity(eng)
    if flat:
        out.append(flat)
    untagged = use.get("(untagged)") or {}
    if untagged.get("requests"):
        out.append({"name": "(untagged)", "role": "", "browser_called": False,
                    "requests": untagged["requests"], "last_fired": untagged.get("last", ""),
                    "accepted_hosts": sorted((untagged.get("accepted") or {}).items(),
                                             key=lambda kv: -kv[1])[:8],
                    "refused_hosts": sorted((untagged.get("refused") or {}).items(),
                                            key=lambda kv: -kv[1])[:8],
                    "verdict": "UNATTRIBUTED",
                    "why": "rows with no `fired_as` — fired before 2026-12-12, by bare "
                           "curl, or by a lane that did not pass --account",
                    "state": False, "source": "", "tokens": "", "jwt_live": 0,
                    "jwt_dead": 0, "browser_default": False})
    return out


def _verdict(fresh: Dict, use: Dict) -> tuple:
    """What a lane may assume about this credential WITHOUT sending a request."""
    if not fresh.get("state"):
        return "NO SESSION", ("no storage state on file — `cbh accounts login <name> "
                              "--url <login page>` before any lane that needs it")
    if fresh.get("jwt_dead") and not fresh.get("jwt_live"):
        return "DEAD", ("every JWT in the state file is past `exp` — a 401 from this "
                        "identity says nothing about authorization")
    age = fresh.get("state_age_h")
    if age is not None and age >= STALE_HOURS:
        return "RE-FIRE FIRST", (f"state is {age:g}h old; a snapshot that parses is not a "
                                 "live session (`stored-acmecdnid-bearer-is-a-snapshot`). Fire "
                                 "the root positive control before the first arm")
    if not use.get("requests"):
        return "UNUSED", ("never fired through the gate under this name — the first arm is "
                          "the positive control, not a test")
    if use.get("accepted"):
        return "LIVE (last proof)", (f"last accepted {use.get('last', '')[:19]} — proof is "
                                     "the LAST re-fire, not this row")
    return "ONLY REFUSED", ("every audited request under this name was refused: before "
                            "reading that as authorization, fire the three-leg baseline "
                            "none / this identity / another (`401 is a credential-FAMILY "
                            "verdict`)")


def host_view(eng: Path, host: str, memdir: Optional[Path] = None) -> Dict:
    use = audit_use(eng.name, memdir)
    out: Dict = {"host": host, "identities": []}
    for name, rec in use.items():
        acc = (rec.get("accepted") or {}).get(host, 0)
        ref = (rec.get("refused") or {}).get(host, 0)
        if acc or ref:
            out["identities"].append({"name": name, "accepted": acc, "refused": ref,
                                      "last": rec.get("last", "")})
    out["identities"].sort(key=lambda d: (-d["accepted"], -d["refused"]))
    return out


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="cbh creds", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--project", default="", help="engagement (default: cwd / $CBH_PROJECT)")
    ap.add_argument("--host", default="", help="who has been accepted or refused on one host")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--memdir", default="")
    a = ap.parse_args(argv)
    memdir = Path(a.memdir) if a.memdir else None

    eng = accounts.engagement_dir(a.project or os.environ.get("CBH_PROJECT", ""))
    if eng is None:
        print("cbh creds: no engagement — run inside Targets/<name>/ or pass "
              "--project <name> (nested names like standoff365/ledger work)", file=sys.stderr)
        return 2

    if a.host:
        view = host_view(eng, a.host, memdir)
        if a.json:
            print(json.dumps(view, indent=2))
            return 0
        print(f"creds on {a.host} — {eng.name}")
        if not view["identities"]:
            print("  no audited request to this host carries an identity tag")
            return 0
        for i in view["identities"]:
            print(f"  {i['name']:<16} accepted {i['accepted']:<5} refused {i['refused']:<5} "
                  f"last {i['last'][:19]}")
        return 0

    data = rows(eng, memdir)
    if a.json:
        print(json.dumps({"engagement": eng.name, "credentials": data}, indent=2))
        return 0
    registered = [d for d in data
                  if d["name"] not in ("(untagged)", "(flat identity.json)")]
    print(f"creds — {eng.name}: {len(registered)} registered identit(ies)")
    if not registered and not data:
        print("  identity.json has no `accounts` map. `cbh identity new <url>` then "
              "`cbh accounts login <name> --url <login page>`; a lead the queue marks "
              "REGISTER FIRST is a lane, not a wait.")
        return 0
    print()
    for d in data:
        head = f"  {d['name']:<16} {d['verdict']}"
        if d.get("browser_default"):
            head += "  [browser]"
        print(head)
        if d.get("held"):
            print(f"        fields on file: {', '.join(d['held'])} (names only)")
        if d.get("role"):
            print(f"        role {d['role']}"
                  + (f"  from {d['source'][:70]}" if d.get("source") else "")
                  + (f"  created {str(d['created'])[:19]}" if d.get("created") else ""))
        bits = []
        if d.get("state_age_h") is not None:
            bits.append(f"state {d['state_age_h']:g}h old")
        if d.get("cookies") is not None:
            bits.append(f"{d['cookies']} cookies")
        if d.get("tokens"):
            bits.append(d["tokens"])
        if bits:
            print("        " + ", ".join(bits))
        if d.get("requests"):
            print(f"        {d['requests']} audited request(s), last {d['last_fired'][:19]}")
        if d.get("accepted_hosts"):
            print("        answers on: "
                  + ", ".join(f"{h} ({n})" for h, n in d["accepted_hosts"]))
        if d.get("refused_hosts"):
            print("        refused by: "
                  + ", ".join(f"{h} ({n})" for h, n in d["refused_hosts"]))
        print(f"        {d['why']}")
    print()
    print("A row here is the OFFLINE reading. Nothing above proves a live session: the "
          "proof is one read-back on the route the lane is about to use, fired again at "
          "the END of the lane. An identity that answers on host A has not been shown to "
          "answer on host B — that is a credential FAMILY question, and the three-leg "
          "baseline (none / A / B) is what settles it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
