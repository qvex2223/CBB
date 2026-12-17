#!/usr/bin/env python3
"""chain_graph — which missing capability unlocks the most of what we already have.

Written 2026-10-20. On bluemart, ~6 primitives were each stuck on the same missing
precondition ("content on some *.acme.com origin"), and nobody saw it until every
file was read by hand. This makes that visible from the files themselves.

Any lead / primitive / finding may carry one line:

    **Chain:** needs `cap-a`, `cap-b` · gives `cap-c`

Capabilities are free-form slugs; reuse the same slug across files. The graph:
  * a capability is HAVE when some findings/ or primitives/ file gives it and that
    file is not itself waiting on a missing capability;
  * every needed capability that is not HAVE is MISSING;
  * MISSING capabilities are ranked by how many items they unblock (directly and
    through what those items then give), with the files that could supply them.

usage: chain_graph.py [<engagement dir>] [--json]
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path



# The chain grammar, the NO_NEED table, `_parse` and `is_dead` now live in
# `engine/capability.py`, which `engine/lead_queue.py` reads too: the graph and the queue
# were counting the same `**Chain:**` lines two different ways, and on acmeshop the graph
# said `zakupki-authenticated-session` unblocks 7 items while the queue said nothing waited
# on an account. Imported under their old names so every caller and test keeps working.
from capability import (  # noqa: E402
    CAP_RE,
    CHAIN_RE,
    DEAD_WORDS,
    NO_NEED,
    PHRASE_DEAD_WORDS,
    VERDICT_DEAD_WORDS,
    _parse,
    chain_line,
    chain_parts,
    closure as _closure,
    demand as _demand,
    is_dead,
    item_rows,
    reach as _reach,
    TIERS,
)

# `_tier_files` lived here and globbed `*.md` plus `README.md`/`finding.md` itself — a second
# definition of what an item is, beside `engine/funnel.py`, which AGENTS.md names as the only
# one ("read by lead_queue and stop_gate both, so a count and a queue cannot disagree").
# `capability.item_rows` reads funnel, so the graph and the queue now walk the same files.
def load(eng: Path, include_dead: bool = False):
    """Annotated items of one engagement, with `closed` filled in by the queue's reader.

    The closure flag is what keeps a dead-weight item out of the demand count: a CLOSED
    lead is not going to be worked, so its `needs` must not rank a capability that would
    unblock nothing. `lead_queue._is_closed` is the one place that knows what a closure
    banner looks like in this workspace, in all five of its spellings, so it is borrowed
    rather than re-implemented (the import is local: nothing else here needs the queue).

    A PARKED item is held back for exactly the same reason and must not rank a capability
    either. It is open, so `_is_closed` says nothing about it, and until 2026-12-15 the graph
    counted its `needs` in full: `teams-session-aimsid` kept printing as the top gap at
    "unblocks 5 item(s), score 7" while every item behind it carried `**Park:** out-of-scope`,
    because the Teams `aimsid` mint needs a corporate tenant outside the programme's wildcards.
    That sent two lanes at a capability nobody can obtain -- the second spent 27 requests only
    to re-establish that it is unreachable -- while `cbh leads`, which DOES grade the
    declaration, read 3 workable in the same minute. `lead_queue._holds_back` is the one place
    that knows what a declaration looks like, so it is borrowed the same way. A parked item is
    treated as closed FOR DEMAND ONLY: `closure` still reads its `gives`, because a capability
    it already proved stays proven whatever holds the item back.
    """
    try:
        from lead_queue import _holds_back, _is_closed  # noqa: PLC0415
    except Exception:  # noqa: BLE001 - the graph still works without the flag
        return item_rows(eng, closed_of=None, include_dead=include_dead)

    def _closed_or_parked(text: str):
        return _is_closed(text) or _holds_back(text, eng)

    return item_rows(eng, closed_of=_closed_or_parked, include_dead=include_dead)


def analyse(items):
    """have / missing / unblocks, all three from `engine/capability.py`."""
    have = _closure(items)
    blocked = _demand(items, have)
    missing = {cap: {"cap": cap, "unblocks": [r["file"] for r in rows], "suppliers": []}
               for cap, rows in blocked.items()}
    for it in items:
        for g in it["gives"]:
            if g in missing:
                missing[g]["suppliers"].append(it["file"])
    tier_of = {it["file"]: TIERS[it["tier"]] for it in items}
    for m in missing.values():
        r = _reach(items, have, m["cap"])
        m["reach"] = sorted(r)
        m["score"] = sum(tier_of[f] for f in r)
    ranked = sorted(missing.values(), key=lambda m: (-m["score"], m["cap"]))
    return {"have": sorted(have), "missing": ranked, "annotated": len(items)}


OPERATOR_CAP = re.compile(r"^(programme-approval|program-approval|operator)-")


def _no_supplier(cap: str) -> str:
    if OPERATOR_CAP.match(cap):
        return "(operator action — ask the programme / the operator; see Targets/OPERATOR-QUEUE.md)"
    return "(nothing on file supplies it — finding it is the next hunt)"


def brief_line(eng: Path) -> str:
    res = analyse(load(eng))
    if not res["missing"]:
        return ""
    top = res["missing"][0]
    who = ", ".join(Path(f).stem for f in top["suppliers"][:2]) or _no_supplier(top["cap"])
    return (f"CHAIN HUB: `{top['cap']}` would unblock {len(top['reach'])} item(s) "
            f"— supplier: {who}  (cbh chain-graph)")


def _resolve_engagement(argv) -> Path | None:
    """Resolve the engagement folder from argv, then $CBH_PROJECT, then the cwd.

    The value can arrive as a bare positional or as `--project <name>` / `--project=<name>`,
    and in either form it is usually an engagement NAME (`standoff365/webmail1`) rather than
    a usable path. Taken literally that is a RELATIVE path which only resolves when the cwd
    happens to be the `Targets` root, so `cbh chain-graph --project standoff365/webmail1`
    printed `webmail1: 0 annotated item(s) · have: -` while `CBH_PROJECT=standoff365/webmail1
    cbh chain-graph` printed 127 items (reported by a scout lane 2026-11-13). That is the
    dangerous shape: the RIGHT project name beside a zero reads as "nothing is annotated"
    rather than "I could not find this folder", and a reader then concludes the chain graph
    is empty and stops annotating. Worse, the old code stripped every `--*` token but kept
    `--project`'s value as a positional, so naming the flag was what broke it.

    Anchoring a name against the workspace `Targets` root is already solved once, in
    `pacing.find_project_dir` for $CBH_PROJECT, including the nested `platform/program`
    layout. A name is therefore delegated to it instead of being re-resolved here. Returns
    None when nothing resolves, so the caller can say so instead of printing a zero.
    """
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from pacing import find_project_dir  # noqa: PLC0415 - sibling module

    cand = None
    skip = False
    for i, a in enumerate(argv):
        if skip:
            skip = False
            continue
        if a == "--project":
            cand = argv[i + 1] if i + 1 < len(argv) else None
            skip = True
        elif a.startswith("--project="):
            cand = a.split("=", 1)[1]
        elif not a.startswith("--") and cand is None:
            cand = a

    if cand:
        direct = Path(cand)
        if direct.is_dir():
            return direct
        # A name, not a path: anchor it exactly as $CBH_PROJECT is anchored.
        prev = os.environ.get("CBH_PROJECT")
        os.environ["CBH_PROJECT"] = cand
        try:
            found = find_project_dir()
        finally:
            if prev is None:
                os.environ.pop("CBH_PROJECT", None)
            else:
                os.environ["CBH_PROJECT"] = prev
        return found  # may be None -> caller reports it
    return find_project_dir() or Path.cwd()


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    eng = _resolve_engagement(argv)
    if eng is None or not eng.is_dir():
        named = next((a.split("=", 1)[1] for a in argv if a.startswith("--project=")), None)
        if named is None:
            rest = [a for a in argv if not a.startswith("--")]
            named = rest[0] if rest else "(none)"
        print(f"chain-graph: no engagement folder for {named!r} — "
              f"expected a directory inside Targets/ (try `cbh chain-graph` from inside the "
              f"engagement, or CBH_PROJECT=<platform>/<program>)", file=sys.stderr)
        return 2
    res = analyse(load(eng))
    if "--json" in argv:
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    print(f"{eng.name}: {res['annotated']} annotated item(s) · have: {', '.join(res['have']) or '—'}")
    if not res["missing"]:
        print("no missing capability (or nothing annotated — add `**Chain:** needs `x` · gives `y`` lines)")
    for m in res["missing"]:
        print(f"\nMISSING `{m['cap']}` — unblocks {len(m['reach'])} item(s), score {m['score']}")
        for f in m["reach"]:
            print(f"   unblocks  {f}")
        for f in m["suppliers"] or [_no_supplier(m["cap"])]:
            print(f"   supplier  {f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
