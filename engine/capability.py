#!/usr/bin/env python3
"""capability — ONE supply/demand count for the capability graph.

`engine/chain_graph.py` (what is missing, what it would unblock) and
`engine/lead_queue.py` (which lane to hand a worker) both read the same
`**Chain:** needs `a` · gives `b`` lines, and until 2026-11-26 each counted them its own
way. On acmeshop, at the same moment, on the same corpus:

    cbh chain-graph:  MISSING `zakupki-authenticated-session` — unblocks 7 item(s)
    cbh leads:        227 workable · 0 wait on an account

Twenty-one items were blocked on three credentials; the queue, which is what a worker is
actually handed, said nothing waited on anything. Two counts of one fact is one count too
many — the same lesson `engine/funnel.py` carries for what an ITEM is ("read by lead_queue
and stop_gate both, so a count and a queue cannot disagree"). This module is that lesson
applied to what an item NEEDS and GIVES.

The rules, each with the measurement that produced it:

  * The item's CURRENT chain line is the LAST one; a later line supersedes an earlier one
    and is never added to it. yolk-lk 2026-10-28: a first line written as prose inside the
    backticks, corrected in an appended `## UPDATE` block, dropped the strongest capability
    on the engagement. paywallet 2026-11-26: reading BOTH lines of
    `merchant-registration-flow-bypass` — whose second line sits under "Chain line corrected
    2026-10-30 — both halves of the old one were false" — resurrected a capability the file
    disowns and promoted the lead to the top of that engagement's queue on it.
  * A LEAD never supplies. A lead is a hypothesis; its `gives` is what it would supply once
    proven, which is why `lead_queue` gives the LANE that would supply a missing capability
    a share of what it would free, while the capability itself stays missing.
  * A dead item supplies nothing (`is_dead`, with its own false-positive history below), and
    a REMEDIATED finding supplies nothing either — the vendor fixed it.
  * A CLOSED item creates no demand. It is not going to be worked, so its `needs` must not
    rank a capability that would unblock nothing. This is the half `chain_graph` had wrong:
    it counted every annotated item, closed or not, in `unblocks`.
  * What an item IS comes from `engine/funnel.py` — flat `<slug>.md`, `<slug>/README.md`,
    `<slug>/<one>.md`, never the tier's own README.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import funnel  # noqa: E402

TIERS = {"findings": 3, "primitives": 2, "leads": 1}
# Tiers whose `gives` is a capability the engagement HOLDS. A lead's is a hypothesis.
SUPPLYING_TIERS = ("findings", "primitives")
CHAIN_RE = re.compile(r"^\**Chain:\**\s*(.*)$", re.I | re.M)
CAP_RE = re.compile(r"`([a-z0-9][a-z0-9._-]*)`")

# "needs `nothing`" is this workspace's own convention for an item that is already closed or
# needs no further capability, and it was being counted as a capability nobody supplies: on
# yolk-lk 2026-10-28 the literal `nothing` ranked third in the hub, "unblocking" three closed
# leads. These spellings mean "no need", so they parse to an empty needs list.
NO_NEED = {"nothing", "none", "nothing-more", "nothing-else", "nothing-we-do-not-have",
           "nothing-further", "n-a", "na"}



def _parse(line: str):
    needs, gives = [], []
    for part in re.split(r"\s*[·|;]\s*", line):
        low = part.strip().lower()
        caps = CAP_RE.findall(part)
        if low.startswith("needs"):
            needs += [c for c in caps if c.lower() not in NO_NEED]
        elif low.startswith("gives"):
            gives += caps
    return needs, gives



# A refuted item keeps its `Chain:` line -- the record of a kill is kept, not deleted -- so
# without this the graph goes on treating a dead primitive as a live supplier of capabilities
# and ranks the chains built on it. Only a dedicated marker counts, never prose: a `Status:`
# line whose value carries one of these words, a `Chain:` line that is literally DEAD, or a
# heading that opens with SUPERSEDED.
# Deliberately NOT in this list, both tried and rejected:
#   "NOT A FINDING" -- the primitives/ template header itself reads "Still not a finding",
#     so it would have killed every item written to the house style. That is live-but-
#     unproven, which is the whole point of the tier.
#   "MOOT" -- in a Status line it as often means "the blocker is moot" (the item got MORE
#     alive) as "the item is moot". Ambiguous, so it is not a marker.
# An item that really is dead says DEAD or REFUTED; both are cheap to write.
#
# REMEDIATION is a SEPARATE state from refutation, and leaving it out cost a real ranking
# distortion (Acmeshop, 2026-11-05): a confirmed XSS on a trusted origin was submitted,
# reproduced by the vendor and PATCHED, yet its `findings/` file still carried
# `gives xss-on-trusted-origin`, so the graph listed that capability under `have:` and ranked
# everything downstream of it -- including a 1,000,000 RUB account-takeover scenario -- as
# already unblocked. The damage is the inverse of the refuted-lead case: the graph
# UNDER-ranks hunting for a new instance of the capability you just lost. A fixed finding was
# never wrong, so it must not be marked REFUTED; it simply no longer supplies anything.
#
# Only unambiguous PHRASES are markers here. Bare "FIXED" and "PATCHED" were tried and
# rejected: `is_dead` substring-matches the Status value, so "the guard is broken, not fixed"
# and "Status: primitive -- unpatched" would both kill a live item.
REMEDIATED_WORDS = ("REMEDIATED", "FIXED BY VENDOR", "PATCHED BY VENDOR", "FIX CONFIRMED")
# A bare word like REFUTED/DEAD/KILLED is ordinary narrative vocabulary in these write-ups --
# "hypothesis REFUTED" about ONE arm, "not a dead host", "capability proven, impact REFUTED" --
# so matching it anywhere in the Status value kills live items. Measured 2026-11-13 on
# redprog/brandb: 47 items flagged dead, >=6 of them false, including a primitive whose status
# said "stands PROVEN and keeps supplying" three slugs and a STALLED lead that said "not a
# dead host". The same hazard was already recognised for FIXED/PATCHED just above and solved
# by requiring a PHRASE; it was never applied to these. So: bare verdict words match only as
# the LEADING token of the Status value, phrases match anywhere (a phrase cannot be negated,
# which is the property the comment above relies on).
VERDICT_DEAD_WORDS = ("DEAD", "REFUTED", "KILLED", "SUPERSEDED", "WITHDRAWN")
PHRASE_DEAD_WORDS = ("CLOSED NEGATIVE", *REMEDIATED_WORDS)
DEAD_WORDS = (*VERDICT_DEAD_WORDS, *PHRASE_DEAD_WORDS)
# Where the verdict token ends: a date, a dash, a bullet, a colon or a comma starts the prose.
_VERDICT_HEAD_RE = re.compile(r"^[^(\[\u2014\u2013:;,.\u00b7|]+")
STATUS_RE = re.compile(r"^\**Status:?\**:?\s*(.+)$", re.I | re.M)
DEAD_HEADING_RE = re.compile(r"^#+\s*\**(?:SUPERSEDED|DEAD|REFUTED|KILLED)\b", re.I | re.M)


def is_dead(text: str, chain_line: str = "") -> bool:
    """True when the item itself says it is refuted, superseded or dead."""
    if DEAD_HEADING_RE.search(text):
        return True
    if chain_line.strip().upper().lstrip("*").startswith("DEAD"):
        return True
    for m in STATUS_RE.finditer(text):
        value = m.group(1).upper()
        if any(w in value for w in PHRASE_DEAD_WORDS):
            return True
        head = _VERDICT_HEAD_RE.match(value.strip().lstrip("*").strip())
        head = head.group(0).strip() if head else ""
        if any(head.startswith(w) for w in VERDICT_DEAD_WORDS):
            return True
    return False



def chain_parts(text: str) -> tuple[list[str], list[str]]:
    """(needs, gives) off the item's CURRENT chain line, or ([], []) when it has none."""
    lines = CHAIN_RE.findall(text)
    if not lines:
        return [], []
    needs, gives = _parse(lines[-1])
    # `gives nothing` is the same convention as `needs nothing` and was filtered on the needs
    # side only, so the literal slug `nothing` sat in `cbh chain-graph`'s `have:` list — a
    # capability nobody means, printed beside 158 real ones.
    gives = [c for c in gives if c.lower() not in NO_NEED]
    return list(dict.fromkeys(needs)), list(dict.fromkeys(gives))


def chain_line(text: str) -> str:
    lines = CHAIN_RE.findall(text)
    return lines[-1] if lines else ""


def item_rows(eng: Path, *, closed_of=None, include_dead: bool = False) -> list[dict]:
    """Every annotated item of one engagement, as graph input.

    `closed_of(text)` decides whether an item is closed; the default treats nothing as
    closed, so a caller that does not care (chain_graph's `--json`, for instance) sees the
    whole corpus. `lead_queue` passes its own banner reader, which is the one place in the
    workspace that knows what a closure looks like.
    """
    rows: list[dict] = []
    for tier in TIERS:
        d = eng / tier
        if not d.is_dir():
            continue
        for f in funnel.tier_items(d):
            text = f.read_text(encoding="utf-8", errors="replace")
            line = chain_line(text)
            if not line:
                continue
            dead = is_dead(text, line)
            if dead and not include_dead:
                continue
            needs, gives = chain_parts(text)
            rows.append({"file": f.relative_to(eng).as_posix(), "tier": tier,
                         "needs": needs, "gives": gives, "dead": dead,
                         "closed": bool(closed_of(text)) if closed_of else False})
    return rows


def closure(rows: list[dict]) -> set[str]:
    """Capabilities the engagement HOLDS: what a supplying tier gives once its own needs
    are met, followed transitively."""
    have: set[str] = set()
    changed = True
    while changed:
        changed = False
        for r in rows:
            if r["tier"] not in SUPPLYING_TIERS:
                continue
            if all(n in have for n in r["needs"]) and not set(r["gives"]) <= have:
                have |= set(r["gives"])
                changed = True
    return have


def demand(rows: list[dict], have: set[str]) -> dict[str, list[dict]]:
    """{missing capability: the OPEN items blocked on it}."""
    out: dict[str, list[dict]] = {}
    for r in rows:
        if r["closed"]:
            continue
        for cap in r["needs"]:
            if cap in have:
                continue
            out.setdefault(cap, []).append(r)
    return out


def reach(rows: list[dict], have: set[str], cap: str) -> set[str]:
    """Files unblocked by `cap`, including the ones those files then unblock.

    The transitive half is the point: on acmeshop `pvz-login-sms-send` gives
    `pvz-partner-account`, which six further items need, so counting only the directly
    blocked items reported 3 where the real figure was 8.
    """
    seen: set[str] = set()
    got = have | {cap}
    progress = True
    while progress:
        progress = False
        for r in rows:
            if r["file"] in seen or r["closed"]:
                continue
            if all(n in got for n in r["needs"]) and any(n == cap or n in got - have
                                                         for n in r["needs"]):
                seen.add(r["file"])
                got |= set(r["gives"])
                progress = True
    return seen


__all__ = ["TIERS", "SUPPLYING_TIERS", "CHAIN_RE", "CAP_RE", "NO_NEED", "DEAD_WORDS",
           "chain_parts", "chain_line", "is_dead", "item_rows", "closure", "demand", "reach"]
