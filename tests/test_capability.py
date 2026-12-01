#!/usr/bin/env python3
"""One supply/demand count for the capability graph (engine/capability.py).

Before it, `cbh chain-graph` and `cbh leads` counted the same `**Chain:**` lines two
different ways and said so out loud on the same corpus in the same minute:

    cbh chain-graph:  MISSING `zakupki-authenticated-session` — unblocks 7 item(s)
    cbh leads:        227 workable · 0 wait on an account

These tests pin the rules that settled it.
"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import capability as C  # noqa: E402
import chain_graph  # noqa: E402
import lead_queue as LQ  # noqa: E402


class ChainParsing(unittest.TestCase):
    def test_the_last_chain_line_wins(self):
        text = ("**Chain:** needs `old` · gives `old-gives`\n"
                "## corrected\n"
                "**Chain:** needs `new` · gives `new-gives`\n")
        self.assertEqual(C.chain_parts(text), (["new"], ["new-gives"]))

    def test_nothing_is_a_capability_on_neither_side(self):
        # `needs nothing` was already filtered; `gives nothing` was not, so the literal
        # slug `nothing` sat in `cbh chain-graph`'s `have:` list beside 158 real ones.
        self.assertEqual(C.chain_parts("**Chain:** needs `nothing` · gives `nothing`"),
                         ([], []))

    def test_no_chain_line_is_empty_not_an_error(self):
        self.assertEqual(C.chain_parts("# a write-up with no chain line\n"), ([], []))


class SupplyAndDemand(unittest.TestCase):
    def rows(self, *specs):
        return [{"file": f, "tier": t, "needs": n, "gives": g, "closed": c, "dead": False}
                for f, t, n, g, c in specs]

    def test_a_lead_does_not_supply_but_a_primitive_does(self):
        rows = self.rows(("leads/a.md", "leads", [], ["cap"], False),
                         ("leads/b.md", "leads", ["cap"], [], False))
        have = C.closure(rows)
        self.assertNotIn("cap", have, "a lead's `gives` is a hypothesis, not a holding")
        self.assertIn("cap", C.demand(rows, have))
        rows = self.rows(("primitives/a.md", "primitives", [], ["cap"], False),
                         ("leads/b.md", "leads", ["cap"], [], False))
        have = C.closure(rows)
        self.assertIn("cap", have)
        self.assertEqual(C.demand(rows, have), {})

    def test_a_closed_item_creates_no_demand(self):
        """The half chain_graph had wrong: it counted every annotated item, closed or not."""
        rows = self.rows(("leads/open.md", "leads", ["cap"], [], False),
                         ("leads/done.md", "leads", ["cap"], [], True))
        blocked = C.demand(rows, C.closure(rows))
        self.assertEqual([r["file"] for r in blocked["cap"]], ["leads/open.md"])

    def test_reach_is_transitive(self):
        """`pvz-login-sms-send` gives `pvz-partner-account`, which six items need: the
        direct count said 3 where the real figure was 6."""
        rows = self.rows(("leads/mint.md", "leads", ["sms"], ["account"], False),
                         ("leads/one.md", "leads", ["account"], [], False),
                         ("leads/two.md", "leads", ["account"], [], False))
        have = C.closure(rows)
        self.assertEqual(C.reach(rows, have, "sms"),
                         {"leads/mint.md", "leads/one.md", "leads/two.md"})

    def test_a_closed_item_is_not_reached_either(self):
        rows = self.rows(("leads/mint.md", "leads", ["sms"], ["account"], False),
                         ("leads/done.md", "leads", ["account"], [], True))
        have = C.closure(rows)
        self.assertEqual(C.reach(rows, have, "sms"), {"leads/mint.md"})


class OneCountForBothConsumers(unittest.TestCase):
    """The queue and the graph must not disagree about one engagement's capabilities."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "Targets"
        self.eng = self.root / "p" / "prog"
        for tier in ("leads", "primitives", "findings"):
            (self.eng / tier).mkdir(parents=True)
        (self.eng / "scope.md").write_text("x")
        (self.eng / "primitives" / "have.md").write_text(
            "# P\n\n**Status:** primitive\n**Chain:** needs `nothing` · gives `held-cap`\n")
        (self.eng / "leads" / "mint.md").write_text(
            "# L\n\n**Status:** lead\n**Chain:** needs `held-cap` · gives `missing-cap`\n")
        (self.eng / "leads" / "blocked.md").write_text(
            "# L\n\n**Status:** lead\n**Chain:** needs `missing-cap` · gives `x`\n")
        (self.eng / "leads" / "closed.md").write_text(
            "# L\n\n**Status:** REFUTED (2026-11-01)\n**Chain:** needs `missing-cap`\n")

    def test_the_graph_counts_only_the_open_blocked_item(self):
        res = chain_graph.analyse(chain_graph.load(self.eng))
        self.assertIn("held-cap", res["have"])
        missing = {m["cap"]: m for m in res["missing"]}
        self.assertIn("missing-cap", missing)
        self.assertEqual(missing["missing-cap"]["unblocks"], ["leads/blocked.md"])

    def test_the_queue_gives_the_supplying_lane_the_bonus(self):
        from unittest import mock
        with mock.patch.object(LQ, "_targets_root", lambda: self.root):
            q = LQ.scan(self.eng)
        rows = {r["file"]: r for r in q["open"]}
        self.assertEqual(rows["leads/mint.md"]["unblocks"], 1)
        self.assertEqual(rows["leads/mint.md"]["unblocks_reward"],
                         rows["leads/blocked.md"]["reward"])
        self.assertNotIn("unblocks", rows["leads/blocked.md"])

    def test_both_walk_the_same_files(self):
        graph_files = {r["file"] for r in chain_graph.load(self.eng)}
        queue_files = {r["file"] for r in C.item_rows(self.eng, closed_of=LQ._is_closed)}
        self.assertEqual(graph_files, queue_files)


if __name__ == "__main__":
    unittest.main()


class LenientChainMarker(unittest.TestCase):
    """An unbolded `Chain:` line is the same annotation.

    `lead_queue` required `^\\*\\*Chain:\\*\\*` while `chain_graph` accepted `^\\**Chain:\\**`,
    so nine items in this corpus carried an annotation the GRAPH read and the QUEUE could
    not see — including `portal_rambler/primitives/comments-api-accepts-x-account-rsid.md`,
    whose class and reward band came out of its `gives` slugs once the queue could read
    them (300,000, not the title's guess).
    """

    def test_bold_is_optional(self):
        self.assertEqual(C.chain_parts("Chain: needs `a` · gives `b`"), (["a"], ["b"]))
        self.assertEqual(C.chain_parts("**Chain:** needs `a` · gives `b`"), (["a"], ["b"]))
        self.assertEqual(C.chain_parts("*Chain:* needs `a` · gives `b`"), (["a"], ["b"]))

    def test_the_queue_and_the_graph_use_the_same_marker(self):
        import lead_queue  # noqa: PLC0415
        self.assertIs(lead_queue.capability.CHAIN_RE, C.CHAIN_RE)
