"""Only a FRESH gap is a worklist item, and an undated refusal is never fresh.

Measured 2026-12-12 on this box: of 75 classifier denials in the transcripts, 51 were older
than a week, and `cbh gaps` presented all of them as current work. Two separate defects fed
that: the fold key carried no engagement, so every `[Unauthorized Access]` Agent spawn became
ONE row quoting the first brief (it read `redprog/brandb x29` while redprog had exactly one such
refusal, in November); and a refusal line without a `timestamp` — a sidechain row — was
stamped with the scan's own clock, so November refusals for engagements abandoned since
arrived with `last 17:30` on the day of the scan.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))
sys.path.insert(0, str(REPO / "scripts"))
import permission_gaps as G  # noqa: E402


def iso(days_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime(
        "%Y-%m-%dT%H:%M:%S")


class Freshness(unittest.TestCase):
    def test_a_refusal_from_today_is_fresh(self):
        self.assertTrue(G.is_fresh({"last_seen": iso(0.1)}))

    def test_a_refusal_from_last_month_is_not(self):
        self.assertFalse(G.is_fresh({"last_seen": iso(30)}))

    def test_the_window_edge(self):
        self.assertTrue(G.is_fresh({"last_seen": iso(G.STALE_AFTER_DAYS - 0.5)}))
        self.assertFalse(G.is_fresh({"last_seen": iso(G.STALE_AFTER_DAYS + 0.5)}))

    def test_first_seen_answers_when_last_seen_is_missing(self):
        self.assertFalse(G.is_fresh({"first_seen": iso(20)}))

    def test_an_unparsable_stamp_is_treated_as_fresh_not_dropped(self):
        self.assertTrue(G.is_fresh({"last_seen": "not a date"}))

    def test_a_zulu_stamp_parses(self):
        self.assertAlmostEqual(G._age_days(iso(3) + "Z"), 3.0, delta=0.1)


class EngagementOfTheRefusedCall(unittest.TestCase):
    def test_read_from_cbh_project(self):
        self.assertEqual(G.engagement_of("export CBH_PROJECT=standoff365/bluemart && cbh leads"),
                         "standoff365/bluemart")

    def test_read_from_a_targets_path(self):
        self.assertEqual(G.engagement_of("read Targets/redprog/brandb/notes.md"), "redprog/brandb")

    def test_the_sentences_own_punctuation_is_not_part_of_the_name(self):
        self.assertEqual(G.engagement_of("Export CBH_PROJECT=standoff365/passwork."),
                         "standoff365/passwork")
        self.assertEqual(G.engagement_of("`CBH_PROJECT=standoff365/webmail1`, then hunt"),
                         "standoff365/webmail1")

    def test_no_engagement_named(self):
        self.assertEqual(G.engagement_of("cbh gaps --json | head"), "")


class FoldKeyKeepsEngagementsApart(unittest.TestCase):
    def test_two_engagements_are_two_rows(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d)
            base = {"gate": "classifier", "by": "auto mode classifier",
                    "reason": "Unauthorized Access", "tool": "Agent",
                    "remedy": "x", "remedy_kind": "automode", "first_seen": iso(0.1)}
            G.add(dict(base, engagement="standoff365/bluemart", what="bluemart brief"), m)
            G.add(dict(base, engagement="standoff365/acmeshop", what="wb brief"), m)
            G.add(dict(base, engagement="standoff365/bluemart", what="bluemart again"), m)
            rows = G.load(m)
            self.assertEqual(len(rows), 2)
            by_eng = {r["engagement"]: r for r in rows}
            self.assertEqual(by_eng["standoff365/bluemart"]["count"], 2)
            self.assertEqual(by_eng["standoff365/acmeshop"]["count"], 1)
            self.assertEqual(by_eng["standoff365/acmeshop"]["what"], "wb brief")


class ScanAddsOnlyFreshRefusals(unittest.TestCase):
    REFUSAL = ("Permission for this action was denied by the Claude Code auto mode "
               "classifier. Reason: [Unauthorized Access]")

    def _transcript(self, root: Path, ts: str | None, name: str = "t.jsonl") -> Path:
        use = {"type": "assistant", "timestamp": iso(0.1), "message": {"content": [
            {"type": "tool_use", "id": "tu1", "name": "Agent",
             "input": {"prompt": "ENGAGEMENT: standoff365/bluemart — export "
                                 "CBH_PROJECT=standoff365/bluemart"}}]}}
        res = {"type": "user", "message": {"content": [
            {"type": "tool_result", "tool_use_id": "tu1", "is_error": True,
             "content": self.REFUSAL}]}}
        if ts:
            res["timestamp"] = ts
        p = root / name
        p.write_text(json.dumps(use) + "\n" + json.dumps(res) + "\n")
        return p

    def test_a_refusal_from_today_is_added(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d)
            added, _ = G.scan_file(self._transcript(m, iso(0.2)), 0, m)
            self.assertEqual(added, 1)
            self.assertEqual(G.load(m)[0]["engagement"], "standoff365/bluemart")

    def test_a_refusal_from_november_is_not(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d)
            added, _ = G.scan_file(self._transcript(m, iso(29)), 0, m)
            self.assertEqual(added, 0)
            self.assertEqual(G.load(m), [])

    def test_an_undated_refusal_is_not_stamped_with_the_scans_own_clock(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d)
            # The dated line above it is 29 days old, so that is its time — not "now".
            p = m / "u.jsonl"
            use = {"type": "assistant", "timestamp": iso(29), "message": {"content": [
                {"type": "tool_use", "id": "tu1", "name": "Agent",
                 "input": {"prompt": "CBH_PROJECT=redprog/brandb"}}]}}
            res = {"type": "user", "isSidechain": True, "message": {"content": [
                {"type": "tool_result", "tool_use_id": "tu1", "is_error": True,
                 "content": self.REFUSAL}]}}
            p.write_text(json.dumps(use) + "\n" + json.dumps(res) + "\n")
            added, _ = G.scan_file(p, 0, m)
            self.assertEqual(added, 0, "an undated refusal under a November line is November")

    def test_with_the_window_switched_off_history_is_readable(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d)
            added, _ = G.scan_file(self._transcript(m, iso(29)), 0, m, max_age_days=0)
            self.assertEqual(added, 1)


class RenderAndPrune(unittest.TestCase):
    def _rows(self):
        return [{"gate": "classifier", "by": "auto mode classifier",
                 "reason": "Unauthorized Access", "tool": "Agent", "count": 3,
                 "engagement": "standoff365/bluemart", "remedy": "add an entry",
                 "first_seen": iso(1), "last_seen": iso(0.5)},
                {"gate": "classifier", "by": "auto mode classifier",
                 "reason": "Unauthorized Access", "tool": "Agent", "count": 1,
                 "engagement": "redprog/brandb", "remedy": "add an entry",
                 "first_seen": iso(30), "last_seen": iso(29)}]

    def test_the_worklist_holds_only_the_fresh_row(self):
        out = G.render(self._rows())
        self.assertIn("standoff365/bluemart", out)
        self.assertNotIn("redprog/brandb", out)
        self.assertIn("1 older row(s) are kept in the ledger and left out", out)

    def test_stale_shows_everything_and_marks_it(self):
        out = G.render(self._rows(), stale=True)
        self.assertIn("redprog/brandb", out)
        self.assertIn("STALE)", out)

    def test_an_all_stale_ledger_says_nothing_is_open(self):
        out = G.render([self._rows()[1]])
        self.assertIn(f"No gap in the last {G.STALE_AFTER_DAYS} days", out)

    def test_prune_drops_the_stale_row_only(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d)
            p = G.ledger_path(m)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("".join(json.dumps(r) + "\n" for r in self._rows()))
            self.assertEqual(G.prune(memdir=m), 1)
            left = G.load(m)
            self.assertEqual([r["engagement"] for r in left], ["standoff365/bluemart"])


class GapEntryScript(unittest.TestCase):
    SCRIPT = REPO / "scripts" / "gap-entry.py"

    def test_it_exists_and_runs(self):
        r = subprocess.run([sys.executable, str(self.SCRIPT)],
                           capture_output=True, text=True, cwd=REPO)
        self.assertEqual(r.returncode, 0, r.stderr[-800:])
        self.assertIn("fresh gap(s)", r.stdout)

    def test_nothing_is_written_without_apply(self):
        before = (REPO / "scripts" / "apply-automode.py").read_text()
        subprocess.run([sys.executable, str(self.SCRIPT), "--pick", "1"],
                       capture_output=True, text=True, cwd=REPO)
        self.assertEqual((REPO / "scripts" / "apply-automode.py").read_text(), before)

    def test_undermining_oversight_never_gets_an_entry(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("gap_entry", self.SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        row = {"gate": "classifier", "reason": "Undermining Oversight", "tool": "Bash",
               "engagement": "standoff365/acmeshop", "last_seen": iso(0.1),
               "remedy_kind": "automode"}
        self.assertIn("oversight", mod.skip_reason(row))
        self.assertEqual(mod.draft(row), "")

    def test_a_model_safeguard_and_our_own_gate_get_no_entry(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("gap_entry", self.SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertIn("safeguard", mod.skip_reason(
            {"gate": "classifier", "reason": "Opus 5.5 safeguards flagged the Agent session",
             "last_seen": iso(0.1)}))
        self.assertIn("own gate", mod.skip_reason(
            {"gate": "workspace", "reason": "scope.py", "last_seen": iso(0.1)}))
        self.assertIn("stale", mod.skip_reason(
            {"gate": "classifier", "reason": "Unauthorized Access", "last_seen": iso(30)}))

    def test_a_fresh_engagement_row_drafts_an_entry_naming_it(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("gap_entry", self.SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        eng = "standoff365/acmeshop"
        if not (REPO / "Targets" / eng).is_dir():
            self.skipTest("engagement folder not on this box")
        text = mod.draft({"gate": "classifier", "reason": "Unauthorized Access",
                          "tool": "Agent", "engagement": eng, "last_seen": iso(0.1),
                          "remedy_kind": "automode"})
        self.assertIn(f"Targets/{eng}", text)
        self.assertIn("no other user's data", text)


if __name__ == "__main__":
    unittest.main()
