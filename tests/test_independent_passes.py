#!/usr/bin/env python3
"""Independent passes: coverage is the union over passes, and the gate does not let a
hunt stop while a new pass still adds something.

These are synthetic pass records — no agent runs here. What they pin:

  * the union and "what did the newest pass add" arithmetic (engine/coverage.py);
  * attribution of audit rows and funnel items to a pass (tag first, window second);
  * the stop rule (engine/stop_gate.py): N passes complete AND the newest added nothing;
  * with `passes` unset, `assess()` is exactly what it was — no new key, same verdict.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))

import stop_gate as SG  # noqa: E402

CV = SG._coverage_module()


def _rec(pid, findings=(), coverage=(), status="complete", finished=None, **kw):
    r = {"pass": pid, "status": status, "findings": list(findings),
         "coverage": list(coverage)}
    if finished is not None:
        r["finished"] = finished
    r.update(kw)
    return r


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.memdir = self.root / "hunt-memory"
        self.memdir.mkdir()
        self.project = self.root / "Targets" / "acme"
        (self.project / "findings").mkdir(parents=True)
        (self.project / "leads").mkdir()
        self._env = dict(os.environ)
        os.environ["CBH_MEMORY_DIR"] = str(self.memdir)
        os.environ.pop("CBH_PASS", None)
        self.addCleanup(self._restore)

    def _restore(self):
        os.environ.clear()
        os.environ.update(self._env)
        self.tmp.cleanup()

    def _profile(self, **kw):
        (self.project / "profile.json").write_text(json.dumps(kw))

    def _passes(self, *records):
        with (self.project / "passes.jsonl").open("a") as fh:
            for r in records:
                fh.write((r if isinstance(r, str) else json.dumps(r)) + "\n")

    def _audit(self, rows):
        with (self.memdir / "audit.jsonl").open("a") as fh:
            for r in rows:
                r.setdefault("engagement", "acme")
                r.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
                fh.write(json.dumps(r) + "\n")


# --------------------------------------------------------------------- the union
class Union(unittest.TestCase):
    def test_third_pass_that_adds_nothing_is_reported_as_adding_nothing(self):
        u = CV.pass_union([
            _rec("p1", ["idor|a/u/{id}"], ["a/u/{id}|second-input"]),
            _rec("p2", ["idor|a/u/{id}", "ssrf|a/img"], ["a/img|second-input"]),
            _rec("p3", ["ssrf|a/img"], ["a/u/{id}|second-input"]),
        ])
        self.assertEqual(u["passes"], 3)
        self.assertEqual([p["adds"] for p in u["per_pass"]], [True, True, False])
        self.assertFalse(u["last_adds"])
        self.assertEqual(u["findings_union"], ["idor|a/u/{id}", "ssrf|a/img"])
        self.assertEqual(u["coverage_union"], 2)
        self.assertEqual(u["best_single_pass_findings"], 2)
        self.assertEqual(u["union_gain_over_best_pass"], 0)

    def test_union_beats_every_single_pass_when_passes_disagree(self):
        u = CV.pass_union([_rec("p1", ["a", "b"]), _rec("p2", ["c"]), _rec("p3", ["b", "d"])])
        self.assertEqual(len(u["findings_union"]), 4)
        self.assertEqual(u["union_gain_over_best_pass"], 2)

    def test_new_coverage_alone_counts_as_adding(self):
        u = CV.pass_union([_rec("p1", ["a"], ["x|method"]), _rec("p2", ["a"], ["y|method"])])
        self.assertTrue(u["last_adds"])
        self.assertEqual(u["per_pass"][1]["new_findings"], [])
        self.assertEqual(u["per_pass"][1]["new_coverage"], 1)

    def test_no_passes(self):
        u = CV.pass_union([])
        self.assertEqual(u["passes"], 0)
        self.assertFalse(u["last_adds"])


class Loading(_Tmp):
    def test_only_complete_records_count_and_a_rerecorded_id_replaces_the_old(self):
        self._passes(_rec("p1", ["a"], finished="2026-12-01T10:00:00+00:00"),
                     _rec("p2", ["b"], status="running"),
                     "not json {",
                     {"no": "id"},
                     _rec("p3", ["c"], status="aborted"),
                     _rec("p1", ["a", "z"], finished="2026-12-01T10:00:00+00:00"))
        got = CV.load_passes(self.project)
        self.assertEqual([r["pass"] for r in got], ["p1"])
        self.assertEqual(got[0]["findings"], ["a", "z"])

    def test_order_is_by_finish_time_not_by_line(self):
        self._passes(_rec("late", ["a"], finished="2026-12-02T00:00:00Z"),
                     _rec("early", ["b"], finished="2026-12-01T00:00:00Z"))
        self.assertEqual([r["pass"] for r in CV.load_passes(self.project)], ["early", "late"])

    def test_missing_file(self):
        self.assertEqual(CV.load_passes(self.project), [])


# ---------------------------------------------------------------- attribution
class FindingKey(_Tmp):
    def test_two_write_ups_of_one_bug_share_a_key(self):
        a = self.project / "findings" / "orders-idor.md"
        b = self.project / "findings" / "cross-tenant-order-read.md"
        a.write_text("# Orders IDOR lets one tenant read another's order\n\n"
                     "**Class:** idor\n\nGET https://api.acme.com/v1/orders/123\n")
        b.write_text("# Another account's order is readable\n\n"
                     "**Class:** idor\n\nhttps://api.acme.com/v1/orders/987 returns it.\n")
        self.assertEqual(CV.finding_key(a), CV.finding_key(b))
        self.assertTrue(CV.finding_key(a).startswith("idor|api.acme.com/v1/orders/{id}"))

    def test_different_class_on_same_path_is_a_different_key(self):
        a = self.project / "findings" / "a.md"
        b = self.project / "findings" / "b.md"
        a.write_text("**Class:** idor\n\nhttps://api.acme.com/v1/orders/1\n")
        b.write_text("**Class:** sqli\n\nhttps://api.acme.com/v1/orders/1\n")
        self.assertNotEqual(CV.finding_key(a), CV.finding_key(b))

    def test_unclassifiable_item_falls_back_to_its_name(self):
        f = self.project / "leads" / "something-odd.md"
        f.write_text("notes, no url\n")
        self.assertEqual(CV.finding_key(f), "item|something-odd")


class Snapshot(_Tmp):
    def test_tagged_rows_win_and_other_passes_rows_are_never_borrowed(self):
        self._audit([
            {"pass_id": "p1", "url": "https://a.com/u/1", "method": "GET"},
            {"pass_id": "p1", "url": "https://a.com/u/2", "method": "POST"},
            {"pass_id": "p2", "url": "https://a.com/admin", "method": "GET"},
            {"pass_id": "p2", "url": "https://a.com/admin?x=1", "method": "GET"},
        ])
        snap = CV.pass_snapshot(self.project, "p1")
        self.assertEqual(snap["attribution"]["rows"], "tag")
        self.assertIn("a.com/u/{id}|method", snap["coverage"])
        self.assertFalse(any("admin" in c for c in snap["coverage"]))

    def test_window_fallback_skips_rows_tagged_for_another_pass(self):
        now = datetime.now(timezone.utc)
        self._audit([
            {"url": "https://a.com/q?a=1", "timestamp": now.isoformat()},
            {"url": "https://a.com/q?a=2", "timestamp": now.isoformat()},
            {"pass_id": "other", "url": "https://a.com/z?a=1", "timestamp": now.isoformat()},
            {"pass_id": "other", "url": "https://a.com/z?a=2", "timestamp": now.isoformat()},
            {"url": "https://a.com/old?a=1", "timestamp": (now - timedelta(days=2)).isoformat()},
            {"url": "https://a.com/old?a=2", "timestamp": (now - timedelta(days=2)).isoformat()},
        ])
        snap = CV.pass_snapshot(self.project, "p9", since=(now - timedelta(hours=1)).isoformat(),
                                until=(now + timedelta(hours=1)).isoformat())
        self.assertEqual(snap["attribution"]["rows"], "window")
        self.assertIn("a.com/q|second-input", snap["coverage"])
        self.assertFalse(any("/z" in c or "/old" in c for c in snap["coverage"]))

    def test_no_tag_and_no_window_attributes_nothing(self):
        self._audit([{"url": "https://a.com/q?a=1"}, {"url": "https://a.com/q?a=2"}])
        snap = CV.pass_snapshot(self.project, "p1")
        self.assertEqual(snap["coverage"], [])
        self.assertEqual(snap["findings"], [])

    def test_items_tagged_with_the_pass_are_its_findings(self):
        (self.project / "findings" / "x.md").write_text(
            "**Class:** idor\nPass: p2\nhttps://a.com/u/5\n")
        (self.project / "findings" / "y.md").write_text(
            "**Class:** ssrf\nPass: p1\nhttps://a.com/img\n")
        snap = CV.pass_snapshot(self.project, "p2")
        self.assertEqual(snap["findings"], ["idor|a.com/u/{id}"])
        self.assertEqual(snap["attribution"]["items"], "tag")

    def test_record_pass_writes_a_line_and_explicit_lists_win(self):
        rec = CV.record_pass(self.project, "p1", seed="7", model="m",
                             findings=["k1", "k1", "k2"], coverage=["c"])
        self.assertEqual(rec["findings"], ["k1", "k2"])
        lines = (self.project / "passes.jsonl").read_text().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["model"], "m")

    def test_memory_audit_tags_rows_only_when_cbh_pass_is_set(self):
        import memory
        memory.Memory(self.memdir).audit({"url": "https://a.com/1"})
        os.environ["CBH_PASS"] = "p4"
        memory.Memory(self.memdir).audit({"url": "https://a.com/2"})
        rows = [json.loads(x) for x in (self.memdir / "audit.jsonl").read_text().splitlines()]
        self.assertNotIn("pass_id", rows[0])
        # survives the PII scrubber that masks a bare `pass` key
        self.assertEqual(rows[1]["pass_id"], "p4")

    def test_cli_prints_the_union(self):
        self._passes(_rec("p1", ["a"]), _rec("p2", ["a", "b"]), _rec("p3", ["b"]))
        out = subprocess.run([sys.executable, str(ROOT / "engine" / "coverage.py"),
                              "--project", str(self.project), "--passes", "--format", "md"],
                             capture_output=True, text=True, env=os.environ)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("3 completed pass(es); union: 2 finding key(s)", out.stdout)
        self.assertIn("| 3 | p3 |", out.stdout)


# ------------------------------------------------------------------ the gate
class Config(_Tmp):
    def test_parsing(self):
        for raw, want in ((3, 3), ("4", 4), (0, 0), (-2, 0), ("x", 0), (True, 0), (None, 0)):
            self._profile(passes=raw)
            self.assertEqual(SG.passes_config(self.project), want, raw)
        (self.project / "profile.json").unlink()
        self.assertEqual(SG.passes_config(self.project), 0)


class Gate(_Tmp):
    def setUp(self):
        super().setUp()
        os.environ[SG.ENV_CONTINUOUS] = "off"

    def test_unset_passes_leave_assess_unchanged_even_with_records_on_disk(self):
        self._profile(min_interval_seconds=0)
        before = SG.assess(self.project, time.time() - 60)
        self._passes(_rec("p1", ["a"]), _rec("p2", ["a"]))
        after = SG.assess(self.project, time.time() - 60)
        self.assertNotIn("passes", after)
        for k in ("allow", "exit_condition", "reason", "exhaustion", "budget"):
            self.assertEqual(before[k], after[k], k)
        self.assertNotIn("Independent passes", SG.block_message(after))

    def test_two_of_three_passes_blocks(self):
        self._profile(passes=3)
        self._passes(_rec("p1", ["a"]), _rec("p2", ["a"]))
        a = SG.assess(self.project, time.time() - 60)
        self.assertFalse(a["allow"])
        self.assertIsNone(a["exit_condition"])
        self.assertEqual(a["passes"]["completed"], 2)
        self.assertIn("2/3 independent passes complete", SG.block_message(a))

    def test_third_pass_adding_nothing_lets_it_stop(self):
        self._profile(passes=3)
        self._passes(_rec("p1", ["a"], ["x|method"]), _rec("p2", ["a", "b"], ["y|method"]),
                     _rec("p3", ["b"], ["x|method"]))
        a = SG.assess(self.project, time.time() - 60)
        self.assertTrue(a["allow"])
        self.assertEqual(a["exit_condition"], "passes")
        self.assertTrue(a["passes"]["saturated"])
        self.assertIn("added no new finding", a["reason"])

    def test_third_pass_that_still_adds_keeps_it_open_until_a_pass_adds_nothing(self):
        self._profile(passes=3)
        self._passes(_rec("p1", ["a"]), _rec("p2", ["a"]), _rec("p3", ["a", "c"]))
        a = SG.assess(self.project, time.time() - 60)
        self.assertFalse(a["allow"])
        self.assertIn("still added 1 finding key(s)", a["passes"]["reason"])
        self.assertIn("run another pass", SG.block_message(a))
        self._passes(_rec("p4", ["c"]))
        self.assertEqual(SG.assess(self.project, time.time() - 60)["exit_condition"], "passes")

    def test_saturation_ends_a_continuous_hunt_like_a_budget(self):
        os.environ[SG.ENV_CONTINUOUS] = "on"
        self._profile(passes=2)
        self._passes(_rec("p1", ["a"]), _rec("p2", ["a"]))
        a = SG.assess(self.project, time.time() - 60)
        self.assertTrue(a["allow"])
        self.assertEqual(a["exit_condition"], "passes")
        self.assertIn("continuous mode", a["reason"])

    def test_continuous_unsaturated_shows_pass_lines(self):
        os.environ[SG.ENV_CONTINUOUS] = "on"
        self._profile(passes=2)
        self._passes(_rec("p1", ["a"]))
        a = SG.assess(self.project, time.time() - 60)
        self.assertFalse(a["allow"])
        self.assertIn("1/2 independent passes complete", SG.continuous_message(a))

    def test_one_pass_exhaustion_is_held_until_passes_saturate(self):
        self._profile(passes=2)
        self._passes(_rec("p1", ["a"]))
        proven = {"proven": True, "vectors": 4, "open": [], "unsupported": [],
                  "reason": "4 vectors have terminal, evidenced outcomes"}
        with mock.patch.object(SG, "exhaustion", return_value=proven):
            a = SG.assess(self.project, time.time() - 60)
            self.assertFalse(a["allow"])
            self.assertTrue(a["exhaustion"]["held_by_passes"])
            self._passes(_rec("p2", ["a"]))
            b = SG.assess(self.project, time.time() - 60)
        self.assertTrue(b["allow"])
        self.assertEqual(b["exit_condition"], "exhaustion")

    def test_exhaustion_door_unchanged_without_passes(self):
        proven = {"proven": True, "vectors": 1, "open": [], "unsupported": [], "reason": "r"}
        with mock.patch.object(SG, "exhaustion", return_value=proven):
            a = SG.assess(self.project, time.time() - 60)
        self.assertTrue(a["allow"])
        self.assertEqual(a["exit_condition"], "exhaustion")

    def test_a_spent_budget_still_ends_it_before_passes_saturate(self):
        self._profile(passes=3, max_requests=2)
        self._audit([{"url": "https://a.com/1"}, {"url": "https://a.com/2"}])
        self._passes(_rec("p1", ["a"]))
        a = SG.assess(self.project, time.time() - 60)
        self.assertTrue(a["allow"])
        self.assertEqual(a["exit_condition"], "max_requests")

    def test_a_demonstrated_finding_still_opens_its_door(self):
        self._profile(passes=3)
        f = {"file": "x.md", "severity": "high", "evidence": "DEMONSTRATED",
             "qualifies": True, "this_hunt": True}
        with mock.patch.object(SG, "qualifying_findings", return_value=[f]):
            a = SG.assess(self.project, time.time() - 60)
        self.assertTrue(a["allow"])
        self.assertEqual(a["exit_condition"], "finding")

    def test_a_pass_that_measured_nothing_does_not_count(self):
        # Measured 2026-12-15: three `--record-pass` runs with no CBH_PASS export and no
        # window wrote `status: "complete"` with `attribution {"rows": "none", "items":
        # "none"}`, and the third of them SATURATED the gate — a hunt stops on three
        # records that measured nothing at all.
        self._profile(passes=3)
        cov = SG._coverage_module()
        for pid in ("p1", "p2", "p3"):
            rec = cov.record_pass(self.project, pid, memdir=self.memdir)
            self.assertEqual(rec["status"], "unattributed", rec)
        a = SG.assess(self.project, time.time() - 60)
        self.assertEqual(a["passes"]["completed"], 0)
        self.assertFalse(a["passes"]["saturated"])

    def test_a_broken_passes_file_keeps_the_gate_shut_not_open(self):
        self._profile(passes=1)
        self._passes("{{{{")
        a = SG.assess(self.project, time.time() - 60)
        self.assertFalse(a["allow"])
        self.assertEqual(a["passes"]["completed"], 0)


if __name__ == "__main__":
    unittest.main()


class TheWaveNamesAnUnrecordedPassLedger(unittest.TestCase):
    """`cbh coverage --record-pass` existed and no engagement had ever called it, so
    `passes.jsonl` did not exist anywhere and `stop_gate.pass_gate` never had a record to
    read. The wave now NAMES the command — printed, never written: a pass record feeds the
    saturation verdict, so closing a pass is the orchestrator's call, not a side effect."""

    def test_the_line_appears_only_when_the_engagement_asks_for_passes(self):
        import autohunt as AH

        w = AH.wave("standoff365/webmail1", slots=1)
        if w.get("error"):
            self.skipTest(f"no engagement to render a wave from: {w['error']}")
        base = dict(w)
        off = AH.render({**base, "passes_required": 0, "passes_recorded": 0})
        self.assertNotIn("Passes:", off)
        on = AH.render({**base, "passes_required": 3, "passes_recorded": 0})
        self.assertIn("Passes:", on)
        self.assertIn("--record-pass", on)
        self.assertIn(base["engagement_dir"], on)
        done = AH.render({**base, "passes_required": 3, "passes_recorded": 1})
        self.assertNotIn("Passes:", done)
