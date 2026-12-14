"""Always-six crew and the refill of a free slot (operator ask 2026-12-12).

Two bugs are pinned here. The quota ladder walked a crew of 6 down to 5 and then 4 as the
week filled up, and the orchestrator read the cut as a taken slot — 363 AGENT GATE denials
in the 2026-12-12 census. And `scripts/agent-gate.py` compared the cap against a FULL crew
and against the batch on its own, never against their sum, so 5 live lanes plus a batch of
3 ran 8 workers on a cap of 6.
"""
from __future__ import annotations

import importlib.util
import json
import sys
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))
import crew  # noqa: E402


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AlwaysSix(unittest.TestCase):
    PROJECT = "standoff365/acmeshop"

    def test_default_is_six_with_a_full_plan(self):
        self.assertEqual(crew.plan(self.PROJECT, credits_pct=95.0)["agents"], 6)

    def test_the_ladder_no_longer_cuts_the_crew(self):
        for pct in (45.0, 35.0, 25.0, 15.0, 5.0):
            with self.subTest(pct=pct):
                self.assertEqual(crew.plan(self.PROJECT, credits_pct=pct)["agents"], 6)

    def test_the_cut_the_ladder_would_have_made_is_still_printed(self):
        notes = " ".join(crew.plan(self.PROJECT, credits_pct=25.0)["notes"])
        self.assertIn("quota ladder would allow 3", notes)
        self.assertIn("overridden to 6", notes)
        # The quota is finite and the override does not make it infinite: the note must
        # say what happens when it runs out, or "always 6" reads as "always available".
        self.assertIn("stops mid-wave", notes)

    def test_the_ladder_still_cuts_when_an_engagement_opts_back_in(self):
        self.assertEqual(crew.quota_ceiling(25.0), 3)
        self.assertIsNone(crew.quota_ceiling(95.0))

    def test_an_explicit_lower_hunt_agents_still_wins(self):
        # redprog/brandb and tumar/brokerc are deliberately 3. The ladder opt-out must not
        # raise an engagement the operator pinned down.
        for project in ("redprog/brandb", "tumar/brokerc"):
            with self.subTest(project=project):
                self.assertEqual(crew.plan(project, credits_pct=5.0)["agents"], 3)

    def test_the_source_line_no_longer_claims_the_ladder_walks_it_down(self):
        src = crew.plan(self.PROJECT, credits_pct=95.0)["source"]
        self.assertNotIn("ladder walks it down", src)


class LiveWorkerRows(unittest.TestCase):
    def _session(self, root: Path, lanes: dict) -> dict:
        tp = root / "t.jsonl"
        tp.write_text("")
        sub = root / "sid" / "subagents"
        sub.mkdir(parents=True)
        for name, (meta, age_min) in lanes.items():
            (sub / f"{name}.meta.json").write_text(json.dumps(meta))
            j = sub / f"{name}.jsonl"
            j.write_text("x")
            stamp = time.time() - age_min * 60
            import os
            os.utime(j, (stamp, stamp))
        return {"transcript_path": str(tp), "session_id": "sid"}

    def test_rows_carry_the_idle_minutes(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            ev = self._session(Path(d), {
                "a": ({"description": "fresh lane"}, 0.5),
                "b": ({"description": "quiet lane"}, 9.0),
            })
            rows = {r["desc"]: r["idle_min"] for r in crew.live_worker_rows(ev)}
            self.assertEqual(set(rows), {"fresh lane", "quiet lane"})
            self.assertLess(rows["fresh lane"], crew.IDLE_WORKER_MINUTES)
            self.assertGreaterEqual(rows["quiet lane"], crew.IDLE_WORKER_MINUTES)

    def test_a_finished_or_killed_lane_holds_no_slot(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            ev = self._session(Path(d), {
                "a": ({"description": "handed back", "finished": True}, 0.1),
                "b": ({"description": "killed", "stoppedByUser": True}, 0.1),
                "c": ({"description": "running"}, 0.1),
            })
            self.assertEqual([r["desc"] for r in crew.live_worker_rows(ev)], ["running"])

    def test_a_stale_lane_is_not_counted_at_all(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            ev = self._session(Path(d), {
                "a": ({"description": "wedged"}, crew.STALE_WORKER_MINUTES + 5),
            })
            self.assertEqual(crew.live_worker_rows(ev), [])

    def test_rows_and_live_workers_agree(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            ev = self._session(Path(d), {"a": ({"description": "one"}, 1.0),
                                         "b": ({"description": "two"}, 2.0)})
            self.assertEqual(sorted(r["desc"] for r in crew.live_worker_rows(ev)),
                             sorted(crew.live_workers(ev)))

    def test_no_session_is_no_rows(self):
        self.assertEqual(crew.live_worker_rows({}), [])


class RefillPlan(unittest.TestCase):
    def test_free_slots_arrive_with_lanes_named(self):
        r = crew.refill_plan({}, "standoff365/acmeshop")
        self.assertEqual(r["cap"], 6)
        self.assertEqual(r["live"], 0)
        self.assertEqual(r["free"], 6)
        self.assertTrue(r["lanes"], "a queue with open leads must name at least one lane")
        self.assertLessEqual(len(r["lanes"]), 6)
        for lane in r["lanes"]:
            self.assertTrue(str(lane["file"]).endswith(".md"))

    def test_the_lanes_are_the_queues_own_order(self):
        import lead_queue  # noqa: PLC0415
        eng = lead_queue.resolve_engagement("standoff365/acmeshop")
        want = [i["file"] for i in lead_queue.scan(eng)["open"][:6]]
        got = [lane["file"] for lane in crew.refill_plan({}, "standoff365/acmeshop")["lanes"]]
        self.assertEqual(got, want)

    def test_an_unresolvable_engagement_refills_nothing(self):
        r = crew.refill_plan({}, "")
        self.assertIn("cap", r)
        self.assertEqual(r["lanes"], [])


class AgentGateOverflow(unittest.TestCase):
    """5 live + a batch of 3 on a cap of 6 ran 8 workers: neither old branch saw the sum."""

    def setUp(self):
        self.gate = _load("agent_gate_refill", "scripts/agent-gate.py")

    def test_the_partial_overflow_branch_exists_and_names_the_free_count(self):
        src = (REPO / "scripts" / "agent-gate.py").read_text()
        self.assertIn("len(live) + batch > cap > len(live)", src)
        self.assertIn("deny-agent-overflow", src)
        self.assertIn("free = cap - len(live)", src)

    def test_the_overflow_deny_is_not_the_full_crew_deny(self):
        src = (REPO / "scripts" / "agent-gate.py").read_text()
        # A refusal that reads "wait for a hand-back" on a crew with free slots is how a
        # slot gets sat on: the overflow text must say how many to RE-SEND.
        self.assertIn("Re-send the TOP", src)

    def test_lane_rows_mark_a_dead_lane(self):
        rows = self.gate._lane_rows({})
        self.assertEqual(rows, [])  # no session, no lanes — and no traceback


class StopGateRefill(unittest.TestCase):
    def setUp(self):
        self.sg = _load("hunt_stop_gate_refill", "scripts/hunt-stop-gate.py")

    def test_the_push_names_the_next_lanes(self):
        out = self.sg.refill_lines({}, REPO / "Targets" / "standoff365" / "acmeshop")
        self.assertIn("NEXT:", out)
        self.assertIn(".md", out)

    def test_an_engagement_with_no_queue_adds_no_lines(self):
        self.assertEqual(self.sg.refill_lines({}, REPO / "Targets" / "_TEMPLATE"), "")


if __name__ == "__main__":
    unittest.main()
