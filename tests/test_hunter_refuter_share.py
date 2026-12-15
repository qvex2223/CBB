"""agent-gate: a hand-written deep-hunter spawn cannot push past N hunters per refuter
while claims on disk wait for a kill attempt (one session ran 125 hunters to 1 refuter)."""
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("agent_gate_share", REPO / "scripts" / "agent-gate.py")
G = importlib.util.module_from_spec(spec)
spec.loader.exec_module(G)


def _transcript(path: Path, types):
    rows = []
    for t in types:
        rows.append({"type": "assistant", "message": {"content": [
            {"type": "tool_use", "name": "Agent", "input": {"subagent_type": t, "prompt": "x"}}]}})
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")


class Share(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.eng = root / "eng"
        (self.eng / "primitives").mkdir(parents=True)
        (self.eng / "primitives" / "token-in-url.md").write_text(
            "# token leaks in URL\n\n**Severity:** medium\n")
        self.tp = root / "t.jsonl"
        os.environ.pop("CBH_HUNTER_REFUTER_RATIO", None)

    def tearDown(self):
        self.tmp.cleanup()
        os.environ.pop("CBH_HUNTER_REFUTER_RATIO", None)

    def ev(self, t="deep-hunter"):
        return {"transcript_path": str(self.tp), "tool_input": {"subagent_type": t, "prompt": "p"}}

    def test_six_hunters_pass_the_seventh_is_denied(self):
        _transcript(self.tp, ["deep-hunter"] * 6)
        self.assertEqual(G.hunter_refuter_gap(self.ev(), self.eng), "")
        _transcript(self.tp, ["deep-hunter"] * 7)
        msg = G.hunter_refuter_gap(self.ev(), self.eng)
        self.assertIn("7 deep-hunter", msg)
        self.assertIn("primitives/token-in-url.md", msg)
        self.assertIn('subagent_type=\\"refuter\\"', json.dumps(msg))

    def test_a_refuter_buys_the_next_six(self):
        _transcript(self.tp, ["deep-hunter"] * 7 + ["refuter"] + ["deep-hunter"] * 5)
        self.assertEqual(G.hunter_refuter_gap(self.ev(), self.eng), "")

    def test_refuter_and_scout_spawns_are_never_denied(self):
        _transcript(self.tp, ["deep-hunter"] * 20)
        self.assertEqual(G.hunter_refuter_gap(self.ev("refuter"), self.eng), "")
        self.assertEqual(G.hunter_refuter_gap(self.ev("scout"), self.eng), "")

    def test_nothing_to_refute_nothing_denied(self):
        (self.eng / "primitives" / "token-in-url.md").unlink()
        _transcript(self.tp, ["deep-hunter"] * 20)
        self.assertEqual(G.hunter_refuter_gap(self.ev(), self.eng), "")

    def test_ratio_env_and_off(self):
        _transcript(self.tp, ["deep-hunter"] * 3)
        os.environ["CBH_HUNTER_REFUTER_RATIO"] = "2"
        self.assertNotEqual(G.hunter_refuter_gap(self.ev(), self.eng), "")
        os.environ["CBH_HUNTER_REFUTER_RATIO"] = "off"
        self.assertEqual(G.hunter_refuter_gap(self.ev(), self.eng), "")

    def test_no_engagement_or_transcript_is_allowed(self):
        self.assertEqual(G.hunter_refuter_gap(self.ev(), None), "")
        self.assertEqual(G.hunter_refuter_gap({"tool_input": {"subagent_type": "deep-hunter"}},
                                              self.eng), "")

    def test_the_check_sits_in_gate_agent_before_the_crew_cap(self):
        src = (REPO / "scripts" / "agent-gate.py").read_text()
        body = src[src.index("def gate_agent"):]
        self.assertLess(body.index("hunter_refuter_gap(ev, eng_dir, cap)"),
                        body.index("if cap > 0:"))

    def test_one_tool_use_id_is_one_lane(self):
        # A retried Task call and a replayed transcript write the same tool_use id twice:
        # 6 real lanes counted as 7 and the ratio denied a lane inside the share.
        rows = []
        for i in range(6):
            rows.append({"type": "assistant", "message": {"content": [
                {"type": "tool_use", "id": f"toolu_{i}", "name": "Agent",
                 "input": {"subagent_type": "deep-hunter", "prompt": "x"}}]}})
        rows.append(rows[0])          # the retry
        self.tp.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
        self.assertEqual(G.hunter_refuter_gap(self.ev(), self.eng), "")

    def test_a_negative_ratio_is_off_not_the_strictest(self):
        # `max(1, int(raw))` turned -3 into 1 — one hunter per refuter.
        _transcript(self.tp, ["deep-hunter"] * 3)
        os.environ["CBH_HUNTER_REFUTER_RATIO"] = "-3"
        self.assertEqual(G.hunter_refuter_gap(self.ev(), self.eng), "")

    def test_a_full_crew_is_told_to_free_a_slot_first(self):
        # The deny asks for a refuter; with the crew full the cap denies exactly that.
        _transcript(self.tp, ["deep-hunter"] * 7)
        sub = self.tp.parent / "sid" / "subagents"
        sub.mkdir(parents=True)
        for name in ("a", "b"):
            (sub / f"{name}.meta.json").write_text(json.dumps({"description": name}))
            (sub / f"{name}.jsonl").write_text("x")
        ev = self.ev()
        ev["session_id"] = "sid"
        msg = G.hunter_refuter_gap(ev, self.eng, 6)
        self.assertNotIn("crew is full", msg)
        msg = G.hunter_refuter_gap(ev, self.eng, 2)
        self.assertIn("crew is full", msg)
        self.assertIn("TaskStop", msg)


if __name__ == "__main__":
    unittest.main()
