import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "lane-budget.py"
spec = importlib.util.spec_from_file_location("lane_budget", SCRIPT)
LB = importlib.util.module_from_spec(spec)
spec.loader.exec_module(LB)

WORKER = {"agent_id": "a1", "tool_name": "Read", "tool_input": {"file_path": "x"}}
SEND = {"agent_id": "a1", "tool_name": "Bash",
        "tool_input": {"command": "CBH_PROJECT=lab/shop bbcurl https://shop.lab.test/api/x"}}


class LaneBudget(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_n(self, n, ev=WORKER, env=None):
        env = {"CBH_LANE_BUDGET": "10"} if env is None else env
        return [LB.decide(ev, env, self.d, now=1000.0 + i) for i in range(n)]

    def test_orchestrator_is_never_counted(self):
        out = self.run_n(30, ev={"tool_name": "Bash", "tool_input": {"command": "ls"}})
        self.assertTrue(all(r is None for r in out))
        self.assertEqual(list(self.d.glob("*.json")), [])

    def test_one_checkpoint_at_eighty_percent(self):
        out = self.run_n(20)
        denies = [i for i, r in enumerate(out) if r]
        self.assertEqual(denies, [7])          # 8th call of 10
        self.assertIn("CHECKPOINT", out[7])
        self.assertIn("not a stop", out[7])

    def test_lanes_are_counted_apart(self):
        a = self.run_n(7)
        b = [LB.decide(dict(WORKER, agent_id="b2"), {"CBH_LANE_BUDGET": "10"}, self.d, 2000.0 + i)
             for i in range(7)]
        self.assertTrue(all(r is None for r in a + b))

    def test_off_switch(self):
        out = self.run_n(50, env={"CBH_LANE_BUDGET": "off"})
        self.assertTrue(all(r is None for r in out))

    def test_ceiling_is_opt_in(self):
        out = self.run_n(30, ev=SEND, env={"CBH_LANE_BUDGET": "10"})
        self.assertEqual(sum(1 for r in out if r), 1)   # only the checkpoint

    def test_hard_ceiling_blocks_sends_not_writes(self):
        env = {"CBH_LANE_BUDGET": "10", "CBH_LANE_HARD": "1"}
        self.run_n(11, ev=SEND, env=env)
        send = LB.decide(SEND, env, self.d, now=2000.0)
        write = LB.decide(dict(WORKER, tool_name="Write"), env, self.d, now=2001.0)
        self.assertIn("SPENT", send or "")
        self.assertIsNone(write)

    def test_cli_worker_by_env(self):
        env = {"CBH_LANE_BUDGET": "5", "CBH_AGENT_ROLE": "worker", "CBH_LANE_ID": "w9"}
        out = [LB.decide({"tool_name": "Read"}, env, self.d, now=1.0 + i) for i in range(6)]
        self.assertEqual([i for i, r in enumerate(out) if r], [3])

    def test_old_counters_are_pruned(self):
        self.run_n(3)
        LB.decide(dict(WORKER, agent_id="z"), {"CBH_LANE_BUDGET": "10"}, self.d,
                  now=1000.0 + LB.PRUNE_AFTER + 100)
        # a1's file is old by mtime only if we age it; age it explicitly
        import os
        p = next(self.d.glob("a1.json"))
        os.utime(p, (1, 1))
        LB._prune(self.d, now=10 ** 10)
        self.assertFalse(p.exists())

    def test_hook_end_to_end_and_broken_input_allows(self):
        env = {"CBH_LANE_BUDGET": "3", "CBH_LANE_BUDGET_DIR": str(self.d), "PATH": "/usr/bin:/bin"}
        outs = []
        for _ in range(3):
            r = subprocess.run([sys.executable, str(SCRIPT)], input=json.dumps(WORKER),
                               capture_output=True, text=True, env=env, timeout=20)
            self.assertEqual(r.returncode, 0)
            outs.append(r.stdout.strip())
        decided = [json.loads(o)["hookSpecificOutput"]["permissionDecision"] if o else "allow"
                   for o in outs]
        self.assertEqual(decided, ["allow", "deny", "allow"])
        r = subprocess.run([sys.executable, str(SCRIPT)], input="not json",
                           capture_output=True, text=True, env=env, timeout=20)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, ""))



class MarkKeepsTheCount(unittest.TestCase):
    """`mark` writes under the same flock `bump` takes.

    A bare read-modify-write there threw a parallel `bump`'s increment away, so a lane's
    count could go backwards and the checkpoint fire a second time.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.d = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_a_flag_does_not_reset_the_counter(self):
        for _ in range(3):
            LB.bump(self.d, "lane-a")
        LB.mark(self.d, "lane-a", "checkpointed")
        st = json.loads((self.d / "lane-a.json").read_text(encoding="utf-8"))
        self.assertEqual(st["calls"], 3)
        self.assertTrue(st["checkpointed"])
        self.assertEqual(LB.bump(self.d, "lane-a")["calls"], 4)

if __name__ == "__main__":
    unittest.main()


class ProgressLineIsAFactNotAnOrder(unittest.TestCase):
    """2026-12-17: every 5th call of a lane carries one line of its own counter, as
    additionalContext, so the lane can see how much of its budget it has spent."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_every_fifth_call_carries_the_counter(self):
        env = {"CBH_LANE_BUDGET": "60"}
        out = [LB.evaluate(WORKER, env, self.d, now=1000.0 + 60 * i) for i in range(10)]
        lines = [(i + 1, p) for i, (deny, p) in enumerate(out) if p]
        self.assertEqual([n for n, _ in lines], [5, 10])
        self.assertEqual(lines[0][1], "lane: 5 of ~60 tool calls used; 4 min since its first call.")
        self.assertTrue(all(deny is None for deny, _ in out))

    def test_past_the_budget_says_by_how_much(self):
        env = {"CBH_LANE_BUDGET": "4", "CBH_LANE_CHECKPOINT": "1"}
        out = [LB.evaluate(WORKER, env, self.d, now=1000.0) for _ in range(10)]
        self.assertIn("6 past it", out[9][1])

    def test_the_checkpoint_deny_wins_over_the_line(self):
        env = {"CBH_LANE_BUDGET": "10", "CBH_LANE_CHECKPOINT": "0.5"}
        out = [LB.evaluate(WORKER, env, self.d, now=1000.0) for _ in range(5)]
        self.assertIsNotNone(out[4][0])
        self.assertIsNone(out[4][1])

    def test_off_and_the_orchestrator_get_nothing(self):
        env = {"CBH_LANE_BUDGET": "60", "CBH_LANE_PROGRESS_EVERY": "0"}
        self.assertTrue(all(p is None for _, p in
                            (LB.evaluate(WORKER, env, self.d) for _ in range(10))))
        orch = {"tool_name": "Bash", "tool_input": {"command": "ls"}}
        self.assertEqual(LB.evaluate(orch, {"CBH_LANE_BUDGET": "60"}, self.d), (None, None))

    def test_decide_keeps_its_old_contract(self):
        env = {"CBH_LANE_BUDGET": "60"}
        self.assertEqual([LB.decide(WORKER, env, self.d) for _ in range(5)], [None] * 5)
