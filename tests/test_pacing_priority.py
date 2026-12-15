"""engine/pacing.py priority admission: the most valuable waiting lane leaves first, a
cheap lane is slowed but never starved, and the budget itself is unchanged.

Real processes on a real flock; intervals are fractions of a second."""
import json
import multiprocessing as mp
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import pacing  # noqa: E402


def _lane(eng_dir, state, interval, score, delay, out, tag, starve_min):
    pacing.PRIORITY_STARVE_MIN = starve_min
    pacing.PRIORITY_STARVE_INTERVALS = 1
    time.sleep(delay)
    eng = pacing.Engagement(Path(eng_dir), profile={"min_interval_seconds": interval},
                            state_dir=Path(state))
    eng.wait_turn(score=score)
    with open(out, "a") as fh:
        fh.write(json.dumps({"tag": tag, "t": time.time()}) + "\n")


class Priority(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        root = Path(self._t.name)
        self.eng = root / "Targets" / "lab" / "shop"
        self.eng.mkdir(parents=True)
        self.state = root / "pacing"
        self.out = root / "fires.jsonl"

    def tearDown(self):
        self._t.cleanup()

    def run_lanes(self, lanes, interval, starve_min=30.0):
        ctx = mp.get_context("fork")
        ps = [ctx.Process(target=_lane, args=(str(self.eng), str(self.state), interval, s, d,
                                               str(self.out), tag, starve_min))
              for tag, s, d in lanes]
        for p in ps:
            p.start()
        for p in ps:
            p.join(30)
        rows = [json.loads(l) for l in self.out.read_text().splitlines()]
        return [r["tag"] for r in sorted(rows, key=lambda r: r["t"])], rows

    def test_higher_score_leaves_first_whoever_arrived_first(self):
        order, _ = self.run_lanes([("first", 0, 0.0), ("cheap", 1, 0.05), ("rich", 100, 0.12)],
                                  interval=0.4)
        self.assertEqual(order, ["first", "rich", "cheap"])

    def test_equal_scores_keep_arrival_order(self):
        order, _ = self.run_lanes([("a", 0, 0.0), ("b", 5, 0.05), ("c", 5, 0.12)], interval=0.4)
        self.assertEqual(order, ["a", "b", "c"])

    def test_a_cheap_lane_is_slowed_not_starved(self):
        # Rich lanes keep arriving after the cheap one, so on score alone it is overtaken
        # every time and leaves last (index 6). Once it has waited 0.3 s it is the oldest
        # starved waiter and takes the next slot.
        lanes = [("hold", 0, 0.0), ("cheap", 1, 0.02)] + \
                [(f"rich{i}", 100, 0.05 + 0.2 * i) for i in range(5)]
        order, _ = self.run_lanes(lanes, interval=0.25, starve_min=0.3)
        self.assertLessEqual(order.index("cheap"), 3, order)

    def test_the_budget_is_unchanged(self):
        _, rows = self.run_lanes([(f"l{i}", i, 0.01 * i) for i in range(4)], interval=0.3)
        ts = sorted(r["t"] for r in rows)
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        self.assertGreaterEqual(min(gaps), 0.27, gaps)

    def test_a_dead_waiter_does_not_hold_the_queue(self):
        eng = pacing.Engagement(self.eng, profile={"min_interval_seconds": 0.2},
                                state_dir=self.state)
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "shop.waiters.json").write_text(
            json.dumps({"999999:1": {"score": 1e9, "since": time.time()}}))
        t0 = time.time()
        eng.wait_turn()
        self.assertLess(time.time() - t0, 1.0)


if __name__ == "__main__":
    unittest.main()
