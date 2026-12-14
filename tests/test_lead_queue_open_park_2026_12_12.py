"""A `**Park:**` declaration on a lead nobody closed must be visible in the queue.

2026-12-12: a scout wrote `**Park:** human-inbox` and `**Park:** out-of-scope` on two
350,000 leads but left their status lines reading `open (scout 2026-12-12)`.
`_holds_back` only classifies a file that ALSO carries a BLOCKED banner, so both parks
were invisible and the two leads ranked #1 and #2 in the queue — each would have burned a
lane rediscovering a wall its own file names. The lead stays WORKABLE (a queue that hides
leads on an undeclared signal is what emptied the queue on 2026-11-11); the row carries
the reason instead.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import lead_queue  # noqa: E402

OPEN_PARK = """# Lead — al_* moderation routes

**Class:** idor
**Status:** open (scout 2026-12-12) — positive control NOT measured
**Chain:** needs `vk-web-session` · gives `community-moderation-read`

**Park:** human-inbox — every arm needs a LIVE social.example web session and both of ours are dead.
"""

CLOSED_PARK = OPEN_PARK.replace(
    "**Status:** open (scout 2026-12-12) — positive control NOT measured",
    "**Status:** BLOCKED (2026-12-12)")

NO_PARK = OPEN_PARK.replace(
    "**Park:** human-inbox — every arm needs a LIVE social.example web session and both of ours are dead.",
    "Next: fire the three-leg baseline.")


def _rows(tmp: Path, text: str) -> dict:
    (tmp / "leads").mkdir(parents=True, exist_ok=True)
    (tmp / "leads" / "al-groups-moderation.md").write_text(text, encoding="utf-8")
    return lead_queue.scan(tmp)


class OpenParkIsVisibleButWorkable(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        # `scan` names the engagement relative to the real Targets root, so the fixture
        # engagement has to live under a root this test owns.
        self.eng = root / "fixture-engagement"
        self.eng.mkdir()
        self._orig_root = lead_queue._targets_root
        lead_queue._targets_root = lambda: root  # type: ignore[assignment]

    def tearDown(self) -> None:
        lead_queue._targets_root = self._orig_root  # type: ignore[assignment]
        self._tmp.cleanup()

    def test_park_on_an_open_lead_is_named_and_still_workable(self) -> None:
        q = _rows(self.eng, OPEN_PARK)
        self.assertEqual(len(q["open"]), 1, "the lead must stay workable")
        row = q["open"][0]
        self.assertEqual(row.get("park_without_closure"), "human-inbox")
        self.assertEqual(q["park_without_closure"], 1)
        self.assertNotIn("PARK DECLARED", "", "sanity")
        self.assertIn("PARK DECLARED but status still open", lead_queue.render(q, 5))
        self.assertIn("park(s) declared on an OPEN lead", lead_queue.render(q, 5))

    def test_a_closed_park_is_still_parked_not_double_counted(self) -> None:
        q = _rows(self.eng, CLOSED_PARK)
        self.assertEqual(q["blocked"], 1)
        self.assertEqual(q.get("park_without_closure"), 0)
        self.assertEqual(len(q["open"]), 0)

    def test_a_lead_with_no_park_declaration_carries_no_marker(self) -> None:
        q = _rows(self.eng, NO_PARK)
        self.assertEqual(len(q["open"]), 1)
        self.assertIsNone(q["open"][0].get("park_without_closure"))
        self.assertEqual(q["park_without_closure"], 0)
        self.assertNotIn("PARK DECLARED", lead_queue.render(q, 5))


if __name__ == "__main__":
    unittest.main()
