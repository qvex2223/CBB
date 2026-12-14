"""Three defects measured in the 2026-12-11/12 acmeshop sessions, and their fixes.

1. `cleanup.brief()` repeated every failed attempt of every open item: 38 items, 220
   attempts, 122 451 characters, with four objects re-briefed after 12 tries each.
2. `pacing.find_project_dir` accepted a PLATFORM hub (`Targets/standoff365`) as an
   engagement, so a browser lane wrote a storage state and a login profile into a folder
   with no scope.md and no profile.json.
3. `bbarm` was not on PATH while `cbh`, `bbcurl` and `bbscan` were, so a lane that cd'd
   into its scratchpad got `bbarm: command not found` and then read `.body` files that
   were never written (17 occurrences since 2026-12-11).
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))
import cleanup as C  # noqa: E402
import pacing as P  # noqa: E402


class CleanupBriefStopsRepeating(unittest.TestCase):
    def _ledger(self, root: Path, attempts: int, items: int = 1) -> Path:
        eng = root / "Targets" / "p" / "e"
        eng.mkdir(parents=True)
        rows = []
        for n in range(items):
            i = f"c{n:06x}"
            rows.append({"op": "add", "id": i, "ts": "t", "account": "buyer1",
                         "what": f"object {n}", "delete": "DELETE /x"})
            for a in range(attempts):
                rows.append({"op": "stuck", "id": i, "ts": "t", "why": f"try {a}"})
        (eng / C.LEDGER).write_text("".join(json.dumps(r) + "\n" for r in rows))
        return eng

    def test_an_item_past_the_cap_is_not_briefed(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._ledger(Path(d), attempts=C.PARK_AFTER_ATTEMPTS)
            items = C.open_items(eng)
            self.assertEqual(len(C.parked(items)), 1)
            self.assertEqual(C.workable(items), [])
            self.assertEqual(C.brief(eng), "")

    def test_an_item_below_the_cap_is_still_the_lane(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._ledger(Path(d), attempts=C.PARK_AFTER_ATTEMPTS - 1)
            self.assertIn("object 0", C.brief(eng))
            self.assertIn("CLEANUP: 1 object(s)", C.summary_line(eng))

    def test_the_brief_repeats_only_the_last_attempts(self):
        with tempfile.TemporaryDirectory() as d:
            eng = self._ledger(Path(d), attempts=C.PARK_AFTER_ATTEMPTS - 1)
            out = C.brief(eng)
            self.assertEqual(out.count("tried before:"),
                             min(C.BRIEF_ATTEMPTS, C.PARK_AFTER_ATTEMPTS - 1))
            if C.PARK_AFTER_ATTEMPTS - 1 > C.BRIEF_ATTEMPTS:
                self.assertIn("earlier attempt(s) not repeated", out)

    def test_a_mixed_ledger_briefs_the_workable_and_names_the_parked(self):
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d) / "Targets" / "p" / "e"
            eng.mkdir(parents=True)
            rows = [{"op": "add", "id": "cwork", "ts": "t", "account": "b",
                     "what": "workable", "delete": "DELETE /a"},
                    {"op": "add", "id": "cheld", "ts": "t", "account": "b",
                     "what": "undeletable", "delete": ""}]
            rows += [{"op": "stuck", "id": "cheld", "ts": "t", "why": f"n{i}"}
                     for i in range(C.PARK_AFTER_ATTEMPTS + 8)]
            (eng / C.LEDGER).write_text("".join(json.dumps(r) + "\n" for r in rows))
            out = C.brief(eng)
            self.assertIn("workable", out)
            self.assertNotIn("undeletable", out)
            self.assertIn("NOT in this lane: 1 item(s)", out)
            self.assertIn("1 more parked", C.summary_line(eng))

    def test_a_done_item_is_neither_parked_nor_briefed(self):
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d) / "Targets" / "p" / "e"
            eng.mkdir(parents=True)
            rows = [{"op": "add", "id": "cx", "ts": "t", "account": "b", "what": "o",
                     "delete": ""}]
            rows += [{"op": "stuck", "id": "cx", "ts": "t", "why": "n"}
                     for _ in range(C.PARK_AFTER_ATTEMPTS)]
            rows.append({"op": "done", "id": "cx", "ts": "t", "check": "404"})
            (eng / C.LEDGER).write_text("".join(json.dumps(r) + "\n" for r in rows))
            self.assertEqual(C.open_items(eng), [])
            self.assertEqual(C.summary_line(eng), "")

    def test_the_live_acmeshop_brief_is_no_longer_a_hundred_thousand_characters(self):
        eng = REPO / "Targets" / "standoff365" / "acmeshop"
        if not (eng / C.LEDGER).is_file():
            self.skipTest("no acmeshop cleanup ledger on this box")
        self.assertLess(len(C.brief(eng)), 40000)


class PlatformHubIsNotAnEngagement(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.targets = Path(self.d) / "Targets"
        self.hub = self.targets / "platform"
        self.prog = self.hub / "programme"
        self.prog.mkdir(parents=True)
        (self.prog / "scope.md").write_text("# scope\n")
        self.env = dict(os.environ)
        os.environ.pop("CBH_PROJECT", None)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(self.env)))

    def test_standing_in_the_hub_resolves_to_no_engagement(self):
        self.assertIsNone(P.find_project_dir(self.hub))

    def test_standing_in_the_programme_resolves_to_it(self):
        self.assertEqual(P.find_project_dir(self.prog), self.prog)

    def test_a_flat_engagement_directly_under_targets_still_resolves(self):
        flat = self.targets / "flat"
        flat.mkdir()
        (flat / "profile.json").write_text("{}")
        self.assertEqual(P.find_project_dir(flat), flat)

    def test_a_subfolder_of_a_programme_resolves_to_the_programme(self):
        sub = self.prog / "hosts"
        sub.mkdir()
        self.assertEqual(P.find_project_dir(sub), self.prog)

    def test_cbh_project_naming_a_hub_resolves_to_nothing(self):
        os.environ["CBH_PROJECT"] = "platform"
        self.assertIsNone(P.find_project_dir(self.prog))

    def test_cbh_project_naming_the_programme_still_wins_over_cwd(self):
        os.environ["CBH_PROJECT"] = "platform/programme"
        self.assertEqual(P.find_project_dir(self.hub), self.prog)

    def test_every_live_platform_hub_is_refused(self):
        root = REPO / "Targets"
        if not root.is_dir():
            self.skipTest("no Targets/ on this box")
        for hub in sorted(p for p in root.iterdir() if p.is_dir()):
            if (hub / "scope.md").is_file() or (hub / "profile.json").is_file():
                continue
            if not any((c / "scope.md").is_file() for c in hub.iterdir() if c.is_dir()):
                continue
            with self.subTest(hub=hub.name):
                self.assertFalse(P._is_engagement(hub))


class TheGatedWrappersAreOnPath(unittest.TestCase):
    """A lane that cd's out of the repo must still find every wrapper by name."""

    WRAPPERS = ("cbh", "bbcurl", "bbarm", "bbscan", "browser-run", "ws-probe")

    def test_each_wrapper_resolves(self):
        for w in self.WRAPPERS:
            if not (REPO / "scripts" / w).is_file() and w in ("cbh", "bbscan"):
                continue  # installed from the venv / its own stub
            with self.subTest(wrapper=w):
                self.assertIsNotNone(shutil.which(w),
                                     f"{w} is not on PATH: a lane that cd's into its "
                                     f"scratchpad gets 'command not found' and then reads "
                                     f"arm files that were never written")


if __name__ == "__main__":
    unittest.main()
