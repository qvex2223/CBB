"""A demoted finding's artifacts must be renamed onto the slug, not left generic.

`_demote` renames `findings/<slug>/finding.md` to `primitives/<slug>.md` but used to
carry `finding.poc.result.json` across unchanged. Once `engine/evidence.py` was scoped
to an item's own `<slug>/`, `<slug>-*` and `<slug>.*` (2026-11-30, so a write-up could
no longer be graded on a SIBLING item's wire capture), those carried artifacts became
invisible: the gate answered NO-EVIDENCE "nothing was fired" for an item that had a
PASSing 3-step PoC sitting beside it, and a refuter lane had to rename them by hand
before it could re-grade the claim.
"""
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cbh.cli import _demote  # noqa: E402


class DemoteKeepsArtifactsFindable(unittest.TestCase):
    def setUp(self):
        self._td = TemporaryDirectory()
        self.proj = Path(self._td.name)
        self.slug = "member-publishes-owner-folder"
        self.d = self.proj / "findings" / self.slug
        self.d.mkdir(parents=True)
        (self.d / "finding.md").write_text("# claim\n")
        # the house layout: artifacts under the generic index stem
        (self.d / "finding.poc.json").write_text("{}")
        (self.d / "finding.poc.result.json").write_text('{"verdict": "PASS"}')
        (self.d / "finding.refute.json").write_text("{}")
        (self.d / "evidence").mkdir()
        (self.d / "evidence" / "capture.caido.txt").write_text("wire")

    def tearDown(self):
        self._td.cleanup()

    def test_artifacts_are_renamed_onto_the_slug(self):
        _demote(self.d / "finding.md", "DOWNGRADE", "test")
        prim = self.proj / "primitives"
        names = sorted(q.name for q in prim.iterdir())
        self.assertIn(f"{self.slug}.md", names)
        self.assertIn(f"{self.slug}.poc.result.json", names)
        self.assertIn(f"{self.slug}.poc.json", names)
        self.assertIn(f"{self.slug}.refute.json", names)
        # nothing may keep the generic stem, or the scoped gate cannot see it
        self.assertEqual([n for n in names if n.startswith("finding.")], [])

    def test_the_scoped_evidence_gate_now_finds_the_result(self):
        """The regression that mattered: collect() must see the carried PoC."""
        _demote(self.d / "finding.md", "DOWNGRADE", "test")
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
        import evidence as E
        got = E.collect(self.proj / "primitives" / f"{self.slug}.md")
        self.assertEqual([q.name for q in got], [f"{self.slug}.poc.result.json"])

    def test_the_subdirectory_becomes_a_slug_sidecar(self):
        _demote(self.d / "finding.md", "DOWNGRADE", "test")
        side = self.proj / "primitives" / f"{self.slug}-evidence"
        self.assertTrue(side.is_dir())
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
        import evidence as E
        caps = E._wire_capture_files(self.proj / "primitives", self.slug)
        self.assertEqual([q.name for q in caps], ["capture.caido.txt"])


if __name__ == "__main__":
    unittest.main()
