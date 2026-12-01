"""A write-up is graded on ITS OWN wire captures, never a sibling item's.

`collect()` was hardened in 2026-11 against cross-item pooling of `.result.json`
(see its comment on the two 2026-11-05 failures). The wire-capture path was left
unscoped: `_wire_capture_files` rglob'd the finding's PARENT, i.e. the whole tier.

Two measurements on 2026-11-30, both real:
  * a `notes.webmail.example` write-up was graded on `primitives/attach-blob-survives-deletion/`
    captures -- a different item, a different host -- while its own evidence folder
    went unread;
  * `findings/2026-10-20-garant-rowi-fragment-promoted-into-query-string.md` graded
    DEMONSTRATED on `...strapi-admin-account-records-in-public-ssr-payload.caido.txt`,
    a capture belonging to a different finding in the same folder. It has no capture
    of its own, so WIRE-UNPROVEN is the honest verdict. That is the dangerous
    direction: the gate that decides whether a report gets drafted.
"""
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
import evidence as E  # noqa: E402


class WireCapturesAreScopedToTheWriteUp(unittest.TestCase):
    def setUp(self):
        self._td = TemporaryDirectory()
        self.tier = Path(self._td.name)
        (self.tier / "mine.md").write_text("mine")
        (self.tier / "theirs.md").write_text("theirs")
        (self.tier / "theirs.caido.txt").write_text("not mine")
        (self.tier / "theirs").mkdir()
        (self.tier / "theirs" / "deep.caido.txt").write_text("also not mine")

    def tearDown(self):
        self._td.cleanup()

    def test_a_siblings_capture_is_not_mine(self):
        self.assertEqual(E._wire_capture_files(self.tier, "mine"), [])

    def test_my_own_named_capture_is_mine(self):
        own = self.tier / "mine.caido.txt"
        own.write_text("mine")
        self.assertEqual(E._wire_capture_files(self.tier, "mine"), [own])

    def test_my_own_folder_is_mine(self):
        (self.tier / "mine").mkdir()
        own = self.tier / "mine" / "proof.caido.txt"
        own.write_text("mine")
        self.assertEqual(E._wire_capture_files(self.tier, "mine"), [own])

    def test_an_evidence_sidecar_is_mine(self):
        """Lanes reach for `<slug>-evidence/`; it must be read, not ignored."""
        (self.tier / "mine-evidence").mkdir()
        own = self.tier / "mine-evidence" / "proof.caido.txt"
        own.write_text("mine")
        self.assertEqual(E._wire_capture_files(self.tier, "mine"), [own])

    def test_a_sidecar_of_a_different_item_is_not_mine(self):
        (self.tier / "theirs-evidence").mkdir()
        (self.tier / "theirs-evidence" / "proof.caido.txt").write_text("theirs")
        self.assertEqual(E._wire_capture_files(self.tier, "mine"), [])

    def test_a_directory_target_still_sweeps_its_whole_subtree(self):
        """No stem means the target IS a folder: everything under it is its own."""
        got = E._wire_capture_files(self.tier, "")
        self.assertEqual(len(got), 2)


if __name__ == "__main__":
    unittest.main()
