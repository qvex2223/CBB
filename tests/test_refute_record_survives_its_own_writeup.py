"""Appending a refutation's verdict must not invalidate that refutation.

Measured 2026-11-30 on `findings/doc-readonly-member-publishes-owner-folder/`: a
refuter fired six arms, wrote `finding.refute.json` SURVIVED, then appended its
verdict table to `finding.md` as the logging discipline requires. `stop_gate`
compares mtimes, so the write-up was newer than the record covering it and
`cbh autohunt` re-listed the finding as "the claim was edited after it was
refuted" in the same minute. That is an endless re-refutation loop on every
finding in the funnel, and it costs a whole lane per wave.

`refute.main` now stamps the claim's byte length and sha256 as the arms saw it,
and the gate treats an append-only change as fresh while a changed prefix stays
stale.
"""
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))

import stop_gate  # noqa: E402


class AppendOnlyGrowthIsStillFresh(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.item = self.d / "finding.md"
        self.claim = "# claim\n\n**Vulnerable URL:** https://h/a\n"
        self.item.write_text(self.claim, encoding="utf-8")
        self.fp = {
            "claim_doc": "finding.md",
            "claim_bytes": len(self.claim.encode()),
            "claim_sha256": hashlib.sha256(self.claim.encode()).hexdigest(),
        }

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_verdict_appended_after_the_record_is_not_stale(self):
        self.item.write_text(
            self.claim + "\n## refuter verdict\n\nSURVIVED, six arms.\n", encoding="utf-8")
        self.assertTrue(stop_gate._claim_only_grew(self.item, self.fp))

    def test_unchanged_claim_is_not_stale(self):
        self.assertTrue(stop_gate._claim_only_grew(self.item, self.fp))

    def test_edited_prefix_is_still_stale(self):
        self.item.write_text("# claim\n\n**Vulnerable URL:** https://h/DIFFERENT\n",
                             encoding="utf-8")
        self.assertFalse(stop_gate._claim_only_grew(self.item, self.fp))

    def test_shrunk_claim_is_stale(self):
        self.item.write_text("# claim\n", encoding="utf-8")
        self.assertFalse(stop_gate._claim_only_grew(self.item, self.fp))

    def test_record_without_a_fingerprint_keeps_the_strict_verdict(self):
        """Old records predate the stamp; they must not be silently treated as fresh."""
        self.assertFalse(stop_gate._claim_only_grew(self.item, {}))
        self.assertFalse(stop_gate._claim_only_grew(self.item, {"claim_sha256": "x"}))

    def test_folder_form_item_resolves_its_named_doc(self):
        folder = self.d / "slug"
        folder.mkdir()
        doc = folder / "finding.md"
        doc.write_text(self.claim + "\n## verdict\nSURVIVED\n", encoding="utf-8")
        self.assertTrue(stop_gate._claim_only_grew(folder, self.fp))


class RefuteGapUsesIt(unittest.TestCase):
    """End to end: the gap message disappears once the fingerprint says append-only."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.item = self.d / "finding.md"
        claim = "# c\n\n**Vulnerable URL:** https://h/a\n"
        self.item.write_text(claim, encoding="utf-8")
        rec = self.d / "finding.refute.json"
        rec.write_text(json.dumps({
            "verdict": "SURVIVED",
            "claim_doc": "finding.md",
            "claim_bytes": len(claim.encode()),
            "claim_sha256": hashlib.sha256(claim.encode()).hexdigest(),
        }), encoding="utf-8")
        # the write-up then grows, and ends up newer than the record
        import os, time
        self.item.write_text(claim + "\n## verdict\nSURVIVED\n", encoding="utf-8")
        old = rec.stat().st_mtime - 60
        os.utime(rec, (old, old))
        self.rec = rec

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_no_gap_reported(self):
        self.assertEqual(stop_gate._refute_gap(self.item), "")

    def test_real_edit_still_reports_a_gap(self):
        self.item.write_text("# c\n\n**Vulnerable URL:** https://h/CHANGED\n", encoding="utf-8")
        self.assertIn("edited after it was refuted", stop_gate._refute_gap(self.item))


if __name__ == "__main__":
    unittest.main()
