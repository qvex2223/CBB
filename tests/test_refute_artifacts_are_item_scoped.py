"""A refutation's artifacts and its attack-step choice must belong to ONE item.

Both defects here were measured on 2026-11-30 against the same finding, and both
made `cbh refute` print a verdict it had not earned:

  * `SETUP_NAMES` matched by substring, so `own` classed
    `member-read-only-publishes-the-owner-folder` as setup. Every owner-side step
    was dropped, the attack step was never selected, and `exploit-removed` was
    graded against a step that could not fail.
  * The artifact directory was keyed on the spec's basename. The funnel's
    folder-per-item form names every spec `finding.poc.json`, so all folder-form
    findings shared `refutations/finding/` and a claim whose own controls fired
    zero requests was scored `PASSED -> KILLED` off another finding's capture.
"""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))

import refute  # noqa: E402


def _is_setup(name):
    return refute._names_step(name, refute.SETUP_NAMES) or refute._names_step(
        name, refute.VERIFY_NAMES)


class SetupNameMatchingIsTokenWise(unittest.TestCase):
    def test_owner_steps_are_not_setup(self):
        """The exact name that was dropped, plus the owner-side arm beside it."""
        for name in ("member-read-only-publishes-the-owner-folder",
                     "owner-publishes-the-same-folder",
                     "owner-adds-a-file-to-the-shared-folder"):
            self.assertFalse(_is_setup(name), name)

    def test_own_as_a_whole_token_is_still_setup(self):
        """The boundary rule is pinned from both sides: `owner` is not `own`, but a
        step that really does say `own` (the account's own read-back) still filters."""
        self.assertTrue(_is_setup("owners-own-view-rederives-the-hash"))
        self.assertTrue(_is_setup("read-our-own-copy"))

    def test_unauthenticated_is_not_an_auth_step(self):
        self.assertFalse(_is_setup("unauthenticated-no-credential-read"))
        self.assertFalse(_is_setup("sessionless-read"))

    def test_real_setup_and_verify_names_still_filter(self):
        for name in ("login", "auth", "sign-in", "setup-folder", "own-account-login",
                     "control-value", "session", "verify-state", "read-back-exact",
                     "confirm", "check-state", "readback"):
            self.assertTrue(_is_setup(name), name)

    def test_attack_step_is_selected_over_owner_named_setup(self):
        steps = [
            {"name": "login-owner"},
            {"name": "setup-share-the-folder"},
            {"name": "member-read-only-publishes-the-owner-folder"},
            {"name": "verify-anon-read"},
        ]
        self.assertEqual(refute._exploit_step_index(steps), 2)

    def test_all_setup_steps_selects_nothing(self):
        self.assertIsNone(refute._exploit_step_index(
            [{"name": "login"}, {"name": "verify-state"}]))


class ArtifactDirIsItemScoped(unittest.TestCase):
    """Mirrors the keying in main(): folder-form items must not share a directory."""

    TIERS = {"findings", "primitives", "leads", "blocked-tests", "refutations"}

    def _key(self, spec):
        sp = Path(spec)
        name = sp.name
        if name.endswith(".poc.json"):
            stem = name[:-len(".poc.json")]
        elif name.endswith(".json"):
            stem = name[:-len(".json")]
        else:
            stem = sp.stem
        holder = sp.parent.name
        if not holder or holder in self.TIERS or holder == stem:
            return stem
        return f"{holder}__{stem}"

    def test_two_folder_form_findings_do_not_pool(self):
        a = self._key("T/x/findings/doc-readonly-member-publishes-owner-folder/finding.poc.json")
        b = self._key("T/x/findings/cloud-csrf-token-length-only/finding.poc.json")
        self.assertNotEqual(a, b)
        self.assertIn("doc-readonly", a)

    def test_flat_item_keeps_its_own_stem(self):
        self.assertEqual(self._key("T/x/findings/flat-item.poc.json"), "flat-item")

    def test_sibling_specs_in_one_item_folder_stay_distinct(self):
        base = "T/x/findings/some-slug/"
        self.assertNotEqual(self._key(base + "finding.poc.json"),
                            self._key(base + "finding.invisible.poc.json"))

    def test_holder_equal_to_stem_is_not_doubled(self):
        self.assertEqual(self._key("T/x/findings/some-slug/some-slug.poc.json"), "some-slug")


class ClaimDocResolvesForEveryItemForm(unittest.TestCase):
    """`_claim_doc` must find the write-up for a FLAT item, not only a folder one.

    Measured 2026-11-30: a flat primitive sitting beside its own `.poc.json` got
    `coverage: not checked -- no finding write-up beside the spec`, because the
    lookup only globbed the HOLDING folder and required exactly one `.md` there.
    A tier folder holds every other item too, so that test can never pass for a
    flat item -- and with coverage unchecked, `judge` cannot downgrade a partial
    SURVIVED to INCOMPLETE, which is the whole reason coverage exists.
    """

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.tier = self.d / "primitives"
        self.tier.mkdir()
        # the tier holds other items, which is why a single-md glob cannot work
        (self.tier / "unrelated-one.md").write_text("x", encoding="utf-8")
        (self.tier / "unrelated-two.md").write_text("x", encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_flat_item_is_its_own_write_up(self):
        flat = self.tier / "my-claim.md"
        flat.write_text("**Vulnerable URL:** https://h/a", encoding="utf-8")
        self.assertEqual(refute._claim_doc(flat), flat)

    def test_flat_item_does_not_pick_a_sibling_item(self):
        flat = self.tier / "my-claim.md"
        flat.write_text("mine", encoding="utf-8")
        got = refute._claim_doc(flat)
        self.assertNotIn("unrelated", got.name)

    def test_folder_readme_form(self):
        f = self.tier / "folder-item"
        f.mkdir()
        (f / "README.md").write_text("y", encoding="utf-8")
        self.assertEqual(refute._claim_doc(f).name, "README.md")

    def test_folder_named_after_itself(self):
        f = self.tier / "named-item"
        f.mkdir()
        (f / "named-item.md").write_text("z", encoding="utf-8")
        self.assertEqual(refute._claim_doc(f).name, "named-item.md")

    def test_finding_md_keeps_precedence(self):
        f = self.tier / "f2"
        f.mkdir()
        (f / "finding.md").write_text("w", encoding="utf-8")
        (f / "README.md").write_text("w", encoding="utf-8")
        self.assertEqual(refute._claim_doc(f).name, "finding.md")

    def test_ambiguous_folder_still_returns_none(self):
        """Unchanged: several unnamed markdowns in one folder is not guessed at."""
        f = self.tier / "ambiguous"
        f.mkdir()
        (f / "a.md").write_text("a", encoding="utf-8")
        (f / "b.md").write_text("b", encoding="utf-8")
        self.assertIsNone(refute._claim_doc(f))


if __name__ == "__main__":
    unittest.main()
