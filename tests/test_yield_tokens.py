"""yield_report: tokens per day by engagement, and findings per 1M tokens."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))
import yield_report as Y  # noqa: E402


def row(mid, ts, cwd, sid, inp=0, out=0, cr=0, cw=0, kind="assistant"):
    return json.dumps({"type": kind, "timestamp": ts, "cwd": cwd, "sessionId": sid,
                       "message": {"id": mid, "model": "claude-x", "usage": {
                           "input_tokens": inp, "output_tokens": out,
                           "cache_read_input_tokens": cr, "cache_creation_input_tokens": cw}}})


class Tokens(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.root = t / "Targets"
        self.eng = self.root / "plat" / "shop"
        (self.eng / "hosts").mkdir(parents=True)
        (self.eng / "scope.md").write_text("x")
        self.proj = t / "projects"
        (self.proj / "p").mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, *rows):
        (self.proj / "p" / "s.jsonl").write_text("\n".join(rows) + "\n")

    def test_cwd_inside_engagement_is_attributed_with_all_four_fields(self):
        self.write(row("m1", "2026-12-10T10:00:00Z", str(self.eng / "hosts"), "s1", 1, 2, 3, 4))
        out = Y.tokens_by_day(self.proj, self.root, recorded=lambda s: None)
        self.assertEqual(dict(out["shop"]), {"2026-12-10": 10})

    def test_repo_root_session_uses_the_recorded_engagement(self):
        self.write(row("m1", "2026-12-10T10:00:00Z", "/elsewhere", "s1", 5, 5),
                   row("m2", "2026-12-10T11:00:00Z", "/elsewhere", "s2", 7, 0))
        out = Y.tokens_by_day(self.proj, self.root,
                              recorded=lambda s: self.eng if s == "s1" else None)
        self.assertEqual(dict(out["shop"]), {"2026-12-10": 10})
        self.assertEqual(len(out), 1)          # s2 is unattributed and left out

    def test_duplicate_message_ids_count_once_and_non_assistant_rows_are_ignored(self):
        self.write(row("m1", "2026-12-10T10:00:00Z", str(self.eng), "s1", 10),
                   row("m1", "2026-12-10T10:00:01Z", str(self.eng), "s1", 10),
                   row("m9", "2026-12-10T10:00:02Z", str(self.eng), "s1", 99, kind="user"))
        out = Y.tokens_by_day(self.proj, self.root, recorded=lambda s: None)
        self.assertEqual(out["shop"]["2026-12-10"], 10)

    def test_since_cuts_old_days(self):
        self.write(row("m1", "2026-11-01T10:00:00Z", str(self.eng), "s1", 10),
                   row("m2", "2026-12-10T10:00:00Z", str(self.eng), "s1", 20))
        out = Y.tokens_by_day(self.proj, self.root, recorded=lambda s: None, since="2026-12-01")
        self.assertEqual(dict(out["shop"]), {"2026-12-10": 20})

    def test_per_million(self):
        self.assertEqual(Y.per_million(3, 1_500_000), "2.00")
        self.assertEqual(Y.per_million(1, 0), "-")

    def test_a_cwd_outside_the_configured_root_is_still_attributed(self):
        # `paths.targets_root()` pointing at another tree (a worktree, a moved checkout)
        # failed EVERY row's root test and turned the whole cwd rule off silently, so the
        # printed figure was 100% session fallback.
        other = Path(self.tmp.name) / "elsewhere" / "Targets" / "plat" / "shop"
        other.mkdir(parents=True)
        (other / "scope.md").write_text("x")
        self.write(row("m1", "2026-12-10T10:00:00Z", str(other), "s1", 4, 6))
        out = Y.tokens_by_day(self.proj, Path(self.tmp.name) / "no-such-root",
                              recorded=lambda s: None)
        self.assertEqual(dict(out["shop"]), {"2026-12-10": 10})

    def test_a_scope_file_with_no_engagement_shape_is_not_an_engagement(self):
        stray = Path(self.tmp.name) / "docs" / "sample"
        stray.mkdir(parents=True)
        (stray / "scope.md").write_text("x")
        self.write(row("m1", "2026-12-10T10:00:00Z", str(stray), "s1", 4, 6))
        out = Y.tokens_by_day(self.proj, Path(self.tmp.name) / "no-such-root",
                              recorded=lambda s: None)
        self.assertEqual(dict(out), {})

    def test_the_session_fallback_does_not_overwrite_a_sessions_own_cwd(self):
        # One session, rows from two engagements: crediting the recorded name per row
        # handed the second engagement's tokens to the first.
        two = self.root / "plat" / "bank"
        two.mkdir(parents=True)
        (two / "scope.md").write_text("x")
        self.write(row("m1", "2026-12-10T10:00:00Z", str(self.eng), "s1", 10),
                   row("m2", "2026-12-10T11:00:00Z", str(two), "s1", 20),
                   row("m3", "2026-12-10T12:00:00Z", "/outside/the/record", "s1", 40))
        out = Y.tokens_by_day(self.proj, self.root, recorded=lambda s: self.eng)
        self.assertEqual(dict(out["shop"]), {"2026-12-10": 10})
        self.assertEqual(dict(out["bank"]), {"2026-12-10": 20})

    def test_a_session_with_no_cwd_row_at_all_still_uses_the_record(self):
        self.write(row("m1", "2026-12-10T10:00:00Z", "/outside/the/record", "s1", 10))
        out = Y.tokens_by_day(self.proj, self.root, recorded=lambda s: self.eng)
        self.assertEqual(dict(out["shop"]), {"2026-12-10": 10})

    def test_missing_transcripts_is_empty_not_an_error(self):
        self.assertEqual(dict(Y.tokens_by_day(Path(self.tmp.name) / "nope", self.root,
                                              recorded=lambda s: None)), {})


if __name__ == "__main__":
    unittest.main()


class Naming(unittest.TestCase):
    def test_a_path_form_name_is_the_same_engagement(self):
        m = {"bluemart": {"2026-12-10": 3}}
        self.assertEqual(dict(Y._pick(m, "standoff365/bluemart")), {"2026-12-10": 3})
        self.assertEqual(dict(Y._pick(m, "bluemart")), {"2026-12-10": 3})
        self.assertEqual(dict(Y._pick(m, "other")), {})

    def test_both_spellings_in_one_map_are_summed_once_each(self):
        m = {"bluemart": {"2026-12-10": 3}, "standoff365/bluemart": {"2026-12-10": 4}}
        self.assertEqual(dict(Y._pick(m, "standoff365/bluemart")), {"2026-12-10": 4})
        self.assertEqual(dict(Y._pick(m, "bluemart")), {"2026-12-10": 3})


class FolderFormItems(unittest.TestCase):
    def test_a_folder_item_named_readme_or_finding_is_counted(self):
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d) / "eng"
            (eng / "findings" / "demoted-claim").mkdir(parents=True)
            (eng / "findings" / "demoted-claim" / "README.md").write_text(
                "# a claim\n\n2026-12-10\n")
            (eng / "findings" / "other-claim").mkdir(parents=True)
            (eng / "findings" / "other-claim" / "finding.md").write_text(
                "# another\n\n2026-12-10\n")
            (eng / "findings" / "flat.md").write_text("# flat\n\n2026-12-10\n")
            # a report draft inside an item folder is not a second item
            (eng / "findings" / "demoted-claim" / "report").mkdir()
            (eng / "findings" / "demoted-claim" / "report" / "x.md").write_text("2026-12-10\n")
            out = Y.outputs_by_day(eng)
            self.assertEqual(out["2026-12-10"]["findings"], 3)
