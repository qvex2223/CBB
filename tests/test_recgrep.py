"""cbh recgrep — windowed, capped search of an engagement's record (2026-12-08).

The point of the tool is that its output stays small no matter how large the record is, and
that it never hides what it cut: the header counts every matching line, and a cut list ends
with per-file counts.
"""
import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))

import recgrep  # noqa: E402


class _Eng(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "scope.md").write_text("# scope\n")
        (self.root / "hosts").mkdir()
        (self.root / "leads").mkdir()
        long_row = "| " + "x" * 3000 + " /api/v2/user/edit 403 " + "y" * 3000 + " |"
        (self.root / "hosts" / "a.example.md").write_text(
            "\n".join([long_row] * 50 + ["short /api/v2/user/edit row"]) + "\n")
        (self.root / "notes.md").write_text("- /API/v2/user/edit open thread\n- other\n")
        (self.root / "leads" / "l1.md").write_text("nothing here\n")
        (self.root / "leads" / "bin.png").write_bytes(b"/api/v2/user/edit")  # not a record suffix
        self._orig = recgrep._engagement
        recgrep._engagement = lambda explicit="": self.root

    def tearDown(self):
        recgrep._engagement = self._orig
        self.tmp.cleanup()

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = recgrep.main(list(argv))
            except SystemExit as e:  # argparse error
                code = e.code
        return code, out.getvalue(), err.getvalue()


class Search(_Eng):
    def test_counts_every_line_but_prints_at_most_max(self):
        shown, per_file, total = recgrep.search(self.root, "/api/v2/user/edit", [], limit=10)
        self.assertEqual(total, 52)  # 51 host rows + 1 notes row (case-insensitive)
        self.assertEqual(len(shown), 10)
        self.assertEqual(per_file["hosts/a.example.md"], 51)
        self.assertEqual(per_file["notes.md"], 1)

    def test_each_hit_is_windowed_around_the_match(self):
        shown, _, _ = recgrep.search(self.root, "/api/v2/user/edit", ["hosts"], width=120, limit=1)
        line = shown[0]
        self.assertIn("/api/v2/user/edit", line)
        self.assertTrue(line.split(": ", 1)[1].startswith("…"))
        self.assertTrue(line.endswith("…"))
        self.assertLess(len(line), 120 + 60)

    def test_case_sensitive_and_fixed(self):
        _, _, total = recgrep.search(self.root, "/API/v2", [], case=True)
        self.assertEqual(total, 1)
        _, _, total = recgrep.search(self.root, "user/edit (", [], fixed=True)
        self.assertEqual(total, 0)

    def test_non_record_suffix_is_skipped(self):
        _, per_file, _ = recgrep.search(self.root, "user/edit", ["leads"])
        self.assertEqual(per_file, {})


class Cli(_Eng):
    def test_output_is_bounded_and_says_what_was_cut(self):
        code, out, _ = self.run_main("/api/v2/user/edit", "--max", "5")
        self.assertEqual(code, 0)
        self.assertIn("# 52 matching line(s) in 2 file(s); showing 5", out)
        self.assertIn("# 47 more", out)
        self.assertIn("hosts/a.example.md 51", out)
        # 50 rows of 6 KB each would be ~300 KB through grep; recgrep stays small.
        self.assertLess(len(out), 3000)

    def test_no_hit_exits_1(self):
        code, out, _ = self.run_main("never-present-marker")
        self.assertEqual(code, 1)
        self.assertIn("# 0 matching line(s)", out)

    def test_bad_regex_exits_2_and_names_minus_F(self):
        code, _, err = self.run_main("user/edit (")
        self.assertEqual(code, 2)
        self.assertIn("-F", err)

    def test_full_prints_one_whole_line(self):
        code, out, _ = self.run_main("--full", "hosts/a.example.md:51")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "short /api/v2/user/edit row")

    def test_no_engagement_exits_2(self):
        recgrep._engagement = lambda explicit="": None
        code, _, err = self.run_main("x")
        self.assertEqual(code, 2)
        self.assertIn("CBH_PROJECT", err)


class Entrypoint(unittest.TestCase):
    def test_cbh_recgrep_help_reaches_recgrep(self):
        # argparse REMAINDER does not take a leading option; cbh dispatches recgrep early.
        p = subprocess.run([sys.executable, str(REPO / "cbh" / "cli.py"), "recgrep", "--help"],
                           capture_output=True, text=True, cwd=REPO, timeout=60)
        if p.returncode != 0 and "No module" in p.stderr:
            p = subprocess.run([sys.executable, "-m", "cbh.cli", "recgrep", "--help"],
                               capture_output=True, text=True, cwd=REPO, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr[-500:])
        self.assertIn("--full", p.stdout)


if __name__ == "__main__":
    unittest.main()
