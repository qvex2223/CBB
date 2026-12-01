"""`bbcurl` must bound every request it fires.

curl's own defaults are no limit on the whole transfer and ~300 s on connect, so a
target that accepts the connection and never answers holds a worker's crew slot for as
long as it likes. Measured 2026-11-27 on standoff365/itintegrator: 198.51.100.199
tarpitted port 80 and one request hung 177 s before the lane killed it by hand; three
addresses in that estate behaved the same way in one session.

An explicit flag on the command line must still win, because a long OOB poll or a
deliberate SQL SLEEP arm needs more than the default.
"""
import os
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BBCURL = ROOT / "scripts" / "bbcurl"

# A throwaway engagement, so the test does not depend on a live Targets/ folder (it failed
# in every clean checkout while it named the real programme).
_T = pathlib.Path(tempfile.mkdtemp())
(_T / "Targets" / "lab" / "tarpit").mkdir(parents=True)
(_T / "Targets" / "lab" / "tarpit" / "scope.md").write_text(
    "# scope\n\n## In scope\n- `tarpit.example.test`\n", encoding="utf-8")
(_T / "Targets" / "lab" / "tarpit" / "profile.json").write_text("{}", encoding="utf-8")


def dry_run(*args, env=None):
    e = dict(os.environ)
    e["CBH_PROJECT"] = "lab/tarpit"
    e["CBH_TARGETS_ROOT"] = str(_T / "Targets")
    e["CBH_MEMORY_DIR"] = str(_T / "mem")
    e["CBH_CAIDO_AUTOSTART"] = "off"
    e.pop("BBCURL_CONNECT_TIMEOUT", None)
    e.pop("BBCURL_MAX_TIME", None)
    if env:
        e.update(env)
    p = subprocess.run([str(BBCURL), "--bb-dry-run", *args], capture_output=True, text=True, env=e)
    return p.stdout + p.stderr


class DefaultTimeoutTest(unittest.TestCase):
    URL = "https://tarpit.example.test/"

    def test_defaults_are_added_when_the_caller_sets_neither(self):
        out = dry_run("-s", self.URL)
        self.assertIn("--connect-timeout 10", out)
        self.assertIn("--max-time 25", out)

    def test_explicit_values_are_left_alone(self):
        out = dry_run("-s", "-m", "60", "--connect-timeout", "3", self.URL)
        self.assertIn("-m 60", out)
        self.assertIn("--connect-timeout 3", out)
        self.assertNotIn("--max-time 25", out)
        self.assertNotIn("--connect-timeout 10", out)

    def test_long_form_max_time_also_counts_as_explicit(self):
        out = dry_run("-s", "--max-time", "90", self.URL)
        self.assertIn("--max-time 90", out)
        self.assertNotIn("--max-time 25", out)

    def test_env_overrides_the_defaults(self):
        out = dry_run("-s", self.URL, env={"BBCURL_CONNECT_TIMEOUT": "4", "BBCURL_MAX_TIME": "120"})
        self.assertIn("--connect-timeout 4", out)
        self.assertIn("--max-time 120", out)

    def test_both_command_builders_carry_the_timeouts(self):
        # The -w path rebuilds the command from scratch; a caller-supplied -w takes it.
        out = dry_run("-s", "-w", "%{http_code}", self.URL)
        self.assertIn("--connect-timeout 10", out)
        self.assertIn("--max-time 25", out)
        src = BBCURL.read_text()
        self.assertEqual(src.count("*timeout_args"), 2,
                         "both `curl` command builders must splice timeout_args")


if __name__ == "__main__":
    unittest.main()
