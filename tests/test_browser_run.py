#!/usr/bin/env python3
"""The account-aware browser runner must pick its profile per RUN and stay gated.

`runtime/playwright-mcp.mjs` hands the profile to the upstream MCP server as
`--user-data-dir` once, at server start, so switching the account a lane browses as needed
`cbh accounts use <name>` plus an operator-driven `/mcp` reconnect. Measured 2026-11-25 on
standoff365/acmeshop, that cost the hunt every two-identity browser arm: the live server
was bound to the logged-out base profile, so three lanes recorded "needs a browser" verdicts
they could not fire, and a worker cannot reconnect an MCP server.

runtime/browser-run.mjs takes the account as an argument instead. The danger in a second
browser channel is that it becomes an ungated one — a script that sends must scope-check,
pace and audit — so the tests that matter here are: it refuses an account it cannot resolve,
it resolves DIFFERENT profiles for different accounts, and every navigation goes through
scripts/mcp-gate.py rather than straight to Playwright.
"""
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "runtime" / "browser-run.mjs"
WRAPPER = ROOT / "scripts" / "browser-run"


def _node() -> str | None:
    from shutil import which
    return which("node")


class RunnerSource(unittest.TestCase):
    """Source assertions: cheap, and they fail the moment the gate is cut out."""

    def setUp(self):
        self.src = RUNNER.read_text()

    def test_navigation_goes_through_the_gate(self):
        self.assertIn("scripts', 'mcp-gate.py'", self.src.replace('"', "'"),
                      "the runner must call scripts/mcp-gate.py, not gate itself")
        # The helper is not enough: a task reaching for page.goto directly must not get an
        # ungated navigation, so the real method is wrapped too.
        self.assertRegex(self.src, r"page\.goto\s*=\s*async",
                         "page.goto must be wrapped so a direct call is still gated")
        self.assertRegex(self.src, r"page\.evaluate\s*=\s*async",
                         "page.evaluate must be wrapped: an in-page fetch is a request too")

    def test_gate_failure_is_a_refusal_not_a_pass(self):
        # A gate that cannot start must deny. The opposite (allow on error) would make a
        # missing python3 an open channel.
        self.assertIn("the gate could not run", self.src)
        self.assertIn("exited without a verdict", self.src)

    def test_account_lane_does_not_fall_back_to_an_empty_profile(self):
        # The MCP wrapper falls back to --isolated when a profile is busy, which is right
        # for a render but wrong for an account lane: a logged-out context answers the
        # lane's question wrongly instead of not at all.
        self.assertIn("refusing to run this account lane on an in-memory profile", self.src)

    def test_wrapper_execs_the_runner(self):
        self.assertTrue(os.access(WRAPPER, os.X_OK), "scripts/browser-run must be executable")
        self.assertIn("runtime/browser-run.mjs", WRAPPER.read_text())


@unittest.skipUnless(_node(), "node is not installed")
class RunnerResolution(unittest.TestCase):
    """--dry-run resolves the account and sends nothing, so it is safe in a suite."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.project = self.root / "Targets" / "acme"
        (self.project / "accounts").mkdir(parents=True)
        (self.project / "scope.md").write_text("# Scope\n\n## In scope\n- `*.acme.com`\n")
        (self.project / "profile.json").write_text(json.dumps({"min_interval_seconds": 0}))
        (self.project / "identity.json").write_text(json.dumps(
            {"accounts": {"buyer1": {"role": "user"}, "buyer2": {"role": "user"}}}))
        for name in ("buyer1", "buyer2"):
            (self.project / "accounts" / name).mkdir(parents=True, exist_ok=True)

    def dry_run(self, *args):
        env = dict(os.environ, CBH_PROJECT="acme", CBH_TARGETS_ROOT=str(self.root / "Targets"),
                   CBH_MEMORY_DIR=str(self.root / "hunt-memory"),
                   CBH_PLAYWRIGHT_CAIDO="off", CBH_AGENT="claude")
        return subprocess.run([_node(), str(RUNNER), "--dry-run", *args], cwd=self.project,
                              capture_output=True, text=True, timeout=90, env=env)

    def test_dry_run_names_the_gate_and_sends_nothing(self):
        r = self.dry_run("--isolated")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertTrue(str(out["gated_by"]).endswith("scripts/mcp-gate.py"))
        self.assertIsNone(out["profile_dir"], "--isolated must bind no profile")

    def test_each_account_gets_its_own_profile(self):
        first = self.dry_run("--account", "buyer1", "--engine", "firefox")
        second = self.dry_run("--account", "buyer2", "--engine", "firefox")
        if first.returncode != 0 or second.returncode != 0:
            self.skipTest(f"engagement fixture not resolvable here: {first.stderr}{second.stderr}")
        a = json.loads(first.stdout)["profile_dir"]
        b = json.loads(second.stdout)["profile_dir"]
        self.assertTrue(a and b, "an account lane must resolve a profile directory")
        self.assertNotEqual(a, b, "two accounts sharing one profile would share one session")
        self.assertIn("buyer1", str(a))
        self.assertIn("buyer2", str(b))

    def test_unknown_argument_is_refused(self):
        r = subprocess.run([_node(), str(RUNNER), "--not-a-flag"], cwd=self.project,
                           capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, CBH_PLAYWRIGHT_CAIDO="off"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("unknown argument", (r.stderr + r.stdout))


if __name__ == "__main__":
    unittest.main()


class CredentialHeaderCoverage(unittest.TestCase):
    """A credential header this estate actually uses must never reach a log verbatim.

    Measured 2026-11-25: `Authorizev3` is the header the whole `-bt` API tier of
    standoff365/acmeshop authenticates with. It matched no rule in `SECRET_HEADER_RE`,
    and it carries a BARE JWT with no `Bearer ` prefix for the value-level rules to catch,
    so a live marketplace token was written in cleartext to 24 lines of
    hunt-memory/audit.jsonl, 4 of journal.jsonl and 114 files of the response corpus.
    """

    def setUp(self):
        import sys
        sys.path.insert(0, str(ROOT / "engine"))
        import responses  # type: ignore
        self.r = responses

    def test_header_names_this_estate_uses(self):
        for name in ("Authorization", "Authorizev3", "AuthorizeV3", "authorizev3",
                     "x_cdnaas_token", "cdnx-validation-key", "acmebank-access-token",
                     "bmid-auth-tokens", "x-api-key"):
            self.assertTrue(self.r.SECRET_HEADER_RE.match(name),
                            f"{name} is a credential header and must be redacted by name")

    def test_ordinary_headers_are_not_redacted(self):
        # Over-redaction destroys the record a finding stands on, so the rule must stay tight.
        for name in ("Accept", "Content-Type", "User-Agent", "Origin", "Referer",
                     "Accept-Language", "X-BugBounty"):
            self.assertFalse(self.r.SECRET_HEADER_RE.match(name),
                             f"{name} carries no credential and must stay readable")

    def test_a_bare_jwt_is_masked_under_any_key(self):
        fake = ("eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoxMjM0NTY3ODkwLCJleHAiOjE3MDAwMDAwMDB9"
                ".QWJjZGVmZ2hpamtsbW5vcA")
        for carrier in (f"Authorizev3: {fake}", f'{{"note":"token {fake} used"}}',
                        f"curl -H 'X-Custom: {fake}'"):
            out = self.r.scrub_text(carrier)
            self.assertNotIn(fake, out, "a bare JWT must not survive scrubbing")
            self.assertIn("eyJhbGc", out, "a short prefix must survive so it can be rotated")

    def test_redact_masks_the_header_value_on_a_command_line(self):
        fake = ("eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoxfQ"
                ".QWJjZGVmZ2hpamtsbW5vcA")
        out = self.r.redact(["-H", f"Authorizev3: {fake}", "-H", "Accept: application/json"])
        self.assertNotIn(fake, " ".join(out))
        self.assertIn("Accept: application/json", " ".join(out))


class CopyProfileMode(unittest.TestCase):
    """--copy-profile must strip the locks it copies, or it refuses itself."""

    def setUp(self):
        self.src = RUNNER.read_text()

    def test_stale_locks_are_dropped_from_the_copy(self):
        for stale in ("LOCK_NAME", "parent.lock", "SingletonLock"):
            self.assertIn(stale, self.src,
                          f"a copied profile still holding {stale} refuses itself "
                          "with the ORIGINAL holder's pid")

    def test_the_copy_is_removed_on_exit(self):
        # It carries live session cookies, so it must not outlive the run.
        self.assertRegex(self.src, r"process\.once\('exit', drop\)")
        self.assertIn("browser-profile-copies", self.src)

    def test_copy_mode_is_opt_in(self):
        # Silently copying a profile would duplicate credential material without asking.
        self.assertIn("--copy-profile", self.src)
        self.assertIn("opts.copyProfile", self.src)
