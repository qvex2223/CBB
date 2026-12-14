"""A restore/disarm step is never the attack, and one declared carrier is enough.

Session 2026-12-12, standoff365/social_sn `mvk-site-fragment-loader-ato`: the spec's last
non-setup, non-verify step was `teardown-disarm`, so `_exploit_step_indices` returned it and
`exploit-removed` deleted the DISARM instead of the mint — a vacuous KILLED that would also have
left the armed test community live on the target.
"""
import sys
import unittest
from pathlib import Path

# `engine/` is not a package: `from engine.refute import …` resolves only as a PEP 420
# namespace package, which needs the repo root on sys.path. `unittest discover -s tests`
# puts `tests/` there instead, so that import form failed the whole suite while passing
# when the module was named on its own. Every other test file in here does this.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
import refute  # noqa: E402
from refute import _exploit_step_indices  # noqa: E402


def _steps():
    return [
        {"name": "login-vk1", "url": "https://login.social.example/"},
        {"name": "arm-site-field", "url": "https://api.social.example/method/groups.edit",
         "body": "site=javascript:FRAGMENT_LOADER"},
        {"name": "verify-render", "url": "https://m.social.example/club1"},
        {"name": "teardown-disarm", "url": "https://api.social.example/method/groups.edit", "body": "site="},
    ]


class TeardownIsNotTheAttack(unittest.TestCase):
    def test_teardown_excluded_without_declaration(self):
        idx = _exploit_step_indices(_steps())
        self.assertEqual([1], idx, "the arming step is the attack, not teardown-disarm")

    def test_single_declared_carrier_wins(self):
        idx = _exploit_step_indices(_steps(), attack="FRAGMENT_LOADER")
        self.assertEqual([1], idx)

    def test_differential_keeps_both_arms(self):
        steps = [
            {"name": "arm-a", "body": "MARKER id=48"},
            {"name": "arm-b", "body": "MARKER id=51"},
            {"name": "cleanup", "body": "drop"},
        ]
        self.assertEqual([0, 1], _exploit_step_indices(steps, attack="MARKER"))


if __name__ == "__main__":
    unittest.main()


class AnswerNeverMovedPicksExploitStep(unittest.TestCase):
    """The corpus question must be asked about the attack step, not the setup step.

    Measured 2026-12-12 on standoff365/social_sn: two refuter lanes printed a vacuous
    KILLED because `answer_never_moved` read the FIRST step's url -- the `login.social.example`
    token mint, whose `is_banned`/`logout_hash` fields are constant by design.
    """

    def _url_asked(self, spec):
        seen = {}

        class FakeResponses:
            @staticmethod
            def constant_field_alert(url_substr="", engagement=""):
                seen["url_substr"] = url_substr
                return None

        sys.modules["responses"] = FakeResponses
        try:
            refute.answer_never_moved(spec, None)
        finally:
            sys.modules.pop("responses", None)
        return seen.get("url_substr")

    def test_setup_step_is_not_the_question(self):
        spec = {"steps": [
            {"name": "setup-mint", "url": "https://login.social.example/?act=web_token"},
            {"name": "exploit-read", "url": "https://api.social.example/method/users.get"},
        ]}
        self.assertEqual(self._url_asked(spec), "api.social.example/method/users.get")

    def test_single_step_spec_unchanged(self):
        spec = {"steps": [{"name": "read", "url": "https://api.social.example/method/users.get"}]}
        self.assertEqual(self._url_asked(spec), "api.social.example/method/users.get")

    def test_top_level_url_still_wins(self):
        spec = {"url": "https://api.social.example/method/x",
                "steps": [{"name": "setup", "url": "https://login.social.example/?act=web_token"}]}
        self.assertEqual(self._url_asked(spec), "api.social.example/method/x")
