#!/usr/bin/env python3
"""class_proof's idor oracle: the victim's data in another identity's answer.

Until 2026-12-15 the rule was "two identities in one spec". That is satisfied by an owner
arm next to a DENIED attacker arm, which is a boundary holding, not one crossed. Now one
artifact has to show the crossing: a `cbh accounts seed` canary, the same non-trivial
answer, or an `expect`ed victim value, under two identities. Synthetic fixtures only.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))

import accounts  # noqa: E402
import class_proof  # noqa: E402

URL = "https://example.test/api/v1/profiles/7"
CAN = "cbh-c-alice-1a2b3c4d"
VICTIM = '{"id":7,"owner":"alice","bio":"%s","phone":"+70000000001"}' % CAN


def _art(folder: Path, arms: list) -> Path:
    """arms: [(step dict, status, body)] -> spec + poc_runtime result with one result per step."""
    steps = [a[0] for a in arms]
    spec = folder / "f.poc.json"
    spec.write_text(json.dumps({"steps": steps}), encoding="utf-8")
    run_steps = [{"step": i + 1, "verdict": "PASS",
                  "result": {"status": code, "url": st.get("url", URL), "body": body,
                             "headers": {}, "elapsed_ms": 50}}
                 for i, (st, code, body) in enumerate(arms)]
    out = folder / "f.poc.result.json"
    out.write_text(json.dumps({"spec_file": str(spec), "final_verdict": "PASS",
                               "runs": [{"steps": run_steps,
                                         "result": {"status": 200, "body": "aggregate"}}]}),
                   encoding="utf-8")
    return out


def _step(name, cookie=None, method="GET", url=URL, body=None, headers_extra=None, **kw):
    st = {"name": name, "method": method, "url": url,
          "headers": {"Cookie": cookie} if cookie else dict(headers_extra or {"Accept": "application/json"})}
    if body is not None:
        st["body"] = body
    st.update(kw)
    return st


def grade(arms):
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        art = _art(d, arms)
        (d / "finding.md").write_text("# another user's profile is readable\n\n**Class:** idor\n")
        return class_proof.grade("**class:** idor\n", [art], d, "finding")


class TheOldOracleWasTooLoose(unittest.TestCase):
    def test_owner_arm_beside_a_denied_arm_is_a_boundary_holding(self):
        # Regression: passed on be9fdbd ("2 identities in one spec").
        rep = grade([(_step("owner", "sid=aaa"), 200, VICTIM),
                     (_step("attacker", "sid=bbb"), 403, '{"error":"forbidden"}')])
        self.assertFalse(rep["ok"], rep["reason"])
        self.assertIn("HOLDING", rep["reason"])

    def test_two_arms_that_both_answer_ok_show_nothing(self):
        rep = grade([(_step("owner", "sid=aaa"), 200, "ok"), (_step("nobody"), 200, "ok")])
        self.assertFalse(rep["ok"])

    def test_attacker_getting_its_own_row_is_not_a_crossing(self):
        mine = '{"id":9,"owner":"bob","bio":"cbh-c-bob-5e6f7a8b","phone":"+70000000002"}'
        rep = grade([(_step("owner", "sid=aaa", account="alice"), 200, VICTIM),
                     (_step("attacker", "sid=bbb", account="bob"), 200, mine)])
        self.assertFalse(rep["ok"], rep["reason"])

    def test_one_identity_still_says_two_are_needed(self):
        rep = grade([(_step("a", "sid=aaa"), 200, VICTIM), (_step("b", "sid=aaa"), 200, VICTIM)])
        self.assertFalse(rep["ok"])
        self.assertIn("same identity", rep["reason"])


class Canaries(unittest.TestCase):
    def test_victims_canary_in_the_attackers_answer(self):
        rep = grade([(_step("owner", "sid=aaa"), 200, VICTIM),
                     (_step("attacker", "sid=bbb"), 200, '{"viewer":"bob","p":%s}' % VICTIM)])
        self.assertTrue(rep["ok"], rep["reason"])
        self.assertIn(CAN, rep["reason"])

    def test_a_declared_account_needs_the_registry_or_the_owners_arm(self):
        # One arm reading a canary named after another account, beside a 401, is ONE
        # answer plus an assertion: `cbh-c-alice-…` is a string until the registry says
        # it is alice's, or until an arm in the same spec acts as alice (measured
        # 2026-12-15 — it passed off `account: "bob"` alone).
        rep = grade([(_step("attacker", "sid=bbb", account="bob"), 200, VICTIM),
                     (_step("nobody"), 401, "{}")])
        self.assertFalse(rep["ok"], rep["reason"])

    def test_the_registry_vouches_for_the_canary_without_an_owner_arm(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            art = _art(d, [(_step("attacker", "sid=bbb", account="bob"), 200, VICTIM),
                           (_step("nobody"), 401, "{}")])
            (d / "identity.json").write_text(json.dumps(
                {"accounts": {"alice": {"canaries": [{"value": CAN, "field": "bio"}]}}}),
                encoding="utf-8")
            (d / "finding.md").write_text("# another user's profile is readable\n\n**Class:** idor\n")
            rep = class_proof.grade("**class:** idor\n", [art], d, "finding")
        self.assertTrue(rep["ok"], rep["reason"])
        self.assertIn("alice's canary", rep["reason"])

    def test_an_owner_arm_in_the_same_spec_vouches_for_it_too(self):
        rep = grade([(_step("owner", "sid=aaa", account="alice"), 200, "{}"),
                     (_step("attacker", "sid=bbb", account="bob"), 200, VICTIM)])
        self.assertTrue(rep["ok"], rep["reason"])
        self.assertIn("alice's canary", rep["reason"])

    def test_owners_own_canary_in_its_own_arm_is_not_a_crossing(self):
        rep = grade([(_step("owner", "sid=aaa", account="alice"), 200, VICTIM),
                     (_step("attacker", "sid=bbb", account="bob"), 404, "{}")])
        self.assertFalse(rep["ok"])

    def test_an_echo_of_what_the_step_sent_is_not_a_read(self):
        rep = grade([(_step("owner", "sid=aaa"), 200, VICTIM),
                     (_step("attacker", "sid=bbb", url=URL + "?q=" + CAN), 404,
                      '{"error":"no match for %s"}' % CAN)])
        self.assertFalse(rep["ok"], rep["reason"])

    def test_a_canary_written_by_the_attacker_shows_in_the_victims_read(self):
        planted = "cbh-c-bob-9a8b7c6d"
        rep = grade([(_step("attacker-write", "sid=bbb", method="PATCH",
                            body=json.dumps({"bio": planted})), 200, "{}"),
                     (_step("victim-read", "sid=aaa"), 200, VICTIM.replace(CAN, planted))])
        self.assertTrue(rep["ok"], rep["reason"])
        self.assertIn("written by one identity", rep["reason"])

    def test_the_pattern_matches_the_registry(self):
        self.assertEqual(class_proof.CANARY_RE.pattern, accounts.CANARY_RE.pattern)


class VictimDataWithoutCanary(unittest.TestCase):
    def test_same_nontrivial_answer_under_two_credentials(self):
        rep = grade([(_step("owner", "sid=aaa"), 200, '{"id":7,"owner":"alice","phone":"+70000000001"}'),
                     (_step("attacker", "sid=bbb"), 200, '{"id":7,"owner":"alice","phone":"+70000000001"}')])
        self.assertTrue(rep["ok"], rep["reason"])

    def test_one_credential_and_nobody_sharing_an_answer_is_an_exposure(self):
        # A public route answers everybody with the same bytes; so does a private record
        # served without a credential. Measured 2026-12-15: a catalog row passed here.
        rep = grade([(_step("owner", "sid=aaa"), 200, '{"id":7,"owner":"alice","phone":"+70000000001"}'),
                     (_step("nobody"), 200, '{"id":7,"owner":"alice","phone":"+70000000001"}')])
        self.assertFalse(rep["ok"], rep["reason"])
        self.assertIn("UNAUTHENTICATED exposure", rep["reason"])

    def test_one_session_padded_with_a_cosmetic_cookie_is_one_identity(self):
        rep = grade([(_step("owner", "sid=aaa"), 200, '{"id":7,"owner":"alice","phone":"+70000000001"}'),
                     (_step("same-session", "sid=aaa; theme=dark"), 200,
                      '{"id":7,"owner":"alice","phone":"+70000000001"}')])
        self.assertFalse(rep["ok"], rep["reason"])

    def test_one_secret_under_two_header_names_is_one_identity(self):
        rep = grade([(_step("cookie-arm", "sid=sekrit-aaa"), 200, VICTIM),
                     (_step("header-arm", None, headers_extra={"X-Auth-Token": "sekrit-aaa"}), 200,
                      VICTIM)])
        self.assertFalse(rep["ok"], rep["reason"])

    def test_a_generic_needle_is_not_the_victims_value(self):
        # `"id":7` matched two bodies that differed only by a timestamp (measured
        # 2026-12-15): the needle is whatever the author typed.
        rep = grade([(_step("owner", "sid=aaa"), 200, '{"id":7,"ts":"2026-12-15T10:00:01Z"}'),
                     (_step("attacker", "sid=bbb", expect={"body_contains": ['"id":7']}), 200,
                      '{"id":7,"ts":"2026-12-15T10:00:09Z"}')])
        self.assertFalse(rep["ok"], rep["reason"])

    def test_an_identical_html_shell_is_not_data(self):
        shell = "<!doctype html><html><body><div id=app></div><script src=/a.js></script></body></html>"
        rep = grade([(_step("owner", "sid=aaa"), 200, shell), (_step("nobody"), 200, shell)])
        self.assertFalse(rep["ok"])

    def test_an_expected_victim_value_in_both_answers(self):
        rep = grade([(_step("owner", "sid=aaa"), 200, '{"id":7,"phone":"+70000000001","viewer":"alice"}'),
                     (_step("attacker", "sid=bbb", expect={"status": 200, "body_contains": ["+70000000001"]}),
                      200, '{"id":7,"phone":"+70000000001","viewer":"bob"}')])
        self.assertTrue(rep["ok"], rep["reason"])

    def test_an_expected_value_the_attacker_sent_is_an_echo(self):
        rep = grade([(_step("owner", "sid=aaa"), 200, '{"q":"+70000000001","hits":[]}'),
                     (_step("attacker", "sid=bbb", url=URL + "?q=+70000000001",
                            expect={"body_contains": ["+70000000001"]}),
                      200, '{"q":"+70000000001","hits":[]}  ')])
        # identical-ish body under two ids but < 32 bytes of anything, and the needle was sent
        self.assertFalse(rep["ok"], rep["reason"])

    def test_a_denied_arm_never_counts_for_shared_data(self):
        body = '{"error":"forbidden","request_id":"0000-1111-2222-3333"}'
        rep = grade([(_step("owner", "sid=aaa"), 403, body), (_step("nobody"), 403, body)])
        self.assertFalse(rep["ok"])


if __name__ == "__main__":
    unittest.main()
