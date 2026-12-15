"""principal-swap is the opposite question to identity-headers, and its oracle is a canary.

`diff_matrix`'s principal-swap row sends A's object id twice: once as A (baseline), once
as B (probe). Its verdict_hint says "B must NOT see or mutate A's object; a shared answer
is the bug". `sweep.classify` used to read it with the identity-headers rule ("a changed
body is the lead"), which is inverted for this axis:

  * B gets A's object back, byte-identical  -> the IDOR     -> was None (missed)
  * B gets its OWN object (owner-scoped)     -> safe          -> was a lead (false positive)

No network: fire_fn is injected.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
import sweep  # noqa: E402

A_CANARY = "cbh-c-alice-7f3a9c21"
B_CANARY = "cbh-c-bob-0d4e8b77"
A_BODY = '{"id":101,"owner":"alice","bio":"%s","address":"1 Lab street"}' % A_CANARY
B_BODY = '{"id":202,"owner":"bob","bio":"%s","address":"2 Lab street"}' % B_CANARY


def resp(status, body=""):
    return {"status": status, "headers": {}, "body": body, "bytes": len(body), "ms": 1}


class Broker:
    def __init__(self, writes=False):
        self.allow_writes = writes


def op(path="/api/v1/profiles/101"):
    return {"id": "o1", "method": "GET", "host": "t.example", "path": path,
            "url": f"https://t.example{path}", "secured": True, "risk_hints": [],
            "fields": [], "parameters": []}


class TheOldRuleWasInverted(unittest.TestCase):
    """Regression: these two assertions FAIL on be9fdbd's classify()."""

    def test_b_reading_as_object_identically_is_the_idor(self):
        hit = sweep.classify("principal-swap", resp(200, A_BODY), resp(200, A_BODY))
        self.assertIsNotNone(hit, "B got A's object byte-for-byte and sweep said nothing")
        self.assertEqual(hit["kind"], "PRINCIPAL-SAME-ANSWER")

    def test_b_getting_its_own_object_is_not_a_lead(self):
        # Owner-scoped endpoint: the id is ignored, every caller gets their own row.
        self.assertIsNone(sweep.classify("principal-swap", resp(200, A_BODY), resp(200, B_BODY)))


class Denials(unittest.TestCase):
    def test_a_denial_is_the_expected_answer(self):
        for code in (401, 403, 404):
            self.assertIsNone(sweep.classify("principal-swap", resp(200, A_BODY),
                                             resp(code, '{"error":"forbidden"}')))

    def test_a_shared_empty_answer_is_not_victim_data(self):
        for body in ("{}", "[]", "null", "", '{"ok":true}', "true"):
            self.assertIsNone(sweep.classify("principal-swap", resp(200, body), resp(200, body)), body)

    def test_the_owner_failing_their_own_read_proves_nothing(self):
        self.assertIsNone(sweep.classify("principal-swap", resp(404, "{}"), resp(404, "{}")))


class Canaries(unittest.TestCase):
    can = {"A": [A_CANARY], "B": [B_CANARY]}

    def test_as_canary_in_bs_answer_is_the_strong_signal(self):
        # Different body (B's view adds its own header block), but A's private field leaks.
        probe = '{"viewer":"bob","item":%s}' % A_BODY
        hit = sweep.classify("principal-swap", resp(200, A_BODY), resp(200, probe), canaries=self.can)
        self.assertEqual(hit["kind"], "CANARY-CROSSED")
        self.assertIn(A_CANARY, hit["why"])

    def test_without_canaries_that_partial_leak_is_not_claimed(self):
        probe = '{"viewer":"bob","item":%s}' % A_BODY
        self.assertIsNone(sweep.classify("principal-swap", resp(200, A_BODY), resp(200, probe)))

    def test_a_canary_in_an_error_body_still_counts(self):
        probe = '{"error":"not yours","echo":"%s"}' % A_CANARY
        hit = sweep.classify("principal-swap", resp(200, A_BODY), resp(403, probe), canaries=self.can)
        self.assertEqual(hit["kind"], "CANARY-CROSSED")

    def test_bs_own_canary_is_the_safe_answer(self):
        self.assertIsNone(sweep.classify("principal-swap", resp(200, A_BODY), resp(200, B_BODY),
                                         canaries=self.can))

    def test_identical_answer_with_as_canary_is_crossed_not_just_same(self):
        hit = sweep.classify("principal-swap", resp(200, A_BODY), resp(200, A_BODY), canaries=self.can)
        self.assertEqual(hit["kind"], "CANARY-CROSSED")

    def test_identical_answer_without_any_canary_says_it_may_be_public(self):
        body = '{"sku":"lamp-01","price":1999,"title":"Desk lamp"}'
        hit = sweep.classify("principal-swap", resp(200, body), resp(200, body), canaries=self.can)
        self.assertEqual(hit["kind"], "PRINCIPAL-SAME-ANSWER")
        self.assertIn("public", hit["why"])


class IdentityHeadersUnchanged(unittest.TestCase):
    """The identity-headers rule is right for its axis and must not move."""

    def test_changed_body_is_still_the_lead(self):
        hit = sweep.classify("identity-headers", resp(200, A_BODY), resp(200, B_BODY))
        self.assertEqual(hit["kind"], "IDENTITY-CHANGED-ANSWER")

    def test_same_body_is_still_clean(self):
        self.assertIsNone(sweep.classify("identity-headers", resp(200, A_BODY), resp(200, A_BODY)))

    def test_canaries_do_not_change_it(self):
        can = {"A": [A_CANARY], "B": [B_CANARY]}
        self.assertEqual(sweep.classify("identity-headers", resp(200, A_BODY), resp(200, B_BODY),
                                        canaries=can)["kind"], "IDENTITY-CHANGED-ANSWER")
        self.assertIsNone(sweep.classify("identity-headers", resp(200, A_BODY), resp(200, A_BODY),
                                         canaries=can))


class ThroughRun(unittest.TestCase):
    env = {"CBH_TOKEN_A": "ta", "CBH_SESSION_A": "sa", "CBH_TOKEN_B": "tb",
           "CBH_SESSION_B": "sb", "CBH_OBJECT_ID": "101"}

    def setUp(self):
        import os
        self._saved = {k: os.environ.get(k) for k in self.env}
        os.environ.update(self.env)

    def tearDown(self):
        import os
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _app(self, idor: bool):
        def fire(spec):
            who = "alice" if "ta" in spec["headers"].get("Authorization", "") else "bob"
            if idor:
                return resp(200, A_BODY)                 # any caller reads object 101
            return resp(200, A_BODY if who == "alice" else B_BODY)  # owner-scoped
        return fire

    def test_run_reports_the_idor_and_not_the_safe_endpoint(self):
        bad = sweep.run({"operations": [op()]}, axes=["principal-swap"], broker=Broker(),
                        fire_fn=self._app(True), canaries={"A": [A_CANARY], "B": [B_CANARY]})
        self.assertEqual([a["kind"] for a in bad["anomalies"]], ["CANARY-CROSSED"])
        safe = sweep.run({"operations": [op()]}, axes=["principal-swap"], broker=Broker(),
                         fire_fn=self._app(False), canaries={"A": [A_CANARY], "B": [B_CANARY]})
        self.assertEqual(safe["anomalies"], [])
        self.assertEqual(safe["negatives"], 1)

    def test_a_canary_backed_lead_outranks_a_canaryless_shared_answer(self):
        def fire(spec):
            if "catalog" in spec["url"]:
                return resp(200, '{"sku":101,"title":"Desk lamp","price":1999}')
            return self._app(True)(spec)
        res = sweep.run({"operations": [op("/api/v1/catalog/101"), op()]}, axes=["principal-swap"],
                        broker=Broker(), fire_fn=fire, canaries={"A": [A_CANARY], "B": [B_CANARY]})
        self.assertEqual([a["kind"] for a in res["anomalies"]], ["CANARY-CROSSED", "PRINCIPAL-SAME-ANSWER"])
        self.assertGreater(res["anomalies"][0]["priority"], res["anomalies"][1]["priority"])
        self.assertNotIn("priority_delta", res["anomalies"][0])

    def test_run_without_canaries_still_reports_the_shared_answer(self):
        bad = sweep.run({"operations": [op()]}, axes=["principal-swap"], broker=Broker(),
                        fire_fn=self._app(True))
        self.assertEqual([a["kind"] for a in bad["anomalies"]], ["PRINCIPAL-SAME-ANSWER"])

    def test_new_kinds_seed_the_idor_vector(self):
        self.assertEqual(sweep.LEDGER_CLASS["CANARY-CROSSED"], "idor")
        self.assertEqual(sweep.LEDGER_CLASS["PRINCIPAL-SAME-ANSWER"], "idor")
        self.assertEqual(sweep.LEDGER_CLASS["IDENTITY-CHANGED-ANSWER"], "idor")


class CanaryEnv(unittest.TestCase):
    def test_env_slots_are_read(self):
        got = sweep.canaries_from_env({"CBH_CANARY_A": "cbh-c-a-111111, cbh-c-a-222222",
                                       "CBH_CANARY_B": "cbh-c-b-333333", "CBH_TOKEN_A": "x"})
        self.assertEqual(got, {"A": ["cbh-c-a-111111", "cbh-c-a-222222"], "B": ["cbh-c-b-333333"]})


if __name__ == "__main__":
    unittest.main()
