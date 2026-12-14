"""Operator intake 2026-12-01: SSO/OIDC invariants and check-vs-use divergence.

Pins the wiring a new class needs to be routable (catalog, mutations, consumers, skill map,
class words, reward band, oauth hint, URL signal), and the arms that were deliberately left out.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import lead_queue as LQ  # noqa: E402
import skill_map  # noqa: E402
import skill_signals as SS  # noqa: E402
import vectors as V  # noqa: E402


def _has(cls, needle):
    return any(needle in m for m in V.CLASS_MUTATIONS.get(cls, []))


class IdentityClaimIsRoutable(unittest.TestCase):
    CLS = "identity-claim"

    def test_catalog_mutations_consumers(self):
        self.assertEqual(V.CATALOG[self.CLS]["skill"], "hunt-oauth")
        self.assertGreaterEqual(len(V.CLASS_MUTATIONS[self.CLS]), 5)
        self.assertTrue(V.consumers_for(self.CLS))

    def test_declared_class_is_known_and_priced_in_the_ato_band(self):
        self.assertIn(self.CLS, LQ.known_classes())
        self.assertIn(self.CLS, skill_map.CLASS_SKILL)
        self.assertEqual(LQ.DEFAULT_WEIGHTS[self.CLS], LQ.DEFAULT_WEIGHTS["ato"])

    def test_oauth_operations_seed_it(self):
        self.assertIn(self.CLS, V.HINT_CLASSES["oauth"])

    def test_oidc_surface_ranks_but_never_gates(self):
        for url in ("https://a.example/.well-known/openid-configuration",
                    "https://a.example/oauth2/userinfo", "https://a.example/jwks.json"):
            sig = [s for s in SS.signals_for(f"bbcurl {url}") if s[0] == self.CLS]
            self.assertEqual(sig, [(self.CLS, "hunt-oauth", False)], url)

    def test_skill_carries_the_invariants(self):
        text = (ROOT / "skills" / "hunt-oauth" / "SKILL.md").read_text()
        self.assertIn("**Class:** `identity-claim`", text)
        self.assertIn("email_verified", text)


class CheckVsUseArms(unittest.TestCase):
    def test_new_arms_exist(self):
        self.assertTrue(_has("sibling-interface", "list vs export"))
        self.assertTrue(_has("idor", "object-type confusion"))
        self.assertTrue(_has("filter-injection", "__proto__"))
        self.assertTrue(_has("ssrf", "OURS#.trusted.tld"))
        self.assertTrue(_has("cache-poison", "GraphQL as GET"))
        self.assertTrue(_has("parser-differential", "TWO Content-Type"))
        self.assertTrue(_has("auth-bypass", "deadline fail-open"))

    def test_availability_arms_stay_out(self):
        # A duplicated Content-Length is request smuggling and exhaustion is a DoS: both are
        # `**Park:** availability`. They may be NAMED as excluded, never offered as an arm.
        for cls, muts in V.CLASS_MUTATIONS.items():
            for m in muts:
                low = m.lower()
                if "content-length" in low:
                    self.assertIn("never", low, (cls, m))
                if "exhaust" in low:
                    self.assertIn("never", low, (cls, m))

    def test_existing_arms_were_not_duplicated(self):
        self.assertEqual(sum("argument injection" in m for m in V.CLASS_MUTATIONS["rce"]), 1)
        self.assertEqual(sum("[::ffff:a9fe:a9fe]" in m for m in V.CLASS_MUTATIONS["ssrf"]), 1)


if __name__ == "__main__":
    unittest.main()
