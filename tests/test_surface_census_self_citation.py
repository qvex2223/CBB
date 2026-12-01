"""A census must not cite our own requests or our own planted artefacts as leads.

`cbh census` reads `hunt-memory/audit.jsonl`, which records what WE fired. Measured
2026-11-30 on standoff365/webmail1: a `?callback=cbhjp7731` probe we sent ourselves
seeded an `ssrf` vector against `account.webmail.example/jsapi/sn/superapp` whose only
evidence was those 58 audit rows, and a keypair a lane generated for a JWK arm
(`injected_key.pem`) seeded a `secret-exposure` row reading as the target's leaked
private key. 23 of that engagement's 40 false ledger rows were one of these two.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
import surface_census as SC  # noqa: E402


class FiredParamIsNotAFetcher(unittest.TestCase):
    def test_our_own_marker_value_does_not_seed_a_fetcher(self):
        fired = [("GET", "https://account.webmail.example/jsapi/sn/superapp?callback=cbhjp7731")]
        self.assertEqual(SC.fetchers([], fired), [])

    def test_a_real_value_in_the_same_param_still_seeds(self):
        fired = [("GET", "https://account.webmail.example/jsapi/sn/superapp?callback=jQuery31104")]
        got = SC.fetchers([], fired)
        self.assertEqual([f["endpoint"] for f in got],
                         ["GET https://account.webmail.example/jsapi/sn/superapp"])
        self.assertEqual(got[0]["params"], ["callback"])

    def test_marker_is_matched_on_the_value_not_the_name(self):
        """A param NAMED by the target that we happen to probe keeps its row."""
        fired = [("GET", "https://e.webmail.example/x?image_url=https%3A%2F%2Fcbhmvk7731.example%2Fa"),
                 ("GET", "https://e.webmail.example/y?image_url=https%3A%2F%2Fimg.example%2Fa")]
        got = {f["endpoint"] for f in SC.fetchers([], fired)}
        self.assertEqual(got, {"GET https://e.webmail.example/y"})

    def test_mixed_query_keeps_the_unmarked_param(self):
        fired = [("GET", "https://e.webmail.example/z?callback=cbhjp7731&image_url=https%3A%2F%2Fa.example")]
        got = SC.fetchers([], fired)
        self.assertEqual(got[0]["params"], ["image_url"])


class SecretSeedSkipsOurArtefacts(unittest.TestCase):
    def _report(self, where):
        return {"default_host": "account.webmail.example", "sibling_interfaces": [], "fetchers": [],
                "secret_leads": [{"provider": "unknown", "prefix": "PRIVATE KEY",
                                  "where": where, "kind": "pem-in-corpus"}]}

    def test_generated_keypair_is_not_seeded(self):
        self.assertEqual(SC.seed(self._report("recon/idm-jwt-keyresolution-20261113/injected_key.pem"),
                                 Path("/nonexistent-memdir")), {})

    def test_planted_positive_control_is_not_seeded(self):
        self.assertEqual(SC.seed(self._report("recon/secrets-census-20261112/positive-control.body"),
                                 Path("/nonexistent-memdir")), {})

    def test_a_target_bundle_is_still_seeded(self):
        """The filter must not swallow a real leak: this one has to reach the ledger."""
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            added = SC.seed(self._report("recon/jsluice-20261111/appjs.secrets.jsonl"), Path(td))
            self.assertEqual(added, {"account.webmail.example": 1})


if __name__ == "__main__":
    unittest.main()
