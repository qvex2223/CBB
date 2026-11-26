#!/usr/bin/env python3
"""A programme whose domain asset and netblock assets are SEPARATE items.

NETSCAN (seeded 2026-11-25) is the measured case: `*.netscan.example` and four
netblocks are five assets at the same maximum payout, and the domain does NOT
live in the ranges — netscan.example resolves to 192.0.2.10, outside all four.
Before `independent_assets`, a scope.md had two losing moves: list the ranges in
`## In scope` and every name becomes resolve-gated against them (the whole domain
asset default-denied), or leave them out and 4 of the 5 assets are default-denied.

What is pinned here: the declaration is read off the scope file, it only relaxes
WHERE a name may point, deny still wins, an address outside the ranges is still
refused, and an engagement that does NOT declare it is bit-for-bit unchanged.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))

import scope as scope_mod  # noqa: E402
from scope import IN_SCOPE, OUT_OF_SCOPE, UNVERIFIED, Scope, _scope_from_md  # noqa: E402

NAMES_AND_RANGES = ["*.example.com", "10.0.0.0/24"]
OUTSIDE = "203.0.113.9"


def _stub_resolver(host, timeout=5):
    """No DNS in a unit test: an address resolves to itself, a name to OUTSIDE."""
    if host[0].isdigit():
        return [host]
    if host.startswith("dark."):
        return []
    return [OUTSIDE]


class IndependentAssetsTest(unittest.TestCase):
    def setUp(self):
        self._real = scope_mod.resolve_host
        scope_mod.resolve_host = _stub_resolver
        self.addCleanup(setattr, scope_mod, "resolve_host", self._real)

    # ---- the mode itself -------------------------------------------------
    def test_name_outside_every_range_is_in_scope(self):
        s = Scope(in_scope=NAMES_AND_RANGES, independent_assets=True)
        v = s.verify("https://a.example.com/x", resolve=True)
        self.assertEqual(v["verdict"], IN_SCOPE, v)
        self.assertEqual(v["ips"], [OUTSIDE])
        self.assertEqual(v["in_range_ips"], [])
        self.assertIn("INDEPENDENT", v["reason"])

    def test_address_in_a_range_is_still_in_scope(self):
        s = Scope(in_scope=NAMES_AND_RANGES, independent_assets=True)
        v = s.verify("http://10.0.0.7/", resolve=True)
        self.assertEqual(v["verdict"], IN_SCOPE, v)
        self.assertEqual(v["in_range_ips"], ["10.0.0.7"])

    def test_address_outside_every_range_is_refused(self):
        s = Scope(in_scope=NAMES_AND_RANGES, independent_assets=True)
        self.assertEqual(s.verify("http://11.0.0.7/", resolve=True)["verdict"], OUT_OF_SCOPE)

    def test_unlisted_name_is_refused(self):
        s = Scope(in_scope=NAMES_AND_RANGES, independent_assets=True)
        self.assertEqual(s.verify("https://evil.com/", resolve=True)["verdict"], OUT_OF_SCOPE)

    def test_no_resolve_is_in_scope_not_unverified(self):
        """Without the mode this is UNVERIFIED ('re-run with --resolve')."""
        s = Scope(in_scope=NAMES_AND_RANGES, independent_assets=True)
        self.assertEqual(s.verify("https://a.example.com")["verdict"], IN_SCOPE)
        self.assertEqual(Scope(in_scope=NAMES_AND_RANGES)
                         .verify("https://a.example.com")["verdict"], UNVERIFIED)

    def test_name_that_does_not_resolve_stays_unverified(self):
        """The mode relaxes WHERE a name may point, not whether it exists."""
        s = Scope(in_scope=NAMES_AND_RANGES, independent_assets=True)
        self.assertEqual(s.verify("https://dark.example.com", resolve=True)["verdict"],
                         UNVERIFIED)

    def test_out_of_scope_netblock_still_wins(self):
        s = Scope(in_scope=NAMES_AND_RANGES, out_of_scope=["203.0.113.0/24"],
                  independent_assets=True)
        v = s.verify("https://a.example.com", resolve=True)
        self.assertEqual(v["verdict"], OUT_OF_SCOPE, v)

    def test_out_of_scope_name_still_wins(self):
        s = Scope(in_scope=NAMES_AND_RANGES, out_of_scope=["bad.example.com"],
                  independent_assets=True)
        self.assertEqual(s.verify("https://bad.example.com", resolve=True)["verdict"],
                         OUT_OF_SCOPE)

    # ---- default OFF: no other engagement moves ---------------------------
    def test_without_the_declaration_the_netblock_gate_is_unchanged(self):
        s = Scope(in_scope=NAMES_AND_RANGES)
        self.assertFalse(s.independent_assets)
        v = s.verify("https://a.example.com", resolve=True)
        self.assertEqual(v["verdict"], OUT_OF_SCOPE, v)
        self.assertIn("OUTSIDE every in-scope netblock", v["reason"])

    def test_domain_only_programme_is_unchanged(self):
        s = Scope(in_scope=["*.example.com"])
        self.assertEqual(s.verify("https://a.example.com", resolve=True)["verdict"], UNVERIFIED)

    # ---- the declaration is read off the scope file -----------------------
    def _write(self, tmp, body):
        p = Path(tmp) / "scope.md"
        p.write_text(body, encoding="utf-8")
        return _scope_from_md(str(p))

    def test_marker_in_a_comment_turns_the_mode_on(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            s = self._write(tmp, "# t\n\n## In scope\n<!-- scope-mode: independent-assets -->\n"
                                 "- `*.example.com`\n- `10.0.0.0/24`\n")
        self.assertTrue(s.independent_assets)
        self.assertEqual(s.in_scope, ["*.example.com", "10.0.0.0/24"])
        self.assertEqual(len(s.ip_scope), 1)

    def test_marker_above_the_first_heading_is_still_read(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            s = self._write(tmp, "<!-- scope-mode: independent_assets -->\n# t\n\n"
                                 "## In scope\n- `*.example.com`\n- `10.0.0.0/24`\n")
        self.assertTrue(s.independent_assets)

    def test_no_marker_means_off(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            s = self._write(tmp, "# t\n\n## In scope\n- `*.example.com`\n- `10.0.0.0/24`\n")
        self.assertFalse(s.independent_assets)

    def test_scope_json_carries_the_flag(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "scope.json"
            p.write_text(json.dumps({"in_scope": NAMES_AND_RANGES,
                                     "independent_assets": True}), encoding="utf-8")
            s = Scope.load(str(p))
        self.assertTrue(s.independent_assets)
        self.assertEqual(s.verify("https://a.example.com", resolve=True)["verdict"], IN_SCOPE)


class NetscanScopeFileTest(unittest.TestCase):
    """The live engagement file, so a future tidy-up of it fails here first."""

    MD = ROOT / "Targets" / "standoff365" / "netscan" / "scope.md"

    def setUp(self):
        if not self.MD.is_file():
            self.skipTest("netscan engagement not present (Targets/ is git-ignored)")
        self.scope = _scope_from_md(str(self.MD))

    def test_declares_independent_assets(self):
        self.assertTrue(self.scope.independent_assets,
                        "netscan scope.md lost its `scope-mode: independent-assets` line — "
                        "the four netblocks would now resolve-gate *.netscan.example and "
                        "default-deny the whole domain asset")

    def test_all_five_assets_are_rules(self):
        self.assertEqual(len(self.scope.ip_scope), 4)
        for name in ("netscan.example", "www.netscan.example"):
            self.assertIsNone(self.scope.reject_reason(f"https://{name}/"), name)
        for ip in ("185.74.107.5", "213.165.192.200", "130.193.60.65", "130.193.60.200"):
            self.assertIsNone(self.scope.reject_reason(f"http://{ip}/"), ip)

    def test_excluded_vhost_and_neighbouring_addresses_are_denied(self):
        self.assertIsNotNone(self.scope.reject_reason("https://152.netscan.example/"))
        for ip in ("130.193.60.63", "185.74.108.1", "213.165.192.127", "8.8.8.8"):
            self.assertIsNotNone(self.scope.reject_reason(f"http://{ip}/"), ip)


if __name__ == "__main__":
    unittest.main()
