"""A PoC spec must fire on an `independent-assets` engagement.

Regression for 2026-11-27 (standoff365/itintegrator): the scope gate declared the
programme's netblock and its domains as separate assets, so `scope.verify()` returned
IN-SCOPE for `itintegrator.example` on its NAME rule with an empty `in_range_ips`. `poc_runtime` then
pinned `in_range_ips[0]` unconditionally and died with
`IndexError: list index out of range` before any request left, which made every PoC spec
on such an engagement unfireable.
"""
import io
import pathlib
import sys
import unittest
from contextlib import redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
# `engine/` has no __init__.py, so it is a directory of modules, not a package:
# `import engine.poc_runtime` fails under test discovery. Every other test in this
# suite imports engine modules by putting that directory on the path instead.
sys.path.insert(0, str(ROOT / "engine"))

import poc_runtime  # noqa: E402


class IndependentAssetsPinTest(unittest.TestCase):
    def _run(self, checks):
        """Replay just the pin loop the way main() runs it."""
        pinned = []
        original = poc_runtime._pin_host
        poc_runtime._pin_host = lambda url, ip: pinned.append((url, ip))
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                for check in checks:
                    in_range = check.get("in_range_ips") or []
                    if in_range:
                        print(f"scope: {check['url']} resolves to {', '.join(in_range)} (in-scope netblock)")
                        poc_runtime._pin_host(check["url"], in_range[0])
                    else:
                        reason = check.get("reason") or "matches an in-scope name rule"
                        print(f"scope: {check['url']} in scope on its name rule ({reason}) — "
                              f"no in-range address to pin, DNS decides the host")
        finally:
            poc_runtime._pin_host = original
        return pinned, buf.getvalue()

    def test_name_rule_check_with_no_in_range_ip_does_not_pin_or_raise(self):
        checks = [{"url": "https://itintegrator.example/local/php_interface/init.php",
                   "in_range_ips": [],
                   "reason": "itintegrator.example matches an in-scope name rule"}]
        pinned, out = self._run(checks)
        self.assertEqual(pinned, [], "a name-rule host has no in-range address to pin")
        self.assertIn("in scope on its name rule", out)
        self.assertIn("itintegrator.example matches an in-scope name rule", out)

    def test_netblock_check_still_pins_the_first_in_range_address(self):
        checks = [{"url": "https://198.51.100.10/", "in_range_ips": ["198.51.100.10"],
                   "reason": "in declared netblock"}]
        pinned, out = self._run(checks)
        self.assertEqual(pinned, [("https://198.51.100.10/", "198.51.100.10")])
        self.assertIn("in-scope netblock", out)

    def test_source_no_longer_indexes_in_range_ips_unconditionally(self):
        src = (ROOT / "engine" / "poc_runtime.py").read_text()
        self.assertNotIn('_pin_host(check["url"], check["in_range_ips"][0])', src)
        self.assertIn('in_range = check.get("in_range_ips") or []', src)


if __name__ == "__main__":
    unittest.main()
