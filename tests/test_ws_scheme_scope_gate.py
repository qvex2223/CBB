"""A `wss://` literal must not walk past the default-deny scope gate.

Measured 2026-12-07 on standoff365/webmail1: `bbcurl --bb-dry-run
wss://ws.board.webmail.example/ws/pipe` printed `would run`, while
`https://ws.board.webmail.example/ws/pipe` was correctly `Refusing to send. No request made.`
Same host, same default-deny scope, opposite verdict — decided by the SCHEME.

The hole was not in `engine/scope.py` (its `_host_of` reads the host off any
`<scheme>://host` URL, ws/wss included) but in `scripts/bbcurl`'s
`URL_PREFIXES = ("http://", "https://")` and the `arg.startswith(URL_PREFIXES)` test in
`extract_urls`: an argument with any other scheme was not recognised as a URL at all, so
NOTHING was handed to the scope gate and the request was assembled unchecked.

These tests pin:
  * the host, not the scheme, decides  — `wss://` resolves as `https://`, `ws://` as `http://`
  * a scheme the gate cannot read a host off is DEFAULT-DENIED, never waved through
  * `bbcurl` extracts a scheme-ful argument as a URL whatever the scheme is
  * the browser-control URLs (`about:blank`, `data:`, `blob:`, `chrome://`, `file://`)
    still send nothing and still pass ungated, and `view-source:` is still gated on the
    URL it fetches.
"""
import importlib.machinery
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import request_broker  # noqa: E402
from request_broker import (RequestBlocked, RequestBroker, is_non_network_url,  # noqa: E402
                            unsupported_scheme)
from scope import Scope, _host_of  # noqa: E402

BBCURL = ROOT / "scripts" / "bbcurl"


def _load_bbcurl():
    spec = importlib.util.spec_from_loader(
        "bbcurl_ws_under_test",
        importlib.machinery.SourceFileLoader("bbcurl_ws_under_test", str(BBCURL)))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


IN = "good.example.com"
OUT = "ws.evil.example.com"


def _broker():
    # Exactly the shape of a real engagement scope: one in-scope name, everything else
    # denied by default.
    return RequestBroker(scope=Scope(in_scope=[IN]), source="test", allow_ungated=False)


class HostDecidesNotScheme(unittest.TestCase):
    def test_scope_reads_the_host_off_ws_and_wss(self):
        self.assertEqual(_host_of(f"wss://{IN}/ws/pipe"), IN)
        self.assertEqual(_host_of(f"ws://{IN}/"), IN)

    def test_wss_in_scope_allowed_exactly_as_https(self):
        b = _broker()
        b.validate([f"https://{IN}/x"])          # control: the https form passes
        b.validate([f"wss://{IN}/ws/pipe"])      # and so must the wss form

    def test_wss_out_of_scope_denied_exactly_as_https(self):
        b = _broker()
        with self.assertRaises(RequestBlocked):
            b.validate([f"https://{OUT}/ws/pipe"])
        with self.assertRaises(RequestBlocked) as cm:
            b.validate([f"wss://{OUT}/ws/pipe"])
        self.assertIn("OUT-OF-SCOPE", str(cm.exception))

    def test_ws_in_scope_allowed_out_of_scope_denied(self):
        b = _broker()
        b.validate([f"ws://{IN}/"])
        with self.assertRaises(RequestBlocked) as cm:
            b.validate([f"ws://{OUT}/"])
        self.assertIn("OUT-OF-SCOPE", str(cm.exception))


class UnknownSchemeDefaultDenies(unittest.TestCase):
    def test_unknown_scheme_is_denied_even_on_an_in_scope_host(self):
        self.assertEqual(unsupported_scheme(f"glorp://{IN}/x"), "glorp")
        with self.assertRaises(RequestBlocked) as cm:
            _broker().validate([f"glorp://{IN}/x"])
        self.assertIn("UNSUPPORTED-SCHEME", str(cm.exception))

    def test_unknown_scheme_is_denied_on_an_out_of_scope_host(self):
        with self.assertRaises(RequestBlocked):
            _broker().validate([f"glorp://{OUT}/x"])

    def test_known_network_schemes_are_not_scheme_denied(self):
        # They are host-gated instead: the engagement's own smtp/imap assets must stay
        # reachable, and a ws(s) URL must resolve on its host.
        for scheme in ("http", "https", "ws", "wss", "smtps", "imaps", "ftp"):
            self.assertEqual(unsupported_scheme(f"{scheme}://{IN}/"), "", scheme)
        self.assertEqual(unsupported_scheme(f"{IN}/path"), "")  # bare host, no scheme


class BrowserControlUrlsStillPass(unittest.TestCase):
    CONTROL = ("about:blank", "data:text/html,<b>x</b>", "blob:https://x/y",
               "chrome://version", "file:///tmp/x.html")

    def test_control_urls_send_nothing_and_are_not_scheme_denied(self):
        for url in self.CONTROL:
            self.assertTrue(is_non_network_url(url), url)
            self.assertEqual(unsupported_scheme(url), "", url)

    def test_control_urls_validate_without_a_scope(self):
        b = RequestBroker(scope=None, source="test", allow_ungated=False)
        b.validate(list(self.CONTROL))

    def test_view_source_is_still_gated_on_the_url_it_fetches(self):
        b = _broker()
        with self.assertRaises(RequestBlocked):
            b.validate([f"view-source:https://{OUT}/"])


class BbcurlExtractsEverySchemefulArgument(unittest.TestCase):
    def setUp(self):
        self.extract = _load_bbcurl().extract_urls

    def test_ws_and_wss_arguments_reach_the_gate(self):
        self.assertEqual(self.extract(["-s", f"wss://{OUT}/ws/pipe"]),
                         [f"wss://{OUT}/ws/pipe"])
        self.assertEqual(self.extract(["-s", f"ws://{OUT}/"]), [f"ws://{OUT}/"])

    def test_unknown_scheme_argument_reaches_the_gate(self):
        self.assertEqual(self.extract([f"glorp://{OUT}/x"]), [f"glorp://{OUT}/x"])

    def test_http_extraction_is_unchanged(self):
        self.assertEqual(self.extract(["-H", "X: https://header.example.com",
                                       f"https://{IN}/a"]), [f"https://{IN}/a"])
        self.assertEqual(self.extract(["--url", f"https://{IN}/b"]), [f"https://{IN}/b"])

    def test_option_values_are_still_not_targets(self):
        # A scheme-ful value of an option whose value is request content or a local file
        # must stay out: broadening the URL test must not broaden WHICH arguments are read.
        self.assertEqual(self.extract(["--request-target", f"http://{OUT}/",
                                       f"https://{IN}/a"]), [f"https://{IN}/a"])
        self.assertEqual(self.extract(["-d", f"u=wss://{OUT}/", f"https://{IN}/a"]),
                         [f"https://{IN}/a"])


if __name__ == "__main__":
    unittest.main()
