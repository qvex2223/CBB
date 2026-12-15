#!/usr/bin/env python3
"""class_proof's XSS oracle: the ORACLE's nonce, executed, on the TARGET's origin.

Until 2026-12-15 any file whose suffix or name looked like a browser artifact passed
(`.png`, `.har`, `*console*`, `*alert*`), so three cheats read as execution: a
`javascript:` URL typed into the address bar, a console line or evaluate the operator ran,
and a dialog on the wrong origin. Each is pinned here, next to the real shapes that must
keep passing: a CDP dialog event, a Playwright-style dialog dump, an oob-responder hit and
a HAR call home. Synthetic fixtures only (`example.test`).
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))

import class_proof as CP  # noqa: E402

T = "https://example.test"
PAGE = T + "/search?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E"


class _Case(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.d = Path(self._tmp.name)
        self.f = self.d / "finding.md"
        self.f.write_text("# reflected xss in the search page\n\n**Class:** xss\n\n"
                          f"**Vulnerable URL:** {T}/search?q=x\n", encoding="utf-8")
        self.nonce = CP.mint_xss_nonce(self.f)["nonce"]

    def rec(self, name: str, obj, jsonl: bool = False):
        p = self.d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if jsonl:
            p.write_text("\n".join(json.dumps(x) for x in obj) + "\n", encoding="utf-8")
        else:
            p.write_text(json.dumps(obj), encoding="utf-8")
        return p

    def grade(self):
        return CP.grade(self.f.read_text().lower(), [], self.d, self.f.stem)

    def cdp_dialog(self, msg=None, url=PAGE):
        return {"method": "Page.javascriptDialogOpening",
                "params": {"url": url, "frameId": "F1", "message": self.nonce if msg is None else msg,
                           "type": "alert", "hasBrowserHandler": False, "defaultPrompt": ""}}


class Nonce(_Case):
    def test_minted_beside_the_finding_with_the_target_origin(self):
        doc = json.loads((self.d / "finding.xss-nonce.json").read_text())
        self.assertRegex(doc["nonce"], r"^cbhx-[0-9a-f]{12}$")
        self.assertEqual(doc["origin"], T)

    def test_kept_unless_rotated(self):
        self.assertEqual(CP.mint_xss_nonce(self.f)["nonce"], self.nonce)
        self.assertNotEqual(CP.mint_xss_nonce(self.f, rotate=True)["nonce"], self.nonce)

    def test_an_explicit_origin_and_a_default_port(self):
        self.assertEqual(CP.mint_xss_nonce(self.f, "https://app.example.test:443/x", rotate=True)["origin"],
                         "https://app.example.test")
        self.assertEqual(CP._origin("http://example.test:8101/a"), "http://example.test:8101")

    def test_no_origin_no_nonce(self):
        g = self.d / "bare.md"
        g.write_text("# xss somewhere\n")
        with self.assertRaises(ValueError):
            CP.mint_xss_nonce(g)

    def test_cli(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = CP.main(["--xss-nonce", str(self.f)])
        self.assertEqual(rc, 0)
        self.assertIn(self.nonce, buf.getvalue())
        self.assertIn(T, buf.getvalue())


class RealShapesPass(_Case):
    def test_cdp_dialog_event(self):
        self.rec("cdp/dialog.json", [self.cdp_dialog()])
        rep = self.grade()
        self.assertTrue(rep["ok"], rep["reason"])
        self.assertIn(self.nonce, rep["reason"])

    def test_playwright_style_dump_and_document_domain_in_the_message(self):
        self.rec("evidence/run.jsonl", [{"type": "navigate", "url": PAGE},
                                        {"type": "dialog", "dialog_type": "alert",
                                         "message": f"example.test {self.nonce}", "url": PAGE}], jsonl=True)
        self.assertTrue(self.grade()["ok"])

    def test_wrapped_events(self):
        self.rec("browser-log.json", {"events": [self.cdp_dialog()]})
        self.assertTrue(self.grade()["ok"])

    def test_oob_hit_sent_by_the_page(self):
        # oob-responder.py's row shape; Origin/Referer are what the victim's browser sends.
        self.rec("oob.jsonl", [{"at": "2026-12-15T10:00:00+0000", "client": "127.0.0.1", "method": "GET",
                                "path": f"/{self.nonce}", "status": 404, "user_agent": "Mozilla/5.0",
                                "headers": {"Referer": PAGE, "Sec-Fetch-Mode": "no-cors"}}], jsonl=True)
        rep = self.grade()
        self.assertTrue(rep["ok"], rep["reason"])
        self.assertIn("called home", rep["reason"])

    def test_har_call_home(self):
        self.rec("capture.har", {"log": {"version": "1.2", "entries": [
            {"request": {"method": "GET", "url": PAGE, "headers": []}},
            {"request": {"method": "GET", "url": f"https://oob.example/c?n={self.nonce}",
                         "headers": [{"name": "Origin", "value": T}]}}]}})
        self.assertTrue(self.grade()["ok"])

    def test_vulnerable_url_used_when_the_nonce_file_has_no_origin(self):
        (self.d / "finding.xss-nonce.json").write_text(json.dumps({"nonce": self.nonce}))
        self.rec("cdp/dialog.json", [self.cdp_dialog()])
        self.assertTrue(self.grade()["ok"])


class CheatsFail(_Case):
    def test_screenshot_only(self):
        (self.d / "proof-alert.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\0" * 64)
        rep = self.grade()
        self.assertFalse(rep["ok"])
        self.assertIn("screenshot alone", rep["reason"])

    def test_no_nonce_file_at_all(self):
        (self.d / "finding.xss-nonce.json").unlink()
        self.rec("cdp/dialog.json", [self.cdp_dialog()])
        rep = self.grade()
        self.assertFalse(rep["ok"])
        self.assertIn("--xss-nonce", rep["reason"])

    def test_javascript_url_in_the_address_bar(self):
        self.rec("cdp/dialog.json", [self.cdp_dialog(url=f"javascript:alert('{self.nonce}')")])
        rep = self.grade()
        self.assertFalse(rep["ok"])
        self.assertIn("javascript:", rep["reason"])

    def test_javascript_navigation_then_a_dialog_on_the_target_page(self):
        # The dialog's frame is the target page, but the operator typed the code.
        self.rec("cdp/run.json", [{"method": "Page.navigate", "params": {"url": f"javascript:alert('{self.nonce}')"}},
                                  self.cdp_dialog(url=T + "/search?q=x")])
        rep = self.grade()
        self.assertFalse(rep["ok"])
        self.assertIn("address bar", rep["reason"])

    def test_an_evaluate_the_operator_ran(self):
        self.rec("cdp/run.json", [{"method": "Runtime.evaluate", "params": {"expression": f"alert('{self.nonce}')"}},
                                  self.cdp_dialog(url=T + "/search?q=x")])
        rep = self.grade()
        self.assertFalse(rep["ok"])
        self.assertIn("evaluate", rep["reason"])

    def test_console_log_is_not_execution_of_the_payload(self):
        self.rec("cdp/console.json", [{"method": "Runtime.consoleAPICalled",
                                       "params": {"type": "log", "args": [{"type": "string", "value": self.nonce}]}}])
        rep = self.grade()
        self.assertFalse(rep["ok"])
        self.assertIn("console", rep["reason"])

    def test_wrong_origins(self):
        for url in ("about:blank", "data:text/html,<script>alert(1)</script>", "null",
                    "https://usercontent.example.test/sandbox", "http://example.test/search",
                    "https://attacker.example/poc.html"):
            with self.subTest(url=url):
                self.rec("cdp/dialog.json", [self.cdp_dialog(url=url)])
                rep = self.grade()
                self.assertFalse(rep["ok"], url)
                self.assertIn("not https://example.test", rep["reason"])

    def test_alert_1_without_the_nonce(self):
        self.rec("cdp/dialog.json", [self.cdp_dialog(msg="1")])
        self.assertFalse(self.grade()["ok"])

    def test_a_stale_nonce_from_another_run(self):
        self.rec("cdp/dialog.json", [self.cdp_dialog(msg="cbhx-ffffffffffff")])
        self.assertFalse(self.grade()["ok"])

    def test_the_payload_delivery_request_is_not_a_call_home(self):
        self.rec("capture.har", {"log": {"entries": [
            {"request": {"method": "GET", "url": f"{T}/search?q=<script>alert('{self.nonce}')</script>",
                         "headers": [{"name": "Referer", "value": T + "/"}]}}]}})
        self.assertFalse(self.grade()["ok"])

    def test_a_curl_to_the_oob_host_has_no_page_behind_it(self):
        self.rec("oob.jsonl", [{"method": "GET", "path": f"/{self.nonce}", "status": 404,
                                "user_agent": "curl/8.5.0", "headers": {"Accept": "*/*"}}], jsonl=True)
        rep = self.grade()
        self.assertFalse(rep["ok"])
        self.assertIn("no Origin/Referer", rep["reason"])

    def test_a_poc_runtime_byte_record_never_counts(self):
        r = self.rec("finding.poc.result.json", {"runs": [{"result": {
            "status": 200, "body": f"<script>alert('{self.nonce}')</script>",
            "request": {"url": f"{T}/cb?{self.nonce}", "headers": {"Origin": T}}}}]})
        self.assertFalse(CP.grade(self.f.read_text().lower(), [r], self.d, self.f.stem)["ok"])

    def test_another_findings_nonce_in_a_flat_folder(self):
        (self.d / "finding.xss-nonce.json").unlink()
        (self.d / "other.xss-nonce.json").write_text(json.dumps({"nonce": self.nonce, "origin": T}))
        (self.d / "third.xss-nonce.json").write_text(json.dumps({"nonce": "cbhx-aaaaaaaaaaaa", "origin": T}))
        self.rec("cdp/dialog.json", [self.cdp_dialog()])
        self.assertFalse(self.grade()["ok"])


if __name__ == "__main__":
    unittest.main()
