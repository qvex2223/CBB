"""`answer-never-moved` must read the corpus of the host under test, not of any host.

Regression for 2026-11-27 (standoff365/itintegrator): `refute.answer_never_moved` passed the
bare PATH to `responses.constant_field_alert`, and `responses.rows()` filters by substring over the
whole URL — so a refute of a `files.itintegrator.example` spec reported its CONSTANT verdict against a
`camp.example` URL, since both hosts in that engagement serve the same path string. A constant read
off another host's corpus is evidence about a different application.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "engine"))

import refute  # noqa: E402


class HostScopedConstantTest(unittest.TestCase):
    def setUp(self):
        self.calls = []

        class FakeResponses:
            def constant_field_alert(inner, url_substr="", engagement="", **kw):  # noqa: N805
                self.calls.append({"url_substr": url_substr, "engagement": engagement})
                return {"path": "/success/", "responses": 9, "decisive_fields": ["status"]}

        self.fake = FakeResponses()
        sys.modules["responses"] = self.fake

    def tearDown(self):
        sys.modules.pop("responses", None)

    def test_lookup_is_scoped_to_host_and_path(self):
        spec = {"url": "https://files.itintegrator.example/success/?x=1"}
        res = refute.answer_never_moved(spec, pathlib.Path("/tmp/itintegrator"))
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0]["url_substr"], "files.itintegrator.example/success/")
        self.assertNotEqual(self.calls[0]["url_substr"], "/success/",
                            "a bare path matches every host in the engagement")
        self.assertEqual(res["host"], "files.itintegrator.example")

    def test_multi_step_spec_uses_the_first_step_with_a_url(self):
        spec = {"steps": [{"name": "setup"}, {"url": "https://lab.camp.itintegrator.example/api/v2/x"}]}
        refute.answer_never_moved(spec, None)
        self.assertEqual(self.calls[0]["url_substr"], "lab.camp.itintegrator.example/api/v2/x")

    def test_url_without_a_host_is_refused_rather_than_widened(self):
        self.assertIsNone(refute.answer_never_moved({"url": "/success/"}, None))
        self.assertEqual(self.calls, [], "no corpus lookup may run without a host")

    def test_source_no_longer_passes_a_bare_path(self):
        src = (ROOT / "engine" / "refute.py").read_text()
        self.assertNotIn("constant_field_alert(url_substr=path,", src)
        self.assertIn('url_substr=f"{host}{path}"', src)


if __name__ == "__main__":
    unittest.main()
