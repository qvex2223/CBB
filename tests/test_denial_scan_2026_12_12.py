"""Refusals are not empty responses — the 2026-12-12 layer.

Source: H1 #3862641 ($15k, disclosed 2026-12-04) — the request was refused with
`422 You do not have the appropriate access` and the private report came back in the
same body. Covers the new `object-in-denial` wire signal, the error-envelope
exclusions that keep a GraphQL validation error quiet, the multi-hop `body_of` fix,
and `engine/denial_scan.py` (the offline re-read of refusals already captured).
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))

import denial_scan  # noqa: E402
import responses  # noqa: E402


class ObjectInDenial(unittest.TestCase):
    def kinds(self, status, raw):
        return [s["signal"] for s in responses.wire_signals({"http_code": status}, raw)]

    def test_denial_serializing_an_object_is_flagged(self):
        raw = json.dumps({"error": "You do not have the appropriate access",
                          "report": {"title": "Private report", "body": "text here",
                                     "reporter": "someone", "created_at": "2026-01-01"}}).encode()
        sig = responses.wire_signals({"http_code": 422}, raw)
        self.assertEqual(sig[0]["signal"], "object-in-denial")
        self.assertIn("title", sig[0]["keys"])

    def test_denial_carrying_a_list_of_objects_is_flagged(self):
        raw = json.dumps({"detail": "forbidden",
                          "payload": [{"a": 1, "b": 2}, {"a": 3, "b": 4}]}).encode()
        self.assertIn("object-in-denial", self.kinds(403, raw))

    def test_graphql_validation_errors_stay_quiet(self):
        raw = json.dumps({"errors": [
            {"message": 'Field "EventInput.description" of required type was not provided.',
             "locations": [{"line": 1, "column": 39}],
             "extensions": {"code": "GRAPHQL_VALIDATION_FAILED"}}] * 18}).encode()
        self.assertEqual(self.kinds(422, raw), [])

    def test_bean_validation_violations_stay_quiet(self):
        raw = json.dumps({"violations": [{"field": "name", "message": "must not be blank"},
                                         {"field": "id", "message": "must be positive"}]}).encode()
        self.assertEqual(self.kinds(400, raw), [])

    def test_plain_envelope_still_quiet(self):
        raw = json.dumps({"error": "forbidden", "code": 403, "message": "no"}).encode()
        self.assertEqual(self.kinds(403, raw), [])

    def test_credential_key_beats_object_shape(self):
        raw = json.dumps({"error": "no", "obj": {"title": "t", "name": "n",
                                                 "email": "a@b.c", "url": "u"}}).encode()
        sig = responses.wire_signals({"http_code": 403}, raw)
        self.assertEqual(sig[0]["signal"], "data-in-denial")

    def test_token_inside_an_error_record_is_still_a_leak(self):
        raw = json.dumps({"errors": [{"message": "bad", "access_token": "abc123"}]}).encode()
        self.assertIn("data-in-denial", self.kinds(400, raw))

    def test_json_after_an_xssi_prefix_is_read(self):
        raw = b")]}',\n" + json.dumps(
            {"err": 1, "obj": {"title": "t", "owner": "o", "created_at": "x"}}).encode()
        self.assertIn("object-in-denial", self.kinds(403, raw))

    def test_two_object_keys_are_not_enough(self):
        raw = json.dumps({"error": "no", "name": "x", "url": "y"}).encode()
        self.assertEqual(self.kinds(403, raw), [])


class BodyOf(unittest.TestCase):
    def test_every_leading_header_block_is_stripped(self):
        cap = ("[bbcurl: identity fields masked before storage]\n\n"
               "HTTP/1.1 302 Found\nLocation: /a\n\n"
               "HTTP/1.1 404 Not Found\nServer: Angie\n\n" + '{"a":1}')
        self.assertEqual(responses.body_of(cap), '{"a":1}')

    def test_a_bare_body_is_returned_unchanged(self):
        self.assertEqual(responses.body_of('{"a":1}'), '{"a":1}')

    def test_headers_with_no_body_give_empty(self):
        self.assertEqual(responses.body_of("HTTP/1.1 204 No Content\nServer: n\n\n"), "")


class DenialScan(unittest.TestCase):
    def rows(self, specs):
        return [{"engagement": e, "urls": [u], "http_code": c, "body_bytes": b,
                 "body_sha256": h, "ts": "2026-12-01T00:00:00+00:00"}
                for e, u, c, b, h in specs]

    def test_family_constant_is_not_an_outlier(self):
        rows = self.rows([("x", "https://h/a", 404, 57, f"sha{i}") for i in range(10)])
        self.assertEqual(denial_scan.scan(rows, memdir=Path("/nonexistent")), [])

    def test_a_second_constant_is_named_once(self):
        rows = self.rows([("x", "https://h/a", 404, 57, f"s{i}") for i in range(10)]
                         + [("x", "https://h/b", 404, 1006640, f"big{i}") for i in range(5)])
        hits = denial_scan.scan(rows, memdir=Path("/nonexistent"))
        self.assertLessEqual(len([h for h in hits if h["bytes"] > 1000]), 1)

    def test_a_lone_fat_refusal_is_an_outlier(self):
        rows = self.rows([("x", "https://h/a", 403, 78, f"s{i}") for i in range(10)]
                         + [("x", "https://h/secret", 403, 4096, "fat")])
        hits = denial_scan.scan(rows, memdir=Path("/nonexistent"))
        self.assertEqual([h["sha256"] for h in hits], ["fat"])
        self.assertTrue(hits[0]["why"])

    def test_multi_url_batch_rows_are_dropped(self):
        """One row, one status, one concatenated capture: unattributable. The highest
        hit of the first whole-corpus run was a three-URL batch whose content came
        from the 200 while the row said 404."""
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "audit.jsonl").write_text("\n".join(json.dumps(r) for r in [
                {"engagement": "e", "urls": ["https://h/a"], "http_code": 404,
                 "body_bytes": 900, "body_sha256": "single"},
                {"engagement": "e", "urls": ["https://h/a", "https://h/b"],
                 "http_code": 404, "body_bytes": 106265, "body_sha256": "batch"},
            ]) + "\n")
            skipped = {}
            rows = denial_scan.load_rows(Path(d), skipped=skipped)
            self.assertEqual([r["body_sha256"] for r in rows], ["single"])
            self.assertEqual(skipped["multi_url"], 1)

    def test_load_rows_filters_by_project_before_counting_skips(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "audit.jsonl").write_text(json.dumps(
                {"engagement": "other", "urls": ["https://h/a", "https://h/b"],
                 "http_code": 404, "body_bytes": 10, "body_sha256": "x"}) + "\n")
            skipped = {}
            self.assertEqual(denial_scan.load_rows(Path(d), project="mine",
                                                   skipped=skipped), [])
            self.assertEqual(skipped, {})

    def test_clusters_group_near_identical_sizes(self):
        self.assertEqual(denial_scan.clusters([50, 52, 1000, 1001, 90000]),
                         [[50, 52], [1000, 1001], [90000]])

    def test_kind_of_reads_the_document_shape(self):
        self.assertEqual(denial_scan.kind_of('{"a":1}'), "json")
        self.assertEqual(denial_scan.kind_of("<!doctype html><html>"), "html")
        self.assertEqual(denial_scan.kind_of("not a document"), "text")

    def test_garbage_rows_never_raise(self):
        denial_scan.scan([{}, {"urls": []}, {"http_code": "x"}], memdir=Path("/nonexistent"))


if __name__ == "__main__":
    unittest.main()
