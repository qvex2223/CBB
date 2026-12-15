"""cbh variants: a confirmed bug's siblings queued as leads — relations, cap, dedup, depth,
the `close --as proven` hook and the lead_queue boost. Offline: manifests are fixtures."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "engine"))
import lead_queue as LQ  # noqa: E402
import variants as V  # noqa: E402

H = "https://api.lab.example"


def op(method, url, params=(), fields=(), meta=None):
    from urllib.parse import urlsplit
    import api_manifest
    p = urlsplit(url)
    return {"id": api_manifest.operation_id(method, p.netloc, p.path), "method": method, "url": url,
            "host": p.hostname, "path": api_manifest.normalize_path(p.path),
            "parameters": list(params), "fields": list(fields), "metadata": meta or {}}


BASE_OPS = [
    op("GET", f"{H}/api/v1/accounts/{{id}}/statement"),
    op("GET", f"{H}/api/v2/accounts/{{id}}/statement"),
    op("GET", "https://m.lab.example/api/v1/accounts/{id}/statement"),
    op("GET", f"{H}/mobile/api/v1/accounts/{{id}}/statement"),
    op("GET", "https://api2.lab.example/api/v1/accounts/{id}/statement"),
    op("GET", f"{H}/api/v1/exports", params=["account_id"]),
    op("POST", f"{H}/api/v1/reports", fields=["account_id", "range"]),
    op("GET", f"{H}/api/v1/products", params=["page", "id"]),       # generic params only
    op("GET", f"{H}/api/v1/accounts/{{id}}/statement/pdf"),        # different template
    op("POST", f"{H}/api/v1/accounts/{{id}}/statement"),           # same template, other method
]

FINDING = """# IDOR: any account's statement readable

**Status:** finding
**Class:** idor

GET https://api.lab.example/api/v1/accounts/1001/statement?account_id=1001 as user B returns user A's statement.
"""


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "Targets"
        self.eng = self.root / "lab" / "prog"
        for d in ("leads", "primitives", "findings", "recon/api.lab.example"):
            (self.eng / d).mkdir(parents=True)
        (self.eng / "scope.md").write_text("x")
        self.set_ops(BASE_OPS)
        self.finding = self.eng / "findings" / "idor-account-statement.md"
        self.finding.write_text(FINDING)
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("CBH_NO_VARIANTS", None)

    def set_ops(self, ops):
        (self.eng / "recon/api.lab.example/manifest.json").write_text(
            json.dumps({"schema_version": "2.0", "operations": ops}))

    def leads(self):
        return sorted(p.name for p in (self.eng / "leads").glob("*.md"))


class Helpers(unittest.TestCase):
    def test_core_template_strips_version_and_surface_prefix(self):
        self.assertEqual(V.core_template("/mobile/api/v2/accounts/77/statement"),
                         "/api/accounts/{id}/statement")
        self.assertEqual(V.core_template("/api/v1/accounts/{id}"), V.core_template("/api/v3/accounts/9"))
        self.assertNotEqual(V.core_template("/api/v1/accounts/{id}"), V.core_template("/api/v1/orders/{id}"))

    def test_mobile_detection(self):
        self.assertTrue(V.is_mobile("m.lab.example", "/api"))
        self.assertTrue(V.is_mobile("api.lab.example", "/mobile/api"))
        self.assertFalse(V.is_mobile("api.lab.example", "/api/mobile-numbers"))
        self.assertFalse(V.is_mobile("amazon.example", "/x"))  # `m` inside a word is not a label

    def test_generic_param_from_url_is_not_a_propagation_key(self):
        f = Path(tempfile.mkdtemp()) / "x.md"
        f.write_text("GET https://h.example/api/v1/a?id=1&page=2&account_id=3\n")
        self.assertEqual(V.source_of(f)["params"], ["account_id"])

    def test_declared_param_wins_even_if_generic(self):
        f = Path(tempfile.mkdtemp()) / "x.md"
        f.write_text("**Param:** id\n\nGET https://h.example/api/v1/a?account_id=3\n")
        self.assertEqual(V.source_of(f)["params"], ["id"])

    def test_bare_urls_are_ignored_when_the_proving_request_is_named(self):
        f = Path(tempfile.mkdtemp()) / "x.md"
        f.write_text("Logged in at https://h.example/login first.\n\nGET https://h.example/api/v1/a/1\n")
        eps = V.source_of(f)["endpoints"]
        self.assertEqual([e["path"] for e in eps], ["/api/v1/a/{id}"])


class Relations(Base):
    def test_every_relation_is_found_and_unrelated_ops_are_not(self):
        res = V.propagate(self.eng, self.finding, cap=50, dry_run=True)
        got = {r["endpoint"]: r["relation"] for r in res["queued"]}
        self.assertEqual(got["GET api.lab.example/api/v2/accounts/{id}/statement"],
                         "same-template-other-version")
        self.assertEqual(got["GET m.lab.example/api/v1/accounts/{id}/statement"], "mobile-web")
        self.assertEqual(got["GET api.lab.example/mobile/api/v1/accounts/{id}/statement"], "mobile-web")
        self.assertEqual(got["GET api2.lab.example/api/v1/accounts/{id}/statement"],
                         "same-template-other-host")
        self.assertEqual(got["GET api.lab.example/api/v1/exports"], "same-param-other-endpoint")
        self.assertEqual(got["POST api.lab.example/api/v1/reports"], "same-param-other-endpoint")
        for not_a_sibling in ("GET api.lab.example/api/v1/products",
                              "GET api.lab.example/api/v1/accounts/{id}/statement/pdf",
                              "POST api.lab.example/api/v1/accounts/{id}/statement",
                              "GET api.lab.example/api/v1/accounts/{id}/statement"):
            self.assertNotIn(not_a_sibling, got)
        self.assertEqual(len(got), 6)

    def test_strongest_relation_first(self):
        res = V.propagate(self.eng, self.finding, cap=50, dry_run=True)
        weights = [r["weight"] for r in res["queued"]]
        self.assertEqual(weights, sorted(weights, reverse=True))
        self.assertEqual(res["queued"][0]["relation"], "same-template-other-version")

    def test_js_caller_relation_only_when_the_manifest_records_one(self):
        ops = [op("GET", f"{H}/api/v1/accounts/{{id}}/statement", meta={"js_callers": ["/static/acct.js"]}),
               op("GET", f"{H}/api/v1/limits", meta={"js_callers": ["/static/acct.js"]}),
               op("GET", f"{H}/api/v1/news", meta={"js_callers": ["/static/news.js"]})]
        self.set_ops(ops)
        res = V.propagate(self.eng, self.finding, dry_run=True)
        got = {r["endpoint"]: r["relation"] for r in res["queued"]}
        self.assertEqual(got, {"GET api.lab.example/api/v1/limits": "same-js-caller"})

    def test_path_id_reaches_endpoints_taking_the_same_objects_id(self):
        self.finding.write_text(FINDING.replace("?account_id=1001", ""))
        res = V.propagate(self.eng, self.finding, cap=50, dry_run=True)
        got = {r["endpoint"]: r["relation"] for r in res["queued"]}
        self.assertEqual(got["GET api.lab.example/api/v1/exports"], "same-object-param")
        self.assertEqual(got["POST api.lab.example/api/v1/reports"], "same-object-param")
        self.assertNotIn("GET api.lab.example/api/v1/products", got)   # takes `id`, not `account_id`
        # an inferred link ranks below every route sibling
        self.assertEqual(res["queued"][-1]["relation"], "same-object-param")

    def test_object_params(self):
        self.assertEqual(V.object_params("/api/v1/categories/{id}"), ["category_id", "categoryId"])
        self.assertEqual(V.object_params("/api/v1/{id}"), [])
        self.assertEqual(V.object_params("/api/user-groups/7"), ["user_group_id", "userGroupId"])

    def test_no_manifest_no_leads(self):
        (self.eng / "recon/api.lab.example/manifest.json").unlink()
        res = V.propagate(self.eng, self.finding)
        self.assertEqual(res["queued"], [])
        self.assertEqual(self.leads(), [])

    def test_finding_without_url_has_nothing_to_propagate(self):
        self.finding.write_text("# IDOR somewhere\n\n**Class:** idor\n")
        res = V.propagate(self.eng, self.finding)
        self.assertIn("names no endpoint", res["stopped"])


class Writing(Base):
    def test_leads_are_written_once_and_link_back(self):
        res = V.propagate(self.eng, self.finding)
        self.assertEqual(len(res["queued"]), 6)
        first = (self.eng / res["queued"][0]["file"]).read_text()
        self.assertIn("**Variant-of:** `findings/idor-account-statement.md`", first)
        self.assertIn("**Status:** lead", first)
        self.assertIn("**Class:** idor", first)
        self.assertIn("**Variant-depth:** 1", first)
        again = V.propagate(self.eng, self.finding)
        self.assertEqual(again["queued"], [])
        self.assertEqual(again["duplicates"], 6)
        self.assertEqual(len(self.leads()), 6)

    def test_sibling_reached_from_two_findings_is_queued_once(self):
        V.propagate(self.eng, self.finding)
        other = self.eng / "findings" / "idor-statement-mobile.md"
        other.write_text(FINDING.replace("api.lab.example/api/v1", "m.lab.example/api/v1"))
        res = V.propagate(self.eng, other)
        self.assertEqual([r["endpoint"] for r in res["queued"]], [], res)
        self.assertEqual(len(self.leads()), 6)

    def test_a_sibling_already_written_up_is_not_requeued(self):
        (self.eng / "leads" / "manual-v2.md").write_text(
            "# IDOR on v2 statement\n\n**Status:** lead\n**Class:** idor\n\n"
            "GET https://api.lab.example/api/v2/accounts/5/statement\n")
        res = V.propagate(self.eng, self.finding)
        self.assertEqual(res["already_covered"], 1)
        self.assertNotIn("GET api.lab.example/api/v2/accounts/{id}/statement",
                         [r["endpoint"] for r in res["queued"]])

    def test_dry_run_writes_nothing(self):
        res = V.propagate(self.eng, self.finding, dry_run=True)
        self.assertEqual(len(res["queued"]), 6)
        self.assertEqual(self.leads(), [])


class FanOut(Base):
    def many_param_ops(self, n):
        return BASE_OPS + [op("GET", f"{H}/api/v1/area{i}/things", params=["account_id"]) for i in range(n)]

    def test_cap_holds_and_keeps_the_strongest(self):
        self.set_ops(self.many_param_ops(25))
        res = V.propagate(self.eng, self.finding, cap=8)
        self.assertEqual(len(res["queued"]), 8)
        self.assertEqual(res["capped"], 31 - 8)
        rels = [r["relation"] for r in res["queued"]]
        # all four route siblings survive the cut; param siblings fill what is left
        self.assertEqual(rels[:4].count("same-param-other-endpoint"), 0)
        self.assertEqual(len(self.leads()), 8)

    def test_rerun_after_cap_takes_the_next_slice_not_duplicates(self):
        self.set_ops(self.many_param_ops(25))
        V.propagate(self.eng, self.finding, cap=8)
        res = V.propagate(self.eng, self.finding, cap=8)
        self.assertEqual(res["duplicates"], 8)
        self.assertEqual(len(res["queued"]), 8)
        self.assertEqual(len(set(self.leads())), 16)

    def test_engagement_ceiling(self):
        self.set_ops(self.many_param_ops(25))
        res = V.propagate(self.eng, self.finding, cap=50, max_open=5)
        self.assertEqual(len(res["queued"]), 5)
        self.assertIn("engagement cap", res["stopped"])
        res = V.propagate(self.eng, self.finding, cap=50, max_open=5)
        self.assertEqual(res["queued"], [])

    def test_closed_variants_free_the_ceiling(self):
        self.set_ops(self.many_param_ops(25))
        res = V.propagate(self.eng, self.finding, cap=50, max_open=5)
        for r in res["queued"]:
            LQ.close(str(self.eng / r["file"]), "refuted", "lab")
        res = V.propagate(self.eng, self.finding, cap=50, max_open=5)
        self.assertEqual(len(res["queued"]), 5)

    def test_depth_cap_stops_a_chain_of_confirmations(self):
        res = V.propagate(self.eng, self.finding)
        v1 = self.eng / res["queued"][0]["file"]
        with redirect_stdout(io.StringIO()):
            LQ.close(str(v1), "proven", "lab")       # depth 1 -> propagates (depth 2 leads)
        depth2 = [p for p in (self.eng / "leads").glob("*.md") if "**Variant-depth:** 2" in p.read_text()]
        for p in depth2:
            self.assertEqual(V.propagate(self.eng, p)["queued"], [])
            self.assertIn("depth cap", V.propagate(self.eng, p)["stopped"])

    def test_confirming_a_variant_does_not_requeue_the_original(self):
        res = V.propagate(self.eng, self.finding)
        v2 = next(self.eng / r["file"] for r in res["queued"]
                  if r["relation"] == "same-template-other-version")
        res2 = V.propagate(self.eng, v2)
        eps = [r["endpoint"] for r in res2["queued"]]
        self.assertNotIn("GET api.lab.example/api/v1/accounts/{id}/statement", eps)


class Hooks(Base):
    def _scan(self):
        with mock.patch.object(LQ, "_targets_root", lambda: self.root):
            return LQ.scan(self.eng)

    def test_close_proven_propagates(self):
        lead = self.eng / "leads" / "idor-statement-lead.md"
        lead.write_text(FINDING.replace("**Status:** finding", "**Status:** lead"))
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(LQ.close(str(lead), "proven", "fired as B"), 0)
        self.assertIn("variants: queued 6 sibling lead(s)", buf.getvalue())
        self.assertEqual(len([p for p in self.leads() if p.startswith("variant-")]), 6)

    def test_close_other_verdicts_do_not_propagate(self):
        lead = self.eng / "leads" / "idor-statement-lead.md"
        lead.write_text(FINDING.replace("**Status:** finding", "**Status:** lead"))
        with redirect_stdout(io.StringIO()):
            LQ.close(str(lead), "refuted", "no")
        self.assertEqual([p for p in self.leads() if p.startswith("variant-")], [])

    def test_opt_out(self):
        lead = self.eng / "leads" / "idor-statement-lead.md"
        lead.write_text(FINDING.replace("**Status:** finding", "**Status:** lead"))
        os.environ["CBH_NO_VARIANTS"] = "1"
        with redirect_stdout(io.StringIO()):
            LQ.close(str(lead), "proven", "x")
        self.assertEqual([p for p in self.leads() if p.startswith("variant-")], [])

    def test_a_broken_propagation_never_breaks_close(self):
        lead = self.eng / "leads" / "idor-statement-lead.md"
        lead.write_text(FINDING.replace("**Status:** finding", "**Status:** lead"))
        with mock.patch.object(V, "propagate", side_effect=RuntimeError("boom")), \
                redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(LQ.close(str(lead), "proven", "x"), 0)
        self.assertIn("not propagated", buf.getvalue())
        self.assertIn("**Status:** PROVEN", lead.read_text())

    def test_variant_outranks_an_identical_cold_lead(self):
        V.propagate(self.eng, self.finding)
        (self.eng / "leads" / "cold-idor-elsewhere.md").write_text(
            "# IDOR elsewhere\n\n**Status:** lead\n**Class:** idor\n")
        q = self._scan()
        files = [r["file"] for r in q["open"]]
        cold = files.index("leads/cold-idor-elsewhere.md")
        variants_rows = [r for r in q["open"] if r.get("variant_of")]
        self.assertEqual(len(variants_rows), 6)
        self.assertTrue(all(files.index(r["file"]) < cold for r in variants_rows))
        self.assertIn("VARIANT x2.0", LQ.render(q, 20))

    def test_refuted_source_takes_the_boost_back(self):
        V.propagate(self.eng, self.finding)
        self.finding.write_text(FINDING.replace("**Status:** finding", "**Status:** REFUTED (2026-12-01)"))
        q = self._scan()
        self.assertFalse(any(r.get("variant_of") for r in q["open"]))
        self.assertEqual(len([r for r in q["open"] if "variant-" in r["file"]]), 6)  # still workable

    def test_cli_refuses_an_unconfirmed_finding(self):
        with redirect_stdout(io.StringIO()), mock.patch("sys.stderr", new=io.StringIO()):
            self.assertEqual(V.main([str(self.finding)]), 1)
        self.assertEqual(self.leads(), [])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(V.main([str(self.finding), "--force"]), 0)
        self.assertEqual(len(self.leads()), 6)

    def test_cli_accepts_a_proven_banner(self):
        self.finding.write_text(FINDING.replace("**Status:** finding", "**Status:** PROVEN (2026-12-01)"))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(V.main([str(self.finding), "--dry-run"]), 0)


if __name__ == "__main__":
    unittest.main()
