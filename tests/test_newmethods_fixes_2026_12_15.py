"""The rules the 11 new methods were missing when they arrived (measured 2026-12-15).

Every case here is one defect found while testing the bundle against the record and
against local labs, written as the rule that replaced it. No network: the senders are
injected, and the gated paths are asserted to send NOTHING when their gate is absent.
"""
import datetime as dt
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
import feature_signal as FS  # noqa: E402
import funnel  # noqa: E402
import js_recon as JR  # noqa: E402
import param_discovery as PD  # noqa: E402
import passive_authz as PA  # noqa: E402
import response_rank as RR  # noqa: E402
import variants as VA  # noqa: E402


class JsReconNeverSendsUngated(unittest.TestCase):
    """js_recon fetches script bundles off the target: without a broker it must refuse."""

    def test_no_broker_is_a_refusal_that_sends_nothing(self):
        jr = JR.JsRecon()  # no broker, no injected fetch
        body, headers = jr.fetch("https://example.test/app.js")
        self.assertEqual(body, "")
        self.assertIn("no RequestBroker", headers.get("x-cbh-blocked", ""))
        self.assertEqual(jr.requests, 0)

    def test_the_request_budget_stops_the_lane(self):
        sent = []

        def fake(url):
            sent.append(url)
            return "//js", {"content-type": "application/javascript"}

        jr = JR.JsRecon(fetch=fake, max_requests=3)
        for n in range(8):
            jr.fetch(f"https://example.test/{n}.js")
        self.assertEqual(len(sent), 3)
        self.assertTrue(jr.budget_stop)

    def test_one_url_is_fetched_once(self):
        sent = []

        def fake(url):
            sent.append(url)
            return "//js", {}

        jr = JR.JsRecon(fetch=fake)
        for _ in range(4):
            jr.fetch("https://example.test/same.js")
        self.assertEqual(sent, ["https://example.test/same.js"])


class AuditWriteFailureIsLoud(unittest.TestCase):
    """A request went out and its audit row did not: the lane is told, in the record."""

    def test_it_prints_and_logs_that_the_row_is_missing(self):
        import request_broker as RB

        with tempfile.TemporaryDirectory() as td:
            br = RB.RequestBroker.__new__(RB.RequestBroker)
            br.engagement, br.source = Path(td) / "Targets" / "lab", "probe"

            class M:
                dir = td

            buf = io.StringIO()
            with redirect_stderr(buf):
                orig = RB.Memory
                RB.Memory = lambda *a, **k: M()
                try:
                    br.record_failed_audit("https://h/x", "get", OSError("No space left"))
                finally:
                    RB.Memory = orig
            self.assertIn("AUDIT NOT WRITTEN", buf.getvalue())
            self.assertIn("cannot back a report", buf.getvalue())
            rows = [json.loads(x) for x in
                    (Path(td) / "audit-write-failures.jsonl").read_text().splitlines()]
            self.assertEqual(rows[0]["url"], "https://h/x")
            self.assertEqual(rows[0]["method"], "GET")


class RarityReadsTheCorpus(unittest.TestCase):
    def test_a_directory_argument_is_its_files(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "bluemart"
            d.mkdir()
            for n in range(3):
                (d / f"{'a' * 60}{n}.txt").write_text(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"n\": {n}}}")
            got = RR.expand([d])
            self.assertEqual(len(got), 3)
            rows = []
            for p in got:
                rows += RR.load(p)
            self.assertEqual([r["fp"]["status"] for r in rows], ["200", "200", "200"])

    def test_a_body_only_file_has_no_status_and_does_not_crash(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "deadbeef.body"
            p.write_text('{"a": 1}')
            row = RR.load(p)[0]
            self.assertEqual(row["fp"]["status"], "None")
            RR.describe(dict(row, rarity=1.0, rarity_rank=1, group_size=1, rarity_share=1.0,
                             status=row["fp"]["status"], bytes=row["fp"]["bytes"], why=[]))

    def test_a_rare_row_in_a_small_group_outranks_noise_in_a_big_one(self):
        obs = []
        for n in range(200):
            obs.append({"fp": RR.fingerprint(200, {"content-type": "application/json"},
                                             json.dumps({"a": n % 3})),
                        "group": "big", "name": f"big{n}"})
        for n in range(6):
            obs.append({"fp": RR.fingerprint(200 if n else 500, {"content-type": "text/html"},
                                             "<html><b>x</b></html>" if n else "<html><i>boom</i></html>"),
                        "group": "small", "name": f"small{n}"})
        rows = RR.rank(obs, group="group")
        self.assertEqual(rows[0]["group"], "small")
        self.assertTrue(all("group_size" in r and "rarity_share" in r for r in rows))


class VariantsTakesAFolderFormItem(unittest.TestCase):
    def test_a_finding_folder_resolves_to_its_write_up(self):
        with tempfile.TemporaryDirectory() as td:
            eng = Path(td) / "Targets" / "lab" / "prog"
            f = eng / "findings" / "some-slug"
            f.mkdir(parents=True)
            (eng / "scope.md").write_text("# scope\n")
            (f / "README.md").write_text("# some slug\n\n**Status:** PROVEN\n**Class:** idor\n")
            self.assertEqual(funnel.item_write_up(f), f / "README.md")
            buf, err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf), redirect_stderr(err):
                rc = VA.main([str(f), "--dry-run", "--engagement", str(eng)])
            self.assertEqual(rc, 0, err.getvalue())
            self.assertNotIn("not a file", err.getvalue())


class ParamDiscoveryEchoRules(unittest.TestCase):
    def test_echo_free_removes_what_we_sent(self):
        body = 'query: debug=1 and sandbox_mode: yes; other text'
        clean = PD.echo_free(body, [("debug", "1"), ("sandbox_mode", "yes")])
        self.assertNotIn("debug", clean)
        self.assertNotIn("sandbox_mode", clean)
        self.assertIn("other text", clean)

    def test_a_pure_echo_server_yields_no_candidates(self):
        seen = []

        def fake(url, **kw):
            qs = url.split("?", 1)[1] if "?" in url else ""
            seen.append(url)
            return {"status": 200, "headers": {}, "body": "echo " + qs.replace("&", " "), "ms": 1}

        tgt = PD.Target("https://h/x", where="query", method="GET")
        d = PD.Discovery(tgt, fire_fn=lambda req: fake(req["url"]),
                         words=["debug", "is_admin", "sandbox_mode", "trace"], log=lambda *a: None)
        out = d.run()
        self.assertEqual([f["name"] for f in out["found"]], [])


class FeatureSignalWording(unittest.TestCase):
    def test_a_leading_fix_verb_is_a_fix_not_a_new_feature(self):
        self.assertEqual(FS.kind_of("Fixed: a new crash when opening the giftcard"), "fix")
        self.assertEqual(FS.kind_of("New giftcard screen"), "new")

    def test_a_boilerplate_heading_contributes_no_term(self):
        got = FS.terms([{"title": "Release notes", "when": "2026-12-01", "text": ""}])
        self.assertNotIn("note", got)

    def test_corroboration_is_capped(self):
        op = {"path": "/api/v1/giftcard/{id}", "method": "GET",
              "parameters": ["voucher", "promo", "bonus", "wallet"]}
        tmap = {FS.stem(w): {"weight": 1.0, "kind": "new", "word": w, "entry": "e",
                             "date": "2026-12-01", "source": "s"}
                for w in ("giftcard", "voucher", "promo", "bonus", "wallet")}
        sig = FS.signal_for(op, tmap)
        self.assertIsNotNone(sig)
        self.assertLessEqual(sig["weight"], 1.0)

    def test_a_short_single_term_is_not_a_signal(self):
        op = {"path": "/api/v1/cards", "method": "GET"}
        tmap = {FS.stem("card"): {"weight": 1.0, "kind": "new", "word": "card",
                                  "entry": "e", "date": "2026-12-01", "source": "s"}}
        self.assertIsNone(FS.signal_for(op, tmap))


class PassiveAuthzObjectRules(unittest.TestCase):
    def test_a_cosmetic_query_is_not_an_object_reference(self):
        self.assertEqual(PA.object_query("https://h/api/v1/list?lang=ru&page=2"), [])
        self.assertEqual(PA.object_query("https://h/api/v1/list?utm_source=x&_=1699999999"), [])

    def test_an_id_shaped_query_is_one(self):
        self.assertTrue(PA.object_query("https://h/api/v1/list?account_id=42"))
        self.assertTrue(PA.object_query("https://h/api/v1/list?email=a@b.c"))
        self.assertTrue(PA.object_query("https://h/api/v1/get?ref=550e8400-e29b-41d4-a716-446655440000"))

    def test_anon_flow_is_matched_per_segment(self):
        for path in ("/api/v1/collections/7", "/api/v1/registers/3", "/api/v1/consents/8",
                     "/api/v1/beacons/4", "/api/v1/tokens/9", "/api/v2/resetting-pool/3"):
            self.assertFalse(PA.anon_flow(path), path)
        for path in ("/api/v1/collect", "/oauth/authorize", "/api/v1/auth/reset-password",
                     "/graphql", "/api/v2/users/42/verify"):
            self.assertTrue(PA.anon_flow(path), path)

    def test_a_canary_the_request_sent_is_not_a_leak(self):
        xs = [PA._x("har", "r1", "POST", "https://h/api/note", 200, "bob",
                    "saved alice-canary-xyz", "", "2026-12-15T10:00:00+00:00",
                    sent='{"note": "alice-canary-xyz"}')]
        res = PA.scan(xs, {"alice-canary-xyz": "alice"})
        self.assertEqual([f["kind"] for f in res["findings"]], [])

    def test_an_object_anonymous_can_read_is_marked_not_a_crossing(self):
        xs = [PA._x("t", "r1", "GET", "https://h/api/public/note/7", 200, "bob",
                    "alice-canary-xyz", "", "2026-12-15T10:00:00+00:00"),
              PA._x("t", "r2", "GET", "https://h/api/public/note/7", 200, "anonymous",
                    "alice-canary-xyz", "", "2026-12-15T10:01:00+00:00")]
        res = PA.scan(xs, {"alice-canary-xyz": "alice"})
        bob = [f for f in res["findings"] if f.get("actor") == "bob"]
        self.assertTrue(bob)
        self.assertTrue(bob[0]["public_object"])
        self.assertIn("unauthenticated exposure", bob[0]["why"])
        anon = [f for f in res["findings"] if f.get("actor") == "anonymous"]
        self.assertTrue(anon and not anon[0].get("public_object"))

    def test_two_legs_hours_apart_carry_the_warning(self):
        xs = [PA._x("t", "r1", "GET", "https://h/api/doc/7", 403, "bob", "", "",
                    "2026-12-15T02:00:00+00:00"),
              PA._x("t", "r2", "GET", "https://h/api/doc/7", 404, "carol", "", "",
                    "2026-12-15T11:00:00+00:00")]
        diffs = [f for f in PA.oracle_existence(xs) if f["kind"] == "EXISTENCE-DIFF"]
        self.assertTrue(diffs)
        self.assertIn("apart", diffs[0]["why"])
        self.assertEqual(diffs[0]["legs_hours_apart"], 9.0)

    def test_the_audit_argv_body_counts_as_sent(self):
        row = {"req": ["bbcurl", "-X", "POST", "--data", "note=alice-canary-xyz",
                       "https://h/api/note"]}
        self.assertIn("alice-canary-xyz", PA._sent_of_audit(row))


if __name__ == "__main__":
    unittest.main()
