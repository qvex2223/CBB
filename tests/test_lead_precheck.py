"""engine/lead_precheck.py — a lead already answered on the record is ranked down, never hidden.

Each signal is tested twice: once where it must fire, and once on the nearest shape where
firing would be a false positive (a different class on the same route, a lead edited after
the kill, a client-side class on a static shell, a rate-limited route, a primitive). The
false-positive side matters more: a wrongly demoted live lead costs a finding, a missed
dead lead costs one lane.
"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import autohunt  # noqa: E402
import lead_precheck  # noqa: E402
import lead_queue  # noqa: E402

HOST = "shop.lab.example"


def _lead(title: str, cls: str, body: str = "", status: str = "open") -> str:
    return (f"# {title}\n\n**Class:** {cls}\n**Status:** {status}\n"
            f"**Chain:** needs `nothing` · gives `x`\n\n{body}\n")


class _Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.targets = root / "Targets"
        self.eng = self.targets / "lab" / "shop"
        (self.eng / "leads").mkdir(parents=True)
        (self.eng / "primitives").mkdir()
        self.mem = root / "hunt-memory"
        self.mem.mkdir()
        self._env = {k: os.environ.get(k) for k in ("CBH_MEMORY_DIR", "CBH_LEAD_PRECHECK",
                                                     "CBH_NOW")}
        os.environ["CBH_MEMORY_DIR"] = str(self.mem)
        os.environ.pop("CBH_LEAD_PRECHECK", None)
        os.environ["CBH_NOW"] = "2026-12-14T12:00:00"
        self._orig_root = lead_queue._targets_root
        lead_queue._targets_root = lambda: self.targets  # type: ignore[assignment]
        self._clock = time.time() - 10 * 86400

    def tearDown(self) -> None:
        lead_queue._targets_root = self._orig_root  # type: ignore[assignment]
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    # Files are written in a known order with known mtimes: the check compares a lead's
    # last edit with a sibling's closure, so the order is part of the fixture.
    def write(self, tier: str, name: str, text: str, at: float | None = None) -> Path:
        p = self.eng / tier / name
        p.write_text(text, encoding="utf-8")
        self._clock += 60
        t = self._clock if at is None else at
        os.utime(p, (t, t))
        return p

    def jsonl(self, name: str, rows: list[dict]) -> None:
        with (self.mem / name).open("a", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")

    def audit(self, url: str, sha: str, method: str = "GET", status: int = 200,
              req: list | None = None) -> None:
        self.jsonl("audit.jsonl", [{"source": "bbcurl", "engagement": "shop", "urls": [url],
                                    "method": method, "http_code": status, "body_sha256": sha,
                                    "req": req or []}])

    def row(self, q: dict, name: str) -> dict:
        for r in q["open"]:
            if r["file"].endswith(name):
                return r
        self.fail(f"{name} not in the open queue: {[r['file'] for r in q['open']]}")


class SiblingRefuted(_Fixture):
    def test_same_route_same_class_refuted_earlier_flags_the_lead(self):
        url = f"https://{HOST}/api/orders/{{id}}"
        self.write("leads", f"{HOST}-orders-idor.md", _lead("IDOR on orders", "idor", url))
        self.write("leads", f"{HOST}-orders-idor-old.md",
                   _lead("IDOR on orders", "idor", url, status="REFUTED (2026-12-01) — two ids, one body"))
        q = lead_queue.scan(self.eng)
        r = self.row(q, f"{HOST}-orders-idor.md")
        self.assertEqual(r["precheck"][0]["signal"], "sibling-refuted")
        self.assertEqual(q["precheck_flagged"], 1)
        self.assertIn("PRECHECK", lead_queue.render(q, 5))

    def test_a_different_class_on_the_same_route_is_not_a_sibling(self):
        # The finance-mf shape: SSRF refuted on a route says nothing about its authz.
        url = f"https://{HOST}/render?route-url=x"
        self.write("leads", f"{HOST}-render-authz.md", _lead("authz on render", "idor", url))
        self.write("leads", f"{HOST}-render-ssrf.md",
                   _lead("SSRF on render", "ssrf", url, status="REFUTED (2026-12-01)"))
        q = lead_queue.scan(self.eng)
        self.assertNotIn("precheck", self.row(q, f"{HOST}-render-authz.md"))

    def test_a_lead_edited_after_the_kill_is_not_flagged(self):
        url = f"https://{HOST}/api/orders/{{id}}"
        self.write("leads", f"{HOST}-orders-idor-old.md",
                   _lead("IDOR on orders", "idor", url, status="REFUTED (2026-12-01)"))
        self.write("leads", f"{HOST}-orders-idor.md",
                   _lead("IDOR on orders, new: second tenant", "idor", url))
        q = lead_queue.scan(self.eng)
        self.assertNotIn("precheck", self.row(q, f"{HOST}-orders-idor.md"))

    def test_a_proven_sibling_is_not_a_kill(self):
        url = f"https://{HOST}/api/orders/{{id}}"
        self.write("leads", f"{HOST}-orders-idor.md", _lead("IDOR on orders", "idor", url))
        self.write("leads", f"{HOST}-orders-idor-old.md",
                   _lead("IDOR on orders", "idor", url, status="PROVEN (2026-12-01)"))
        q = lead_queue.scan(self.eng)
        self.assertNotIn("precheck", self.row(q, f"{HOST}-orders-idor.md"))

    def test_near_identical_slug_on_the_same_host_counts_without_a_route(self):
        self.write("leads", f"{HOST}-coupon-stacking-negative-total.md",
                   _lead("coupon stacking", "business-logic"))
        self.write("leads", f"{HOST}-coupon-stacking-negative-total-v2.md",
                   _lead("coupon stacking", "business-logic",
                         status="EXHAUSTED (2026-12-01) — 14 arms"))
        q = lead_queue.scan(self.eng)
        r = self.row(q, f"{HOST}-coupon-stacking-negative-total.md")
        self.assertEqual(r["precheck"][0]["signal"], "sibling-refuted")

    def test_a_short_slug_overlap_is_not_enough(self):
        self.write("leads", f"{HOST}-login.md", _lead("login", "ato"))
        self.write("leads", f"{HOST}-login-old.md", _lead("login", "ato", status="REFUTED (2026-12-01)"))
        q = lead_queue.scan(self.eng)
        self.assertNotIn("precheck", self.row(q, f"{HOST}-login.md"))


class JournalRejected(_Fixture):
    def test_a_rejection_after_the_lead_was_written_flags_it(self):
        self.write("leads", f"{HOST}-search-sqli.md",
                   _lead("SQLi in search", "sqli", f"`GET /rest/search?q=`"))
        self.jsonl("journal.jsonl", [{"target": HOST, "vuln_class": "sqli",
                                      "endpoint": "/rest/search", "result": "rejected",
                                      "timestamp": "2026-12-13T10:00:00+00:00"}])
        r = self.row(lead_queue.scan(self.eng), f"{HOST}-search-sqli.md")
        self.assertEqual(r["precheck"][0]["signal"], "journal-rejected")

    def test_a_refute_control_arm_is_not_a_rejection(self):
        # `poc_runtime` writes a FAILing run as `result: rejected`, and a refutation
        # control is BUILT to fail — its failure is what keeps the claim alive. Two such
        # rows on turbo-pvz demoted a live lead on 2026-12-14 for having been refuted
        # correctly.
        self.write("leads", f"{HOST}-search-sqli.md",
                   _lead("SQLi in search", "sqli", "`GET /rest/search?q=`"))
        self.jsonl("journal.jsonl", [
            {"target": HOST, "vuln_class": "sqli", "endpoint": "/rest/search",
             "result": "rejected", "timestamp": "2026-12-13T10:00:00+00:00",
             "notes": "REFUTE control: same request with every credential header removed"},
            {"target": HOST, "vuln_class": "sqli", "endpoint": "/rest/search",
             "result": "rejected", "timestamp": "2026-12-13T11:00:00+00:00",
             "note": "refute control arm: attack value replaced with our own marker"},
        ])
        r = self.row(lead_queue.scan(self.eng), f"{HOST}-search-sqli.md")
        self.assertNotIn("precheck", r)

    def test_a_rejection_older_than_the_lead_does_not(self):
        self.write("leads", f"{HOST}-search-sqli.md",
                   _lead("SQLi in search", "sqli", f"`GET /rest/search?q=`"),
                   at=time.time())
        self.jsonl("journal.jsonl", [{"target": HOST, "vuln_class": "sqli",
                                      "endpoint": "/rest/search", "result": "rejected",
                                      "timestamp": "2026-01-01T10:00:00+00:00"}])
        r = self.row(lead_queue.scan(self.eng), f"{HOST}-search-sqli.md")
        self.assertNotIn("precheck", r)

    def test_a_rejection_of_another_class_does_not(self):
        self.write("leads", f"{HOST}-search-sqli.md",
                   _lead("SQLi in search", "sqli", f"`GET /rest/search?q=`"))
        self.jsonl("journal.jsonl", [{"target": HOST, "vuln_class": "xss",
                                      "endpoint": "/rest/search", "result": "rejected",
                                      "timestamp": "2026-12-13T10:00:00+00:00"}])
        self.assertNotIn("precheck", self.row(lead_queue.scan(self.eng), f"{HOST}-search-sqli.md"))


class RouteStatic(_Fixture):
    def _flood(self, url_base: str, sha: str = "a" * 64, status: int = 200) -> None:
        for i in range(4):
            self.audit(f"{url_base}/{100 + i}", sha, status=status)
        self.audit(f"{url_base}/100", sha, method="POST", status=status, req=["-d", "{}"])
        self.audit(f"{url_base}/100", sha, status=status, req=["-b", "s=<redacted>"])

    def test_one_body_for_every_shape_flags_a_server_side_lead(self):
        self._flood(f"https://{HOST}/api/invoices")
        self.write("leads", f"{HOST}-invoices-idor.md",
                   _lead("IDOR invoices", "idor", f"https://{HOST}/api/invoices/7"))
        r = self.row(lead_queue.scan(self.eng), f"{HOST}-invoices-idor.md")
        self.assertEqual(r["precheck"][0]["signal"], "route-static")

    def test_rows_that_hashed_dev_null_say_nothing_about_the_body(self):
        # Lab 2026-12-14: `bbcurl -o /dev/null` records the empty sha while curl downloaded
        # bytes. Six such rows are not "one body"; the answers differed per user.
        for i in range(6):
            self.jsonl("audit.jsonl", [{"source": "bbcurl", "engagement": "shop",
                                        "urls": [f"https://{HOST}/api/export/{i}"],
                                        "method": "GET", "http_code": 200,
                                        "body_sha256": lead_precheck.EMPTY_SHA,
                                        "body_bytes": 0, "size_download": 19,
                                        "req": ["-o", "/dev/null", "-b", "<redacted>"][: 2 + i % 3]}])
        self.write("leads", f"{HOST}-export-csv.md",
                   _lead("CSV injection in export", "injection", f"https://{HOST}/api/export/1"))
        self.assertNotIn("precheck", self.row(lead_queue.scan(self.eng), f"{HOST}-export-csv.md"))

    def test_never_for_a_client_side_class(self):
        self._flood(f"https://{HOST}/app")
        self.write("leads", f"{HOST}-app-dom-xss.md",
                   _lead("DOM XSS in app hash", "xss", f"https://{HOST}/app/1#x"))
        self.assertNotIn("precheck", self.row(lead_queue.scan(self.eng), f"{HOST}-app-dom-xss.md"))

    def test_never_when_every_answer_was_a_rate_limit(self):
        self._flood(f"https://{HOST}/api/invoices", status=429)
        self.write("leads", f"{HOST}-invoices-idor.md",
                   _lead("IDOR invoices", "idor", f"https://{HOST}/api/invoices/7"))
        self.assertNotIn("precheck", self.row(lead_queue.scan(self.eng), f"{HOST}-invoices-idor.md"))

    def test_two_bodies_is_a_route_that_moves(self):
        self._flood(f"https://{HOST}/api/invoices")
        self.audit(f"https://{HOST}/api/invoices/9", "b" * 64)
        self.write("leads", f"{HOST}-invoices-idor.md",
                   _lead("IDOR invoices", "idor", f"https://{HOST}/api/invoices/7"))
        self.assertNotIn("precheck", self.row(lead_queue.scan(self.eng), f"{HOST}-invoices-idor.md"))

    def test_too_few_requests_is_not_evidence(self):
        for i in range(3):
            self.audit(f"https://{HOST}/api/invoices/{i + 100}", "a" * 64)
        self.write("leads", f"{HOST}-invoices-idor.md",
                   _lead("IDOR invoices", "idor", f"https://{HOST}/api/invoices/7"))
        self.assertNotIn("precheck", self.row(lead_queue.scan(self.eng), f"{HOST}-invoices-idor.md"))

    def test_another_engagement_s_traffic_is_not_read(self):
        for i in range(8):
            self.jsonl("audit.jsonl", [{"engagement": "other", "urls": [f"https://{HOST}/api/invoices/{i}"],
                                        "method": "GET", "http_code": 200, "body_sha256": "a" * 64,
                                        "req": ["-d", str(i)]}])
        self.write("leads", f"{HOST}-invoices-idor.md",
                   _lead("IDOR invoices", "idor", f"https://{HOST}/api/invoices/7"))
        self.assertNotIn("precheck", self.row(lead_queue.scan(self.eng), f"{HOST}-invoices-idor.md"))


class AlreadyConfirmed(_Fixture):
    def test_a_confirmed_pattern_on_the_route_is_a_duplicate(self):
        self.jsonl("patterns.jsonl", [{"target": HOST, "vuln_class": "idor",
                                       "endpoint": f"https://{HOST}/api/baskets/5",
                                       "result": "confirmed"}])
        self.write("leads", f"{HOST}-baskets-idor.md",
                   _lead("IDOR baskets", "idor", f"https://{HOST}/api/baskets/2"))
        r = self.row(lead_queue.scan(self.eng), f"{HOST}-baskets-idor.md")
        self.assertEqual(r["precheck"][0]["signal"], "already-confirmed")


class RankAndOptOuts(_Fixture):
    def _two(self) -> dict:
        url = f"https://{HOST}/api/orders/{{id}}"
        self.write("leads", f"{HOST}-orders-idor.md", _lead("IDOR on orders", "idor", url))
        self.write("leads", f"{HOST}-orders-idor-old.md",
                   _lead("IDOR on orders", "idor", url, status="REFUTED (2026-12-01)"))
        # A live lead of a LOWER band than the dead one: it must still go first.
        self.write("leads", f"{HOST}-profile-xss.md",
                   _lead("stored XSS on profile", "xss", f"https://{HOST}/profile"))
        return lead_queue.scan(self.eng)

    def test_the_dead_lead_is_ranked_down_but_stays_workable(self):
        q = self._two()
        files = [r["file"] for r in q["open"]]
        self.assertIn(f"leads/{HOST}-orders-idor.md", files, "never hidden")
        dead = self.row(q, f"{HOST}-orders-idor.md")
        os.environ["CBH_LEAD_PRECHECK"] = "off"
        q_off = lead_queue.scan(self.eng)
        self.assertNotIn("precheck", self.row(q_off, f"{HOST}-orders-idor.md"))
        before = self.row(q_off, f"{HOST}-orders-idor.md")["score"]
        self.assertEqual(dead["score"], int(before * lead_precheck.DEMOTE_FACTOR))

    def test_a_live_lead_overtakes_a_dead_one_of_a_higher_band(self):
        q = self._two()
        order = [Path(r["file"]).name for r in q["open"]]
        self.assertLess(order.index(f"{HOST}-profile-xss.md"), order.index(f"{HOST}-orders-idor.md"))
        os.environ["CBH_LEAD_PRECHECK"] = "off"
        order_off = [Path(r["file"]).name for r in lead_queue.scan(self.eng)["open"]]
        self.assertLess(order_off.index(f"{HOST}-orders-idor.md"), order_off.index(f"{HOST}-profile-xss.md"))

    def test_override_keeps_the_rank_and_still_shows_the_reason(self):
        url = f"https://{HOST}/api/orders/{{id}}"
        self.write("leads", f"{HOST}-orders-idor-old.md",
                   _lead("IDOR on orders", "idor", url, status="REFUTED (2026-12-01)"),
                   at=time.time())
        self.write("leads", f"{HOST}-orders-idor.md",
                   _lead("IDOR on orders", "idor", url + "\n**Precheck:** override — second tenant id"),
                   at=time.time() - 3600)
        q = lead_queue.scan(self.eng)
        r = self.row(q, f"{HOST}-orders-idor.md")
        self.assertTrue(r.get("precheck_override"))
        self.assertEqual(q["precheck_flagged"], 0)
        os.environ["CBH_LEAD_PRECHECK"] = "off"
        self.assertEqual(r["score"], self.row(lead_queue.scan(self.eng), f"{HOST}-orders-idor.md")["score"])

    def test_primitives_are_never_prechecked(self):
        url = f"https://{HOST}/api/orders/{{id}}"
        self.write("primitives", f"{HOST}-orders-read.md", _lead("orders read", "idor", url))
        self.write("leads", f"{HOST}-orders-idor-old.md",
                   _lead("IDOR on orders", "idor", url, status="REFUTED (2026-12-01)"))
        self.assertNotIn("precheck", self.row(lead_queue.scan(self.eng), f"{HOST}-orders-read.md"))

    def test_a_broken_memory_dir_costs_the_hint_not_the_queue(self):
        (self.mem / "audit.jsonl").write_text("{not json\n\x00\x00garbage\n", encoding="utf-8")
        (self.mem / "journal.jsonl").write_text("[]\n{\"result\": 5}\n", encoding="utf-8")
        self.write("leads", f"{HOST}-a-b-c.md", _lead("x", "idor", f"https://{HOST}/a/b"))
        q = lead_queue.scan(self.eng)
        self.assertEqual(len(q["open"]), 1)

    def test_the_brief_opens_with_the_precheck(self):
        import skill_graph  # noqa: PLC0415
        q = self._two()
        dead = self.row(q, f"{HOST}-orders-idor.md")
        brief = autohunt.brief_for(dead, self.eng, skill_graph.build(), 0, "deep-hunter")
        self.assertEqual(brief["precheck"], dead["precheck"])
        w = {"client": {"label": "x", "client": "generic", "orchestrator_may_send": True},
             "engagement": "lab/shop", "slots": 1, "role": "deep-hunter", "role_why": "",
             "queue": {}, "bar_met": False, "accounts_wanted": [], "chain_hub": "",
             "briefs": [brief], "allow_stop": False, "stop_reason": "", "stop_hook": True}
        out = autohunt.render(w)
        self.assertIn("PRECHECK", out)
        self.assertIn("zero requests", out)
        self.assertIn(dead["precheck"][0]["ref"], out)


class PayloadHosts(_Fixture):
    def test_the_payload_destination_is_not_a_route(self):
        # Two open-redirect leads cite the same attacker stand-in. That is the payload's
        # side of both PoCs, not an endpoint either one tested: on the live record it made
        # a redirect lead and a refuted primitive "share the route" example.org/x.
        keep = lead_precheck.Index(self.eng, self.mem).keep_host
        routes = lead_precheck.item_routes(
            f"{HOST}-redirect", f"`GET /go?to=https://attacker.com/x` on https://{HOST}/go",
            keep)
        self.assertEqual(routes, {f"{HOST}/go"})

    def test_a_host_outside_the_engagement_scope_is_not_a_route(self):
        # With a scope to read, the scope is the authority: a host the programme never
        # declared is the payload's destination, whatever its name.
        (self.eng / "scope.md").write_text(
            f"# lab\n\n## In scope\n- {HOST}\n\n## Out of scope\n- evil.lab.example\n")
        keep = lead_precheck.Index(self.eng, self.mem).keep_host
        self.assertTrue(keep(HOST))
        self.assertFalse(keep("example.org"))
        self.assertFalse(keep("evil.lab.example"))

    def test_without_a_scope_only_the_unmistakable_payload_hosts_drop(self):
        keep = lead_precheck.Index(self.eng, self.mem).keep_host   # no scope.md written
        self.assertTrue(keep(HOST))
        self.assertFalse(keep("attacker.com"))
        self.assertFalse(keep("127.0.0.1"))
        self.assertFalse(keep("x.oastify.com"))


class Readers(unittest.TestCase):
    def test_routes_ignore_local_file_paths(self):
        text = "see `/home/user/x.md` and `/tmp/a` but test `/api/users/12`"
        self.assertEqual(lead_precheck.item_routes(f"{HOST}-x.md", text), {f"{HOST}/api/users/{{id}}"})

    def test_host_from_file_name_then_url(self):
        self.assertEqual(lead_precheck.item_host(f"{HOST}-x", ""), HOST)
        self.assertEqual(lead_precheck.item_host("x", "at https://A.example.com/p"), "a.example.com")


if __name__ == "__main__":
    unittest.main()
