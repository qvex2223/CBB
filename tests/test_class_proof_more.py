"""class_proof.py — oracles for cache-poisoning, request-smuggling, subdomain-takeover,
cors and race. Each class has a case that must pass and the nearest shape that must not.
Fixtures are synthetic (`example.test`, invented markers)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))

import class_proof  # noqa: E402
import evidence  # noqa: E402

U = "https://example.test/home"


def _poc(folder: Path, steps: list, results: list, name: str = "p") -> None:
    """steps: spec steps; results: (status, body, headers, verdict) per step."""
    (folder / f"{name}.poc.json").write_text(json.dumps({"steps": steps}))
    run = []
    for st, (status, body, headers, verdict) in zip(steps, results):
        run.append({"name": st.get("name", ""), "url": st["url"], "method": st.get("method", "GET"),
                    "verdict": verdict,
                    "result": {"ok": True, "status": status, "url": st["url"],
                               "final_url": st["url"], "body": body, "headers": headers,
                               "redirects": [], "elapsed_ms": 50}})
    (folder / f"{name}.poc.result.json").write_text(json.dumps(
        {"spec_file": str(folder / f"{name}.poc.json"), "final_verdict": "PASS",
         "runs": [{"steps": run}]}))


def grade(folder: Path, cls: str, extra: str = "") -> dict:
    f = folder / "finding.md"
    f.write_text(f"# A finding for the oracle test suite\n\n**Class:** {cls}\n{extra}\n")
    return class_proof.grade(f.read_text(), sorted(folder.glob("*.result.json")), folder, "finding")


class _T(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.d = Path(self._t.name)

    def tearDown(self):
        self._t.cleanup()


class CachePoisoning(_T):
    def steps(self, url, second_headers):
        return [{"name": "poison", "url": url,
                 "headers": {"X-Forwarded-Host": "cbh-poison-7f3a"}},
                {"name": "victim", "url": url, "headers": second_headers}]

    def test_second_client_gets_the_poison_on_a_busted_key(self):
        url = U + "?cb=cbh123"
        _poc(self.d, self.steps(url, {"Cookie": "jar=b"}),
             [(200, "<script src=//cbh-poison-7f3a/x.js>", {}, "PASS"),
              (200, "<script src=//cbh-poison-7f3a/x.js>", {"Age": "7"}, "PASS")])
        r = grade(self.d, "cache-poisoning")
        self.assertTrue(r["checked"] and r["ok"], r)

    def test_the_marker_may_not_be_the_cache_buster(self):
        # One slug used as both the buster and the header value passes on plain URL
        # self-reflection (a canonical link echoing the query) with no cache involved.
        url = U + "?cb=cbh-poison-7f3a"
        _poc(self.d, self.steps(url, {"Cookie": "jar=b"}),
             [(200, '<link rel=canonical href="?cb=cbh-poison-7f3a">', {}, "PASS"),
              (200, '<link rel=canonical href="?cb=cbh-poison-7f3a">', {"Age": "7"}, "PASS")])
        r = grade(self.d, "cache-poisoning")
        self.assertFalse(r["ok"])
        self.assertIn("cache buster itself", r["reason"])

    def test_the_victim_leg_must_say_a_cache_answered_it(self):
        # A server that echoes the header to everyone produces these same artifacts.
        url = U + "?cb=cbh123"
        _poc(self.d, self.steps(url, {"Cookie": "jar=b"}),
             [(200, "cbh-poison-7f3a", {}, "PASS"), (200, "cbh-poison-7f3a", {}, "PASS")])
        r = grade(self.d, "cache-poisoning")
        self.assertFalse(r["ok"])
        self.assertIn("no response says a cache answered", r["reason"])

    def test_same_client_seeing_its_own_reflection_is_not_proof(self):
        url = U + "?cb=cbh123"
        steps = self.steps(url, {})
        steps[0]["headers"] = {"X-Forwarded-Host": "cbh-poison-7f3a"}
        steps[1]["headers"] = {}
        steps[0]["headers"]["Cookie"] = "jar=a"
        steps[1]["headers"]["Cookie"] = "jar=a"
        _poc(self.d, steps, [(200, "cbh-poison-7f3a", {}, "PASS"), (200, "cbh-poison-7f3a", {}, "PASS")])
        self.assertFalse(grade(self.d, "cache-poisoning")["ok"])

    def test_no_cache_buster_is_refused_as_harm(self):
        _poc(self.d, self.steps(U, {"Cookie": "jar=b"}),
             [(200, "cbh-poison-7f3a", {}, "PASS"), (200, "cbh-poison-7f3a", {}, "PASS")])
        r = grade(self.d, "cache-poisoning")
        self.assertFalse(r["ok"])
        self.assertIn("cache buster", r["reason"])


class RequestSmuggling(_T):
    ATTACK = {"name": "attack", "url": U, "method": "POST",
              "headers": {"Transfer-Encoding": "chunked"},
              "body": "0\r\n\r\nGET /cbh-smuggled-9 HTTP/1.1\r\nX: "}

    FRESH = "**Connection:** Caido replay, follow-up on a fresh socket"

    def test_our_follow_up_answered_for_the_smuggled_path(self):
        _poc(self.d, [self.ATTACK, {"name": "follow", "url": U}],
             [(200, "ok", {}, "PASS"), (404, "Not Found: /cbh-smuggled-9", {}, "PASS")])
        self.assertTrue(grade(self.d, "request-smuggling", self.FRESH)["ok"])

    def test_a_content_length_only_desync_is_gradable(self):
        # CL.0 and H2.TE carry no Transfer-Encoding header; demanding one rejected a
        # proven desync outright.
        attack = {"name": "attack", "url": U, "method": "POST",
                  "headers": {"Content-Length": "0"},
                  "body": "GET /cbh-smuggled-9 HTTP/1.1\r\nX: "}
        _poc(self.d, [attack, {"name": "follow", "url": U}],
             [(200, "ok", {}, "PASS"), (404, "Not Found: /cbh-smuggled-9", {}, "PASS")])
        self.assertTrue(grade(self.d, "request-smuggling", self.FRESH)["ok"])

    def test_without_a_connection_declaration_it_is_a_primitive(self):
        # Nothing in the toolkit writes a connection field, so an answer on the ATTACKING
        # connection — a connection-locked quirk — used to read as a fresh-connection
        # desync. The finding has to say where the follow-up was sent from.
        _poc(self.d, [self.ATTACK, {"name": "follow", "url": U}],
             [(400, "/cbh-smuggled-9", {}, "PASS"), (404, "/cbh-smuggled-9", {}, "PASS")])
        r = grade(self.d, "request-smuggling")
        self.assertFalse(r["ok"])
        self.assertIn("NEW connection", r["reason"])

    def test_the_marker_echoed_from_our_own_header_is_not_an_answer(self):
        follow = {"name": "follow", "url": U,
                  "headers": {"Referer": "https://example.test/cbh-smuggled-9"}}
        _poc(self.d, [self.ATTACK, follow],
             [(200, "ok", {}, "PASS"), (200, "referer /cbh-smuggled-9", {}, "PASS")])
        self.assertFalse(grade(self.d, "request-smuggling", self.FRESH)["ok"])

    def test_oddity_on_the_attacking_connection_only_is_a_primitive(self):
        _poc(self.d, [self.ATTACK, {"name": "follow", "url": U, "reuse_connection": True}],
             [(400, "no marker here", {}, "PASS"), (404, "nothing", {}, "PASS")])
        r = grade(self.d, "request-smuggling")
        self.assertFalse(r["ok"])
        self.assertIn("park", r["reason"])


class SubdomainTakeover(_T):
    DECL = ("**Handle:** cbh-handle-7f3a\n"
            "**Claimed-Host:** old.example.test")

    def test_marker_on_hidden_path(self):
        _poc(self.d, [{"name": "check", "url": "https://old.example.test/cbh-7f3a.html"}],
             [(200, "<html><!-- cbh-handle-7f3a --></html>", {}, "PASS")])
        self.assertTrue(grade(self.d, "subdomain-takeover", self.DECL)["ok"])

    def test_marker_on_main_page_fails(self):
        _poc(self.d, [{"name": "check", "url": "https://old.example.test/"}],
             [(200, "<!-- cbh-handle-7f3a -->", {}, "PASS")])
        r = grade(self.d, "subdomain-takeover", self.DECL)
        self.assertFalse(r["ok"])
        self.assertIn("main page", r["reason"])

    def test_the_provider_url_is_not_the_claimed_host(self):
        # Our page fetched where we registered it proves the provider served us.
        _poc(self.d, [{"name": "check",
                       "url": "https://cbh-7f3a.s3.amazonaws.test/cbh-7f3a.html"}],
             [(200, "<html><!-- cbh-handle-7f3a --></html>", {}, "PASS")])
        r = grade(self.d, "subdomain-takeover", self.DECL)
        self.assertFalse(r["ok"])
        self.assertIn("not the claimed host", r["reason"])

    def test_a_404_echo_beside_server_comment_boilerplate_fails(self):
        body = ("<html><head><title>404</title></head><body>"
                "cbh-handle-7f3a not found"
                "<!-- a padding to disable MSIE and Chrome friendly error page -->"
                "</body></html>")
        _poc(self.d, [{"name": "check", "url": "https://old.example.test/cbh-handle-7f3a"}],
             [(404, body, {}, "PASS")])
        r = grade(self.d, "subdomain-takeover", self.DECL)
        self.assertFalse(r["ok"])
        self.assertIn("HTML comment", r["reason"])

    def test_without_a_claimed_host_nothing_passes(self):
        _poc(self.d, [{"name": "check", "url": "https://old.example.test/cbh-7f3a.html"}],
             [(200, "<html><!-- cbh-handle-7f3a --></html>", {}, "PASS")])
        r = grade(self.d, "subdomain-takeover", "**Handle:** cbh-handle-7f3a")
        self.assertFalse(r["ok"])
        self.assertIn("Claimed-Host", r["reason"])

    def test_dangling_cname_alone_is_a_primitive(self):
        _poc(self.d, [{"name": "check", "url": "https://old.example.test/x"}],
             [(404, "NoSuchBucket", {}, "PASS")])
        self.assertFalse(grade(self.d, "subdomain-takeover", "**Handle:** cbh-h")["ok"])


class Cors(_T):
    STEP = {"name": "read", "url": "https://api.example.test/me",
            "headers": {"Origin": "https://attacker.example.net", "Cookie": "s=own"}}
    GOOD = {"Access-Control-Allow-Origin": "https://attacker.example.net",
            "Access-Control-Allow-Credentials": "true"}

    READ = "<script>fetch('https://api.example.test/me',{credentials:'include'})</script>"

    def test_header_pair_plus_poc_page(self):
        _poc(self.d, [self.STEP], [(200, '{"email":"own"}', self.GOOD, "PASS")])
        (self.d / "cors-poc.html").write_text(self.READ)
        self.assertTrue(grade(self.d, "cors")["ok"])

    def test_a_null_origin_read_is_the_same_bug(self):
        # `_host("null")` is empty, so the sandboxed-iframe read never reached the pass
        # branch although the server echoed `null` back with credentials.
        step = dict(self.STEP, headers={"Origin": "null", "Cookie": "s=own"})
        _poc(self.d, [step], [(200, '{"email":"own"}',
                              {"Access-Control-Allow-Origin": "null",
                               "Access-Control-Allow-Credentials": "true"}, "PASS")])
        (self.d / "cors-poc.html").write_text(self.READ)
        self.assertTrue(grade(self.d, "cors")["ok"])

    def test_a_stray_html_in_the_folder_is_not_the_poc(self):
        # Any .html under the finding folder satisfied this: a saved response in
        # artifacts/, a report preview. The page has to do the credentialed read.
        _poc(self.d, [self.STEP], [(200, '{"email":"own"}', self.GOOD, "PASS")])
        (self.d / "artifacts").mkdir()
        (self.d / "artifacts" / "saved-response.html").write_text("<html>a saved body</html>")
        r = grade(self.d, "cors")
        self.assertFalse(r["ok"])
        self.assertIn("credentialed read", r["reason"])

    def test_a_browser_artifact_reads_as_the_page_doing_it(self):
        _poc(self.d, [self.STEP], [(200, '{"email":"own"}', self.GOOD, "PASS")])
        (self.d / "cross-origin-console.txt").write_text("fetch -> 200, body read")
        self.assertTrue(grade(self.d, "cors")["ok"])

    def test_headers_without_the_page_are_not_enough(self):
        _poc(self.d, [self.STEP], [(200, "{}", self.GOOD, "PASS")])
        r = grade(self.d, "cors")
        self.assertFalse(r["ok"])
        self.assertIn(".html PoC", r["reason"])

    def test_wildcard_or_no_credentials_fails(self):
        _poc(self.d, [self.STEP], [(200, "{}", {"Access-Control-Allow-Origin": "*",
                                                 "Access-Control-Allow-Credentials": "true"}, "PASS")])
        (self.d / "cors-poc.html").write_text(self.READ)
        self.assertFalse(grade(self.d, "cors")["ok"])

    def test_a_title_saying_cors_still_guesses_data_exposure(self):
        # No re-classification of existing leads: the new oracle is reached by declaration.
        self.assertEqual(class_proof.classify("# CORS misconfiguration on the account API")[0],
                         "data-exposure")


class Race(_T):
    def burst(self, verify_verdict="PASS"):
        w = {"name": "apply", "url": "https://shop.example.test/coupon", "method": "POST",
             "body": "code=X"}
        v = {"name": "verify", "url": "https://shop.example.test/cart",
             "expect": {"body_contains": "\"discounts\":2"}}
        _poc(self.d, [w, dict(w), v],
             [(200, "ok", {}, "PASS"), (200, "ok", {}, "PASS"), (200, '"discounts":2', {}, verify_verdict)])

    CONC = "**Concurrency:** caido_race_window_send, single-packet, 20 requests"

    def test_invariant_broken_and_read_back(self):
        self.burst()
        (self.d / "race-window.caido").write_text("{}")
        self.assertTrue(grade(
            self.d, "race", "**Invariant:** a coupon applies once\n" + self.CONC)["ok"])

    def test_a_sequential_double_submit_is_not_a_race(self):
        # `poc_runtime` fires steps one after another, so two POSTs the app is SUPPOSED to
        # allow twice plus any passing GET used to read as proven.
        self.burst()
        r = grade(self.d, "race", "**Invariant:** a coupon applies once")
        self.assertFalse(r["ok"])
        self.assertIn("CONCURRENTLY", r["reason"])

    def test_a_declaration_without_the_capture_is_not_proof(self):
        self.burst()
        r = grade(self.d, "race", "**Invariant:** a coupon applies once\n" + self.CONC)
        self.assertFalse(r["ok"])
        self.assertIn("no capture", r["reason"])

    def test_two_different_writes_are_not_a_burst(self):
        w1 = {"name": "del", "url": "https://shop.example.test/coupon", "method": "DELETE"}
        w2 = {"name": "add", "url": "https://shop.example.test/coupon", "method": "POST",
              "body": "code=X"}
        v = {"name": "verify", "url": "https://shop.example.test/cart",
             "expect": {"body_contains": "ok"}}
        _poc(self.d, [w1, w2, v],
             [(200, "ok", {}, "PASS"), (200, "ok", {}, "PASS"), (200, "ok", {}, "PASS")])
        (self.d / "race-window.caido").write_text("{}")
        r = grade(self.d, "race", "**Invariant:** one item per cart\n" + self.CONC)
        self.assertFalse(r["ok"])
        self.assertIn("SAME write", r["reason"])

    def test_no_invariant_stated(self):
        self.burst()
        self.assertIn("Invariant", grade(self.d, "race")["reason"])

    def test_verify_did_not_pass(self):
        self.burst("FAIL")
        (self.d / "race-window.caido").write_text("{}")
        self.assertFalse(grade(
            self.d, "race", "**Invariant:** a coupon applies once\n" + self.CONC)["ok"])


if __name__ == "__main__":
    unittest.main()
