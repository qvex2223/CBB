"""param_discovery: batching, bisection, noise handling, reflection counting, write gate,
JSON parser differentials, manifest + diff_matrix feed.

Unit tests drive an in-process fake app through `fire_fn`; one test runs the real
transport (sweep.fire -> RequestBroker) against a loopback server and checks the audit.
"""
import html
import json
import os
import random
import secrets
import sys
import tempfile
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))

import diff_matrix  # noqa: E402
import param_discovery as P  # noqa: E402

TIPS = ["alpha tip", "beta banner here", "gamma promo text", "delta notice"]


def fake_app(hidden_params=(), hidden_headers=(), echo=True, rotate=True, reject_over=0):
    """A page with timestamps, tokens, a rotating banner, and an echo of every param/header."""
    calls = []

    def fire(spec):
        calls.append(spec)
        u = urllib.parse.urlsplit(spec["url"])
        params = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
        if reject_over and len(spec["url"]) > reject_over:
            return {"status": 414, "headers": {}, "body": "URI too long"}
        lines = [f"<p>t={time.time()}</p>", f"<p>id={secrets.token_hex(16)}</p>"]
        if rotate:
            lines.append(f"<p>{random.choice(TIPS)}</p>")
        if echo:
            lines.append("<ul>" + "".join(f"<li>{html.escape(k)}={html.escape(v)}</li>" for k, v in params) + "</ul>")
            hdr = "; ".join(f"{k}: {v}" for k, v in (spec.get("headers") or {}).items())
            lines.append(f"<!-- {html.escape(hdr)} -->")
        for k, _v in params:
            if k in hidden_params:
                lines.append(f"<pre>{k} mode enabled</pre>")
        for k in (spec.get("headers") or {}):
            if k.lower() in {h.lower() for h in hidden_headers}:
                lines.append("<div>internal view</div>")
        return {"status": 200, "headers": {"Content-Type": "text/html"}, "body": "\n".join(lines)}
    return fire, calls


WORDS = [f"w{i:03d}" for i in range(300)] + ["debug"]


class Normalisation(unittest.TestCase):
    def test_strip_values_names_and_fixed_pairs(self):
        body = "a=zx111 <li>debug=zx222</li> x-debug: 1 and 1 stays"
        out = P.strip_sent(body, ["a", "debug", "X-Debug"], ["zx111", "zx222"], ci_names=True,
                           pairs=[("X-Debug", "1")])
        self.assertNotIn("zx", out)
        self.assertNotIn("debug", out.lower())
        self.assertIn("1 stays", out, "a fixed value is only stripped as part of its name: value pair")

    def test_echo_of_n_names_equals_echo_of_one(self):
        one = P.normalise(P.strip_sent("<li>a=zx1</li>", ["a"], ["zx1"]))
        many = P.normalise(P.strip_sent("<li>a=zx1</li><li>b=zx2</li><li>c=zx3</li>", ["a", "b", "c"],
                                        ["zx1", "zx2", "zx3"]))
        self.assertEqual(set(one), set(many))

    def test_numbers_and_tokens_fold(self):
        self.assertEqual(P.normalise(f"t={time.time()} id={secrets.token_hex(16)}"),
                         P.normalise(f"t={time.time() + 99} id={secrets.token_hex(16)}"))


class Discovery(unittest.TestCase):
    def test_finds_hidden_param_in_few_requests_despite_noise(self):
        fire, calls = fake_app(hidden_params={"debug"})
        res = P.discover("https://t.test/s", "query", fire_fn=fire, words=WORDS, log=lambda *a: None)
        self.assertEqual([f["name"] for f in res["found"]], ["debug"])
        self.assertLess(res["requests"], 40)
        self.assertEqual(res["requests"], len(calls))

    def test_no_false_positive_on_a_page_with_nothing_hidden(self):
        for _ in range(3):
            fire, _ = fake_app()
            res = P.discover("https://t.test/s", "query", fire_fn=fire, words=WORDS, log=lambda *a: None)
            self.assertEqual(res["found"], [])

    def test_two_hidden_params_in_one_batch_are_both_isolated(self):
        fire, _ = fake_app(hidden_params={"w010", "w250"})
        res = P.discover("https://t.test/s", "query", fire_fn=fire, words=WORDS, log=lambda *a: None)
        self.assertEqual(sorted(f["name"] for f in res["found"]), ["w010", "w250"])

    def test_header_location_with_fixed_values(self):
        fire, calls = fake_app(hidden_headers={"X-Envoy-Internal"})
        res = P.discover("https://t.test/s", "header", fire_fn=fire, log=lambda *a: None)
        self.assertEqual([f["name"] for f in res["found"]], ["X-Envoy-Internal"])
        sent = [c for c in calls if "X-Envoy-Internal" in (c.get("headers") or {})]
        self.assertTrue(all(c["headers"]["X-Envoy-Internal"] == "true" for c in sent))
        pragma = [c for c in calls if "Pragma" in (c.get("headers") or {})]
        self.assertTrue(pragma and "akamai-x-get-cache-key" in pragma[0]["headers"]["Pragma"])

    def test_reflection_count_attributes_directly(self):
        def fire(spec):
            q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(spec["url"]).query))
            body = f"<p>static</p><p>{html.escape(q.get('w007', ''))}</p>"
            return {"status": 200, "headers": {}, "body": body}
        res = P.discover("https://t.test/s", "query", fire_fn=fire, words=WORDS, log=lambda *a: None)
        self.assertEqual([f["name"] for f in res["found"]], ["w007"])
        self.assertIn("reflected", res["found"][0]["why"])

    def test_oversized_batch_is_halved(self):
        fire, calls = fake_app(hidden_params={"debug"}, reject_over=900)
        res = P.discover("https://t.test/s", "query", fire_fn=fire, words=WORDS, log=lambda *a: None)
        self.assertEqual([f["name"] for f in res["found"]], ["debug"])
        self.assertTrue(all(len(c["url"]) <= 900 for c in calls[-5:]))

    def test_url_length_cap(self):
        t = P.Target("https://t.test/s", "query")
        self.assertFalse(t.fits([(f"name{i}", "zx" + "a" * 30) for i in range(400)]))

    def test_budget_stops_the_run(self):
        fire, calls = fake_app(hidden_params={"debug"})
        res = P.discover("https://t.test/s", "query", fire_fn=fire, words=WORDS, max_requests=4, log=lambda *a: None)
        self.assertLessEqual(len(calls), 4)
        self.assertEqual(res["requests"], len(calls))

    def test_one_per_request_baseline_costs_a_request_per_name(self):
        """The comparison point used in the lab: same comparator, one name per request."""
        fire, _ = fake_app(hidden_params={"debug"}, rotate=False)
        naive = P.discover("https://t.test/s", "query", fire_fn=fire, words=WORDS,
                           batch_size=1, confirm=False, verify=False, log=lambda *a: None)
        self.assertIn("debug", [f["name"] for f in naive["found"]])
        self.assertEqual(naive["requests"], 4 + len(WORDS))
        fire, _ = fake_app(hidden_params={"debug"}, rotate=False)
        batched = P.discover("https://t.test/s", "query", fire_fn=fire, words=WORDS, log=lambda *a: None)
        self.assertLess(batched["requests"] * 10, naive["requests"])


class WriteGate(unittest.TestCase):
    class Broker:
        def __init__(self, writes):
            self.allow_writes = writes

    def test_json_location_refused_without_write_probes(self):
        res = P.discover("https://t.test/api/profile", "json", "POST", broker=self.Broker(False),
                         fire_fn=lambda s: self.fail("must not fire"))
        self.assertIn("allow_write_probes", res["refused"])
        self.assertEqual(res["requests"], 0)

    def test_destructive_path_refused_even_with_writes(self):
        res = P.discover("https://t.test/api/users/delete", "json", "POST", broker=self.Broker(True),
                         fire_fn=lambda s: self.fail("must not fire"))
        self.assertIn("destructive", res["refused"])

    def test_get_locations_need_no_write_flag(self):
        self.assertIsNone(P.write_refusal(P.Target("https://t.test/x", "header"), self.Broker(False)))

    def test_a_get_carrying_a_json_body_is_a_write_probe(self):
        # Measured 2026-12-15: nine GETs carrying `{"is_admin": true}` went out with
        # allow_write_probes off, because the gate read the method and not the body.
        res = P.discover("https://t.test/api/profile", "json", "GET", body={"name": "a"},
                         fire_fn=lambda s: self.fail("must not fire"), log=lambda *a: None)
        self.assertIn("write probe by content", res["refused"])
        self.assertEqual(res["requests"], 0)

    def test_the_gate_runs_even_when_the_caller_supplies_fire_fn(self):
        # `fire_fn` with no broker used to skip the gate outright, so a lab harness and a
        # live lane shared one bypass.
        res = P.json_differentials("https://t.test/api/profile", ["role"], method="POST",
                                   base={"name": "a"}, fire_fn=lambda s: self.fail("must not fire"))
        self.assertIn("allow_write_probes", res["refused"])
        self.assertEqual(res["requests"], 0)


def profile_app(spec):
    data = json.loads(spec["body"])
    if "role" in data or "kyc_level" in data:
        return {"status": 400, "headers": {}, "body": '{"error":"read-only"}'}
    norm = {k.lower(): v for k, v in data.items()}
    prof = {"name": norm.get("name", "x"), "role": norm.get("role", "user"), "kyc_level": norm.get("kyc_level", 1)}
    if norm.get("is_admin"):
        prof["admin_tools"] = True
    return {"status": 200, "headers": {}, "body": json.dumps({"profile": prof, "received_keys": list(data),
                                                               "ts": time.time()})}


class JsonKeys(unittest.TestCase):
    def test_hidden_key_found_with_writes_allowed(self):
        res = P.discover("https://t.test/api/profile", "json", "POST", body={"name": "a"},
                         broker=WriteGate.Broker(True), fire_fn=profile_app, log=lambda *a: None)
        self.assertEqual(sorted(f["name"] for f in res["found"]), ["is_admin", "role"])

    def test_variants(self):
        v = dict(P.key_variants("kyc_level"))
        self.assertEqual(v["kelvin-sign"], "Kyc_level")
        self.assertEqual(v["kelvin-sign"].lower(), "kyc_level", "the whole point: lower() folds U+212A to k")
        self.assertEqual(v["camel"], "kycLevel")
        self.assertEqual(dict(P.key_variants("isAdmin"))["snake"], "is_admin")
        probes = dict(P.differential_probes({"name": "a"}, "role", "admin"))
        self.assertEqual(probes["duplicate-last-wins"], '{"name":"a","role":"cbh-benign","role":"admin"}')
        self.assertEqual(json.loads(probes["unicode-escaped"]), {"name": "a", "role": "admin"})

    def test_parser_differentials_found_and_echo_is_not_one(self):
        res = P.json_differentials("https://t.test/api/profile", ["role", "kyc_level", "is_admin"],
                                   base={"name": "a"}, broker=WriteGate.Broker(True), fire_fn=profile_app)
        got = {(l["key"], l["variant"]) for l in res["leads"]}
        self.assertIn(("role", "upper"), got)
        self.assertIn(("kyc_level", "kelvin-sign"), got)
        self.assertNotIn(("kyc_level", "dash"), got, "an echoed unknown key is not a differential")
        self.assertFalse([l for l in res["leads"] if l["key"] == "is_admin"],
                         "is_admin is accepted canonically: variants that also work are not differentials")
        self.assertNotIn(("role", "duplicate-last-wins"), got, "both duplicates hit the same block list")


class ManifestFeed(unittest.TestCase):
    def manifest(self):
        import api_manifest as AM
        return {"operations": [AM.make_operation("POST", "https://t.test/api/profile", "har", fields=["name"]),
                               AM.make_operation("GET", "https://t.test/search", "har")]}

    def test_merge_and_hidden_field_axis_uses_discovered_keys(self):
        man = self.manifest()
        results = [{"location": "json", "url": "https://t.test/api/profile", "method": "POST",
                    "found": [{"name": "is_admin", "why": "x"}, {"name": "debug_mode", "why": "y"}]},
                   {"location": "query", "url": "https://t.test/search?x=1", "method": "GET",
                    "found": [{"name": "debug", "why": "z"}]},
                   {"location": "header", "url": "https://t.test/search", "method": "GET",
                    "found": [{"name": "X-Envoy-Internal", "why": "w"}]}]
        self.assertEqual(P.merge_into_manifest(man, results), 3)
        prof, search = man["operations"]
        self.assertEqual(prof["metadata"]["hidden_fields"], ["debug_mode", "is_admin"])
        self.assertIn("debug", search["parameters"])
        self.assertEqual(search["metadata"]["hidden_headers"], ["X-Envoy-Internal"])
        row = diff_matrix._axis_hidden_field(prof)
        probe = json.loads(row["probe"]["body"])
        base = json.loads(row["baseline"]["body"])
        self.assertIn("debug_mode", probe, "a measured key is injected ahead of the fixed list")
        self.assertNotIn("debug_mode", base)
        self.assertIn("measured by param_discovery", row["why"])

    def test_axis_unchanged_without_discovery(self):
        import api_manifest as AM
        op = AM.make_operation("POST", "https://t.test/api/x", "har", fields=["name"])
        row = diff_matrix._axis_hidden_field(op)
        self.assertEqual(sorted(json.loads(row["probe"]["body"])), ["balance", "is_admin", "name", "role", "verified"])


class _H(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
        body = ("<p>hello</p>" + ("<p>DEBUG ON</p>" if "debug" in q else "")).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class ThroughTheBroker(unittest.TestCase):
    def test_real_transport_is_audited_and_scope_gated(self):
        from pacing import Engagement
        from request_broker import RequestBroker
        from scope import Scope
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        with tempfile.TemporaryDirectory() as d:
            old = os.environ.get("CBH_MEMORY_DIR")
            os.environ["CBH_MEMORY_DIR"] = d
            try:
                proj = Path(d) / "Targets" / "lab"
                proj.mkdir(parents=True)
                eng = Engagement(proj, profile={"min_interval_seconds": 0}, state_dir=Path(d) / "pacing")
                b = RequestBroker(engagement=eng, scope=Scope(in_scope=["127.0.0.1"]), source="param_discovery")
                url = f"http://127.0.0.1:{srv.server_address[1]}/p"
                res = P.discover(url, "query", broker=b, words=WORDS, log=lambda *a: None)
                rows = [json.loads(x) for x in (Path(d) / "audit.jsonl").read_text().splitlines() if x.strip()]
                b2 = RequestBroker(engagement=eng, scope=Scope(in_scope=["*.acme.test"]), source="param_discovery")
                blocked = P.discover("https://evil.example.org/p", "query", broker=b2, words=["a"],
                                     log=lambda *a: None)
                rows_after = [x for x in (Path(d) / "audit.jsonl").read_text().splitlines() if x.strip()]
            finally:
                if old is None:
                    os.environ.pop("CBH_MEMORY_DIR", None)
                else:
                    os.environ["CBH_MEMORY_DIR"] = old
        self.assertEqual([f["name"] for f in res["found"]], ["debug"])
        self.assertEqual(len(rows), res["requests"])
        self.assertTrue(all(r["source"] == "param_discovery" for r in rows))
        self.assertIn("OUT-OF-SCOPE", blocked["refused"])
        self.assertEqual(len(rows_after), len(rows), "a refused request is never sent or audited")


if __name__ == "__main__":
    unittest.main()
