"""js_recon: tokenizer, call-site extraction, chunk discovery, source maps, evidence ledger.

No network except a loopback server in the broker test; everything else injects `fetch`.
"""
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))

import js_recon as J  # noqa: E402
import recon  # noqa: E402
from scope import Scope  # noqa: E402


def urls(found):
    return {f["url"] for f in found}


class Tokenizer(unittest.TestCase):
    def test_strings_templates_and_escapes(self):
        toks = J.tokenize(r'''a("x\"y", 'pAq', `/v2/${team.id}/m`)''')
        vals = [(t[0], t[1]) for t in toks if t[0] in ("str", "tpl")]
        self.assertEqual(vals, [("str", 'x"y'), ("str", "pAq"), ("tpl", "/v2/{id}/m")])

    def test_regex_literal_is_not_a_string(self):
        toks = J.tokenize(r'''var r=/\/api\/"fake"/g, d = a / 2 / b; f("/real")''')
        self.assertIn(("str", "/real"), [(t[0], t[1]) for t in toks])
        self.assertNotIn("fake", [t[1] for t in toks if t[0] == "str"])
        self.assertEqual(sum(1 for t in toks if t[0] == "regex"), 1)

    def test_comments_are_skipped(self):
        found = J.extract_fallback('// fetch("/api/in-line-comment")\n/* fetch("/api/block") */ fetch("/api/live")')
        self.assertEqual(urls(found), {"/api/live"})

    def test_nested_template_in_expression(self):
        toks = J.tokenize('x(`/a/${c ? `b` : "c"}/d`); y("/e")')
        self.assertEqual([t[1] for t in toks if t[0] in ("str", "tpl")], ["/a/{expr}/d", "/e"])

    def test_unterminated_string_does_not_run_away(self):
        toks = J.tokenize('a("/api/x\nfetch("/api/y")')
        self.assertIn("/api/y", [t[1] for t in toks if t[0] == "str"])


class Extraction(unittest.TestCase):
    def one(self, src, url):
        found = [f for f in J.extract_fallback(src) if f["url"] == url]
        self.assertTrue(found, f"{url} not in {urls(J.extract_fallback(src))}")
        return found[0]

    def test_fetch_concat_and_method_and_body(self):
        f = self.one('fetch("/billing/" + inv.id + "/pay", {method: "POST", body: JSON.stringify({amount: a, coupon: c})})',
                     "/billing/{id}/pay")
        self.assertEqual((f["method"], f["call"], f["body_fields"]), ("POST", "fetch", ["amount", "coupon"]))

    def test_fetch_without_options_is_get_but_with_variable_options_unknown(self):
        self.assertEqual(self.one('fetch("/a/b")', "/a/b")["method"], "GET")
        self.assertEqual(self.one('fetch("/a/c", opts)', "/a/c")["method"], "")

    def test_axios_verbs_params_and_template(self):
        f = self.one('axios.get(`/v2/teams/${t}/members`, {params: {page: 1, size: 2}})', "/v2/teams/{t}/members")
        self.assertEqual((f["method"], f["query_params"]), ("GET", ["page", "size"]))
        f = self.one('axios.post("/team/invite", {email: e, role: "member"})', "/team/invite")
        self.assertEqual((f["method"], f["body_fields"]), ("POST", ["email", "role"]))

    def test_minified_instance_call(self):
        f = self.one('n.Z.post("/internal/admin/impersonate",{user_id:e})', "/internal/admin/impersonate")
        self.assertEqual((f["method"], f["body_fields"]), ("POST", ["user_id"]))

    def test_map_get_with_a_non_route_is_not_an_endpoint(self):
        self.assertEqual(J.extract_fallback('cache.get("user-key"); m.get("a")'), [])

    def test_xhr_ajax_concat_and_ctors(self):
        src = ('x.open("PUT", "/profile/avatar"); $.ajax({url: "/legacy/s.php", type: "POST", data: {q: 1}});'
               'u = "".concat(b, "/files/").concat(id, "/download"); new EventSource("/events/stream");'
               'new WebSocket("wss://ws.app.test/live")')
        found = J.extract_fallback(src)
        by = {f["url"]: f for f in found}
        self.assertEqual(by["/profile/avatar"]["method"], "PUT")
        self.assertEqual((by["/legacy/s.php"]["method"], by["/legacy/s.php"]["body_fields"]), ("POST", ["q"]))
        self.assertIn("{b}/files/{id}/download", by)
        self.assertEqual(by["/events/stream"]["call"], "new EventSource")
        self.assertIn("wss://ws.app.test/live", by)

    def test_single_assignment_constant_is_followed(self):
        self.assertIn("/api/session", urls(J.extract_fallback('var n="/api";fetch(n+"/session")')))
        self.assertIn("/api/session", urls(J.extract_fallback('const API="/api"; fetch(`${API}/session`)')))

    def test_reassigned_name_is_not_trusted(self):
        found = urls(J.extract_fallback('var n="/a";n="/b";fetch(n+"/x/y")'))
        self.assertIn("{n}/x/y", found)
        self.assertFalse({"/a/x/y", "/b/x/y"} & found)

    def test_noise_is_rejected(self):
        src = ('a="application/json";b="dd/mm/yyyy";c="/";d="/static/logo.png";e="https://www.googleapis.com/x";'
               'f="/g";g="text with /spaces in it";h="webpack://app/./src/x.ts"')
        self.assertEqual(J.extract_fallback(src), [])

    def test_strict_literals_without_a_call_site(self):
        found = urls(J.extract_fallback('a="/api/users"; b="api/v1/orders"; c="https://api.corp.test/v1/status"; '
                                         'd="components/button"'))
        self.assertEqual(found, {"/api/users", "api/v1/orders", "https://api.corp.test/v1/status"})

    def test_old_regex_misses_what_the_token_scan_finds(self):
        src = 'axios.post(`/team/${e}/invite`,{});fetch("/billing/invoices/"+e+"/pdf");var x={path:"/healthz"}'
        rel, ab = set(), set()
        recon._mine(src, rel, ab)
        self.assertEqual(rel, set(), "the old regex should not see these (proves the gap)")
        self.assertEqual(urls(J.extract_fallback(src)), {"/team/{e}/invite", "/billing/invoices/{e}/pdf", "/healthz"})


class Jsluice(unittest.TestCase):
    def test_jsluice_is_used_when_on_path(self):
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d) / "jsluice"
            fake.write_text("#!/bin/sh\n"
                            "echo '{\"url\":\"/from/jsluice\",\"method\":\"POST\",\"type\":\"fetch\","
                            "\"queryParams\":[\"a\"],\"bodyParams\":[\"b\"]}'\n"
                            "echo 'not json'\n")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            old = os.environ.get("PATH", "")
            os.environ["PATH"] = d + os.pathsep + old
            try:
                got = J.extract('fetch("/ignored/by/fake")')
            finally:
                os.environ["PATH"] = old
        self.assertEqual(len(got), 1)
        self.assertEqual((got[0]["url"], got[0]["method"], got[0]["extractor"], got[0]["query_params"],
                          got[0]["body_fields"]), ("/from/jsluice", "POST", "jsluice", ["a"], ["b"]))

    def test_failing_jsluice_falls_back(self):
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d) / "jsluice"
            fake.write_text("#!/bin/sh\nexit 3\n")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            old = os.environ.get("PATH", "")
            os.environ["PATH"] = d + os.pathsep + old
            try:
                got = J.extract('fetch("/api/fallback")')
            finally:
                os.environ["PATH"] = old
        self.assertEqual([g["extractor"] for g in got], ["fallback"])

    def test_env_switch_forces_fallback(self):
        os.environ["CBH_JSLUICE"] = "0"
        try:
            self.assertIsNone(J.jsluice_available())
        finally:
            del os.environ["CBH_JSLUICE"]


class Chunks(unittest.TestCase):
    def test_webpack5_name_and_hash_maps(self):
        src = ('r.u=function(e){return"static/js/"+({101:"billing",202:"admin"}[e]||e)+"."+'
               '{101:"8f3a",202:"b7d9",303:"c1c2"}[e]+".chunk.js"},r.p="/";')
        paths, pub, guessed = J.webpack_chunk_paths(src)
        self.assertEqual(sorted(paths), ["static/js/303.c1c2.chunk.js", "static/js/admin.b7d9.chunk.js",
                                         "static/js/billing.8f3a.chunk.js"])
        self.assertEqual((pub, guessed), ("/", False))

    def test_webpack5_arrow_and_webpack4_jsonp(self):
        p, _, _ = J.webpack_chunk_paths('__webpack_require__.u = (chunkId) => { return "" + chunkId + "." + '
                                        '{"7":"aa11","9":"bb22"}[chunkId] + ".js"; }')
        self.assertEqual(sorted(p), ["7.aa11.js", "9.bb22.js"])
        p, _, _ = J.webpack_chunk_paths('function jsonpScriptSrc(chunkId) { return __webpack_require__.p + '
                                        '"static/js/" + ({}[chunkId]||chunkId) + "." + {"0":"abc"}[chunkId] + '
                                        '".chunk.js" }')
        self.assertEqual(p, ["static/js/0.abc.chunk.js"])

    def test_no_map_means_no_ids_unless_bruteforce(self):
        src = 'r.u=function(e){return"js/"+e+".js"}'
        self.assertEqual(J.webpack_chunk_paths(src)[0], [])
        paths, _, guessed = J.webpack_chunk_paths(src, bruteforce=3)
        self.assertEqual((paths, guessed), (["js/0.js", "js/1.js", "js/2.js"], True))

    def test_unknown_term_is_not_guessed(self):
        self.assertEqual(J.webpack_chunk_paths('r.u=function(e){return r.miniCssF(e)+".js"}')[0], [])

    def test_vite_imports_deps_and_manifest(self):
        src = ('const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/A-1.js","assets/B-2.js"])))=>i.map(i=>d[i]);'
               'import{x}from"./vendor-3.js";const r=()=>import("./A-1.js");')
        refs = J.import_chunk_refs(src)
        self.assertIn(("./A-1.js", "import()"), refs)
        self.assertIn(("./vendor-3.js", "static-import"), refs)
        self.assertIn(("assets/B-2.js", "vite-deps"), refs)
        man = {"index.html": {"file": "assets/index-1.js"}, "src/a.vue": {"file": "assets/a-2.js"},
               "style.css": {"file": "assets/x.css"}}
        self.assertEqual(J.vite_manifest_files(man), ["assets/index-1.js", "assets/a-2.js"])
        self.assertEqual(J.vite_manifest_files({"name": "My PWA", "icons": []}), [], "PWA manifest is not vite")

    def test_next_build_manifest(self):
        src = ('self.__BUILD_MANIFEST=function(s){return{__rewrites:{},"/":[s,"static/chunks/pages/index-1.js"],'
               '"/admin/[id]":["static/chunks/pages/admin/[id]-2.js"],sortedPages:["/","/_app"]}}'
               '("static/chunks/x.js");')
        routes, chunks = J.next_build_manifest(src)
        self.assertIn("/admin/{id}", routes)
        self.assertNotIn("/_app", routes)
        self.assertIn("static/chunks/pages/index-1.js", chunks)


class SourceMaps(unittest.TestCase):
    def test_ref_comment_header_and_inline(self):
        self.assertEqual(J.sourcemap_ref("x()\n//# sourceMappingURL=main.js.map"), "main.js.map")
        self.assertEqual(J.sourcemap_ref("x()", {"SourceMap": "/m.map"}), "/m.map")
        import base64
        doc = {"sources": ["a.ts"], "sourcesContent": ['fetch("/inline/route")']}
        ref = "data:application/json;base64," + base64.b64encode(json.dumps(doc).encode()).decode()
        self.assertEqual(J.decode_inline_map(ref), doc)

    def test_sources_content_vendor_filter_and_index_maps(self):
        doc = {"sections": [{"map": {"sources": ["src/a.ts", "node_modules/x/i.js"],
                                     "sourcesContent": ["A", "B"]}}],
               "sources": ["src/b.ts", "src/c.ts"], "sourcesContent": ["C", None]}
        self.assertEqual(J.sourcemap_sources(doc), [("src/a.ts", "A"), ("src/b.ts", "C")])
        self.assertEqual(len(J.sourcemap_sources(doc, include_vendor=True)), 3)


SITE = {
    "https://app.test/": ('<html><script>window.c={h:"/healthz"}</script>'
                          '<script src="/static/main.js"></script></html>'),
    "https://app.test/static/main.js": ('r.u=function(e){return"static/"+{5:"aa"}[e]+".js"},r.p="/";'
                                        'fetch("/api/v1/me");\n//# sourceMappingURL=main.js.map'),
    "https://app.test/static/main.js.map": json.dumps({"sources": ["src/x.ts"],
                                                       "sourcesContent": ['if (DEV) fetch("/api/v1/debug/dump")']}),
    "https://app.test/static/aa.js": 'n.Z.get("/internal/flags"); import("./bb.js")',
    "https://app.test/static/bb.js": 'fetch("/nested/route")',
    "https://app.test/static/bb.js.map": "{not json",
    "https://app.test/api/v1/me": '{"id":1}',
    "https://app.test/internal/flags": '{"f":1}',
}


def fake_fetch(calls):
    def f(url):
        calls.append(url)
        if url in SITE:
            ct = "application/json" if url.endswith(("me", "flags")) else "text/html"
            return SITE[url], {"__cbh_status__": "200", "content-type": ct}
        if url.endswith((".js", ".map", ".json")):
            return "not found", {"__cbh_status__": "404"}
        return "<html>shell</html>", {"__cbh_status__": "200", "content-type": "text/html"}
    return f


class Crawl(unittest.TestCase):
    def run_recon(self, **kw):
        calls = []
        jr = J.JsRecon(scope=Scope(in_scope=["app.test"]), fetch=fake_fetch(calls), log=lambda *a: None, **kw)
        return jr, jr.run(["https://app.test/"]), calls

    def test_chunk_graph_and_map_endpoints_with_evidence(self):
        jr, res, calls = self.run_recon()
        by = {e["url"]: e for e in res["endpoints"]}
        for u in ("https://app.test/healthz", "https://app.test/api/v1/me", "https://app.test/api/v1/debug/dump",
                  "https://app.test/internal/flags", "https://app.test/nested/route"):
            self.assertIn(u, by)
        self.assertEqual(by["https://app.test/api/v1/debug/dump"]["evidence"][0]["via"], "sourcemap")
        self.assertEqual(by["https://app.test/api/v1/debug/dump"]["evidence"][0]["source"], "src/x.ts")
        self.assertEqual(by["https://app.test/internal/flags"]["evidence"][0]["via"], "lazy-chunk:webpack")
        self.assertEqual(by["https://app.test/nested/route"]["evidence"][0]["via"], "lazy-chunk:import()")
        self.assertEqual(res["requests"], len(calls))

    def test_out_of_scope_script_is_never_fetched(self):
        SITE["https://app.test/"] += '<script src="https://cdn.other.test/lib.js"></script>'
        try:
            _jr, _res, calls = self.run_recon()
        finally:
            SITE["https://app.test/"] = SITE["https://app.test/"].replace(
                '<script src="https://cdn.other.test/lib.js"></script>', "")
        self.assertFalse([c for c in calls if "other.test" in c])

    def test_max_scripts_bounds_the_crawl(self):
        _jr, res, _calls = self.run_recon(max_scripts=1)
        self.assertEqual(len(res["scripts"]), 1)

    def test_no_guess_maps_skips_unnamed_maps(self):
        _jr, _res, calls = self.run_recon(guess_maps=False)
        self.assertNotIn("https://app.test/static/aa.js.map", calls)
        _jr, _res, calls = self.run_recon()
        self.assertIn("https://app.test/static/aa.js.map", calls)

    def test_probe_marks_the_spa_shell_and_skips_templates_and_destructive(self):
        jr, _res, calls = self.run_recon()
        jr._add({"url": "/x/{id}"}, "https://app.test/static/main.js", "bundle")
        jr._add({"url": "/users/revoke-all"}, "https://app.test/static/main.js", "bundle")
        jr.probe()
        by = {e["url"]: e for e in jr.result()["endpoints"]}
        self.assertFalse(by["https://app.test/api/v1/me"]["answer"]["catch_all"])
        self.assertTrue(by["https://app.test/nested/route"]["answer"]["catch_all"])
        self.assertIn("skipped", by["https://app.test/x/{id}"]["answer"])
        self.assertIn("destructive", by["https://app.test/users/revoke-all"]["answer"]["skipped"])
        self.assertNotIn("https://app.test/users/revoke-all", calls)

    def test_probe_does_not_get_a_post_only_route(self):
        jr, _res, calls = self.run_recon()
        jr._add({"url": "/team/invite", "method": "POST"}, "https://app.test/static/main.js", "bundle")
        jr.probe()
        by = {e["url"]: e for e in jr.result()["endpoints"]}
        self.assertIn("GET-only", by["https://app.test/team/invite"]["answer"]["skipped"])
        self.assertNotIn("catch_all", by["https://app.test/team/invite"]["answer"])
        self.assertNotIn("https://app.test/team/invite", calls)

    def test_manifest_round_trips_through_api_manifest(self):
        import api_manifest as AM
        _jr, res, _ = self.run_recon()
        man = J.to_manifest(res, "app.test")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.json"
            p.write_text(json.dumps(man))
            ops = AM.detect_and_parse(p)
        self.assertTrue(ops)
        op = [o for o in ops if o["path"] == "/api/v1/debug/dump"][0]
        self.assertEqual(op["source"], "js-recon")
        self.assertEqual(op["metadata"]["evidence"][0]["via"], "sourcemap")

    def test_base_variable_is_flagged_not_hidden(self):
        jr = J.JsRecon(fetch=lambda u: ("", {}), log=lambda *a: None)
        jr._add({"url": "{API_HOST}/v1/thing"}, "https://app.test/static/main.js", "bundle")
        ep = list(jr.endpoints.values())[0]
        self.assertEqual(ep["url"], "https://app.test/v1/thing")
        self.assertEqual(ep["evidence"][0]["base_assumed_same_origin"], "API_HOST")


class SpaReconHook(unittest.TestCase):
    def test_deep_js_is_opt_in_and_adds_items(self):
        sc = Scope(in_scope=["app.test"], seeds=["https://app.test/"])
        calls = []
        orig = recon._get

        def fake_get(url, timeout=20, broker=None):
            body, h = fake_fetch(calls)(url)
            return body, url, h
        recon._get = fake_get
        try:
            before, _ = recon.spa_recon(sc, interesting_only=False, log=lambda *a: None)
            after, _ = recon.spa_recon(sc, interesting_only=False, log=lambda *a: None, deep_js=True)
        finally:
            recon._get = orig
        b = {i["url"] for i in before}
        a = {i["url"] for i in after}
        self.assertNotIn("https://app.test/internal/flags", b)
        self.assertIn("https://app.test/internal/flags", a)
        self.assertTrue(b <= a)
        deep = [i for i in after if i.get("source") == "js-deep"]
        self.assertTrue(all("evidence" in i for i in deep if not i.get("param")))

    def test_deep_items_survive_the_interesting_only_filter(self):
        # call-site endpoints whose path has no API word (/healthz, /nested/route) must not
        # be dropped by the marketing-page filter: the call site is the evidence.
        sc = Scope(in_scope=["app.test"], seeds=["https://app.test/"])
        calls = []
        orig = recon._get

        def fake_get(url, timeout=20, broker=None):
            body, h = fake_fetch(calls)(url)
            return body, url, h
        recon._get = fake_get
        try:
            after, _ = recon.spa_recon(sc, log=lambda *a: None, deep_js=True)
        finally:
            recon._get = orig
        urls = {i["url"] for i in after}
        self.assertIn("https://app.test/healthz", urls)
        self.assertIn("https://app.test/nested/route", urls)


class BrokerGate(unittest.TestCase):
    def test_fetch_goes_through_the_broker_and_is_refused_out_of_scope(self):
        os.environ.setdefault("CBH_MEMORY_DIR", tempfile.mkdtemp())
        from pacing import Engagement
        from request_broker import RequestBroker
        with tempfile.TemporaryDirectory() as d:
            proj = Path(d) / "Targets" / "x"
            proj.mkdir(parents=True)
            eng = Engagement(proj, profile={}, state_dir=Path(d) / "pacing")
            b = RequestBroker(engagement=eng, scope=Scope(in_scope=["*.acme.test"]), source="test")
            jr = J.JsRecon(broker=b, log=lambda *a: None)
            body, h = jr.fetch("https://evil.example.org/x.js")
        self.assertEqual(body, "")
        self.assertIn("OUT-OF-SCOPE", h.get("x-cbh-blocked", ""))


if __name__ == "__main__":
    unittest.main()
