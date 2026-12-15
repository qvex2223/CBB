"""reflection_context: HTML/JS/CSS context at an offset, per-character encoding, breakout
verdicts, the two-request probe and its per-character fallback. No network: fire_fn is
an in-process fake server."""
import html
import json
import sys
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))

import reflection_context as R  # noqa: E402

M = "cbhrMARK"


def ctx(doc):
    return R.context_at(doc, doc.index(M))


class Contexts(unittest.TestCase):
    def test_html_contexts(self):
        cases = {
            f"<p>hi {M}</p>": "html-text",
            f'<input value="{M}">': "attr-dq",
            f"<a title='{M}'>": "attr-sq",
            f"<div data-x={M} class=y>": "attr-unquoted",
            f'<a href="{M}">': "attr-url",
            f'<img src="/x?a={M}">': "attr-url",
            f'<b style="color:{M}">': "attr-style",
            f'<b onclick="go({M})">': "attr-event",
            f"<!-- {M} -->": "html-comment",
            f"<textarea>{M}</textarea>": "rcdata",
            f"<title>{M}</title>": "rcdata",
            f"<{M} x=1>": "tag-name",
            f"<div {M}=1>": "attr-name",
            f"<noscript>{M}</noscript>": "rawtext",
        }
        for doc, want in cases.items():
            self.assertEqual(ctx(doc)["context"], want, doc)

    def test_url_attr_start_vs_middle(self):
        self.assertTrue(ctx(f'<a href=" {M}">')["at_start"])
        self.assertFalse(ctx(f'<a href="/s?q={M}">')["at_start"])

    def test_script_states(self):
        cases = {
            f"<script>var a = {M};</script>": "js-code",
            f"<script>var a = '{M}';</script>": "js-string-sq",
            f'<script>var a = "x\\"{M}";</script>': "js-string-dq",
            f"<script>var a = `t {M}`;</script>": "js-template",
            f"<script>var a = `t ${{f({M})}}`;</script>": "js-template-expr",
            f"<script>// {M}\n</script>": "js-comment-line",
            f"<script>/* {M} */</script>": "js-comment-block",
            f"<script>var r = /a{M}/;</script>": "js-regex",
            f"<script>var a = 1 / 2; var s = '{M}';</script>": "js-string-sq",
            f"<script>var a = '</p>'; x = {M}</script>": "js-code",
        }
        for doc, want in cases.items():
            self.assertEqual(ctx(doc)["context"], want, doc)

    def test_quotes_inside_script_strings_do_not_confuse_html(self):
        doc = f"<script>var a = \"<a href='x'>\"; var b = '{M}';</script><p>after</p>"
        self.assertEqual(ctx(doc)["context"], "js-string-sq")

    def test_css_states_and_event_substate(self):
        self.assertEqual(ctx(f"<style>a{{color:{M}}}</style>")["context"], "css")
        self.assertEqual(ctx(f'<style>a::after{{content:"{M}"}}</style>')["context"], "css-string-dq")
        self.assertEqual(ctx(f"<button onclick=\"t('{M}')\">")["sub"], "js-string-sq")
        self.assertEqual(ctx(f"<button onclick=\"t(&#39;{M}&#39;)\">")["sub"], "js-string-sq",
                         "entities in an event handler are decoded before the JS lexer sees them")

    def test_comment_and_text_after_tags(self):
        doc = f"<div class='a'>x</div><!-- note --><p>{M}</p>"
        self.assertEqual(ctx(doc)["context"], "html-text")


class Encoding(unittest.TestCase):
    def test_classes(self):
        self.assertEqual(R.classify_encoding("<", "<"), "raw")
        self.assertEqual(R.classify_encoding("<", "&lt;"), "html-entity")
        self.assertEqual(R.classify_encoding("'", "&#x27;"), "html-entity")
        self.assertEqual(R.classify_encoding('"', "%22"), "url-encoded")
        self.assertEqual(R.classify_encoding(" ", "+"), "url-encoded")
        self.assertEqual(R.classify_encoding('"', '\\"'), "backslash")
        self.assertEqual(R.classify_encoding("<", "\\u003c"), "js-escape")
        self.assertEqual(R.classify_encoding("<", "\\x3c"), "js-escape")
        self.assertEqual(R.classify_encoding("<", "\\3c "), "css-escape")
        self.assertEqual(R.classify_encoding("<", ""), "stripped")


class Breakout(unittest.TestCase):
    RAW = {c: "raw" for c in R.PROBE_CHARS}
    ENT = {c: "html-entity" for c in R.PROBE_CHARS}

    def b(self, context, enc, **detail):
        return R.breakout({"context": context, **detail}, enc)["possible"]

    def test_text_needs_raw_lt(self):
        self.assertTrue(self.b("html-text", self.RAW))
        self.assertFalse(self.b("html-text", {**self.RAW, "<": "html-entity"}))

    def test_quoted_attr_needs_its_own_quote_and_a_way_to_use_it(self):
        self.assertTrue(self.b("attr-dq", {**self.ENT, '"': "raw", " ": "raw", "=": "raw"}, quoted='"'))
        self.assertTrue(self.b("attr-dq", {**self.ENT, '"': "raw", "<": "raw", ">": "raw"}, quoted='"'))
        # The closing quote ALONE ends the value and starts nothing: a new handler needs
        # `=` (and a separator), a new tag needs `<` and `>`. Until 2026-12-15 the quote
        # by itself was called a breakout.
        self.assertFalse(self.b("attr-dq", {**self.ENT, '"': "raw"}, quoted='"'))
        self.assertFalse(self.b("attr-dq", {**self.RAW, '"': "html-entity"}, quoted='"'),
                         "raw < > inside a quoted attribute do not help")
        self.assertFalse(self.b("attr-sq", {**self.RAW, "'": "html-entity"}, quoted="'"))

    def test_unquoted_attr_needs_the_space_and_the_equals(self):
        self.assertTrue(self.b("attr-unquoted", {**self.ENT, " ": "raw", "=": "raw"}, quoted=""))
        self.assertFalse(self.b("attr-unquoted", {**self.ENT, " ": "raw"}, quoted=""),
                         "a space ends the value; without `=` no attribute can be written")
        self.assertFalse(self.b("attr-unquoted", {**self.ENT, " ": "url-encoded"}, quoted=""))

    def test_url_attr_scheme_only_at_start(self):
        enc = {**self.ENT, ":": "raw"}
        self.assertTrue(self.b("attr-url", enc, quoted='"', at_start=True))
        self.assertFalse(self.b("attr-url", enc, quoted='"', at_start=False))

    def test_event_handler_entity_quote_still_breaks_out(self):
        self.assertTrue(self.b("attr-event", {**self.ENT}, quoted='"', sub="js-string-sq"))
        self.assertFalse(self.b("attr-event", {**self.ENT, "'": "backslash"}, quoted='"', sub="js-string-sq"))

    def test_js_string_backslash_trick_and_end_tag(self):
        esc_q = {**self.ENT, "'": "backslash", "\\": "raw"}
        self.assertTrue(self.b("js-string-sq", esc_q))
        self.assertFalse(self.b("js-string-sq", {**esc_q, "\\": "backslash"}))
        self.assertTrue(self.b("js-string-dq", {**self.ENT, '"': "backslash", "\\": "backslash", "<": "raw", "/": "raw"}))

    def test_template_dollar_brace(self):
        self.assertTrue(self.b("js-template", {**self.ENT, "$": "raw", "{": "raw"}))
        self.assertFalse(self.b("js-template", {**self.ENT, "$": "raw", "{": "js-escape"}))

    def test_non_html_response_is_never_a_breakout(self):
        res = R.breakout({"context": "html-text"}, self.RAW, "application/json")
        self.assertFalse(res["possible"])

    def test_ssti_view(self):
        self.assertEqual(R.ssti_view(self.RAW), ["{{ }}", "${ }", "<% %>", "#{ }"])
        self.assertEqual(R.ssti_view({**self.RAW, "{": "html-entity"}), ["<% %>"])


def server(template, ctype="text/html", block=None):
    """fire_fn for a page that reflects q through `template(q)`."""
    calls = []

    def fire(spec):
        calls.append(spec)
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(spec["url"]).query)).get("q", "")
        if block and block in q:
            return {"status": 403, "headers": {"Content-Type": "text/html"}, "body": "blocked"}
        return {"status": 200, "headers": {"Content-Type": ctype}, "body": "<html><body>" + template(q) + "</body></html>"}
    return fire, calls


class Probe(unittest.TestCase):
    def test_two_requests_and_per_occurrence_encoding(self):
        js = lambda s: s.replace("'", "\\'")  # noqa: E731
        fire, calls = server(lambda q: f"<p>{html.escape(q)}</p><script>var a='{js(q)}'</script>")
        res = R.map_param("https://t.test/s", "q", fire)
        self.assertEqual(len(calls), 2)
        self.assertEqual([o["context"] for o in res["occurrences"]], ["html-text", "js-string-sq"])
        text, script = res["occurrences"]
        self.assertEqual(text["encoding"]["<"], "html-entity")
        self.assertFalse(text["breakout"]["possible"])
        self.assertEqual(script["encoding"]["'"], "backslash")
        self.assertTrue(script["breakout"]["possible"], "backslash itself is not escaped")

    def test_not_reflected_costs_one_request(self):
        fire, calls = server(lambda q: "<p>nothing</p>")
        res = R.map_param("https://t.test/s", "q", fire)
        self.assertFalse(res["reflected"])
        self.assertEqual(len(calls), 1)

    def test_filtered_composite_falls_back_per_character(self):
        fire, calls = server(lambda q: f"<p>{q}</p>", block="<")
        res = R.map_param("https://t.test/s", "q", fire)
        self.assertTrue(res["per_char_fallback"])
        enc = res["occurrences"][0]["encoding"]
        self.assertEqual(enc["<"], "blocked-or-missing")
        self.assertEqual(enc['"'], "raw")
        self.assertFalse(res["occurrences"][0]["breakout"]["possible"])
        self.assertEqual(len(calls), 2 + len(R.PROBE_CHARS))

    def test_json_response(self):
        fire, _ = server(lambda q: json.dumps({"q": q}), ctype="application/json")
        res = R.map_param("https://t.test/s", "q", fire)
        self.assertEqual(res["occurrences"][0]["context"], "non-html")
        self.assertFalse(res["occurrences"][0]["breakout"]["possible"])

    def test_other_params_are_kept_and_only_get_is_sent(self):
        fire, calls = server(lambda q: f"<p>{q}</p>")
        R.map_param("https://t.test/s?lang=en&q=old", "q", fire)
        for c in calls:
            qs = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(c["url"]).query))
            self.assertEqual(qs["lang"], "en")
            self.assertEqual(c["method"], "GET")
            self.assertIsNone(c["body"])


if __name__ == "__main__":
    unittest.main()
