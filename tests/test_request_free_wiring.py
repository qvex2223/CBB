"""The wiring that makes the request-free passes reach a lane, plus the precision fixes
their first live run on standoff365/webmail1 exposed (2026-12-16)."""
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

import passive_authz as PA  # noqa: E402
import request_free as RF  # noqa: E402
import responses as RESP  # noqa: E402


class CanaryWorthiness(unittest.TestCase):
    def test_a_placeholder_cookie_value_is_not_a_canary(self):
        # mail0's jar carried the literal string `undefined`, and every JS bundle contains
        # that word: 40 rank-100 CANARY-CROSS findings came out of it.
        self.assertFalse(PA.canary_worthy("undefined"))
        self.assertEqual({}, PA.canaries_in("x = undefined;", {"undefined": "mail0"}))

    def test_an_epoch_is_not_a_canary(self):
        self.assertFalse(PA.canary_worthy("1795209095"))
        self.assertFalse(PA.canary_worthy("1795175866164"))
        self.assertFalse(PA.canary_worthy("0%7C1795187060181"))

    def test_a_named_crumb_and_a_low_entropy_run_are_not_canaries(self):
        self.assertFalse(PA.canary_worthy("sota_next=1"))
        self.assertFalse(PA.canary_worthy("10111111111101"))

    def test_a_real_session_value_still_is_one(self):
        for v in ("account0@webmail.example", "CfdjKYMBUmUEGgVx", "def5a995696936a862",
                  "vk1.a." + "Z" * 60):
            self.assertTrue(PA.canary_worthy(v), v)


class GluedCurlFlags(unittest.TestCase):
    def test_a_jar_glued_to_its_flag_is_still_a_credential(self):
        # `-b/tmp/.../mail0-jar.txt` matched no rule, so an authenticated row was graded
        # anonymous and its own response became a cross-principal finding.
        row = {"req": ["-s", "-b/tmp/x/mail0-jar.txt", "https://h/api/x"], "urls": ["https://h/api/x"]}
        p = PA.principal_from_audit(row)
        self.assertTrue(p.startswith("unknown:"), p)
        self.assertFalse(PA._known(p))

    def test_the_spaced_form_is_unchanged(self):
        row = {"req": ["-s", "-b", "/tmp/x/mail0-jar.txt", "https://h/api/x"],
               "urls": ["https://h/api/x"]}
        self.assertTrue(PA.principal_from_audit(row).startswith("unknown:"))

    def test_a_credential_free_row_is_still_anonymous(self):
        row = {"req": ["-s", "--compressed", "https://h/api/x"], "urls": ["https://h/api/x"]}
        self.assertEqual(PA.ANONYMOUS, PA.principal_from_audit(row))


class ShareLinkIsACredential(unittest.TestCase):
    def test_a_weblink_caller_is_not_anonymous(self):
        row = {"req": ["-s", "https://cloud.webmail.example/api/v2/folder?weblink=kgXK%2FhvE"],
               "urls": ["https://cloud.webmail.example/api/v2/folder?weblink=kgXK%2FhvE"]}
        self.assertEqual("unknown:credential-in-url", PA.principal_from_audit(row))


class EchoThroughARedactedUrl(unittest.TestCase):
    def test_a_redacted_url_cannot_prove_a_leak(self):
        x = PA._x("audit", "r1", "GET",
                  "https://touch.webmail.example/api/v1/messages/pushnotifications?email=<redacted>",
                  200, "anonymous", '{"email":{"value":"account0@webmail.example"}}', "", "")
        self.assertTrue(PA._echo_unprovable("account0@webmail.example", x))
        self.assertEqual([], PA.oracle_canary([x], {"account0@webmail.example": "mail0"}))

    def test_an_unredacted_url_still_grades(self):
        x = PA._x("audit", "r1", "GET", "https://h/api/thread/7", 200, "mail1",
                  '{"from":"account0@webmail.example"}', "", "")
        self.assertFalse(PA._echo_unprovable("account0@webmail.example", x))
        self.assertTrue(PA.oracle_canary([x], {"account0@webmail.example": "mail0"}))


class EnvelopeVerdict(unittest.TestCase):
    def test_a_string_status_fail_is_a_refusal(self):
        self.assertIsNotNone(PA.envelope_refused('{"status":"fail","code":"badparam"}'))

    def test_a_nested_code_outside_the_success_band_is_a_refusal(self):
        self.assertIsNotNone(PA.envelope_refused(
            '{"status": {"code": 40000, "reason": "Unknown method"}, "results": {}}'))

    def test_the_success_band_is_not_a_refusal(self):
        self.assertIsNone(PA.envelope_refused('{"status": {"code": 20000}, "results": {"a":1}}'))

    def test_a_wim_status_code_is_a_refusal(self):
        self.assertIsNotNone(PA.envelope_refused(
            '{"response":{"statusCode":330,"statusText":"Password/LoginId Required/Invalid"}}'))

    def test_an_image_is_not_a_write_acknowledgement(self):
        self.assertIsNotNone(PA.envelope_refused("GIF89a\x01\x00"))

    def test_a_plain_ack_survives(self):
        self.assertIsNone(PA.envelope_refused('{"status":"ok","id":7}'))
        self.assertIsNone(PA.envelope_refused("Created"))

    def test_a_refused_envelope_is_not_an_anonymous_write(self):
        x = PA._x("audit", "r1", "POST", "https://h/api/v1/rapi/profile/update", 200,
                  "anonymous", '{"status": {"code": 40000, "reason": "Unknown method"}}', "", "")
        self.assertEqual([], PA.oracle_anon_write([x]))

    def test_a_read_shaped_rpc_is_ranked_below_a_write_candidate(self):
        read = PA._x("audit", "r1", "POST", "https://h/api/v1/provider/list", 200,
                     "anonymous", '{"items":[]}', "", "")
        write = PA._x("audit", "r2", "POST", "https://h/api/v1/note/create", 200,
                      "anonymous", '{"id":7}', "", "")
        a = PA.oracle_anon_write([read])[0]
        b = PA.oracle_anon_write([write])[0]
        self.assertTrue(a["read_shaped"])
        self.assertFalse(b["read_shaped"])
        self.assertLess(a["rank"], b["rank"])
        self.assertIn("read-shaped", a["why"])


class SnapshotIsCheapToRead(unittest.TestCase):
    def test_load_never_builds(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(RF.load("nosuch/engagement", Path(d)))
            self.assertFalse((Path(d) / "request-free").exists())

    def test_staleness_names_why(self):
        snap = {"built_epoch": 0, "key": {"rows": 0, "newest": ""}}
        st = RF.staleness(snap, "nosuch", Path("/nonexistent"))
        self.assertEqual("stale", st["state"])
        self.assertTrue(st["why"])
        self.assertEqual("missing", RF.staleness(None, "x")["state"])

    def test_hints_match_on_route(self):
        snap = {"passive": {"findings": [{"kind": "CANARY-CROSS", "method": "GET",
                                          "url": "https://h/api/note/7",
                                          "route": "h/api/note/{id}", "why": "w"}],
                            "retest": []},
                "rarity": [], "coverage": {"rows": []}}
        self.assertTrue(RF.hints(snap, {"h/api/note/{id}"}, "h"))
        self.assertEqual([], RF.hints(snap, {"other/route"}, ""))
        self.assertIn("CANARY-CROSS", RF.line(RF.hints(snap, {"h/api/note/{id}"}, "h")))

    def test_the_sender_command_carries_the_lanes_own_arguments(self):
        s = RF.sender_for("xss", "https://h/search?q=1", param="q")
        # shlex-quoted: a lead file is agent-written and this string is pasted into a shell.
        self.assertIn("cbh reflect-map --param q 'https://h/search?q=1'", s)
        self.assertIn("cbh param-discover https://h/api/order/7",
                      RF.sender_for("idor", "https://h/api/order/7"))
        self.assertEqual("", RF.sender_for("idor", ""))
        self.assertEqual("", RF.sender_for("no-such-class", "https://h/"))

    def test_a_built_snapshot_round_trips(self):
        with tempfile.TemporaryDirectory() as d:
            snap = {"schema_version": RF.SCHEMA_VERSION, "engagement": "e",
                    "built_epoch": 0, "key": {"rows": 0}}
            p = RF.snapshot_path("plat/e", Path(d))
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(snap), encoding="utf-8")
            self.assertEqual("e", RF.load("plat/e", Path(d))["engagement"])


if __name__ == "__main__":
    unittest.main()


class TheFiltersThatCameOutOfTheFirstLiveRun(unittest.TestCase):
    """Each of these is a false positive or a false negative measured on 2026-12-16."""

    def test_a_shell_metacharacter_in_a_lead_url_cannot_reach_the_command(self):
        out = RF.sender_for("xss", "https://h/x?a=1&&touch /tmp/pwned", "q")
        self.assertNotIn("&&touch /tmp/pwned'", out.split("`")[1].rstrip("'"))
        self.assertIn("'https://h/x?a=1&&touch /tmp/pwned'", out)

    def test_a_never_moved_row_of_another_host_is_not_this_lanes_record(self):
        snap = {"schema_version": RF.SCHEMA_VERSION,
                "coverage": {"rows": [{"host": "vk.webmail.example", "path": "/api/v1/tokens",
                                       "never": ["content-type"], "requests": 38}]}}
        self.assertEqual(RF.hints(snap, {"account.webmail.example/api/v1/tokens"}, "account.webmail.example"), [])
        hit = RF.hints(snap, {"vk.webmail.example/api/v1/tokens"}, "vk.webmail.example")
        self.assertEqual(len(hit), 1)
        self.assertIn("vk.webmail.example/api/v1/tokens", hit[0]["detail"])

    def test_an_id_in_the_lanes_route_still_matches_the_collapsed_coverage_row(self):
        snap = {"schema_version": RF.SCHEMA_VERSION,
                "coverage": {"rows": [{"host": "h", "path": "/users/{id}/card",
                                       "never": ["method"], "requests": 4}]}}
        self.assertEqual(len(RF.hints(snap, {"h/users/17/card"}, "h")), 1)

    def test_a_malformed_snapshot_answers_no_hints_instead_of_raising(self):
        for snap in ({"schema_version": RF.SCHEMA_VERSION, "passive": 7},
                     {"schema_version": RF.SCHEMA_VERSION, "passive": {"findings": [{"route": "h/x"}]}},
                     {"schema_version": RF.SCHEMA_VERSION, "rarity": "nope"},
                     {"schema_version": RF.SCHEMA_VERSION, "coverage": {"rows": [None, 7]}}):
            RF.hints(snap, {"h/x"}, "h")  # must not raise

    def test_a_newer_schema_is_not_read_at_all(self):
        import tempfile, json as _j
        with tempfile.TemporaryDirectory() as d:
            md = Path(d)
            pth = RF.snapshot_path("p/eng", md)
            pth.parent.mkdir(parents=True, exist_ok=True)
            pth.write_text(_j.dumps({"schema_version": RF.SCHEMA_VERSION + 1, "passive": {}}))
            self.assertIsNone(RF.load("p/eng", md))

    def test_the_read_shaped_field_survives_into_the_snapshot(self):
        import inspect
        self.assertIn('"read_shaped"', inspect.getsource(RF._passive))


class PassiveFiltersKeepTheRealShapes(unittest.TestCase):
    def test_a_succeeded_write_with_an_unrelated_error_sibling_is_still_a_write(self):
        self.assertIsNone(PA.envelope_refused(
            '{"status":"ok","body":{"renamed":1},"error":{"quota":"recount pending"}}'))
        self.assertTrue(PA.envelope_refused('{"status":"fail","error":"badparam"}'))

    def test_a_low_product_code_is_a_refusal(self):
        self.assertTrue(PA.envelope_refused('{"status":{"code":1000,"reason":"Unknown method"}}'))
        self.assertIsNone(PA.envelope_refused('{"status":{"code":20000}}'))

    def test_an_xml_write_acknowledgement_is_not_called_a_picture(self):
        self.assertIsNone(PA.envelope_refused(
            '<?xml version="1.0"?><D:multistatus><D:status>HTTP/1.1 201 Created</D:status></D:multistatus>'))

    def test_a_padded_base64_canary_is_worthy(self):
        self.assertTrue(PA.canary_worthy("bWFpbDAtY2FuYXJ5LXZhbHVlLTEyMzQ1Njc4OQ=="))
        self.assertFalse(PA.canary_worthy("sota_next=1"))

    def test_a_curated_marker_skips_the_worthiness_filter(self):
        body = '{"a":"qvextestmark"}'
        self.assertEqual(PA.canaries_in(body, {"qvextestmark": "mail0"}), {})
        self.assertEqual(PA.canaries_in(body, {"qvextestmark": "mail0"}, curated=True),
                         {"mail0": ["qvextestmark"]})

    def test_the_echo_guard_only_fires_for_a_value_the_scrubber_hides(self):
        x = {"url": "https://h/x?email=" + RESP.REDACTED}
        self.assertTrue(PA._echo_unprovable("account0@webmail.example", x))
        self.assertFalse(PA._echo_unprovable("88B36B00371B73255369158D", x))

    def test_a_static_asset_and_a_login_are_not_anonymous_writes(self):
        self.assertTrue(PA._static_asset("https://swa.webmail.example/crossdomain.xml"))
        self.assertTrue(PA._credential_mint("https://u.myteam.webmail.example/wim/auth/clientLogin"))
        self.assertFalse(PA._credential_mint("https://h/api/v1/folders/add"))

    def test_a_write_verb_on_a_settings_path_is_not_demoted_as_a_read(self):
        for u in ("https://h/api/v1/account/settings", "https://h/user/security/state",
                  "https://h/payment/check", "https://h/session/login"):
            self.assertFalse(PA._read_shaped(u), u)
        self.assertTrue(PA._read_shaped("https://h/api/v1/omicron/get"))

    def test_a_generic_share_parameter_is_not_read_as_a_credential(self):
        self.assertFalse(PA._credential_in_query({"urls": ["https://h/api/items?share=1"]}))
        self.assertTrue(PA._credential_in_query(
            {"urls": ["https://cloud.webmail.example/api/v2/folder?weblink=abc/def"]}))


class WhatTheDecemberSessionTaught(unittest.TestCase):
    """Session 4e2fca49 (standoff365/paywallet, 2026-12-16/17): a bare `--refresh` wrote six
    `passive-anon-write-*` leads, the class band ranked them FIRST at 300 000, five took a
    lane and every one closed REFUTED or EXHAUSTED. The orchestrator answered with a standing
    "do not run `cbh request-free --refresh` mid-hunt", which took the snapshot out of the
    hunt entirely."""

    def test_a_refresh_does_not_write_leads(self):
        import inspect
        src = inspect.getsource(RF.main)
        self.assertIn("if a.emit or a.emit_all:", src)
        self.assertNotIn("(a.refresh or a.emit or a.emit_all) and not a.no_emit", src)

    def test_an_anonymous_write_row_is_never_emitted_as_a_lead(self):
        self.assertFalse(RF._has_victim(
            {"kind": "ANON-WRITE", "rank": 90, "actor": "anonymous"}))
        self.assertFalse(RF._has_victim(
            {"kind": "CANARY-CROSS", "rank": 100, "actor": "mail0", "victim": "mail0"}))
        self.assertTrue(RF._has_victim(
            {"kind": "CANARY-CROSS", "rank": 100, "actor": "mail1", "victim": "mail0"}))

    def test_emission_keeps_only_the_crossing_rows(self):
        import tempfile, json as _j
        with tempfile.TemporaryDirectory() as d:
            md = Path(d)
            snap = {"schema_version": RF.SCHEMA_VERSION, "engagement": "p/eng",
                    "passive": {"findings": [
                        {"kind": "ANON-WRITE", "rank": 95, "method": "POST", "route": "h/a",
                         "actor": "anonymous", "url": "https://h/a", "why": "w"},
                        {"kind": "CANARY-CROSS", "rank": 100, "method": "GET", "route": "h/b",
                         "actor": "b", "victim": "a", "url": "https://h/b", "why": "w"}],
                        "retest": []}}
            pth = RF.snapshot_path("p/eng", md); pth.parent.mkdir(parents=True, exist_ok=True)
            pth.write_text(_j.dumps(snap))
            # `emit` needs a real engagement folder; the rule under test is the filter, so
            # the folder is faked and `_engagement_dir` pointed at it.
            engdir = md / "Targets" / "p" / "eng"
            (engdir / "leads").mkdir(parents=True)
            real = RF._engagement_dir
            RF._engagement_dir = lambda name: engdir
            try:
                out = RF.emit("p/eng", snap, md, dry_run=True)
            finally:
                RF._engagement_dir = real
            self.assertEqual(out.get("would_write"), 1)

    def test_staleness_scales_with_what_the_engagement_has_fired(self):
        snap = {"key": {"rows": 2600}, "built_epoch": time.time()}
        st = RF.staleness(snap, "x", None)
        self.assertEqual(st["stale_after"], 650)   # 25% of 2600, not the flat 150
        small = RF.staleness({"key": {"rows": 10}, "built_epoch": time.time()}, "x", None)
        self.assertEqual(small["stale_after"], RF.STALE_AFTER_REQUESTS)
