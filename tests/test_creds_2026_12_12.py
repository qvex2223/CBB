"""Credential provenance and reach — the 2026-12-12 layer.

Source: the review of 111 AI-pentest papers (Help Net Security, 2026-12-02) — agents
break BETWEEN stages: stale sessions, a credential applied where it was never minted,
a plausible negative nobody re-controlled. Covers `engine/creds.py` and the `fired_as`
audit field that makes "where does this credential answer" readable off the record.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))

import creds  # noqa: E402


class Verdicts(unittest.TestCase):
    def v(self, fresh, use=None):
        return creds._verdict(fresh, use or {})[0]

    def test_no_state_file_is_no_session(self):
        self.assertEqual(self.v({"state": False}), "NO SESSION")

    def test_all_jwts_expired_is_dead(self):
        self.assertEqual(self.v({"state": True, "jwt_dead": 3, "jwt_live": 0}), "DEAD")

    def test_old_state_demands_a_refire_even_with_live_tokens(self):
        """`stored-acmecdnid-bearer-is-a-snapshot`: 4 of 4 tokens live, every arm 401."""
        self.assertEqual(self.v({"state": True, "jwt_live": 4, "state_age_h": 48.0}),
                         "RE-FIRE FIRST")

    def test_fresh_but_never_fired_is_unused(self):
        self.assertEqual(self.v({"state": True, "jwt_live": 1, "state_age_h": 0.5}),
                         "UNUSED")

    def test_only_refusals_is_not_read_as_authorization(self):
        got = creds._verdict({"state": True, "jwt_live": 1, "state_age_h": 0.5},
                             {"requests": 9, "accepted": {}, "refused": {"h": 9}})
        self.assertEqual(got[0], "ONLY REFUSED")
        self.assertIn("three-leg baseline", got[1])

    def test_accepted_somewhere_is_live_but_hedged(self):
        got = creds._verdict({"state": True, "jwt_live": 1, "state_age_h": 0.5},
                             {"requests": 9, "accepted": {"h": 9}, "last": "2026-12-12"})
        self.assertTrue(got[0].startswith("LIVE"))
        self.assertIn("LAST re-fire", got[1])


class AuditUse(unittest.TestCase):
    def write(self, d, rows):
        (Path(d) / "audit.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")

    def test_fired_as_splits_identities_and_hosts(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, [
                {"engagement": "e", "fired_as": "buyer1", "urls": ["https://a/x"],
                 "http_code": 200, "timestamp": "2026-12-12T10:00:00+00:00"},
                {"engagement": "e", "fired_as": "buyer1", "urls": ["https://b/y"],
                 "http_code": 401, "timestamp": "2026-12-12T11:00:00+00:00"},
                {"engagement": "e", "fired_as": "buyer2", "urls": ["https://a/x"],
                 "http_code": 403, "timestamp": "2026-12-12T12:00:00+00:00"},
                {"engagement": "other", "fired_as": "buyer1", "urls": ["https://z/1"],
                 "http_code": 200, "timestamp": "2026-12-12T13:00:00+00:00"},
            ])
            use = creds.audit_use("e", Path(d))
            self.assertEqual(dict(use["buyer1"]["accepted"]), {"a": 1})
            self.assertEqual(dict(use["buyer1"]["refused"]), {"b": 1})
            self.assertEqual(use["buyer1"]["last"], "2026-12-12T11:00:00+00:00")
            self.assertEqual(dict(use["buyer2"]["refused"]), {"a": 1})
            self.assertNotIn("z", dict(use["buyer1"]["accepted"]))

    def test_untagged_rows_are_counted_separately_not_dropped(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, [{"engagement": "e", "urls": ["https://a/x"], "http_code": 200,
                            "timestamp": "2026-12-01T00:00:00+00:00"}])
            use = creds.audit_use("e", Path(d))
            self.assertEqual(use["(untagged)"]["requests"], 1)

    def test_host_view_ranks_by_acceptance(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, [
                {"engagement": "e", "fired_as": "a", "urls": ["https://h/1"],
                 "http_code": 401, "timestamp": "2026-12-12T10:00:00+00:00"},
                {"engagement": "e", "fired_as": "b", "urls": ["https://h/1"],
                 "http_code": 200, "timestamp": "2026-12-12T10:00:00+00:00"},
            ])
            eng = Path(d) / "e"   # host_view filters on the engagement DIR name
            eng.mkdir()
            (eng / "identity.json").write_text("{}")
            view = creds.host_view(eng, "h", Path(d))
            self.assertEqual([i["name"] for i in view["identities"]], ["b", "a"])

    def test_a_row_with_no_status_is_not_a_use(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, [{"engagement": "e", "fired_as": "a", "urls": ["https://h/1"]}])
            self.assertEqual(creds.audit_use("e", Path(d)), {})


class FlatIdentity(unittest.TestCase):
    def test_legacy_flat_file_is_reported_not_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d)
            (eng / "identity.json").write_text(json.dumps(
                {"status": "ready", "target": "https://api.example", "email": "x@y.z",
                 "password": "p", "token": "t"}))
            row = creds.flat_identity(eng)
            self.assertEqual(row["verdict"], "LEGACY FLAT FILE")
            self.assertEqual(row["held"], ["email", "password", "token", "target"])
            self.assertNotIn("x@y.z", json.dumps(row))
            self.assertNotIn("p", row["held"])

    def test_an_accounts_map_is_not_a_flat_file(self):
        with tempfile.TemporaryDirectory() as d:
            eng = Path(d)
            (eng / "identity.json").write_text(json.dumps({"accounts": {"a": {}}}))
            self.assertIsNone(creds.flat_identity(eng))

    def test_no_identity_file_is_quiet(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(creds.flat_identity(Path(d)))


class AuditFieldName(unittest.TestCase):
    def test_the_field_is_not_called_account(self):
        """`account` is in engine/responses.py's PII key set, so a row using that name
        is written as "<redacted>" and the registry reads nothing back."""
        import responses  # noqa: PLC0415
        self.assertTrue(responses.PII_KEY_RE.match("account"))
        self.assertIsNone(responses.PII_KEY_RE.match("fired_as"))
        for script in ("scripts/bbcurl", "scripts/bbarm", "scripts/mcp-gate.py"):
            text = (ROOT / script).read_text()
            self.assertNotIn('["account"] = ', text, script)

    def test_bbcurl_and_the_mcp_gate_both_write_it(self):
        for script in ("scripts/bbcurl", "scripts/mcp-gate.py"):
            self.assertIn("fired_as", (ROOT / script).read_text(), script)
        self.assertIn("CBH_ACCOUNT", (ROOT / "scripts" / "bbarm").read_text())


if __name__ == "__main__":
    unittest.main()


class SiblingSweep(unittest.TestCase):
    """A guard is a map, not a wall — engine/vectors.py::siblings.

    Sources: Zimbra's fix covering `GrantPermissionRequest` and leaving
    `GrantRightsRequest`; LiteLLM `/v1beta/agents` shipping without the `/v1`
    SSRF guards; this workspace's `unchallenged-verb-may-carry-no-selector`.
    """

    def setUp(self):
        import vectors  # noqa: PLC0415
        self.v = vectors

    def paths(self, *a, **kw):
        return [r["path"] for r in self.v.siblings(*a, **kw)]

    def test_version_walks_all_the_way_down(self):
        got = self.paths("/api/v3/items")
        self.assertIn("/api/v2/items", got)
        self.assertIn("/api/v1/items", got)

    def test_prerelease_lane_is_offered(self):
        self.assertIn("/api/v1beta/agents", self.paths("/api/v1/agents"))

    def test_verb_synonym_is_the_first_candidate(self):
        rows = self.v.siblings("/service/soap/GrantPermissionRequest")
        self.assertIn("verb synonym", rows[0]["reason"])
        self.assertIn("/service/soap/GrantRightsRequest",
                      [r["path"] for r in rows])

    def test_method_twins_only_with_a_method(self):
        self.assertEqual([r for r in self.v.siblings("/a/b") if r["method"]], [])
        twins = [r["method"] for r in self.v.siblings("/a/b", "GET")
                 if r["path"] == "/a/b"]
        self.assertIn("OPTIONS", twins)
        self.assertNotIn("GET", twins)

    def test_the_route_itself_is_never_a_candidate(self):
        self.assertNotIn("/api/v1/x", self.paths("/api/v1/x"))

    def test_no_duplicates_and_no_double_slashes(self):
        got = self.paths("/api/v2/a_b-c/share", "POST")
        self.assertEqual(len(got), len(set(zip(got, range(len(got))))) and len(got))
        self.assertEqual(sorted(set(got)).count("/"), 0)
        for g in got:
            self.assertNotIn("//", g)

    def test_query_and_fragment_are_dropped(self):
        self.assertTrue(all("?" not in p and "#" not in p
                            for p in self.paths("/a/v2/b?x=1#f")))

    def test_a_bare_name_is_made_absolute(self):
        self.assertTrue(all(p.startswith("/") for p in self.paths("api/v2/x")))

    def test_limit_is_honoured(self):
        self.assertEqual(len(self.v.siblings("/api/v3/items/share", "POST", limit=3)), 3)

    def test_root_path_does_not_raise(self):
        self.v.siblings("/")
        self.v.siblings("")

    def test_a_refuted_vector_is_told_to_sweep(self):
        self.assertIn("siblings", (ROOT / "engine" / "vectors.py").read_text())


class SynonymCasing(unittest.TestCase):
    """The replacement must not leave the old noun standing beside the new one:
    `GrantPermissionRequest` -> `GrantRightsRequest`, never
    `GrantrightsPermissionRequest` (the bug this test was written for)."""

    def setUp(self):
        import vectors  # noqa: PLC0415
        self.v = vectors

    def test_camel_rpc_name(self):
        got = [r["path"] for r in self.v.siblings("/soap/GrantPermissionRequest")]
        self.assertIn("/soap/GrantRightsRequest", got)
        self.assertFalse([p for p in got if "PermissionPermission" in p
                          or "rightsPermission" in p])

    def test_snake_route_keeps_its_separator(self):
        got = [r["path"] for r in self.v.siblings("/v2/grant_permission")]
        self.assertIn("/v2/grant_rights", got)

    def test_upper_case_segment_stays_upper(self):
        self.assertEqual(self.v._recase(["grant", "rights"], "GRANTPERMISSION", ""),
                         "GRANTRIGHTS")

    def test_lower_glued_segment_stays_glued(self):
        self.assertEqual(self.v._recase(["add", "member"], "invite", ""), "addmember")

    def test_noun_is_swallowed_only_when_it_follows_the_verb(self):
        got = [r["path"] for r in self.v.siblings("/x/permission/grant")]
        self.assertIn("/x/rights/grant", got)
