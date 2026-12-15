"""policy: per-feature authorization policy and its three consumers (sweep, authz-matrix,
anomaly). No network: sweep's fire_fn is injected."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))
import anomaly  # noqa: E402
import authorization_matrix as AM  # noqa: E402
import policy as P  # noqa: E402
import sweep  # noqa: E402

DOC = {
    "feature": "documents", "draft": False, "tiers": ["free", "pro"],
    "actors": {"A": {"name": "alice", "role": "user", "tier": "pro"},
               "B": {"name": "bob", "role": "user", "tier": "free"}},
    "rules": [
        {"route": "/api/docs/{id}", "methods": ["GET"], "allow": ["owner", "role:admin"]},
        {"route": "/api/docs/{id}", "methods": ["PUT", "DELETE"], "allow": ["owner"]},
        {"route": "/api/me", "methods": ["GET"], "allow": ["authenticated"]},
        {"route": "/api/profile/{user}", "methods": ["GET"], "allow": ["owner"]},
        {"route": "/api/admin/*", "methods": ["GET"], "allow": ["role:admin"]},
        {"route": "/api/exports/{id}", "methods": ["GET"], "allow": ["owner"]},
        {"route": "/api/comments", "methods": ["POST"], "allow": ["authenticated"]},
    ],
    "guest_sees": ["/api/public/*", "/api/comments"],
    "tiers_unlock": {"pro": ["/api/exports/{id}"]},
    "read_only_fields": ["owner", "role"],
}
ALICE = {"name": "alice", "role": "user", "tier": "pro"}
BOB = {"name": "bob", "role": "user", "tier": "free"}
ADMIN = {"name": "root", "role": "admin", "tier": "free"}
GUEST = {"name": "guest", "anonymous": True}


def pol(doc=None):
    return P.normalize(doc or DOC, "documents.json")


class Expected(unittest.TestCase):
    def setUp(self):
        self.p = pol()

    def e(self, method, path, actor, owner=None):
        return P.expected(self.p, method, path, actor, owner)[0]

    def test_owner_admin_and_stranger(self):
        self.assertEqual(self.e("GET", "/api/docs/7", ALICE, "alice"), "allow")
        self.assertEqual(self.e("GET", "/api/docs/7", BOB, "alice"), "deny")
        self.assertEqual(self.e("GET", "/api/docs/7", ADMIN, "alice"), "allow")
        self.assertEqual(self.e("GET", "/api/docs/7", GUEST, "alice"), "deny")
        self.assertEqual(self.e("DELETE", "/api/docs/7", ADMIN, "alice"), "deny")
        # the full URL and a template path match the same rule
        self.assertEqual(self.e("GET", "https://h/api/docs/{{OBJECT_ID}}?x=1", BOB, "alice"), "deny")

    def test_unlisted_method_on_a_known_route_is_deny_and_unknown_route_is_none(self):
        self.assertEqual(self.e("PATCH", "/api/docs/7", ALICE, "alice"), "deny")
        self.assertIsNone(self.e("GET", "/api/elsewhere", ALICE))
        self.assertIsNone(P.expected(None, "GET", "/api/docs/1", ALICE)[0])

    def test_owner_unknown_is_undecided(self):
        self.assertIsNone(self.e("GET", "/api/docs/7", BOB, None))
        self.assertEqual(self.e("GET", "/api/docs/7", GUEST, None), "deny")

    def test_self_scoped_and_named_object_routes(self):
        self.assertEqual(self.e("GET", "/api/me", BOB), "allow")
        self.assertEqual(self.e("GET", "/api/me", GUEST), "deny")
        # `/api/profile/alice` names its object by a placeholder the id pattern cannot see
        self.assertEqual(self.e("GET", "/api/profile/alice", BOB, "alice"), "deny")
        self.assertEqual(self.e("GET", "/api/profile/alice", ALICE, "alice"), "allow")

    def test_guest_sees_and_wildcards(self):
        self.assertEqual(self.e("GET", "/api/public/info", GUEST), "allow")
        self.assertEqual(self.e("GET", "/api/public/a/b", GUEST), "allow")
        self.assertEqual(self.e("GET", "/api/comments", GUEST), "allow")
        self.assertEqual(self.e("POST", "/api/comments", GUEST), "deny")
        self.assertEqual(self.e("POST", "/api/comments", BOB), "allow")
        self.assertEqual(self.e("GET", "/api/admin/stats", BOB), "deny")
        self.assertEqual(self.e("GET", "/api/admin/stats", ADMIN), "allow")

    def test_tier_unlock(self):
        self.assertEqual(self.e("GET", "/api/exports/2", BOB, "bob"), "deny")   # own, but free
        self.assertEqual(self.e("GET", "/api/exports/1", ALICE, "alice"), "allow")
        self.assertEqual(self.e("GET", "/api/exports/1", BOB, "alice"), "deny")

    def test_validation(self):
        with self.assertRaises(P.PolicyError):
            P.normalize({"rules": [{"route": "/x", "allow": ["everybody"]}]})
        with self.assertRaises(P.PolicyError):
            P.normalize({"rules": [{"methods": ["GET"], "allow": ["owner"]}]})
        with self.assertRaises(P.PolicyError):
            P.normalize({"tiers": ["free"], "tiers_unlock": {"gold": ["/x"]}})

    def test_load_dir_merges_and_refuses_drafts(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "documents.json").write_text(json.dumps(DOC))
            (d / "extra.json").write_text(json.dumps({"feature": "extra", "rules": [
                {"route": "/api/x", "methods": ["GET"], "allow": ["anyone"]}],
                "read_only_fields": ["plan"]}))
            merged = P.load(d)
            self.assertEqual(merged["features"], ["documents", "extra"])
            self.assertEqual(merged["read_only_fields"], ["owner", "plan", "role"])
            self.assertEqual(merged["actors"]["B"]["name"], "bob")
            (d / "z.json").write_text(json.dumps({"feature": "z", "draft": True, "rules": []}))
            with self.assertRaises(P.PolicyError):
                P.load(d)
            self.assertTrue(P.load(d, allow_draft=True)["draft"])

    def test_yaml_when_available(self):
        try:
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("PyYAML not installed: JSON is the stdlib format")
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "f.yaml"
            f.write_text("feature: f\nrules:\n  - route: /api/a/{id}\n    methods: [GET]\n    allow: [owner]\n")
            self.assertEqual(P.expected(P.load(f), "GET", "/api/a/1", BOB, "alice")[0], "deny")


class Draft(unittest.TestCase):
    def test_draft_is_a_marked_guess_per_feature(self):
        manifest = {"operations": [
            {"method": "GET", "path": "/api/v1/docs/12", "secured": True, "fields": []},
            {"method": "PUT", "path": "/api/v1/docs/12", "secured": True, "fields": ["title", "owner_id"]},
            {"method": "GET", "path": "/api/v1/public/info", "secured": False},
            {"method": "GET", "path": "/api/v1/admin/stats", "secured": True},
            {"method": "GET", "path": "/api/v1/me", "secured": True}]}
        docs = P.draft(manifest)
        self.assertEqual(sorted(docs), ["admin", "docs", "me", "public"])
        self.assertTrue(all(d["draft"] for d in docs.values()))
        rule = docs["docs"]["rules"][0]
        self.assertEqual((rule["route"], rule["methods"], rule["allow"]),
                         ("/api/v1/docs/{id}", ["GET", "PUT"], ["owner"]))
        self.assertIn("owner_id", docs["docs"]["read_only_fields"])
        self.assertEqual(docs["public"]["rules"][0]["allow"], ["anyone"])
        self.assertEqual(docs["admin"]["rules"][0]["allow"], ["role:admin"])
        self.assertEqual(list(P.draft(manifest, "me")), ["me"])
        with self.assertRaises(P.PolicyError):  # a draft is never used as is
            with tempfile.TemporaryDirectory() as t:
                f = Path(t) / "docs.json"
                f.write_text(json.dumps(docs["docs"]))
                P.load(f)

    def test_cli_draft_never_overwrites(self):
        with tempfile.TemporaryDirectory() as t:
            m = Path(t) / "m.json"
            m.write_text(json.dumps({"operations": [{"method": "GET", "path": "/api/docs/1"}]}))
            out = Path(t) / "policy"
            with contextlib.redirect_stdout(io.StringIO()):
                P.main(["draft", str(m), "--out-dir", str(out)])
                (out / "docs.json").write_text('{"feature": "docs", "rules": []}')
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    P.main(["draft", str(m), "--out-dir", str(out)])
            self.assertIn("kept", buf.getvalue())
            self.assertEqual(json.loads((out / "docs.json").read_text())["rules"], [])


# ------------------------------------------------------------------- sweep integration
class Broker:
    allow_writes = False


def op(i, path, method="GET", secured=True, fields=None):
    return {"id": i, "method": method, "host": "h", "path": path, "url": f"http://h{path}",
            "secured": secured, "risk_hints": [], "fields": fields or [], "parameters": []}


def resp(status, body=""):
    return {"status": status, "headers": {"Content-Type": "application/json"}, "body": body,
            "bytes": len(body), "ms": 1}


ENV = {"CBH_TOKEN": "t", "CBH_SESSION": "s=a", "CBH_TOKEN_A": "a", "CBH_SESSION_A": "s=a",
       "CBH_TOKEN_B": "b", "CBH_SESSION_B": "s=b", "CBH_OBJECT_ID": "1"}


def app(spec):
    """A lab app: docs/1 is alice's and leaks to bob (IDOR, identical body); /api/me answers the
    caller; /api/public is public; reports/1 answers anyone (missing auth)."""
    cookie = spec["headers"].get("Cookie", "")
    who = "alice" if cookie == "s=a" else "bob" if cookie == "s=b" else None
    path = spec["url"].split("://", 1)[1].split("/", 1)[1]
    if path.startswith("cbh-nx"):
        return resp(404, '{"e":"no route"}')
    if path == "api/public/info":
        return resp(200, '{"motd":"hi there, everyone"}')
    if path == "api/reports/1":
        return resp(200, '{"id":1,"summary":"alice q3 numbers"}')
    if who is None:
        return resp(401, '{"e":"login"}')
    if path == "api/docs/1":
        return resp(200, '{"id":1,"title":"alice plan text"}')
    if path == "api/me":
        return resp(200, json.dumps({"user": who, "bio": f"{who} bio"}))
    if path == "api/files/1":
        return resp(200, '{"id":1}') if who == "alice" else resp(403, '{"e":"forbidden"}')
    return resp(404, "{}")


class SweepWithPolicy(unittest.TestCase):
    MANIFEST = {"operations": [op("docs", "/api/docs/1"), op("me", "/api/me"),
                               op("public", "/api/public/info", secured=None),
                               op("reports", "/api/reports/1"), op("files", "/api/files/1")]}
    POLICY = dict(DOC, rules=DOC["rules"] + [
        {"route": "/api/reports/{id}", "methods": ["GET"], "allow": ["owner"]},
        {"route": "/api/files/{id}", "methods": ["GET"], "allow": ["owner"]}])

    def run_sweep(self, policy):
        import os
        from unittest import mock
        with mock.patch.dict(os.environ, ENV):
            return sweep.run(self.MANIFEST, axes=["auth-strip", "principal-swap"], broker=Broker(),
                             fire_fn=app, policy=policy)

    def test_without_policy_the_fixed_rules_miss_and_misfire(self):
        res = self.run_sweep(None)
        got = sorted((a["op"], a["axis"], a["kind"]) for a in res["anomalies"])
        # with the principal-swap fix (method 1) the fixed rules no longer misfire on /api/me and
        # do catch the docs IDOR; what is left is the public route they cannot tell from a leak
        self.assertEqual(got, [("docs", "principal-swap", "PRINCIPAL-SAME-ANSWER"),        # real
                               ("public", "auth-strip", "AUTH-NOT-ENFORCED"),              # noise
                               ("public", "principal-swap", "PRINCIPAL-SAME-ANSWER"),      # noise
                               ("reports", "auth-strip", "AUTH-NOT-ENFORCED"),             # real
                               ("reports", "principal-swap", "PRINCIPAL-SAME-ANSWER")])    # real
        self.assertNotIn("policy", res)

    def test_with_policy_only_violations_survive(self):
        res = self.run_sweep(P.normalize(self.POLICY))
        got = sorted((a["op"], a["axis"], a["kind"]) for a in res["anomalies"])
        self.assertEqual(got, [("docs", "principal-swap", "POLICY-VIOLATION"),     # the missed IDOR
                               ("reports", "auth-strip", "POLICY-VIOLATION"),
                               ("reports", "principal-swap", "POLICY-VIOLATION")])
        self.assertEqual(res["policy"]["violations"], 3)
        self.assertEqual(sorted(d["kind"] for d in res["policy"]["dropped"]),
                         ["AUTH-NOT-ENFORCED", "PRINCIPAL-SAME-ANSWER"])
        cls = {a["op"] + a["axis"]: a["class"] for a in res["anomalies"]}
        self.assertEqual(cls["reportsauth-strip"], "missing_authorization")
        self.assertEqual(cls["docsprincipal-swap"], "idor")

    def test_uncovered_routes_keep_the_fixed_rules(self):
        only_docs = P.normalize({"feature": "x", "actors": DOC["actors"], "rules": [
            {"route": "/api/docs/{id}", "methods": ["GET"], "allow": ["owner"]}]})
        res = self.run_sweep(only_docs)
        got = sorted((a["op"], a["kind"]) for a in res["anomalies"])
        self.assertIn(("public", "AUTH-NOT-ENFORCED"), got)
        self.assertIn(("docs", "POLICY-VIOLATION"), got)
        self.assertGreater(res["policy"]["uncovered"], 0)

    def test_error_disclosure_is_never_dropped(self):
        row = {"axis": "auth-strip", "operation_id": "o", "path": "/api/public/info",
               "probe": {"headers": {}}, "baseline": {"body": None}}
        out = {"policy": {"violations": 0, "dropped": [], "mismatch": [], "uncovered": 0}}
        hit = {"kind": "ERROR-DISCLOSURE", "why": "trace"}
        self.assertIs(sweep.judge(pol(), row, {"method": "GET", "body": None}, resp(500), hit, out), hit)

    def test_allowed_but_refused_is_a_mismatch_not_a_lead(self):
        row = {"axis": "auth-strip", "operation_id": "o", "path": "/api/public/info",
               "probe": {"headers": {}}, "baseline": {"body": None}}
        out = {"policy": {"violations": 0, "dropped": [], "mismatch": [], "uncovered": 0}}
        self.assertIsNone(sweep.judge(pol(), row, {"method": "GET", "body": None}, resp(401), None, out))
        self.assertEqual(len(out["policy"]["mismatch"]), 1)

    def test_hidden_field_against_read_only_fields(self):
        row = {"axis": "hidden-field", "operation_id": "o", "path": "/api/docs/1",
               "probe": {"headers": {}}, "baseline": {"body": '{"title":"x"}'}}
        out = {"policy": {"violations": 0, "dropped": [], "mismatch": [], "uncovered": 0}}
        hit = {"kind": "FIELD-ACCEPTED", "why": "shape changed"}
        kept = sweep.judge(pol(), row, {"method": "PUT", "body": '{"title":"x","owner":"bob"}'},
                           resp(200), hit, out)
        self.assertIn("owner read-only", kept["why"])
        dropped = sweep.judge(pol(), row, {"method": "PUT", "body": '{"title":"x","colour":"red"}'},
                              resp(200), hit, out)
        self.assertIsNone(dropped)

    def test_probe_actor(self):
        self.assertEqual(sweep.probe_actor({"headers": {"Cookie": "{{SESSION_B}}"}}), "B")
        self.assertEqual(sweep.probe_actor({"headers": {"Authorization": "Bearer {{TOKEN}}"}}), "A")
        self.assertEqual(sweep.probe_actor({"headers": {}}), "guest")

    def test_cli_refuses_a_draft_policy(self):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "p.json"
            f.write_text(json.dumps(dict(DOC, draft=True)))
            m = Path(t) / "m.json"
            m.write_text(json.dumps({"operations": []}))
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = sweep.main([str(m), "--policy", str(f), "--dry-run"])
            self.assertEqual(rc, 2)
            self.assertIn("draft", err.getvalue())


# --------------------------------------------------------------- authz-matrix integration
class MatrixWithPolicy(unittest.TestCase):
    MANIFEST = {"operations": [
        {"id": "docs", "method": "GET", "url": "https://h/api/docs/{id}", "path": "/api/docs/{id}",
         "risk_hints": ["object-authorization"]},
        {"id": "exports", "method": "GET", "url": "https://h/api/exports/{id}", "path": "/api/exports/{id}",
         "risk_hints": []},
        {"id": "other", "method": "GET", "url": "https://h/api/other/{id}", "path": "/api/other/{id}",
         "risk_hints": ["object-authorization"]}]}
    PRINCIPALS = {"principals": [{"name": "alice", "role": "user", "tier": "pro", "token_env": "TA"},
                                 {"name": "bob", "role": "user", "tier": "free", "token_env": "TB"},
                                 {"name": "root", "role": "admin", "token_env": "TR"}]}

    def test_policy_sets_the_expectation(self):
        old = AM.plan(self.MANIFEST, self.PRINCIPALS)
        new = AM.plan(self.MANIFEST, self.PRINCIPALS, policy=pol())

        def exp(plan_, op, actor, owner):
            return [t["expected"] for t in plan_["tests"] if t["operation_id"] == op
                    and t["actor"] == actor and t["object_owner"] == owner]
        # the guess: an admin reading alice's doc is a violation to chase
        self.assertEqual(exp(old, "docs", "root", "alice"), ["deny"])
        self.assertEqual(exp(new, "docs", "root", "alice"), ["allow"])
        # a route with no risk hint is planned once the policy names it, guest included
        self.assertEqual(exp(old, "exports", "bob", "alice"), [])
        self.assertEqual(exp(new, "exports", "guest", "alice"), ["deny"])
        # the tier gate: bob on his OWN export is a deny the guess never planned
        self.assertEqual(exp(new, "exports", "bob", "bob"), ["deny"])
        # uncovered routes keep the guess, and say so
        src = {t["expected_source"] for t in new["tests"] if t["operation_id"] == "other"}
        self.assertEqual(src, {"guess"})
        self.assertTrue(all(t["expected_source"].startswith("policy:")
                            for t in new["tests"] if t["operation_id"] == "docs"))


# -------------------------------------------------------------------- anomaly integration
class AnomalyWithPolicy(unittest.TestCase):
    def test_policy_invariants_and_read_only_fields(self):
        manifest = {"operations": [
            {"id": "put", "method": "PUT", "host": "h", "path": "/api/docs/1", "url": "https://h/api/docs/1",
             "fields": ["title", "owner"]},
            {"id": "pub", "method": "GET", "host": "h", "path": "/api/public/info", "url": "https://h/api/public/info"},
            {"id": "x", "method": "GET", "host": "h", "path": "/api/unmapped", "url": "https://h/api/unmapped"}]}
        plain = anomaly.analyze(manifest)
        res = anomaly.analyze(manifest, policy=pol())
        self.assertNotIn("policy", plain)
        ro = [a for a in res["anomalies"] if a["kind"] == "policy-read-only-field-writable"]
        self.assertEqual([a["fields"] for a in ro], [["owner"]])
        pinv = [i for i in res["invariants"] if i.get("source") == "policy"]
        self.assertTrue(pinv and res["invariants"][0].get("source") == "policy")
        self.assertTrue(any("never for guest, authenticated non-owner" in i["statement"] for i in pinv))
        self.assertEqual(res["policy"]["uncovered_operations"], ["GET /api/unmapped"])
        self.assertEqual(res["counts"]["invariants"], len(res["invariants"]))


if __name__ == "__main__":
    unittest.main()
