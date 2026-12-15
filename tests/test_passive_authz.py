"""passive_authz: authorization oracles over captured history, zero requests.

Every source is built in a temp dir in the real on-disk format (audit.jsonl + response
corpus as bbcurl writes them, a HAR, a Caido store with caido_db's schema). The replay is
exercised through an injected fire_fn: no socket is opened here.
"""
import base64
import contextlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))
import passive_authz as PA  # noqa: E402
import responses  # noqa: E402

AC = "cbh-c-alice-a1c3f00d"
BC = "cbh-c-bob-b0b5eed1"


def X(method, url, status, principal, body="", ref=None, sha=None):
    return PA._x("t", ref or f"t:{method}:{url}:{principal}", method, url, status, principal,
                 body, sha or "")


class Canaries(unittest.TestCase):
    def test_registry_shapes(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "c.json"
            p.write_text(json.dumps({"alice": ["MARK-ALICE-1"], "bob": "MARK-BOB-22"}))
            self.assertEqual(PA.load_canaries(p), {"MARK-ALICE-1": "alice", "MARK-BOB-22": "bob"})
            p.write_text(json.dumps({"canaries": [{"account": "carol", "marker": "MARK-CAROL"}]}))
            self.assertEqual(PA.load_canaries(p), {"MARK-CAROL": "carol"})
            p.write_text("not json")
            self.assertEqual(PA.load_canaries(p), {})
        self.assertEqual(PA.load_canaries(Path("/nonexistent/c.json")), {})

    def test_pattern_and_registry_detection(self):
        found = PA.canaries_in(f'{{"a":"{AC}","b":"MARK-X-123"}}', {"MARK-X-123": "bob"})
        self.assertEqual(found, {"alice": [AC], "bob": ["MARK-X-123"]})
        # an account name with a dash, and a marker that must not run on into letters
        self.assertEqual(PA.canaries_in("x cbh-c-buyer-2-00ff00ff y", {}), {"buyer-2": ["cbh-c-buyer-2-00ff00ff"]})
        self.assertEqual(PA.canaries_in("cbh-c-bob-00ff00ffzz", {}), {})
        self.assertEqual(PA.canaries_in("", {}), {})

    def test_canary_survives_the_corpus_scrub_only_in_free_text(self):
        """Documented limit: the corpus masks PII-keyed JSON values before storage."""
        stored = responses.scrub_text(json.dumps({"bio": AC, "email": BC + "@x.test"}))
        self.assertIn(AC, stored)
        self.assertNotIn(BC, stored)


class Principals(unittest.TestCase):
    def test_audit_row_attribution(self):
        self.assertEqual(PA.principal_from_audit({"fired_as": "bob", "req": ["-b", "<redacted>"]}), "bob")
        self.assertEqual(PA.principal_from_audit({"fired_as": "Guest"}), "anonymous")
        self.assertEqual(PA.principal_from_audit({"req": ["-s", "http://x/a"]}), "anonymous")
        # The audit scrubber already replaced the credential, so the row cannot name its
        # principal: `unknown:` is excluded from every cross-principal claim. Until
        # 2026-12-15 both of these answered the one constant `unlabelled:curl-credential`,
        # and rows fired as DIFFERENT accounts read as one credential holding several
        # accounts' canaries (23 of 235 real rows were in that bucket).
        self.assertTrue(PA.principal_from_audit(
            {"req": ["-b", "<redacted>", "http://x/a"]}).startswith("unknown:"))
        self.assertTrue(PA.principal_from_audit(
            {"req": ["-H", "Authorization: <redacted>"]}).startswith("unknown:"))
        self.assertFalse(PA._known(PA.principal_from_audit({"req": ["-b", "<redacted>"]})))
        # An inline cookie DOES carry the value, so two accounts separate.
        a = PA.principal_from_audit({"req": ["-b", "sid=alice-1111", "http://x/a"]})
        b = PA.principal_from_audit({"req": ["-b", "sid=bob-2222", "http://x/a"]})
        self.assertTrue(a.startswith("unlabelled:") and b.startswith("unlabelled:"))
        self.assertNotEqual(a, b)
        # A jar PATH is not a credential either.
        self.assertTrue(PA.principal_from_audit(
            {"req": ["-b", "jar-vk0.txt", "http://x/a"]}).startswith("unknown:"))
        # a broker row (sweep) records no request: unknown, never guessed anonymous
        self.assertIsNone(PA.principal_from_audit({"source": "sweep", "urls": ["http://x"]}))

    def test_header_attribution(self):
        pmap = {"alice-session-token-1111": "alice", "bob-session-token-2222": "bob"}
        self.assertEqual(PA.principal_from_headers({"Cookie": "s=bob-session-token-2222"}, pmap)[0], "bob")
        self.assertEqual(PA.principal_from_headers({"Accept": "*/*"}, pmap), ("anonymous", ""))
        p1, fp1 = PA.principal_from_headers({"Authorization": "Bearer zzz"}, pmap)
        p2, fp2 = PA.principal_from_headers({"authorization": "Bearer zzz"}, pmap)
        self.assertTrue(p1.startswith("unlabelled:"))
        self.assertEqual((p1, fp1), (p2, fp2))  # stable: one credential = one principal

    def test_principal_map_from_file_and_jars(self):
        with tempfile.TemporaryDirectory() as t:
            eng = Path(t)
            (eng / "accounts" / "carol").mkdir(parents=True)
            (eng / "accounts" / "carol" / "cookies.txt").write_text(
                "# Netscape HTTP Cookie File\n#HttpOnly_.x.test\tTRUE\t/\tTRUE\t0\tsid\tcarol-jar-value-777\n")
            f = eng / "p.json"
            f.write_text(json.dumps({"dave": ["dave-token-abcdef"], "short": ["1"]}))
            pmap = PA.load_principal_map(f, eng)
        self.assertEqual(pmap, {"dave-token-abcdef": "dave", "carol-jar-value-777": "carol"})


class Oracles(unittest.TestCase):
    def test_canary_cross_and_anonymous(self):
        xs = [X("GET", "http://h/api/docs/1", 200, "alice", AC),
              X("GET", "http://h/api/docs/1", 200, "bob", AC),
              X("GET", "http://h/api/docs/1", 200, "anonymous", AC)]
        fs = PA.oracle_canary(xs, {})
        self.assertEqual(sorted((f["actor"], f["class"]) for f in fs),
                         [("anonymous", "missing_authorization"), ("bob", "idor")])

    def test_own_canary_reflection_and_unknown_principal_are_not_findings(self):
        xs = [X("GET", "http://h/api/me", 200, "bob", BC),
              X("GET", f"http://h/api/search?q={AC}", 200, "bob", f"no hits for {AC}"),
              X("GET", "http://h/api/docs/1", 200, None, AC)]
        self.assertEqual(PA.oracle_canary(xs, {}), [])

    def test_one_unlabelled_credential_with_two_accounts_canaries(self):
        xs = [X("GET", "http://h/a/1", 200, "unlabelled:abc", AC),
              X("GET", "http://h/a/2", 200, "unlabelled:abc", BC),
              X("GET", "http://h/a/3", 200, "unlabelled:def", AC)]
        fs = PA.oracle_canary(xs, {})
        self.assertEqual([f["kind"] for f in fs], ["CANARY-MIXED"])
        self.assertEqual(fs[0]["victims"], ["alice", "bob"])

    def test_existence_oracle(self):
        xs = [X("GET", "http://h/api/files/10", 403, "bob"), X("GET", "http://h/api/files/99", 404, "bob")]
        fs = PA.oracle_existence(xs)
        self.assertEqual([f["kind"] for f in fs], ["EXISTENCE-ORACLE"])

    def test_uniform_403_and_non_object_routes_are_clean(self):
        xs = [X("GET", "http://h/api/invoices/30", 403, "bob"), X("GET", "http://h/api/invoices/99", 403, "bob"),
              X("GET", "http://h/api/admin", 403, "bob"), X("GET", "http://h/api/nothing", 404, "bob")]
        self.assertEqual(PA.oracle_existence(xs), [])

    def test_existence_differs_by_principal_on_one_object(self):
        xs = [X("GET", "http://h/api/x/5", 403, "bob"), X("GET", "http://h/api/x/5", 404, "carol"),
              X("GET", "http://h/api/x/5", 404, "anonymous")]
        fs = PA.oracle_existence(xs)
        self.assertEqual([f["kind"] for f in fs], ["EXISTENCE-DIFF"])
        self.assertEqual(fs[0]["principals_404"], ["carol"])  # anonymous is not compared

    def test_write_split_strong_and_owner_suppressed(self):
        xs = [X("GET", "http://h/api/notes/20", 403, "bob"),
              X("DELETE", "http://h/api/notes/20", 403, "bob"),
              X("PUT", "http://h/api/notes/20", 200, "bob"),
              X("GET", "http://h/api/profile/alice", 200, "alice", AC),
              X("PUT", "http://h/api/profile/alice", 200, "alice"),
              X("DELETE", "http://h/api/profile/alice", 403, "alice")]
        fs, sup = PA.oracle_write_split(xs, {})
        self.assertEqual([(f["actor"], f["strength"]) for f in fs], [("bob", "strong")])
        self.assertEqual([s["principal"] for s in sup], ["alice"])

    def test_write_split_needs_a_refused_delete(self):
        xs = [X("DELETE", "http://h/api/n/1", 204, "bob"), X("PUT", "http://h/api/n/1", 200, "bob")]
        self.assertEqual(PA.oracle_write_split(xs, {}), ([], []))
        # different principals do not pair up
        xs = [X("DELETE", "http://h/api/n/1", 403, "bob"), X("PUT", "http://h/api/n/1", 200, "carol")]
        self.assertEqual(PA.oracle_write_split(xs, {}), ([], []))

    def test_anon_write(self):
        xs = [X("GET", "http://h/api/comments", 200, "anonymous", "[]", sha="s1"),
              X("POST", "http://h/api/comments", 201, "anonymous"),
              X("GET", "http://h/api/comments", 200, "anonymous", "[1]", sha="s2"),
              X("POST", "http://h/api/login", 200, "anonymous"),
              X("POST", "http://h/graphql", 200, "anonymous"),
              X("POST", "http://h/api/orders", 201, "bob"),
              X("POST", "http://h/api/orders", 401, "anonymous")]
        fs = PA.oracle_anon_write(xs)
        self.assertEqual([f["url"] for f in fs], ["http://h/api/comments"])
        self.assertIs(fs[0]["state_change_observed"], True)

    def test_anon_write_with_identical_reads_is_ranked_down(self):
        xs = [X("GET", "http://h/api/c", 200, "anonymous", "[]", sha="s1"),
              X("PUT", "http://h/api/c", 200, "anonymous"),
              X("GET", "http://h/api/c", 200, "anonymous", "[]", sha="s1")]
        f = PA.oracle_anon_write(xs)[0]
        self.assertIs(f["state_change_observed"], False)
        self.assertLess(f["rank"], PA.KIND_RANK["ANON-WRITE"])

    def test_retest_triples(self):
        xs = [X("GET", "http://h/api/exports/40", 200, "alice"),
              X("GET", "http://h/api/notes/20", 200, "alice"), X("GET", "http://h/api/notes/21", 200, "bob"),
              X("GET", "http://h/api/me", 200, "alice"),
              X("GET", "http://h/api/q/7", 200, "anonymous")]
        rows = PA.oracle_retest(xs, set())
        self.assertEqual([r["route"] for r in rows], ["h/api/exports/{id}"])

    def test_scan_counts_and_sends_nothing(self):
        res = PA.scan([X("GET", "http://h/api/docs/1", 200, "bob", AC)], {})
        self.assertEqual(res["requests_sent"], 0)
        self.assertEqual(res["counts"], {"CANARY-CROSS": 1})


class Sources(unittest.TestCase):
    def test_audit_trail_with_corpus_bodies(self):
        with tempfile.TemporaryDirectory() as t:
            mem = Path(t)

            def save(body):
                f = mem / "b.tmp"
                f.write_text(body)
                return responses.save("lab", f, None, mem)
            rows = [
                {"source": "bbcurl", "engagement": "lab", "urls": ["http://h/api/docs/1"], "fired_as": "bob",
                 "http_code": 200, "method": "GET", "req": ["-b", "<redacted>", "http://h/api/docs/1"],
                 **save(json.dumps({"title": AC}))},
                {"source": "bbcurl", "engagement": "lab", "urls": ["http://h/a", "http://h/b"], "http_code": 200},
                {"source": "bbcurl", "engagement": "other", "urls": ["http://h/api/docs/1"], "fired_as": "bob",
                 "http_code": 200},
                {"source": "bbcurl", "engagement": "lab", "urls": ["http://h/api/c"], "http_code": 201,
                 "req": ["-X", "POST", "-d", "{}", "http://h/api/c"]},
            ]
            (mem / "audit.jsonl.1").write_text(json.dumps(rows[0]) + "\n")
            (mem / "audit.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows[1:]) + "garbage\n")
            xs = PA.from_audit("lab", mem)
        self.assertEqual([(x["method"], x["principal"]) for x in xs], [("GET", "bob"), ("POST", "anonymous")])
        self.assertIn(AC, xs[0]["body"])
        self.assertEqual(xs[0]["ref"], "audit.jsonl.1:1")
        self.assertEqual(PA.scan(xs, {})["counts"], {"ANON-WRITE": 1, "CANARY-CROSS": 1})

    def test_har(self):
        har = {"log": {"entries": [
            {"request": {"method": "GET", "url": "http://h/api/docs/1",
                         "headers": [{"name": "Cookie", "value": "s=bob-session-token-2222"}]},
             "response": {"status": 200, "content": {"text": base64.b64encode(AC.encode()).decode(),
                                                     "encoding": "base64"}}},
            {"request": {"method": "POST", "url": "http://h/api/comments", "headers": []},
             "response": {"status": 201, "content": {"text": "{}"}}},
            {"request": {"method": "GET", "url": "http://other/x", "headers": [],
                         "cookies": [{"name": "s", "value": "alice-session-token-1111"}]},
             "response": {"status": 200, "content": {}}}]}}
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "x.har"
            p.write_text(json.dumps(har))
            xs = PA.from_har(p, {"bob-session-token-2222": "bob", "alice-session-token-1111": "alice"})
            self.assertEqual([x["principal"] for x in xs], ["bob", "anonymous", "alice"])
            self.assertEqual(len(PA.from_har(p, {}, host="other")), 1)
        self.assertEqual(sorted(PA.scan(xs, {})["counts"]), ["ANON-WRITE", "CANARY-CROSS"])

    def test_caido_store(self):
        d = Path(tempfile.mkdtemp()) / "proj"
        d.mkdir()
        m = sqlite3.connect(d / "database.caido")
        m.executescript("""
          CREATE TABLE requests (id integer primary key, host text, method text, path text, length int,
            port int, raw_id int, is_tls int, query text, file_extension text, source text,
            response_id int, created_at bigint);
          CREATE TABLE responses (id integer primary key, status_code int, raw_id int, length int);""")
        r = sqlite3.connect(d / "database_raw.caido")
        r.executescript("""
          CREATE TABLE requests_raw (id integer primary key, data blob, alteration text, source text,
            headers text, body_position int);
          CREATE TABLE responses_raw (id integer primary key, data blob, alteration text, source text,
            headers text, body_position int);""")
        for i, (cookie, status, body) in enumerate([("s=bob-session-token-2222", 200, AC.encode()),
                                                    (None, 403, b"{}")], start=1):
            req = b"GET /api/docs/1 HTTP/1.1\r\nHost: h.test\r\n" + \
                (f"Cookie: {cookie}\r\n".encode() if cookie else b"") + b"\r\n"
            head = f"HTTP/1.1 {status} X\r\n\r\n".encode()
            r.execute("INSERT INTO requests_raw VALUES (?,?,'none','proxy',NULL,?)", (10 + i, req, len(req)))
            r.execute("INSERT INTO responses_raw VALUES (?,?,'none','proxy',NULL,?)",
                      (20 + i, head + body, len(head)))
            m.execute("INSERT INTO responses VALUES (?,?,?,?)", (i, status, 20 + i, len(body)))
            m.execute("INSERT INTO requests VALUES (?,'h.test','GET','/api/docs/1',0,443,?,1,'',NULL,"
                      "'proxy',?,1796000000000)", (i, 10 + i, i))
        m.commit(); r.commit(); m.close(); r.close()
        before = {p.name: p.stat().st_mtime_ns for p in d.iterdir()}
        xs = PA.from_caido(str(d), {"bob-session-token-2222": "bob"})
        self.assertEqual([(x["ref"], x["principal"], x["status"]) for x in xs],
                         [("caido:1", "bob", 200), ("caido:2", "anonymous", 403)])
        self.assertEqual({p.name: p.stat().st_mtime_ns for p in d.iterdir() if p.name in before}, before)
        self.assertEqual(PA.scan(xs, {})["counts"], {"CANARY-CROSS": 1})


class Replay(unittest.TestCase):
    def setUp(self):
        self.calls = []

    def fire(self, table):
        def f(spec, who):
            self.calls.append((spec["method"], spec["url"], who, dict(spec["headers"])))
            return table[(spec["url"], who)]
        return f

    def test_three_way(self):
        xs = [X("GET", "http://h/api/docs/1", 200, "alice", f'{{"t":"{AC}"}}'),
              X("GET", "http://h/api/orders/7", 200, "alice", '{"id":7,"total":5}'),
              X("GET", "http://h/api/public/info", 200, "alice", '{"motd":"hi"}'),
              X("GET", "http://h/api/me", 200, "alice", f'{{"bio":"{AC}"}}'),
              X("PUT", "http://h/api/docs/1", 200, "alice", "{}"),
              X("GET", "http://h/api/logout", 200, "alice", "bye")]
        R = lambda s, b="": {"status": s, "body": b}  # noqa: E731
        table = {("http://h/api/docs/1", "bob"): R(200, f'{{"t":"{AC}"}}'),
                 ("http://h/api/docs/1", "anonymous"): R(401),
                 ("http://h/api/orders/7", "bob"): R(200, '{"id":7,"total":5}'),
                 ("http://h/api/orders/7", "anonymous"): R(401),
                 ("http://h/api/public/info", "bob"): R(200, '{"motd":"hi"}'),
                 ("http://h/api/public/info", "anonymous"): R(200, '{"motd":"hi"}'),
                 ("http://h/api/me", "bob"): R(200, f'{{"bio":"{BC}"}}'),
                 ("http://h/api/me", "anonymous"): R(401)}
        env = {"CBH_SESSION_BOB": "s=bob"}
        out = PA.replay(xs, {}, ["bob", "anonymous"], fire_fn=self.fire(table), env=env)
        self.assertTrue(all(c[0] == "GET" for c in self.calls))
        self.assertNotIn("http://h/api/logout", [c[1] for c in self.calls])
        self.assertEqual(out["fired"], 8)
        kinds = sorted((f["kind"], f["url"]) for f in out["findings"])
        self.assertEqual(kinds, [("CANARY-CROSS", "http://h/api/docs/1"),
                                 ("REPLAY-SAME-ANSWER", "http://h/api/orders/7")])
        self.assertEqual({p["url"] for p in out["public"]}, {"http://h/api/public/info"})
        self.assertEqual([c[3] for c in self.calls if c[2] == "bob"][0], {"Cookie": "s=bob"})
        self.assertEqual([c[3] for c in self.calls if c[2] == "anonymous"][0], {})

    def test_no_credentials_is_needs_input_and_limit_holds(self):
        xs = [X("GET", f"http://h/api/d/{i}", 200, "alice", "x") for i in range(5)]
        out = PA.replay(xs, {}, ["bob"], fire_fn=self.fire({}), env={})
        self.assertEqual(out["fired"], 0)
        self.assertEqual(out["needs_input"][0]["env"], ["CBH_SESSION_BOB", "CBH_TOKEN_BOB"])
        table = {(f"http://h/api/d/{i}", "anonymous"): {"status": 401, "body": ""} for i in range(5)}
        out = PA.replay(xs, {}, ["anonymous"], fire_fn=self.fire(table), env={}, limit=2)
        self.assertEqual(out["fired"], 2)

    def test_blocked_request_is_skipped_not_fatal(self):
        from request_broker import RequestBlocked

        def boom(spec, who):
            raise RequestBlocked("OUT-OF-SCOPE")
        out = PA.replay([X("GET", "http://h/api/d/1", 200, "alice", "x")], {}, ["anonymous"],
                        fire_fn=boom, env={})
        self.assertEqual((out["fired"], len(out["skipped"])), (0, 1))

    def test_creds_from_jar(self):
        with tempfile.TemporaryDirectory() as t:
            jar = Path(t) / "accounts" / "bob" / "cookies.txt"
            jar.parent.mkdir(parents=True)
            jar.write_text("# Netscape HTTP Cookie File\n.h.test\tTRUE\t/\tFALSE\t0\ts\tbobjar\n"
                           "other.test\tFALSE\t/\tFALSE\t0\tz\tnope\n")
            self.assertEqual(PA.creds_for("bob", "api.h.test", Path(t), env={}), {"Cookie": "s=bobjar"})
            self.assertIsNone(PA.creds_for("carol", "api.h.test", Path(t), env={}))
        self.assertEqual(PA.creds_for("anonymous", "h", None, env={}), {})
        self.assertEqual(PA.creds_for("bob", "h", None, env={"CBH_TOKEN_BOB": "tk"}),
                         {"Authorization": "Bearer tk"})


class LeadsAndCli(unittest.TestCase):
    def test_emit_leads_once_and_lead_queue_reads_them(self):
        import lead_queue as LQ
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "Targets"
            eng = root / "lab"
            eng.mkdir(parents=True)
            (eng / "scope.md").write_text("x")
            res = PA.scan([X("GET", "http://h/api/docs/1?token=SECRETSECRET", 200, "bob", AC),
                           X("GET", "http://h/api/exports/4", 200, "alice")], {})
            first = PA.emit_leads(res, eng)
            self.assertEqual(len(first), 2)
            self.assertEqual(PA.emit_leads(res, eng), [])  # never overwritten
            text = first[0].read_text()
            self.assertIn("**Source:** passive", text)
            self.assertNotIn("SECRETSECRET", text)
            with mock.patch.object(LQ, "_targets_root", lambda: root):
                q = LQ.scan(eng)
            self.assertEqual(sorted(r["class"] for r in q["open"]), ["idor", "idor"])

    def test_cli_over_an_audit_trail(self):
        with tempfile.TemporaryDirectory() as t:
            mem = Path(t)
            f = mem / "b.tmp"
            f.write_text(json.dumps({"title": AC}))
            row = {"source": "bbcurl", "engagement": "lab", "urls": ["http://h/api/docs/1"],
                   "fired_as": "bob", "http_code": 200, "method": "GET", **responses.save("lab", f, None, mem)}
            (mem / "audit.jsonl").write_text(json.dumps(row) + "\n")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), mock.patch.dict(os.environ, {"CBH_MEMORY_DIR": str(mem)}):
                rc = PA.main(["--engagement", "lab", "--memory-dir", str(mem), "--json"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertEqual((doc["requests_sent"], doc["counts"]), (0, {"CANARY-CROSS": 1}))

    def test_broker_record_response_carries_fired_as(self):
        from request_broker import RequestBroker
        from pacing import Engagement
        with tempfile.TemporaryDirectory() as t, mock.patch.dict(os.environ, {"CBH_MEMORY_DIR": t,
                                                                              "CBH_NO_RESPONSE_STORE": "1"}):
            b = RequestBroker(Engagement(None), scope=None, source="passive_authz", allow_ungated=True)
            b.record_response("http://127.0.0.1/x", "GET", 200, b"{}", {}, 1.0,
                              extra={"fired_as": "bob", "http_code": 999})
            b.record_response("http://127.0.0.1/y", "GET", 200, b"{}")
            rows = [json.loads(x) for x in (Path(t) / "audit.jsonl").read_text().splitlines()]
        self.assertEqual(rows[0]["fired_as"], "bob")
        self.assertEqual(rows[0]["http_code"], 200)  # extra never overrides the measured facts
        self.assertNotIn("fired_as", rows[1])


if __name__ == "__main__":
    unittest.main()
