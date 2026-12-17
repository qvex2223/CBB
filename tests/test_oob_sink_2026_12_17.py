"""The out-of-band sink, per engagement.

2026-12-17: 45 leads and primitives across the funnel are closed with `OOB not permitted`,
`no off-host redirector` or `hop re-validation unmeasurable without a redirector` — more
dead lanes than any single vuln class holds items, because class_proof will not pass
ssrf/xxe/blind-rce without a hit log. `scripts/oob-responder.py` existed since
2026-11-02; what was missing is a REGISTERED sink the target can reach, and a policy gate
in code for the programmes that ban out-of-band traffic.
"""
from __future__ import annotations

import contextlib
import io
import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))
import oob as O  # noqa: E402
import class_proof as CP  # noqa: E402


class PolicyIsReadFromTheProgrammesOwnFiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old = O.TARGETS
        O.TARGETS = Path(self.tmp.name)
        self.addCleanup(lambda: setattr(O, "TARGETS", self.old))

    def _eng(self, name, program="", profile_note=""):
        d = O.TARGETS / name
        d.mkdir(parents=True)
        (d / "program.md").write_text(program or "# program\n")
        (d / "profile.json").write_text(json.dumps({"project": name, "note": profile_note}))
        return name

    def test_a_ban_is_refused_and_arming_writes_nothing(self):
        eng = self._eng("redprog/x", profile_note="DNS exfiltration is forbidden platform-wide")
        self.assertEqual(O.policy(eng)[0], "forbidden")
        rc = O.main(["arm", "--engagement", eng, "--kind", "interactsh", "--sink", "oast.pro"])
        self.assertEqual(rc, 2)
        self.assertNotIn("oob", json.loads(O.profile_path(eng).read_text()))

    def test_a_ban_also_refuses_minting_a_marker(self):
        """Not only arming: a lane must not mint a payload after someone widens a config."""
        eng = self._eng("redprog/y", program="No public OOB resolver may be pointed here.")
        O.profile_path(eng).write_text(json.dumps(
            {"project": eng, "oob": {"kind": "interactsh", "sink": "oast.pro"}}))
        self.assertEqual(O.main(["marker", "--engagement", eng]), 2)

    def test_not_sufficient_on_its_own_is_graded_not_banned(self):
        eng = self._eng("s365/mr", program="Blind SSRF, an external out-of-band callback, "
                                           "or internal reach is not sufficient on its own.")
        self.assertEqual(O.policy(eng)[0], "graded")
        self.assertEqual(O.main(["arm", "--engagement", eng, "--kind", "self",
                                 "--sink", "oob.example.net:8088"]), 0)

    def test_a_silent_programme_is_open(self):
        self.assertEqual(O.policy(self._eng("s365/open"))[0], "open")


class ASinkMustBeReachableByTheTarget(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old = O.TARGETS
        O.TARGETS = Path(self.tmp.name)
        self.addCleanup(lambda: setattr(O, "TARGETS", self.old))
        d = O.TARGETS / "p/e"
        d.mkdir(parents=True)
        (d / "profile.json").write_text(json.dumps({"project": "p/e"}))

    def test_this_box_is_behind_nat_so_its_own_address_is_refused(self):
        """172.16.2.85 is where the workspace runs; a responder bound there is reachable
        by nothing, which is why the responder alone never closed one of the 45 lanes."""
        for host in ("127.0.0.1:8088", "localhost:8088", "172.16.2.85:8088",
                     "10.0.0.5", "192.168.1.9:80", "0.0.0.0:8088"):
            with self.subTest(host=host):
                self.assertEqual(
                    O.main(["arm", "--engagement", "p/e", "--kind", "self", "--sink", host]), 2)
        self.assertNotIn("oob", json.loads(O.profile_path("p/e").read_text()))

    def test_a_public_sink_is_armed_with_its_third_party_flag(self):
        self.assertEqual(O.main(["arm", "--engagement", "p/e", "--kind", "interactsh",
                                 "--sink", "oast.pro"]), 0)
        o = json.loads(O.profile_path("p/e").read_text())["oob"]
        self.assertEqual((o["kind"], o["sink"], o["third_party"]), ("interactsh", "oast.pro", True))
        self.assertEqual(O.main(["arm", "--engagement", "p/e", "--kind", "self",
                                 "--sink", "oob.example.net:8088"]), 0)
        self.assertIs(json.loads(O.profile_path("p/e").read_text())["oob"]["third_party"], False)


class TheHitLogIsTheOracleTheGateReads(unittest.TestCase):
    """The name matters: class_proof finds the log by OOB_NAME_RE, not by position."""

    def test_the_log_name_matches_what_the_gate_looks_for(self):
        self.assertRegex("standoff365-acmeshop.oob.jsonl", CP.OOB_NAME_RE)

    def test_a_responder_hit_passes_ssrf_and_an_empty_file_does_not(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "README.md").write_text("# x\n**Class:** ssrf\n")
            doc = (d / "README.md").read_text()
            self.assertFalse(CP.grade(doc, [], d, "f")["ok"])
            (d / "oob.jsonl").write_text("")
            self.assertFalse(CP.grade(doc, [], d, "f")["ok"], "an empty log is not a hit")
            (d / "oob.jsonl").write_text(json.dumps(
                {"at": "2026-12-17T13:58:42+0500", "client": "203.0.113.9", "method": "GET",
                 "path": "/cbhtest01", "status": 200,
                 "headers": {"User-Agent": "curl/8.5.0"}}) + "\n")
            r = CP.grade(doc, [], d, "f")
            self.assertTrue(r["ok"])
            self.assertIn("oob.jsonl", r["reason"])


if __name__ == "__main__":
    unittest.main()



class AnInteractshSinkIsNotTheResponder(unittest.TestCase):
    """`kind` says who OWNS the sink; `server` says what RUNS there.

    Until 2026-12-17 those were one field, so the first real sink we stood up — an
    interactsh server on our own VPS, which is `kind=self` — printed the responder's
    `http://<sink>:8088/<marker>` payloads. Those reach nothing: interactsh answers on
    53/80/443 and mints a session subdomain the client must be running to receive. A lane
    following that output would have fired at a dead port and read the silence as "the
    target makes no outbound requests" — a manufactured false negative, which is the one
    failure an OOB oracle must never produce.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old, self.oldhits = O.TARGETS, O.HITDIR
        O.TARGETS = Path(self.tmp.name)
        O.HITDIR = Path(self.tmp.name) / "hits"
        self.addCleanup(lambda: setattr(O, "TARGETS", self.old))
        self.addCleanup(lambda: setattr(O, "HITDIR", self.oldhits))
        d = O.TARGETS / "p/e"
        d.mkdir(parents=True)
        (d / "profile.json").write_text(json.dumps({"project": "p/e"}))

    def _arm(self, *extra):
        return O.main(["arm", "--engagement", "p/e", "--kind", "self",
                       "--server", "interactsh", "--sink", "oob.example.top", *extra])

    def test_an_owned_interactsh_sink_prints_interactsh_payloads(self):
        self.assertEqual(self._arm("--token", "TOKTOKTOK"), 0)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            O.main(["marker", "--engagement", "p/e", "--marker", "cbhzz",
                    "--skip-liveness"])
        out = buf.getvalue()
        self.assertIn("interactsh-client -s oob.example.top -token TOKTOKTOK", out)
        self.assertIn("cbhzz.<session>.oob.example.top", out)
        self.assertNotIn("8088", out)

    def test_the_token_never_lands_in_profile_json(self):
        self._arm("--token", "TOKTOKTOK")
        prof = O.profile_path("p/e").read_text()
        self.assertNotIn("TOKTOKTOK", prof)
        self.assertEqual(json.loads(prof)["oob"]["server"], "interactsh")
        self.assertEqual(O.token_of("oob.example.top"), "TOKTOKTOK")

    def test_the_credentials_file_is_not_group_or_world_readable(self):
        self._arm("--token", "TOKTOKTOK")
        mode = O.cred_path().stat().st_mode & 0o777
        self.assertEqual(mode, 0o600, f"credentials.json is {oct(mode)}")

    def test_an_untokened_owned_interactsh_sink_is_called_out(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self._arm()
        self.assertIn("WARNING: no token stored", buf.getvalue())

    def test_serve_refuses_an_interactsh_sink(self):
        self._arm("--token", "TOKTOKTOK")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            O.main(["serve", "--engagement", "p/e"])
        self.assertIn("no local listener", buf.getvalue())

    def test_a_responder_sink_still_prints_the_port_8088_payloads(self):
        O.main(["arm", "--engagement", "p/e", "--kind", "self",
                "--sink", "oob.example.net:8088"])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            O.main(["marker", "--engagement", "p/e", "--marker", "cbhzz",
                    "--skip-liveness"])
        out = buf.getvalue()
        self.assertIn("http://oob.example.net:8088/cbhzz", out)
        self.assertIn("server=responder", out)


class TwoProducersWriteIntoOneLog(unittest.TestCase):
    """interactsh and the responder write different keys for the same four facts.

    `cmd_hits` printed one field map, so an interactsh row showed as `? ? ?` — a hit log
    that reads as broken is one a lane will distrust and re-fire for, which is the opposite
    of what the log is for.
    """

    def test_an_interactsh_row_is_not_printed_as_question_marks(self):
        at, who, how, what, ua = O.row_view({
            "protocol": "dns", "unique-id": "abc", "full-id": "cbhzz.abc",
            "remote-address": "198.51.100.7", "timestamp": "2026-12-17T10:06:01.57Z"})
        self.assertEqual((who, how), ("198.51.100.7", "DNS"))
        self.assertEqual(what, "cbhzz.abc")
        self.assertTrue(at.startswith("2026-12-17T10:06:01"))
        self.assertNotIn("?", at + who + how + what)

    def test_a_responder_row_keeps_its_own_shape(self):
        at, who, how, what, ua = O.row_view({
            "at": "2026-12-17T10:20:02+0000", "client": "198.51.100.7", "method": "GET",
            "path": "/loop/cbhzz/0", "headers": {"User-Agent": "curl/8.5.0"}})
        self.assertEqual((who, how, what, ua),
                         ("198.51.100.7", "GET", "/loop/cbhzz/0", "curl/8.5.0"))


class TheResponderLogLivesOnTheBoxItRunsOn(unittest.TestCase):
    """interactsh's client polls from HERE, so it writes here. The responder has no client.

    Without a pull, a redirect-ladder hit exists only on the droplet, `cbh oob hits` says
    "no hit log yet", and the gate returns CLASS-UNPROVEN for a callback we did receive.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old, self.oldhits = O.TARGETS, O.HITDIR
        O.TARGETS = Path(self.tmp.name)
        O.HITDIR = Path(self.tmp.name) / "hits"
        self.addCleanup(lambda: setattr(O, "TARGETS", self.old))
        self.addCleanup(lambda: setattr(O, "HITDIR", self.oldhits))
        d = O.TARGETS / "p/e"
        d.mkdir(parents=True)
        (d / "profile.json").write_text(json.dumps({"project": "p/e"}))

    def _fake_ssh(self, stdout, rc=0):
        class R:
            returncode, stderr = rc, ""
        R.stdout = stdout
        return lambda *a, **k: R()

    def test_no_responder_configured_says_how_to_configure_one(self):
        O.main(["arm", "--engagement", "p/e", "--kind", "self", "--server", "interactsh",
                "--sink", "oob.example.top"])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = O.pull_responder("p/e")
        self.assertEqual(rc, 1)
        self.assertIn("--responder-ssh", buf.getvalue())

    def test_a_pull_merges_and_a_second_pull_adds_nothing(self):
        O.main(["arm", "--engagement", "p/e", "--kind", "self", "--server", "interactsh",
                "--sink", "oob.example.top", "--responder-base", "http://1.2.3.4:8088",
                "--responder-ssh", "root@1.2.3.4"])
        rows = ('{"at":"t1","client":"c","method":"GET","path":"/final/cbhzz"}\n'
                '{"at":"t2","client":"c","method":"GET","path":"/loop/cbhzz/0"}\n')
        real = O.subprocess.run
        O.subprocess.run = self._fake_ssh(rows)
        self.addCleanup(lambda: setattr(O.subprocess, "run", real))
        with contextlib.redirect_stdout(io.StringIO()):
            O.pull_responder("p/e")
        self.assertEqual(len(O.read_hits("p/e")), 2)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            O.pull_responder("p/e")
        self.assertIn("0 new", buf.getvalue())
        self.assertEqual(len(O.read_hits("p/e")), 2)

    def test_a_pull_does_not_displace_rows_the_client_already_wrote(self):
        """The same file carries both producers; a pull appends, it does not rewrite."""
        O.main(["arm", "--engagement", "p/e", "--kind", "self", "--server", "interactsh",
                "--sink", "oob.example.top", "--responder-base", "http://1.2.3.4:8088",
                "--responder-ssh", "root@1.2.3.4"])
        log = O.hit_log("p/e")
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text('{"protocol":"dns","full-id":"cbhzz.s","remote-address":"9.9.9.9"}\n')
        real = O.subprocess.run
        O.subprocess.run = self._fake_ssh('{"at":"t1","client":"c","path":"/final/cbhzz"}\n')
        self.addCleanup(lambda: setattr(O.subprocess, "run", real))
        with contextlib.redirect_stdout(io.StringIO()):
            O.pull_responder("p/e")
        rows = O.read_hits("p/e")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].get("protocol"), "dns")

    def test_a_failed_pull_is_reported_not_swallowed(self):
        O.main(["arm", "--engagement", "p/e", "--kind", "self", "--server", "interactsh",
                "--sink", "oob.example.top", "--responder-base", "http://1.2.3.4:8088",
                "--responder-ssh", "root@1.2.3.4"])
        real = O.subprocess.run
        O.subprocess.run = self._fake_ssh("", rc=255)
        self.addCleanup(lambda: setattr(O.subprocess, "run", real))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = O.pull_responder("p/e")
        self.assertEqual(rc, 1)
        self.assertIn("responder pull failed", buf.getvalue())

    def test_marker_prints_the_responder_payloads_when_one_is_armed(self):
        O.main(["arm", "--engagement", "p/e", "--kind", "self", "--server", "interactsh",
                "--sink", "oob.example.top", "--responder-base", "http://1.2.3.4:8088/",
                "--responder-ssh", "root@1.2.3.4"])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            O.main(["marker", "--engagement", "p/e", "--marker", "cbhzz",
                    "--skip-liveness"])
        out = buf.getvalue()
        self.assertIn("http://1.2.3.4:8088/redirect/cbhzz?to=", out)
        self.assertIn("http://1.2.3.4:8088/loop/cbhzz/0", out)
        self.assertIn("http://1.2.3.4:8088/final/cbhzz", out)


class ADeadSinkMustNotMintAPayload(unittest.TestCase):
    """The worst failure this toolkit can produce is a false negative it manufactured.

    If the droplet is off, suspended for an unpaid invoice, or the delegation has lapsed, a
    lane fires its payloads, receives nothing, and writes "the target makes no outbound
    requests" against the target — closing the lane on our own infrastructure's silence.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old, self.oldhits = O.TARGETS, O.HITDIR
        O.TARGETS = Path(self.tmp.name)
        O.HITDIR = Path(self.tmp.name) / "hits"
        self.addCleanup(lambda: setattr(O, "TARGETS", self.old))
        self.addCleanup(lambda: setattr(O, "HITDIR", self.oldhits))
        d = O.TARGETS / "p/e"
        d.mkdir(parents=True)
        (d / "profile.json").write_text(json.dumps({"project": "p/e"}))
        O.main(["arm", "--engagement", "p/e", "--kind", "self", "--server", "interactsh",
                "--sink", "oob.example.top", "--token", "TOKTOKTOK"])

    def _dig(self, stdout):
        class R:
            pass
        R.stdout = stdout
        return lambda *a, **k: R()

    def test_a_sink_that_answers_dns_is_live(self):
        real = O.subprocess.run
        O.subprocess.run = self._dig("203.0.113.9\n")
        self.addCleanup(lambda: setattr(O.subprocess, "run", real))
        ok, why = O.sink_alive("oob.example.top")
        self.assertTrue(ok)
        self.assertIn("203.0.113.9", why)

    def test_a_silent_sink_refuses_the_mint_instead_of_warning(self):
        real = O.subprocess.run
        O.subprocess.run = self._dig("")
        self.addCleanup(lambda: setattr(O.subprocess, "run", real))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = O.main(["marker", "--engagement", "p/e"])
        out = buf.getvalue()
        self.assertEqual(rc, 2)
        self.assertIn("REFUSED", out)
        self.assertNotIn("DNS:   ", out, "a payload was printed from a dead sink")

    def test_an_nxdomain_text_answer_is_not_an_address(self):
        """`dig +short` prints CNAME targets and error text too; only an address counts."""
        real = O.subprocess.run
        O.subprocess.run = self._dig("some.cname.target.\n")
        self.addCleanup(lambda: setattr(O.subprocess, "run", real))
        self.assertFalse(O.sink_alive("oob.example.top")[0])

    def test_the_liveness_check_can_be_skipped_for_a_target_only_sink(self):
        real = O.subprocess.run
        O.subprocess.run = self._dig("")
        self.addCleanup(lambda: setattr(O.subprocess, "run", real))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = O.main(["marker", "--engagement", "p/e", "--skip-liveness"])
        self.assertEqual(rc, 0)
        self.assertIn("marker:", buf.getvalue())

    def test_a_missing_dig_does_not_block_the_lane(self):
        real = O.subprocess.run
        def boom(*a, **k):
            raise FileNotFoundError("dig")
        O.subprocess.run = boom
        self.addCleanup(lambda: setattr(O.subprocess, "run", real))
        ok, why = O.sink_alive("oob.example.top")
        self.assertTrue(ok)
        self.assertIn("liveness unchecked", why)


class PortEightyIsScannedByTheWholeInternet(unittest.TestCase):
    """The responder moved to port 80 on 2026-12-17, because the one arm that pays on
    `biz-confirmation-fetcher-ssrf-blind-20261201` can express only `http://<name>/` — no
    port. Within minutes the remote log held two cloud-scanner requests. A hit log is the
    oracle `class_proof` reads, so what gets MERGED has to stay attributable."""

    def test_a_row_dialled_at_the_bare_address_is_not_merged(self):
        rows = [json.dumps({"path": "/admin/v2/clusters",
                            "headers": {"Host": "203.0.113.9:8088"}}),
                json.dumps({"path": "/console/login/LoginForm.jsp",
                            "headers": {"Host": "203.0.113.9"}})]
        kept, noise = O._addressed_by_name(rows, "oob.example-sink.top")
        self.assertEqual(kept, [], "a scanner's request must not enter the hit log")
        self.assertEqual(noise, 2)

    def test_a_row_addressed_to_the_sink_by_name_is_merged(self):
        rows = [json.dumps({"path": "/", "headers":
                            {"Host": "cbhdead01.abcdef.oob.example-sink.top"}})]
        kept, noise = O._addressed_by_name(rows, "oob.example-sink.top")
        self.assertEqual(len(kept), 1, "the target fetches the NAME we stored")
        self.assertEqual(noise, 0)

    def test_the_host_header_is_matched_whatever_its_case(self):
        rows = [json.dumps({"headers": {"host": "x.OOB.EXAMPLE-SINK.TOP"}})]
        kept, noise = O._addressed_by_name(rows, "oob.example-sink.top:80")
        self.assertEqual((len(kept), noise), (1, 0))

    def test_an_unreadable_row_is_kept_not_dropped(self):
        rows = ["{not json", json.dumps({"no": "headers"})]
        kept, noise = O._addressed_by_name(rows, "oob.example-sink.top")
        self.assertEqual(len(kept), 2,
                         "dropping a row we cannot parse loses the one hit that mattered")
        self.assertEqual(noise, 0)

    def test_with_no_sink_configured_nothing_is_filtered(self):
        rows = [json.dumps({"headers": {"Host": "anything"}})]
        self.assertEqual(O._addressed_by_name(rows, ""), (rows, 0))


def _responder():
    """Load scripts/oob-responder.py by path: it is a script, not an importable module."""
    import importlib.util
    here = Path(__file__).resolve().parent.parent / "scripts" / "oob-responder.py"
    spec = importlib.util.spec_from_file_location("oob_responder_under_test", here)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AFetcherMayLetUsChooseOnlyTheName(unittest.TestCase):
    """`standoff365/webmail1` `biz-confirmation-fetcher-ssrf-blind-20261201`: the destination
    comes solely from the stored domain `name`, the paths are the server's own and no port
    is expressible, so `/redirect/<marker>?to=` is unreachable and the destination has to
    travel in the hostname. Its write-up calls the 302-into-an-internal-address arm "the
    single arm that would turn this into the paid version"."""

    def setUp(self):
        self.r = _responder()

    def test_the_destination_decodes_from_the_leftmost_label(self):
        self.assertEqual(self.r.host_redirect("r-10-112-75-148.tok.oob.example-sink.top", "tok"),
                         ("http://10.112.75.148/", None))

    def test_a_port_can_be_carried_too(self):
        self.assertEqual(self.r.host_redirect("r-127-0-0-1-p8080.tok.oob.example-sink.top", "tok"),
                         ("http://127.0.0.1:8080/", None))

    def test_base32_carries_a_whole_url_path_included(self):
        raw = base64.b32encode(b"http://169.254.169.254/latest/").decode().lower().rstrip("=")
        url, why = self.r.host_redirect(f"rx-{raw}.tok.oob.example-sink.top", "tok")
        self.assertEqual((url, why), ("http://169.254.169.254/latest/", None))

    def test_without_the_token_label_there_is_no_hop(self):
        """An open redirector on a public box serves whoever finds it: the destination is
        wholly caller-chosen, so the token is what stops a stranger aiming our host."""
        self.assertEqual(self.r.host_redirect("r-10-112-75-148.oob.example-sink.top", "tok"),
                         (None, None))

    def test_with_no_token_configured_the_form_is_off_entirely(self):
        self.assertEqual(self.r.host_redirect("r-10-112-75-148.tok.oob.example-sink.top", ""),
                         (None, None))

    def test_the_token_is_not_accepted_as_the_leftmost_label(self):
        self.assertEqual(self.r.host_redirect("tok.oob.example-sink.top", "tok"), (None, None))

    def test_a_malformed_form_answers_with_a_reason_not_the_catch_all(self):
        """A typo in a stored name must not read back as "the fetcher never came"."""
        url, why = self.r.host_redirect("r-999-1-1-1.tok.oob.example-sink.top", "tok")
        self.assertIsNone(url)
        self.assertIn("octet out of range", why)

    def test_base32_that_is_not_an_absolute_url_is_refused(self):
        url, why = self.r.host_redirect("rx-aaaa.tok.oob.example-sink.top", "tok")
        self.assertIsNone(url)
        self.assertIn("absolute http(s) URL", why)

    def test_a_port_in_the_host_header_does_not_break_the_decode(self):
        self.assertEqual(self.r.host_redirect("r-10-0-0-1.tok.oob.example-sink.top:80", "tok"),
                         ("http://10.0.0.1/", None))

    def test_an_ordinary_name_is_left_to_the_path_routes(self):
        self.assertEqual(self.r.host_redirect("cbhabc.sess.oob.example-sink.top", "tok"),
                         (None, None))
