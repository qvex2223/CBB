"""The gap ledger: a refusal becomes a row with its remedy, never a question.

Operator standing order 2026-12-12: the hunt runs unattended, so a config refusal is
written down and the lane moves on. Three false-row shapes are pinned here, all measured
on the first runs against the real transcripts: a census whose own stdout quotes a gate's
name, a successful command whose output quotes the classifier's sentence, and a `cd … &&`
or `VAR=$(…)` prefix that named the wrong binary in the suggested pattern.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))
import permission_gaps as G  # noqa: E402

CLASSIFIER = ("Permission for this action was denied by the Claude Code auto mode "
              "classifier. Reason: [Unauthorized Access]. If you have other tasks")
PROMPT_DENIAL = "The user doesn't want to take this action right now."
GATE = ("PreToolUse:Agent hook error: AGENT GATE: 5 workers are still running and the "
        "crew cap is 5")


class Classify(unittest.TestCase):
    def test_a_classifier_denial_asks_for_an_automode_entry(self):
        hit = G.classify(CLASSIFIER, "Agent", "ENGAGEMENT: standoff365/bluemart …")
        self.assertEqual(hit["gate"], "classifier")
        self.assertEqual(hit["reason"], "Unauthorized Access")
        self.assertEqual(hit["remedy_kind"], "autoMode.allow")
        self.assertIn("apply-automode.py", hit["remedy"])

    def test_a_denial_with_no_reason_tag_is_still_a_row(self):
        hit = G.classify("Permission for this action was denied by the Claude Code auto "
                         "mode classifier.", "Bash", "ls")
        self.assertEqual(hit["reason"], "(none)")

    def test_a_permission_prompt_asks_for_a_pattern(self):
        hit = G.classify(PROMPT_DENIAL, "Bash", "nmcli dev status")
        self.assertEqual(hit["gate"], "permission")
        self.assertEqual(hit["pattern"], "Bash(nmcli *)")
        self.assertIn("apply-permissions.py", hit["remedy"])

    def test_our_own_gate_is_recorded_and_never_widened(self):
        hit = G.classify(GATE, "Agent", "brief")
        self.assertEqual(hit["gate"], "workspace")
        self.assertEqual(hit["by"], "agent-gate")
        self.assertEqual(hit["remedy_kind"], "none")
        self.assertIn("do NOT widen", hit["remedy"])

    def test_a_census_quoting_a_gate_name_is_not_a_refusal(self):
        """`[ 363] AGENT GATE` is a count, not a refusal: the needle is anchored to the
        column the gate prints its name in."""
        self.assertIsNone(G.classify("counting: [ 363] AGENT GATE rows", "Bash", "cat x.py"))

    def test_gates_can_be_switched_off_for_a_result_that_did_not_fail(self):
        self.assertIsNone(G.classify(GATE, "Bash", "cat x.py", gates=False))
        self.assertIsNotNone(G.classify(CLASSIFIER, "Bash", "cat x.py", gates=False))

    def test_an_ordinary_error_is_not_a_gap(self):
        self.assertIsNone(G.classify("curl: (60) SSL certificate problem", "Bash", "bbcurl"))
        self.assertIsNone(G.classify("", "Bash", ""))


class BashPattern(unittest.TestCase):
    def test_a_cd_prefix_does_not_become_the_pattern(self):
        self.assertEqual(G.bash_pattern("cd /a/b && cbh autohunt x"), "Bash(cbh autohunt*)")

    def test_an_env_prefix_does_not_become_the_pattern(self):
        self.assertEqual(G.bash_pattern("CBH_PROJECT=x bbcurl -s u"), "Bash(bbcurl *)")

    def test_a_command_substitution_is_not_an_env_prefix(self):
        """`m0=$(stat -c %Y f)` produced the pattern `Bash(-c *)` (2026-12-12)."""
        self.assertEqual(G.bash_pattern("m0=$(stat -c %Y f); echo hi"), "")

    def test_a_two_word_pattern_for_the_tools_that_need_it(self):
        self.assertEqual(G.bash_pattern("git ls-tree origin/main"), "Bash(git ls-tree*)")
        self.assertEqual(G.bash_pattern("python3 -m cbh.cli leads"), "Bash(python3 -m cbh.cli *)")

    def test_an_empty_command_has_no_pattern(self):
        self.assertEqual(G.bash_pattern(""), "")
        self.assertEqual(G.bash_pattern("   "), "")


class Ledger(unittest.TestCase):
    def test_the_same_gap_folds_into_one_row_with_a_count(self):
        with tempfile.TemporaryDirectory() as d:
            md = Path(d)
            for _ in range(3):
                G.add(dict(G.classify(CLASSIFIER, "Agent", "brief"),
                           first_seen="2026-12-12T10:00:00", tool="Agent"), md)
            rows = G.load(md)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["count"], 3)

    def test_the_seen_window_is_min_and_max_whatever_the_scan_order(self):
        with tempfile.TemporaryDirectory() as d:
            md = Path(d)
            for ts in ("2026-12-05T10:00:00", "2026-11-01T10:00:00", "2026-12-10T10:00:00"):
                G.add(dict(G.classify(CLASSIFIER, "Agent", "brief"),
                           first_seen=ts, tool="Agent"), md)
            r = G.load(md)[0]
            self.assertEqual(r["first_seen"], "2026-11-01T10:00:00")
            self.assertEqual(r["last_seen"], "2026-12-10T10:00:00")
            self.assertLessEqual(r["first_seen"], r["last_seen"])

    def test_two_different_gaps_are_two_rows(self):
        with tempfile.TemporaryDirectory() as d:
            md = Path(d)
            G.add(dict(G.classify(CLASSIFIER, "Agent", "b"), first_seen="t", tool="Agent"), md)
            G.add(dict(G.classify(PROMPT_DENIAL, "Bash", "nmcli d"),
                       first_seen="t", tool="Bash"), md)
            self.assertEqual(len(G.load(md)), 2)

    def test_record_reads_a_hook_payload(self):
        with tempfile.TemporaryDirectory() as d:
            md = Path(d)
            ev = {"hook_event_name": "PostToolUseFailure", "tool_name": "Bash",
                  "tool_input": {"command": "nmcli dev status"},
                  "tool_response": {"stderr": PROMPT_DENIAL, "exit_code": 1}}
            row = G.record(ev, md)
            self.assertIsNotNone(row)
            self.assertEqual(G.load(md)[0]["pattern"], "Bash(nmcli *)")

    def test_a_payload_with_no_refusal_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            md = Path(d)
            self.assertIsNone(G.record({"hook_event_name": "PostToolUse",
                                        "tool_name": "Bash",
                                        "tool_input": {"command": "ls"}}, md))
            self.assertEqual(G.load(md), [])


class ScanTranscript(unittest.TestCase):
    def _transcript(self, root: Path, blocks: list[dict]) -> Path:
        p = root / "t.jsonl"
        lines = []
        for b in blocks:
            lines.append(json.dumps({"type": "assistant", "message": {"content": [
                {"type": "tool_use", "id": b["id"], "name": b["tool"],
                 "input": {"command": b.get("command", ""), "prompt": b.get("prompt", "")}}]}}))
            lines.append(json.dumps({"type": "user", "timestamp": b.get("ts", "2026-12-12T10:00:00Z"),
                                     "message": {"content": [
                {"type": "tool_result", "tool_use_id": b["id"],
                 "is_error": b.get("is_error", False),
                 "content": [{"type": "text", "text": b["text"]}]}]}}))
        p.write_text("\n".join(lines) + "\n")
        return p

    def test_a_classifier_denial_in_a_transcript_becomes_a_row(self):
        with tempfile.TemporaryDirectory() as d:
            md = Path(d) / "mem"
            tp = self._transcript(Path(d), [
                {"id": "a", "tool": "Agent", "prompt": "ENGAGEMENT: x", "text": CLASSIFIER}])
            added, consumed = G.scan_file(tp, 0, md)
            self.assertEqual(added, 1)
            self.assertGreater(consumed, 0)
            self.assertEqual(G.load(md)[0]["gate"], "classifier")

    def test_a_successful_result_quoting_the_sentence_is_not_a_row(self):
        """A transcript scanner printing its own census matched its own output."""
        with tempfile.TemporaryDirectory() as d:
            md = Path(d) / "mem"
            tp = self._transcript(Path(d), [
                {"id": "a", "tool": "Bash", "command": "cat census.py",
                 "text": "=== denials ===\n" + CLASSIFIER, "is_error": False}])
            self.assertEqual(G.scan_file(tp, 0, md)[0], 0)
            self.assertEqual(G.load(md), [])

    def test_an_error_result_is_read_even_when_it_does_not_open_with_the_sentence(self):
        with tempfile.TemporaryDirectory() as d:
            md = Path(d) / "mem"
            tp = self._transcript(Path(d), [
                {"id": "a", "tool": "Bash", "command": "nmcli dev",
                 "text": "note\n" + PROMPT_DENIAL, "is_error": True}])
            self.assertEqual(G.scan_file(tp, 0, md)[0], 1)

    def test_the_scan_resumes_and_does_not_double_count(self):
        with tempfile.TemporaryDirectory() as d:
            md = Path(d) / "mem"
            tp = self._transcript(Path(d), [
                {"id": "a", "tool": "Agent", "prompt": "brief", "text": CLASSIFIER}])
            first, consumed = G.scan_file(tp, 0, md)
            again, _ = G.scan_file(tp, consumed, md)
            self.assertEqual((first, again), (1, 0))
            self.assertEqual(G.load(md)[0]["count"], 1)

    def test_a_missing_transcript_is_not_an_error(self):
        self.assertEqual(G.scan_file(Path("/nonexistent/t.jsonl"), 0), (0, 0))


class Render(unittest.TestCase):
    def test_the_three_kinds_are_separate_sections_and_the_gate_one_says_not_to_widen(self):
        rows = [dict(G.classify(CLASSIFIER, "Agent", "b"), count=9, first_seen="a", last_seen="b"),
                dict(G.classify(PROMPT_DENIAL, "Bash", "nmcli d"), count=1,
                     first_seen="a", last_seen="b"),
                dict(G.classify(GATE, "Agent", "b"), count=2, first_seen="a", last_seen="b")]
        out = G.render(rows)
        self.assertIn("## Auto mode classifier (1)", out)
        self.assertIn("## Permission patterns (1)", out)
        self.assertIn("## This workspace's own gates (1)", out)
        self.assertIn("NOT to be widened", out)
        self.assertLess(out.index("Auto mode classifier"), out.index("own gates"))

    def test_an_empty_ledger_renders_a_sentence_not_an_empty_file(self):
        # The sentence names the freshness window since 2026-12-12: the worklist is the
        # gaps refused in the last STALE_AFTER_DAYS days, not every gap ever recorded.
        self.assertIn(f"No gap in the last {G.STALE_AFTER_DAYS} days", G.render([]))


class Wiring(unittest.TestCase):
    def test_the_hook_is_registered_for_both_events(self):
        cfg = json.loads((REPO / "docs" / "setup" / "hooks.json").read_text())
        h = cfg.get("hooks") or cfg
        for event, matcher in (("PostToolUseFailure", ".*"), ("PostToolUse", "Bash")):
            cmds = [hk.get("command", "") for m in h.get(event, [])
                    if m.get("matcher") == matcher for hk in m.get("hooks") or []]
            self.assertTrue(any("gap-log.py" in c for c in cmds), f"{event}/{matcher}")

    def test_the_stop_gate_scans_the_transcript(self):
        src = (REPO / "scripts" / "hunt-stop-gate.py").read_text()
        self.assertIn("log_permission_gaps(ev)", src)
        self.assertIn("permission_gaps.scan_session", src)

    def test_cbh_gaps_is_registered(self):
        src = (REPO / "cbh" / "cli.py").read_text()
        self.assertIn('"gaps": "permission_gaps"', src)
        self.assertIn('("gaps", "what a lane was REFUSED', src)

    def test_the_hook_never_blocks(self):
        src = (REPO / "scripts" / "gap-log.py").read_text()
        self.assertIn("sys.exit(0)", src)


if __name__ == "__main__":
    unittest.main()


class ModelFallbackIsFiled(unittest.TestCase):
    """2026-12-17: a lane the cyber filter moved to a weaker model mid-run. Two real cases in
    the workspace history (2026-11-19 subagent 5.5 -> 4.8, 2026-11-23 orchestrator 5.5 -> 5
    right after "Мой предыдущий ответ остановил классификатор безопасности")."""

    @staticmethod
    def _a(model, ts, text="x"):
        return json.dumps({"type": "assistant", "timestamp": ts,
                           "message": {"model": model, "content": [{"type": "text", "text": text}]}})

    def _scan(self, lines, name="agent-abc.jsonl"):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        d = Path(tmp.name); sub = d / "s" / "subagents"; sub.mkdir(parents=True)
        f = sub / name
        f.write_text("\n".join(lines) + "\n")
        G.scan_file(f, 0, d, max_age_days=0)
        return [r for r in G.load(d) if r.get("gate") == "model"]

    def test_a_downgrade_is_one_row_with_the_reopen_remedy(self):
        brief = json.dumps({"type": "user", "message": {"content":
                            "ENGAGEMENT: read Targets/PROJECTS.md, then CBH_PROJECT=standoff365/acmeshop"}})
        rows = self._scan([brief, self._a("claude-opus-5-5", "2026-11-19T10:50:40Z"),
                           self._a("claude-opus-4-8", "2026-11-19T10:56:27Z"),
                           self._a("claude-opus-4-8", "2026-11-19T10:57:00Z")])
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual(r["reason"], "claude-opus-5-5 -> claude-opus-4-8")
        self.assertEqual(r["first_seen"], "2026-11-19T10:56:27")
        self.assertEqual(r["engagement"], "standoff365/acmeshop")
        self.assertIn("cbh leads reopen", r["remedy"])
        self.assertEqual(r["actor"], "subagent")

    def test_an_upgrade_and_the_operators_own_model_command_are_not(self):
        cmd = json.dumps({"type": "user", "message": {"content":
                          "<command-name>/model</command-name>"}})
        self.assertEqual(self._scan([self._a("claude-opus-5", "2026-12-01T00:00:00Z"),
                                     self._a("claude-opus-5-5", "2026-12-01T00:01:00Z")]), [])
        self.assertEqual(self._scan([self._a("claude-opus-5-5", "2026-12-01T00:00:00Z"), cmd,
                                     self._a("claude-opus-5", "2026-12-01T00:01:00Z")]), [])

    def test_a_quoted_model_in_a_tool_result_is_not_a_switch(self):
        quoted = json.dumps({"type": "user", "message": {"content": [{"type": "tool_result",
                             "content": '{"type":"assistant","model":"claude-opus-4-8"}'}]}})
        self.assertEqual(self._scan([self._a("claude-opus-5-5", "2026-12-01T00:00:00Z"), quoted,
                                     self._a("claude-opus-5-5", "2026-12-01T00:01:00Z")]), [])

    def test_synthetic_rows_do_not_reset_the_model(self):
        rows = self._scan([self._a("claude-opus-5-5", "2026-12-01T00:00:00Z"),
                           self._a("<synthetic>", "2026-12-01T00:00:30Z"),
                           self._a("claude-opus-5-5", "2026-12-01T00:01:00Z")])
        self.assertEqual(rows, [])

    def test_the_index_file_is_not_an_engagement(self):
        self.assertEqual(G.engagement_of("Targets/PROJECTS.md"), "")
        self.assertEqual(G.engagement_of("Targets/PROJECTS.md and Targets/standoff365/bluemart/x"),
                         "standoff365/bluemart")
