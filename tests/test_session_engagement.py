#!/usr/bin/env python3
"""The gates find the engagement from the session, not from wherever the shell stands.

Measured 2026-11-20 (session 9a2b3aba, standoff365/acmeshop): every hook resolved the
engagement from its cwd, and a Claude Code session's cwd is wherever the last `cd` left
it. While the main thread stood inside the engagement folder the stop gate blocked 66
times, 35 of them while all three workers were still running, so the orchestrator spent
12.3M input tokens saying "still waiting". When a `cd` put it back at the repo root, the
stop gate, skill gate, crew gate and crew cap all resolved nothing, and the hunt ended
with three empty slots. These tests pin both halves.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))


class _Sandbox(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.targets = root / "Targets"
        self.eng = self.targets / "plat" / "prog"
        self.eng.mkdir(parents=True)
        (self.eng / "scope.md").write_text("# scope\n- *.example.test\n")
        (self.eng / "profile.json").write_text(json.dumps({"hunt_agents": 2}))
        self.mem = root / "hunt-memory"
        self.mem.mkdir()
        self.outside = root / "elsewhere"
        self.outside.mkdir()
        self.sid = "sess-eng-test"
        self.env = dict(os.environ, CBH_TARGETS_ROOT=str(self.targets),
                        CBH_MEMORY_DIR=str(self.mem), CBH_AGENT="claude",
                        CBH_CAIDO_AUTOSTART="off",
                        CBH_CLAUDE_RL_CACHE=str(root / "rl.json"))
        self._quota(100)
        for k in ("CBH_PROJECT", "CBH_HUNT_MODE", "CBH_HUNT_ARM"):
            self.env.pop(k, None)
        self.transcript = root / "projects" / f"{self.sid}.jsonl"
        self.transcript.parent.mkdir(parents=True)
        self.transcript.write_text("")

    def _quota(self, left: float) -> None:
        """Pin the plan counters: the real statusline cache must not decide a test."""
        Path(self.env["CBH_CLAUDE_RL_CACHE"]).write_text(json.dumps({"rate_limits": {
            "five_hour": {"used_percentage": 100 - left, "resets_at": time.time() + 3600},
            "seven_day": {"used_percentage": 100 - left, "resets_at": time.time() + 86400}}}))

    def _hook(self, script: str, payload: dict, cwd: Path) -> subprocess.CompletedProcess:
        payload = dict({"session_id": self.sid, "transcript_path": str(self.transcript),
                        "cwd": str(cwd)}, **payload)
        return subprocess.run([sys.executable, str(REPO / "scripts" / script)],
                              input=json.dumps(payload), capture_output=True, text=True,
                              env=self.env, cwd=str(cwd), timeout=120)

    def _py(self, code: str) -> str:
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                           env=self.env, cwd=str(self.outside), timeout=60)
        self.assertEqual(0, r.returncode, r.stderr)
        return r.stdout.strip()

    def _workers(self, n: int) -> None:
        d = self.transcript.parent / self.sid / "subagents"
        d.mkdir(parents=True, exist_ok=True)
        for i in range(n):
            (d / f"agent-{i}.meta.json").write_text(json.dumps({"description": f"lane {i}"}))
            (d / f"agent-{i}.jsonl").write_text("{}\n")


class TheSessionRemembersItsEngagement(_Sandbox):
    def test_a_cwd_hit_is_remembered_and_survives_a_cd_out(self):
        code = ("import sys; sys.path.insert(0, %r); import hunt_mode as h;"
                "print(h.engagement_dir(%r, %r)); print(h.engagement_dir(%r, %r))"
                % (str(REPO / "engine"), self.sid, str(self.eng / "hosts"),
                   self.sid, str(self.outside)))
        (self.eng / "hosts").mkdir()
        first, second = self._py(code).splitlines()
        self.assertEqual(str(self.eng.resolve()), first)
        self.assertEqual(first, second)

    def test_an_unknown_session_outside_any_engagement_resolves_nothing(self):
        code = ("import sys; sys.path.insert(0, %r); import hunt_mode as h;"
                "print(h.engagement_dir('never-seen', %r))"
                % (str(REPO / "engine"), str(self.outside)))
        self.assertEqual("None", self._py(code))

    def test_a_hunting_order_names_its_engagement(self):
        code = ("import sys; sys.path.insert(0, %r); import hunt_mode as h;"
                "print(h.engagement_in_text('Начни хантить plat/prog.'));"
                "print(h.engagement_in_text('просто вопрос'))" % str(REPO / "engine"))
        named, none = self._py(code).splitlines()
        self.assertEqual(str(self.eng.resolve()), named)
        self.assertEqual("None", none)

    def test_arming_keeps_a_recorded_engagement(self):
        code = ("import sys; sys.path.insert(0, %r); import hunt_mode as h;"
                "h.remember_engagement(%r, %r); h.arm(%r, 'x');"
                "print(h.recorded_engagement(%r))"
                % (str(REPO / "engine"), self.sid, str(self.eng), self.sid, self.sid))
        self.assertEqual(str(self.eng.resolve()), self._py(code))


class ThePastedOrderArmsAndNamesTheEngagement(_Sandbox):
    def test_a_message_that_is_only_a_pasted_order_arms_with_its_engagement(self):
        prompt = ('<pasted_content id="1">Начни хантить plat/prog.\n\nПорядок:\n1. Прочитай '
                  'notes.md</pasted_content id="1">')
        r = self._hook("hunt-arm.py", {"prompt": prompt}, self.outside)
        self.assertEqual(0, r.returncode, r.stderr)
        self.assertIn("HUNT MODE ARMED", r.stdout)
        state = json.loads((self.mem / "sessions" / f"mode-{self.sid}.json").read_text())
        self.assertTrue(state["armed"])
        self.assertEqual("plat/prog", state["engagement"])

    def test_a_paste_that_only_mentions_hunting_mid_line_does_not_arm(self):
        prompt = ('мнение? <pasted_content id="2">Можно добавить в recon как сигнал, '
                  'start hunting later.</pasted_content id="2">')
        r = self._hook("hunt-arm.py", {"prompt": prompt}, self.outside)
        self.assertEqual("", r.stdout.strip())


class TheStopGateUsesTheSessionsEngagement(_Sandbox):
    def _arm_on_engagement(self):
        self._py("import sys; sys.path.insert(0, %r); import hunt_mode as h;"
                 "h.arm(%r, 'test', project_dir=%r)"
                 % (str(REPO / "engine"), self.sid, str(self.eng)))

    def test_from_outside_the_folder_the_hunt_is_still_held(self):
        self._arm_on_engagement()
        r = self._hook("hunt-stop-gate.py", {"hook_event_name": "Stop"}, self.outside)
        self.assertEqual(0, r.returncode, r.stderr)
        self.assertEqual("block", json.loads(r.stdout)["decision"])

    def test_a_full_crew_lets_the_orchestrator_idle_without_a_block(self):
        self._arm_on_engagement()
        cap = int(self._py("import sys; sys.path.insert(0, %r); import crew;"
                           "print(crew.plan(start=%r).get('agents') or 0)"
                           % (str(REPO / "engine"), str(self.eng))))
        self.assertGreater(cap, 1, "the free-slot test below needs a cap above one")
        self._workers(cap)
        r = self._hook("hunt-stop-gate.py", {"hook_event_name": "Stop"}, self.outside)
        self.assertEqual(0, r.returncode, r.stderr)
        self.assertEqual("", r.stdout.strip())
        blocks = self.mem / "pacing" / "stop_gate.json"
        count = json.loads(blocks.read_text()).get(self.sid, 0) if blocks.exists() else 0
        self.assertEqual(0, count, "an idle stop with a full crew is not a push")

    def test_a_crew_with_a_free_slot_is_still_pushed(self):
        self._arm_on_engagement()
        self._workers(1)
        r = self._hook("hunt-stop-gate.py", {"hook_event_name": "Stop"}, self.outside)
        self.assertEqual("block", json.loads(r.stdout)["decision"])

    def test_a_finished_worker_does_not_count(self):
        self._arm_on_engagement()
        self._workers(3)
        d = self.transcript.parent / self.sid / "subagents"
        for meta in d.glob("*.meta.json"):
            meta.write_text(json.dumps({"description": "done", "finished": True}))
        r = self._hook("hunt-stop-gate.py", {"hook_event_name": "Stop"}, self.outside)
        self.assertEqual("block", json.loads(r.stdout)["decision"])

    def test_a_stale_worker_does_not_count(self):
        self._arm_on_engagement()
        self._workers(3)
        old = time.time() - 3600
        for j in (self.transcript.parent / self.sid / "subagents").glob("*.jsonl"):
            os.utime(j, (old, old))
        r = self._hook("hunt-stop-gate.py", {"hook_event_name": "Stop"}, self.outside)
        self.assertEqual("block", json.loads(r.stdout)["decision"])


class TheStopGateNamesOnlyVectorsWithASignal(unittest.TestCase):
    def test_a_cartesian_seed_is_not_offered_as_the_next_move(self):
        # 2026-11-20: the push read "[rce] /auth/v2/auth/slide-v3" — a blind
        # every-class-times-every-endpoint seed, ranked by class impact alone.
        import stop_gate as sg  # noqa: PLC0415
        import vectors as V  # noqa: PLC0415
        with tempfile.TemporaryDirectory() as td:
            mem = Path(td)
            ledger = {"target": "prog", "created": "", "updated": "", "vectors": [
                V._new_vector("rce", "/auth/v2/auth", origin="cartesian"),
                V._new_vector("ssti", "/auth/v2/tfa", origin="cartesian"),
                V._new_vector("idor", "/api/orders/{id}", origin="manifest",
                              reason="id in path"),
            ]}
            (mem / "vectors").mkdir()
            (mem / "vectors" / "prog.json").write_text(json.dumps(ledger))
            old = os.environ.get("CBH_MEMORY_DIR")
            os.environ["CBH_MEMORY_DIR"] = td
            try:
                got = sg.untried(Path(td) / "prog")
            finally:
                if old is None:
                    os.environ.pop("CBH_MEMORY_DIR", None)
                else:
                    os.environ["CBH_MEMORY_DIR"] = old
            self.assertEqual(["idor"], [v["class"] for v in got])
            self.assertEqual(3, len(V.next_vectors("prog", 10, memdir=mem)),
                             "the ledger itself still serves every row")


class AnIdlePushStandsDown(_Sandbox):
    """2026-11-20: 20 blocks in a row answered "жду", then a 74-minute Bash wait."""

    def setUp(self):
        super().setUp()
        self._py("import sys; sys.path.insert(0, %r); import hunt_mode as h;"
                 "h.arm(%r, 'test', project_dir=%r)"
                 % (str(REPO / "engine"), self.sid, str(self.eng)))

    def _stop(self) -> str:
        r = self._hook("hunt-stop-gate.py", {"hook_event_name": "Stop"}, self.outside)
        self.assertEqual(0, r.returncode, r.stderr)
        out = r.stdout.strip()
        return json.loads(out).get("decision") or "message" if out else "allow"

    def _assistant(self, tool: bool) -> None:
        from datetime import datetime, timezone
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        content = ([{"type": "tool_use", "name": "Bash", "input": {}}] if tool
                   else [{"type": "text", "text": "жду"}])
        with self.transcript.open("a") as fh:
            fh.write(json.dumps({"type": "assistant", "timestamp": ts,
                                 "message": {"content": content}}) + "\n")
        time.sleep(0.01)

    def test_with_a_worker_running_two_text_only_answers_stand_the_gate_down(self):
        self._workers(1)
        self.assertEqual("block", self._stop())
        self._assistant(tool=False)
        self.assertEqual("block", self._stop())
        self._assistant(tool=False)
        self.assertEqual("message", self._stop(), "the hand-back will wake the session")
        self._assistant(tool=False)
        self.assertEqual("message", self._stop())

    def test_with_no_worker_running_two_text_only_answers_are_not_enough(self):
        """ae9dd6c7 2026-11-20: "Жду." twice, 0 workers live, the hunt ended for three hours."""
        self.assertEqual("block", self._stop())
        for _ in range(3):
            self._assistant(tool=False)
            self.assertEqual("block", self._stop())
        self._assistant(tool=False)
        self.assertEqual("message", self._stop())

    def test_the_block_does_not_teach_the_way_out(self):
        r = self._hook("hunt-stop-gate.py", {"hook_event_name": "Stop"}, self.outside)
        reason = json.loads(r.stdout)["reason"]
        self.assertNotIn("text only", reason)
        self.assertNotIn("stands the gate down", reason)
        self.assertIn("asked once", reason)

    def test_an_idle_answer_is_named_in_the_next_push(self):
        self._stop()
        self._assistant(tool=False)
        r = self._hook("hunt-stop-gate.py", {"hook_event_name": "Stop"}, self.outside)
        first = json.loads(r.stdout)["reason"].splitlines()[0]
        self.assertIn("fired nothing", first)
        self.assertIn("nothing will wake this hunt", first)

    def test_acting_again_re_arms_the_push(self):
        self._workers(1)
        self._stop()
        self._assistant(tool=False)
        self._stop()
        self._assistant(tool=False)
        self.assertEqual("message", self._stop())
        self._assistant(tool=True)
        self.assertEqual("block", self._stop())

    def test_an_exhausted_plan_lets_the_session_stop(self):
        self._quota(2)
        self.assertEqual("message", self._stop())
        rows = [json.loads(l) for l in
                (self.mem / "pacing" / "stop_gate_log.jsonl").read_text().splitlines()]
        self.assertEqual("allow-quota", rows[-1]["decision"])

    def test_a_low_but_working_plan_still_pushes(self):
        self._quota(8)
        self.assertEqual("block", self._stop())

    def test_the_block_names_the_free_slots_and_the_wave_command(self):
        r = self._hook("hunt-stop-gate.py", {"hook_event_name": "Stop"}, self.outside)
        reason = json.loads(r.stdout)["reason"]
        self.assertIn("worker slot(s) busy", reason)
        self.assertIn("cbh autohunt prog", reason)

    def test_every_decision_is_logged(self):
        self._stop()
        self._workers(6)
        self._stop()
        rows = [json.loads(l) for l in
                (self.mem / "pacing" / "stop_gate_log.jsonl").read_text().splitlines()]
        self.assertEqual(["block", "allow-crew-full"], [r["decision"] for r in rows])
        self.assertEqual("prog", rows[0]["engagement"])


class ARefuterMayAttackAClosedPrimitive(_Sandbox):
    """2026-11-20: autohunt emitted refuter lanes for never-attacked primitives
    closed `exhausted`, and agent-gate denied them as "settled work" — twice."""

    def setUp(self):
        super().setUp()
        self._py("import sys; sys.path.insert(0, %r); import hunt_mode as h;"
                 "h.arm(%r, 'test', project_dir=%r)"
                 % (str(REPO / "engine"), self.sid, str(self.eng)))
        prim = self.eng / "primitives"
        prim.mkdir()
        (prim / "esmp-list.md").write_text(
            "# ESMP directory readable unauthenticated\n\n"
            "**Status:** EXHAUSTED (2026-11-19) — nothing more to fire\n")

    def _spawn(self, role: str) -> str:
        r = self._hook("agent-gate.py", {
            "hook_event_name": "PreToolUse", "tool_name": "Agent",
            "tool_input": {"subagent_type": role, "description": "x",
                           "prompt": "Engagement plat/prog. Lane: primitives/esmp-list.md"}},
            self.outside)
        self.assertEqual(0, r.returncode, r.stderr)
        out = r.stdout.strip()
        return json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out else "allow"

    def test_a_hunter_on_a_closed_primitive_is_still_denied(self):
        self.assertEqual("deny", self._spawn("deep-hunter"))

    def test_a_refuter_on_a_closed_primitive_goes_through(self):
        self.assertEqual("allow", self._spawn("refuter"))


if __name__ == "__main__":
    unittest.main()
