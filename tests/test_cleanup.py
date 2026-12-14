#!/usr/bin/env python3
"""What our lanes create, they delete — the ledger, the brief, and the gates that read it.

social_sn 2026-11-20/21 (session ae9dd6c7): lanes created apps, a community, a page, a chat,
a poll and a public article, then handed five of them to the operator to delete by hand; the
one cleanup lane the orchestrator tried was denied by agent-gate because its lead was closed.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))

import cleanup  # noqa: E402


class Ledger(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.eng = Path(self._tmp.name) / "plat" / "prog"
        self.eng.mkdir(parents=True)

    def test_an_item_is_open_until_a_read_back_closes_it(self):
        a = cleanup.add(self.eng, "vk1", "article social.example/@x", "editor UI → Удалить")
        b = cleanup.add(self.eng, "vk0", "club 1", "")
        self.assertEqual({a["id"], b["id"]}, {i["id"] for i in cleanup.open_items(self.eng)})
        with self.assertRaises(ValueError):
            cleanup.done(self.eng, a["id"], "  ")
        cleanup.done(self.eng, a["id"], "GET logged out -> 404")
        self.assertEqual([b["id"]], [i["id"] for i in cleanup.open_items(self.eng)])

    def test_stuck_keeps_it_open_and_the_next_brief_carries_the_attempt(self):
        a = cleanup.add(self.eng, "vk1", "poll 9", "no API delete")
        cleanup.stuck(self.eng, a["id"], "polls has no delete; try the carrying post")
        items = cleanup.open_items(self.eng)
        self.assertEqual(1, len(items))
        brief = cleanup.brief(self.eng)
        self.assertIn(cleanup.LANE_MARKER, brief)
        self.assertIn("try the carrying post", brief)
        self.assertIn("Never hand it to the operator", brief)
        self.assertNotIn("by hand", brief)

    def test_an_unknown_id_is_refused(self):
        with self.assertRaises(KeyError):
            cleanup.done(self.eng, "cnope", "x")

    def test_the_summary_line_is_empty_when_nothing_is_outstanding(self):
        self.assertEqual("", cleanup.summary_line(self.eng))
        cleanup.add(self.eng, "vk0", "chat 71", "")
        self.assertIn("CLEANUP: 1 object(s)", cleanup.summary_line(self.eng))


class Gates(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.targets = root / "Targets"
        self.eng = self.targets / "plat" / "prog"
        (self.eng / "leads").mkdir(parents=True)
        (self.eng / "scope.md").write_text("# scope\n- *.example.test\n")
        (self.eng / "profile.json").write_text(json.dumps({"hunt_agents": 2}))
        (self.eng / "leads" / "articles.md").write_text(
            "# Article editor stored render\n\n**Status:** REFUTED (2026-11-21) — escaped\n")
        self.mem = root / "hunt-memory"
        self.mem.mkdir()
        self.sid = "sess-cleanup"
        rl = root / "rl.json"
        rl.write_text("{}")
        self.env = dict(os.environ, CBH_TARGETS_ROOT=str(self.targets),
                        CBH_MEMORY_DIR=str(self.mem), CBH_AGENT="claude",
                        CBH_CAIDO_AUTOSTART="off", CBH_CLAUDE_RL_CACHE=str(rl))
        for k in ("CBH_PROJECT", "CBH_HUNT_MODE", "CBH_HUNT_ARM"):
            self.env.pop(k, None)
        self.transcript = root / "projects" / f"{self.sid}.jsonl"
        self.transcript.parent.mkdir(parents=True)
        self.transcript.write_text("")
        r = subprocess.run([sys.executable, "-c",
                            "import sys; sys.path.insert(0, %r); import hunt_mode as h;"
                            "h.arm(%r, 'test', project_dir=%r)"
                            % (str(REPO / "engine"), self.sid, str(self.eng))],
                           env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(0, r.returncode, r.stderr)

    def _hook(self, script: str, payload: dict) -> subprocess.CompletedProcess:
        payload = dict({"session_id": self.sid, "transcript_path": str(self.transcript),
                        "cwd": str(self.eng)}, **payload)
        return subprocess.run([sys.executable, str(REPO / "scripts" / script)],
                              input=json.dumps(payload), capture_output=True, text=True,
                              env=self.env, cwd=str(self.eng), timeout=120)

    def _spawn(self, prompt: str) -> str:
        r = self._hook("agent-gate.py", {
            "hook_event_name": "PreToolUse", "tool_name": "Agent",
            "tool_input": {"subagent_type": "deep-hunter", "description": "x", "prompt": prompt}})
        self.assertEqual(0, r.returncode, r.stderr)
        out = r.stdout.strip()
        return json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out else "allow"

    def test_a_cleanup_lane_on_a_closed_lead_goes_through(self):
        self.assertEqual("deny", self._spawn("Engagement plat/prog. Lane: leads/articles.md"))
        cleanup.add(self.eng, "vk1", "article social.example/@x", "editor UI", lead="leads/articles.md")
        self.assertEqual("allow", self._spawn(cleanup.brief(self.eng)))

    def test_the_stop_gate_names_the_outstanding_cleanup(self):
        cleanup.add(self.eng, "vk1", "article social.example/@x", "editor UI")
        r = self._hook("hunt-stop-gate.py", {"hook_event_name": "Stop"})
        self.assertEqual(0, r.returncode, r.stderr)
        reason = json.loads(r.stdout)["reason"]
        self.assertIn("CLEANUP: 1 object(s)", reason.splitlines()[0])
        self.assertIn("cbh cleanup brief prog", reason)


if __name__ == "__main__":
    unittest.main()
