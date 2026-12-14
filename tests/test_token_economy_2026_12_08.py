"""Token-economy changes of 2026-12-08, measured on session a159e3bf (webmail1, 2026-12-07).

1. agent-gate: the orchestrator's half of the doctrine moved to docs/orchestrator.md, so a
   spawn in an armed hunt needs that file read since the last compaction.
2. Skills: the full TRIGGER/SKIP text lives in `routing:`; `description:` is short, and
   every routing reader must still see the full text.
3. AGENTS.md lost no line in the split.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


AG = _load("agent_gate_tok", ROOT / "scripts" / "agent-gate.py")


def _row(kind, **kw):
    return json.dumps(dict({"type": kind}, **kw))


def _tool(name, inp):
    return _row("assistant", message={"content": [{"type": "tool_use", "name": name, "input": inp}]})


BOUNDARY = _row("system", subtype="compact_boundary", content="Conversation compacted")


class DoctrineRead(unittest.TestCase):
    def tx(self, *rows):
        d = tempfile.mkdtemp()
        p = Path(d) / "s.jsonl"
        p.write_text("\n".join(rows) + "\n")
        return str(p)

    def test_never_read_is_denied(self):
        self.assertFalse(AG._doctrine_read(self.tx(_row("user", message={"content": "go"}),
                                                   _tool("Bash", {"command": "cbh leads"}))))

    def test_cat_counts(self):
        self.assertTrue(AG._doctrine_read(self.tx(_tool("Bash", {"command": "cat docs/orchestrator.md"}))))

    def test_read_tool_counts(self):
        self.assertTrue(AG._doctrine_read(self.tx(
            _tool("Read", {"file_path": "/home/x/BugHunter/docs/orchestrator.md"}))))

    def test_compaction_voids_an_earlier_read(self):
        self.assertFalse(AG._doctrine_read(self.tx(
            _tool("Bash", {"command": "cat docs/orchestrator.md"}), BOUNDARY,
            _tool("Bash", {"command": "cbh autohunt"}))))

    def test_read_after_compaction_counts(self):
        self.assertTrue(AG._doctrine_read(self.tx(
            BOUNDARY, _tool("Bash", {"command": "sed -n 1,400p docs/orchestrator.md"}))))

    def test_a_brief_naming_the_file_is_not_a_read(self):
        self.assertFalse(AG._doctrine_read(self.tx(
            _tool("Agent", {"prompt": "see docs/orchestrator.md"}))))

    def test_no_or_empty_transcript_never_blocks(self):
        self.assertTrue(AG._doctrine_read(""))
        self.assertTrue(AG._doctrine_read("/nonexistent/x.jsonl"))
        self.assertTrue(AG._doctrine_read(self.tx("")))


class SkillRouting(unittest.TestCase):
    def test_splitter_is_applied_and_idempotent(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "split_skill_routing.py"), "--check"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_routing_readers_see_the_full_text(self):
        sys.path.insert(0, str(ROOT / "engine"))
        import skill_graph
        sk = skill_graph.load_skills()["hunt-xss"]
        self.assertIn("collaborative content", sk["trigger"])
        self.assertIn("Service Worker", sk["skip"])
        idx = json.loads((ROOT / "cbh" / "data" / "skill_index.json").read_text())
        self.assertIn("collaborative content", idx["skills"]["hunt-xss"])

    def test_descriptions_stay_short(self):
        total = 0
        for f in (ROOT / "skills").glob("*/SKILL.md"):
            fm = f.read_text().split("\n---", 1)[0]
            line = next(l for l in fm.splitlines() if l.startswith("description:"))
            self.assertLess(len(line), 320, f)
            total += len(line)
        self.assertLess(total, 20000)


class DoctrineSplit(unittest.TestCase):
    def test_orchestrator_half_exists_and_is_pointed_at(self):
        orch = (ROOT / "docs" / "orchestrator.md").read_text()
        agents = (ROOT / "AGENTS.md").read_text()
        for marker in ("**Crew:**", "**One wave at a time", "## Commands worth knowing",
                       "**A question to the operator"):
            self.assertIn(marker, orch)
            self.assertNotIn(marker, agents)
        self.assertIn("cat docs/orchestrator.md", agents)
        for marker in ("## Safety floor", "**Funnel:**", "**The class of a claim", "**Browser**"):
            self.assertIn(marker, agents)


if __name__ == "__main__":
    unittest.main()


class StopGateLetsWorkersStop(unittest.TestCase):
    """A headless worker under an armed shell must not be held by continuous mode."""

    def _run(self, role):
        import json as _j
        import os as _o
        import subprocess as _s
        env = dict(_o.environ, CBH_HUNT_MODE="on", CBH_PROJECT="hackerone/foodapp")
        env.pop("CBH_AGENT_ROLE", None)
        if role:
            env["CBH_AGENT_ROLE"] = role
        ev = {"hook_event_name": "Stop", "session_id": "test-worker-stop",
              "cwd": str(ROOT / "Targets" / "hackerone" / "foodapp"), "transcript_path": ""}
        p = _s.run([sys.executable, str(ROOT / "scripts" / "hunt-stop-gate.py")],
                   input=_j.dumps(ev), capture_output=True, text=True, env=env, timeout=60)
        return p.stdout

    def test_worker_is_allowed_to_stop(self):
        self.assertNotIn('"block"', self._run("worker"))


class SessionBriefIsShortForWorkers(unittest.TestCase):
    """A headless worker's SessionStart brief must not call it the orchestrator or read out
    another programme's queue (2026-12-08)."""

    def test_worker_brief_has_no_crew_or_queue(self):
        env = dict(os.environ, CBH_PROJECT="hackerone/foodapp", CBH_AGENT_ROLE="worker")
        out = subprocess.run([sys.executable, str(ROOT / "scripts" / "session-brief.py")],
                             input="{}", capture_output=True, text=True, env=env,
                             cwd=ROOT, timeout=60).stdout
        if "Engagement:" not in out:
            self.skipTest("engagement hackerone/foodapp not present in this checkout")
        for word in ("CREW", "DECISION", "OPERATOR QUEUE", "GRINDING"):
            self.assertNotIn(word, out)


class WsProbeSendsTheMandate(unittest.TestCase):
    """scripts/ws-probe put no programme header on the handshake and audited every row as
    `cloudco` (found by a calibration lane on hackerone/foodapp, 2026-12-08)."""

    def test_handshake_carries_required_headers_and_audit_names_the_engagement(self):
        import importlib.machinery
        from unittest import mock
        loader = importlib.machinery.SourceFileLoader("ws_probe", str(ROOT / "scripts" / "ws-probe"))
        spec = importlib.util.spec_from_loader("ws_probe", loader)
        wp = importlib.util.module_from_spec(spec)
        # Another test module may have imported a non-package `engine`; ws-probe needs the
        # repo's `engine/` package, so load it with that name cleared and the repo first.
        # `engine/` has no __init__.py, so it is a namespace package, and a namespace package
        # loses to any `engine.py` on the path: drop the engine/ dir entries while loading.
        saved = sys.modules.pop("engine", None)
        old_path = list(sys.path)
        sys.path[:] = [str(ROOT)] + [x for x in old_path
                                     if Path(x or ".").resolve() != (ROOT / "engine").resolve()]
        try:
            loader.exec_module(wp)
        finally:
            sys.path[:] = old_path
            sys.modules.pop("engine", None)
            if saved is not None:
                sys.modules["engine"] = saved

        class Eng:
            name = "prog"
            required_headers = {"X-Research": "me"}
            required_cookies = {"bb": "me"}
            def wait_turn(self):
                pass

        sent, rows = [], []

        class Sock:
            def sendall(self, b):
                sent.append(b.decode())
            def recv(self, n):
                return b"HTTP/1.1 403 Forbidden\r\n\r\n"

        class Ctx:
            def wrap_socket(self, raw, server_hostname=None):
                return Sock()

        class Mem:
            def audit(self, row):
                rows.append(row)

        argv = ["ws-probe", "--host", "a.example", "--path", "/ws", "--cookie", "own=1"]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(wp, "_project", lambda: Path("/x/prog")), \
             mock.patch.object(wp, "scope_check", lambda h, p: h), \
             mock.patch.object(wp, "Engagement", lambda p: Eng()), \
             mock.patch.object(wp, "Memory", Mem), \
             mock.patch.object(wp.socket, "create_connection", lambda *a, **k: object()), \
             mock.patch.object(wp.ssl, "create_default_context", lambda: Ctx()):
            wp.main()
        self.assertIn("X-Research: me\r\n", sent[0])
        self.assertIn("Cookie: own=1; bb=me\r\n", sent[0])
        self.assertEqual(rows[0]["engagement"], "prog")


