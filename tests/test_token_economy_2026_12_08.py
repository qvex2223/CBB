"""Token-economy changes of 2026-12-08, measured on session a159e3bf (webmail1, 2026-12-07).

1. agent-gate: the orchestrator's half of the doctrine moved to docs/orchestrator.md, so a
   spawn in an armed hunt needs that file read since the last compaction.
2. Skills: the full TRIGGER/SKIP text lives in `routing:`; `description:` is short, and
   every routing reader must still see the full text.
3. AGENTS.md lost no line in the split.
"""
import importlib.util
import json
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
