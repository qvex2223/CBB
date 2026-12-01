"""Fixes from the 2026-11-30 mail hunt review (session a88836f2), each pinned to its failure.

  * control-guard: `pkill -f '<pat>'` whose pattern matches its own `bash -c` line
  * funnel_resolve / path-hint: a missing funnel path answered from the record
  * lead_queue reopen: free once, then needs --again
  * memory: audit keeps more generations, rotation is serialised, audit_files() lists them all
  * bbcurl: one retry on curl exit 6/7
"""
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


CG = _load("control_guard_t", ROOT / "scripts" / "control-guard.py")
PK = "p" + "kill"     # keep the live guard from reading this file's own command lines


class SelfKill(unittest.TestCase):
    def hz(self, c, scan=None):
        return bool(CG.self_kill_hazard(c, scan))

    def test_pattern_matching_own_line_is_refused(self):
        self.assertTrue(self.hz(f"{PK} -f 'grep -roh' 2>/dev/null; echo done"))
        self.assertTrue(self.hz(f"{PK} -9 -f firefox-esr"))
        self.assertTrue(self.hz(f"sleep 1; {PK} -u qvex -f 'node .*mcp'; ls"))

    def test_safe_shapes_pass(self):
        self.assertFalse(self.hz(f"{PK} -f '[g]rep -roh'"))
        self.assertFalse(self.hz(f"{PK} chrome"))                 # no -f: process name only
        self.assertFalse(self.hz(f"{PK} -fx 'python3 x.py'"))     # exact whole-cmdline match
        self.assertFalse(self.hz(f"echo {PK} -f foo"))            # an argument, not a command

    def test_heredoc_body_is_not_a_command(self):
        cmd = f"cat > x.md <<'E'\n{PK} -f 'grep -roh'\nE\n"
        self.assertFalse(self.hz(cmd, "cat > x.md <<'E'\nE\n"))

    def test_message_offers_the_bracket_form(self):
        self.assertIn("[g]rep -roh", CG.self_kill_hazard(f"{PK} -f 'grep -roh'"))


class FunnelResolve(unittest.TestCase):
    def setUp(self):
        self.eng = pathlib.Path(tempfile.mkdtemp()) / "Targets" / "p" / "e"
        for t in ("leads", "primitives", "findings"):
            (self.eng / t).mkdir(parents=True)
        (self.eng / "scope.md").write_text("# s\n")
        (self.eng / "primitives" / "verb-policy.md").write_text(
            "# P\n\n**Chain:** needs `account` · gives `route-map`\n")
        (self.eng / "primitives" / "anchor-ping-1796040190.md").write_text("# demoted\n")
        (self.eng / "leads" / "uses-it.md").write_text("see primitives/route-map.md\n")

    def test_capability_slug(self):
        import funnel_resolve as FR
        kinds = dict(FR.resolve(self.eng, "primitives/route-map.md"))
        self.assertIn("capability", kinds)
        self.assertIn("primitives/verb-policy.md", str(kinds["capability"]))

    def test_demote_rename(self):
        import funnel_resolve as FR
        kinds = dict(FR.resolve(self.eng, "primitives/anchor-ping.md"))
        self.assertIn("renamed", kinds)

    def test_path_hint_hook(self):
        ev = {"tool_name": "Bash", "cwd": str(self.eng),
              "tool_error": "wc: primitives/route-map.md: No such file or directory"}
        p = subprocess.run([sys.executable, str(ROOT / "scripts" / "path-hint.py")],
                           input=json.dumps(ev), capture_output=True, text=True)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("primitives/verb-policy.md", p.stderr)

    def test_path_hint_silent_on_unrelated(self):
        ev = {"tool_name": "Bash", "cwd": str(self.eng), "tool_error": "ls: x: No such file"}
        p = subprocess.run([sys.executable, str(ROOT / "scripts" / "path-hint.py")],
                           input=json.dumps(ev), capture_output=True, text=True)
        self.assertEqual((p.returncode, p.stderr), (0, ""))


class ReopenLimit(unittest.TestCase):
    def _run(self, text, *extra):
        t = pathlib.Path(tempfile.mkdtemp())
        e = t / "Targets" / "p" / "e"
        (e / "leads").mkdir(parents=True)
        (e / "scope.md").write_text("# s\n")
        f = e / "leads" / "x.md"
        f.write_text(text)
        env = dict(os.environ, CBH_TARGETS_ROOT=str(t / "Targets"), CBH_MEMORY_DIR=str(t / "mem"))
        p = subprocess.run([sys.executable, str(ROOT / "engine" / "lead_queue.py"), "reopen", str(f),
                            "--note", "n", *extra], capture_output=True, text=True, env=env)
        return p, f.read_text()

    def test_first_reopen_is_free(self):
        p, body = self._run("# L\n\n**Status:** REFUTED (2026-11-29) — x\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("STALLED", body)

    def test_stalled_banners_do_not_count(self):
        p, _ = self._run("# L\n\n**Status:** STALLED (2026-11-30) — a\n\n"
                         "Previous status: REFUTED (2026-11-29) — b\n")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_second_target_verdict_needs_again(self):
        txt = ("# L\n\n**Status:** EXHAUSTED (2026-11-30) — a\n\n"
               "Previous status: REFUTED (2026-11-29) — b\n")
        p, body = self._run(txt)
        self.assertEqual(p.returncode, 2)
        self.assertNotIn("STALLED", body)
        p, body = self._run(txt, "--again", "new parameter in bundle v2")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("NEW: new parameter in bundle v2", body)


class AuditRetention(unittest.TestCase):
    def test_audit_keeps_more_generations_and_lists_them(self):
        import memory
        d = pathlib.Path(tempfile.mkdtemp())
        m = memory.Memory(d, max_mb=0.0001)
        for i in range(8):
            m.audit({"source": "t", "urls": [f"https://x.example/{i}/" + "a" * 120]})
        files = memory.audit_files(d)
        self.assertGreater(len(files), 4)              # more than the old .1-.3
        self.assertEqual(files[0].name, "audit.jsonl")
        import audit_query
        self.assertEqual(sum(1 for _ in audit_query.rows(d)), 8)

    def test_other_files_keep_the_default(self):
        import memory
        d = pathlib.Path(tempfile.mkdtemp())
        m = memory.Memory(d, max_mb=0.0001)
        for i in range(8):
            m._append("journal.jsonl", {"i": i})        # noqa: SLF001
        self.assertLessEqual(len(list(d.glob("journal.jsonl.*"))), memory.DEFAULT_KEEP)


class BbcurlRetry(unittest.TestCase):
    def test_connect_refused_is_retried_once_and_recorded(self):
        t = pathlib.Path(tempfile.mkdtemp())
        e = t / "Targets" / "lab" / "demo"
        e.mkdir(parents=True)
        (e / "scope.md").write_text("# scope\n\n## In scope\n- `127.0.0.1`\n")
        (e / "profile.json").write_text('{"min_interval_seconds": 0}')
        env = dict(os.environ, CBH_TARGETS_ROOT=str(t / "Targets"), CBH_MEMORY_DIR=str(t / "mem"),
                   CBH_PROJECT="lab/demo", CBH_CAIDO_AUTOSTART="off")
        p = subprocess.run([str(ROOT / "scripts" / "bbcurl"), "-s", "http://127.0.0.1:9/x"],
                           env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 7)
        self.assertEqual(p.stderr.count("retrying once"), 1)
        row = json.loads((t / "mem" / "audit.jsonl").read_text().splitlines()[-1])
        self.assertEqual(row.get("retried_after_exit"), 7)


AG = _load("agent_gate_t", ROOT / "scripts" / "agent-gate.py")


class WrongPathSpawn(unittest.TestCase):
    def setUp(self):
        self.eng = pathlib.Path(tempfile.mkdtemp()) / "Targets" / "p" / "e"
        (self.eng / "primitives").mkdir(parents=True)
        (self.eng / "leads").mkdir()
        (self.eng / "scope.md").write_text("# s\n")
        (self.eng / "primitives" / "verb-policy.md").write_text(
            "# P\n\n**Chain:** needs `account` · gives `route-map`\n")
        (self.eng / "leads" / "real.md").write_text("# L\n")

    def test_brief_with_no_real_funnel_file_is_denied_with_the_resolution(self):
        out = AG._wrong_paths("Lane: take primitives/route-map.md to proof.", self.eng)  # noqa: SLF001
        self.assertTrue(out)
        self.assertIn("primitives/verb-policy.md", out[0])

    def test_brief_with_one_real_file_spawns(self):
        self.assertEqual(AG._wrong_paths(                                             # noqa: SLF001
            "Lane: leads/real.md. Background: primitives/route-map.md.", self.eng), [])

    def test_create_context_is_not_a_wrong_path(self):
        self.assertEqual(AG._wrong_paths(                                             # noqa: SLF001
            "If proven, write primitives/route-map.md with the chain line.", self.eng), [])


class LaneStartContext(unittest.TestCase):
    def test_shared_host_and_missing_path_reach_the_worker(self):
        import time
        t = pathlib.Path(tempfile.mkdtemp())
        sub = t / "sess" / "subagents"
        sub.mkdir(parents=True)

        def lane(aid, text, desc):
            (sub / f"agent-{aid}.jsonl").write_text(json.dumps(
                {"type": "user", "message": {"content": text}}) + "\n")
            (sub / f"agent-{aid}.meta.json").write_text(json.dumps({"description": desc}))

        lane("b1", "Lane on app.workspace.example.ru — the share flow.", "share lane")
        lane("a1", "Lane on app.workspace.example.ru: invite flow. See primitives/gone.md", "mine")
        ev = {"agent_id": "a1", "agent_type": "deep-hunter", "session_id": "sess",
              "transcript_path": str(t / "sess.jsonl"), "cwd": str(t)}
        p = subprocess.run([sys.executable, str(ROOT / "scripts" / "lane-start-context.py")],
                           input=json.dumps(ev), capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 0)
        ctx = json.loads(p.stdout)["hookSpecificOutput"]["additionalContext"]
        self.assertIn("app.workspace.example.ru", ctx)
        self.assertIn("share lane", ctx)

    def test_non_role_agent_gets_nothing(self):
        ev = {"agent_id": "x", "agent_type": "general-purpose", "session_id": "s",
              "transcript_path": "/nonexistent/s.jsonl"}
        p = subprocess.run([sys.executable, str(ROOT / "scripts" / "lane-start-context.py")],
                           input=json.dumps(ev), capture_output=True, text=True)
        self.assertEqual((p.returncode, p.stdout), (0, ""))


if __name__ == "__main__":
    unittest.main()
