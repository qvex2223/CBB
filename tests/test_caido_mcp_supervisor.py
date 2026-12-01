"""runtime/caido-mcp.mjs survives its server dying (session a88836f2, 2026-11-30).

The Caido MCP server process died silently mid-hunt; the wrapper exited with it, Claude
Code showed `Connection closed`, and the tools stayed dead for the rest of the session.
The wrapper now answers the in-flight call with an error, logs the exit, respawns the
server, replays the client's handshake and forwards what arrived meanwhile.
"""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FIX = REPO / "tests" / "fixtures" / "caido_mcp"


@unittest.skipUnless(shutil.which("node"), "node not installed")
@unittest.skipUnless((REPO / "runtime" / "inline-gate.mjs").exists(),
                     "runtime/ helpers (inline-gate.mjs, client.mjs) are local-only")
class Supervisor(unittest.TestCase):
    def test_server_death_is_survived_and_logged(self):
        mem = Path(tempfile.mkdtemp())
        p = subprocess.run(["node", str(FIX / "drive.mjs"), str(REPO / "runtime" / "caido-mcp.mjs"),
                            str(FIX / "fake-server.mjs"), str(mem)],
                           capture_output=True, text=True, timeout=60, cwd=REPO)
        self.assertIn("PASS", p.stdout, p.stdout + p.stderr)
        log = (mem / "caido-mcp-exits.jsonl").read_text()
        self.assertIn('"signal":"SIGKILL"', log)
        self.assertIn('"in_flight":["tools/call"]', log)


if __name__ == "__main__":
    unittest.main()
