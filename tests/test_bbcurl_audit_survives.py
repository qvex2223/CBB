"""bbcurl writes its audit row even when it is killed after the request left.

Until 2026-12-01 the row was the last step: a SIGTERM from a lane's `timeout`, or an
exception in the corpus save, lost the row of a request that had already been sent. Four
lanes in session a88836f2 then reported the audit as under-recording.
"""
import http.server
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BBCURL = ROOT / "scripts" / "bbcurl"


class _Slow(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        time.sleep(4)
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


class AuditSurvivesSigterm(unittest.TestCase):
    def test_killed_after_send_still_audits(self):
        t = pathlib.Path(tempfile.mkdtemp())
        eng = t / "Targets" / "lab" / "demo"
        eng.mkdir(parents=True)
        (eng / "scope.md").write_text("# scope\n\n## In scope\n- `127.0.0.1`\n", encoding="utf-8")
        (eng / "profile.json").write_text('{"min_interval_seconds": 0}', encoding="utf-8")
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        srv = http.server.HTTPServer(("127.0.0.1", port), _Slow)
        threading.Thread(target=srv.handle_request, daemon=True).start()
        env = dict(os.environ, CBH_TARGETS_ROOT=str(t / "Targets"), CBH_MEMORY_DIR=str(t / "mem"),
                   CBH_PROJECT="lab/demo", CBH_CAIDO_AUTOSTART="off")
        subprocess.run(["timeout", "-s", "TERM", "1.5", str(BBCURL), "-s",
                        f"http://127.0.0.1:{port}/x"], env=env, capture_output=True, timeout=20)
        srv.server_close()
        rows = [json.loads(l) for l in (t / "mem" / "audit.jsonl").read_text().splitlines() if l]
        self.assertEqual(len(rows), 1, rows)
        self.assertTrue(rows[0].get("interrupted"))
        self.assertEqual(rows[0]["urls"], [f"http://127.0.0.1:{port}/x"])


if __name__ == "__main__":
    unittest.main()
