"""engine/caido_db.py reads Caido's store in place, read-only, with the real join.

2026-11-30: lanes copied the 6.5 GB raw store into /tmp (EDQUOT) and guessed the schema
(`no such column: body_position` on the wrong table).
"""
import gzip
import io
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
import caido_db  # noqa: E402


def _store():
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
    req = b"GET /api/me?x=1 HTTP/1.1\r\nHost: a.example\r\n\r\n"
    body = gzip.compress(b'{"email":"cbhmarker7731@example.test"}')
    head = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"
    r.execute("INSERT INTO requests_raw VALUES (10,?, 'none','proxy',NULL,?)", (req, len(req)))
    r.execute("INSERT INTO responses_raw VALUES (20,?, 'none','proxy',NULL,?)", (head + body, len(head)))
    m.execute("INSERT INTO responses VALUES (2,200,20,?)", (len(head + body),))
    m.execute("INSERT INTO requests VALUES (1,'a.example','GET','/api/me',0,443,10,1,'x=1',NULL,"
              "'proxy',2,1796000000000)")
    m.commit(); r.commit(); m.close(); r.close()
    return d


def run(*argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        caido_db.main(list(argv))
    return buf.getvalue()


class CaidoDb(unittest.TestCase):
    def setUp(self):
        self.d = _store()
        self.before = {p.name: p.stat().st_mtime_ns for p in self.d.iterdir()}

    def test_list_show_grep(self):
        out = run("--project-dir", str(self.d), "list", "--host", "a.example")
        self.assertIn("https://a.example/api/me?x=1", out)
        out = run("--project-dir", str(self.d), "show", "1", "--response", "--body", "--decode")
        self.assertIn("cbhmarker7731@example.test", out)
        self.assertIn("gunzipped", out)
        out = run("--project-dir", str(self.d), "grep", "cbhmarker7731", "--decode")
        self.assertIn("a.example/api/me", out)

    def test_store_is_never_written_or_copied(self):
        run("--project-dir", str(self.d), "list")
        run("--project-dir", str(self.d), "show", "1")
        after = {p.name: p.stat().st_mtime_ns for p in self.d.iterdir()}
        self.assertEqual({k: v for k, v in after.items() if k in self.before}, self.before)
        self.assertEqual(sorted(p.name for p in self.d.iterdir()
                                if not p.name.endswith(("-wal", "-shm"))),
                         ["database.caido", "database_raw.caido"])

    def test_write_is_refused_by_the_connection(self):
        con = caido_db._ro(self.d / "database.caido")
        with self.assertRaises(sqlite3.OperationalError):
            con.execute("DELETE FROM requests")


if __name__ == "__main__":
    unittest.main()
