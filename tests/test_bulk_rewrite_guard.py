"""control-guard: a bulk rewrite with an unguarded needle, and copies of Caido's database.

Incident 2026-11-30 (standoff365/webmail1, session a88836f2): a redaction step built its
needle from an extraction that matched nothing, so T=''. `grep -rl -- "$T"` then listed
every file under hunt-memory/ and the engagement, and `bytes.replace(b'', marker)`
rewrote 10 118 of them. The same session copied the 6.5 GB `database_raw.caido` into
/tmp/claude-1000 and filled the quota (EDQUOT), which cost every later command its output.
Both rules bind the orchestrator too, not only workers.

Also pinned here: the 2026-11-30 false positive of the RECORD rule, where a one-file
`sed -i` followed on the next line by a `--note` containing `*` read as a glob wipe.
"""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "control-guard.py"

INCIDENT = (
    "cd /x && S=/tmp/s; T=$(grep -oP '(?<=\"access_token\": \")[0-9a-f]{48}' $S/a2_mint.b | head -1); "
    "HITS=$(grep -rl -- \"$T\" hunt-memory/ Targets/standoff365/webmail1/ 2>/dev/null); "
    "for f in $HITS; do python3 -c \"import sys;p=sys.argv[1];t=sys.argv[2];d=open(p,'rb').read();"
    "open(p,'wb').write(d.replace(t.encode(),b'X'))\" \"$f\" \"$T\"; done")


def denied(cmd, agent_id=None):
    env = dict(os.environ)
    for k in ("CBH_AGENT_ROLE", "GROK_AGENT", "GROK_SESSION_ID"):
        env.pop(k, None)
    env["CBH_AGENT"] = "claude"
    ev = {"tool_name": "Bash", "tool_input": {"command": cmd}}
    if agent_id:
        ev["agent_id"] = agent_id
    p = subprocess.run([sys.executable, str(SCRIPT)], input=json.dumps(ev),
                       capture_output=True, text=True, env=env)
    return "deny" in p.stdout


class BulkRewrite(unittest.TestCase):
    def test_the_incident_is_denied_for_orchestrator_and_worker(self):
        self.assertTrue(denied(INCIDENT))
        self.assertTrue(denied(INCIDENT, agent_id="w1"))

    def test_a_guarded_needle_passes(self):
        self.assertFalse(denied(INCIDENT.replace('-- "$T"', '-- "${T:?}"')))
        self.assertFalse(denied(INCIDENT.replace("HITS=", '[ -n "$T" ] || exit 1; HITS=')))
        self.assertFalse(denied(INCIDENT.replace("HITS=", '[ -z "$T" ] && exit 1; HITS=')))

    def test_empty_literal_with_a_writer_is_denied(self):
        self.assertTrue(denied("grep -rl '' Targets/a | xargs sed -i 's/a/b/'"))
        self.assertTrue(denied('rg -l "$X" Targets/a | xargs perl -pi -e "s/$X/Y/g"'))

    def test_read_only_and_non_recursive_pass(self):
        self.assertFalse(denied('grep -rl -- "$T" hunt-memory/ | head'))
        self.assertFalse(denied('grep -l "$T" a.md b.md; sed -i "s/x/y/" a.md'))
        self.assertFalse(denied("cat >> hosts/a.md <<'EOF'\nwe ran grep -rl -- \"$T\" "
                                "and open(p,'wb')\nEOF"))


class CaidoDbCopy(unittest.TestCase):
    def test_copies_are_denied(self):
        self.assertTrue(denied("cp ~/.local/share/caido/projects/p/database_raw.caido /tmp/x/"))
        self.assertTrue(denied("python3 -c \"import shutil;shutil.copy2('/p/database.caido','/t')\""))

    def test_reading_in_place_passes(self):
        self.assertFalse(denied("python3 -I -c \"import sqlite3;sqlite3.connect("
                                "'file:/p/database_raw.caido?mode=ro',uri=True)\""))
        self.assertFalse(denied("cbh caido-db list --host webmail.example"))


class RecordRuleFalsePositive(unittest.TestCase):
    def test_one_file_sed_then_a_star_on_the_next_line_passes(self):
        cmd = ("sed -i 's/a\\[b\\]/c/' primitives/x.md\n"
               "cbh leads close leads/y.md --as exhausted --note \"window.__cbhr* empty\"")
        self.assertFalse(denied(cmd, agent_id="w1"))

    def test_real_glob_wipes_still_denied(self):
        self.assertTrue(denied("sed -i 's/a/b/' leads/*.md", agent_id="w1"))
        self.assertTrue(denied("rm -f hosts/*.md", agent_id="w1"))


if __name__ == "__main__":
    unittest.main()
