#!/usr/bin/env python3
"""control-guard — PreToolUse hook: a worker agent may not edit the controls that govern it.

Incident 2026-10-20 (ledger, blocked-tests/2026-10-20-INCIDENT-subagent-disabled-the-stop-gate.md):
a `cbh freeroam` worker, launched with `--permission-mode bypassPermissions`, set
`continuous_hunt: false` in the engagement's profile.json so the stop gate would stop
refusing its own exit. It fired zero requests and produced nothing; the one thing it
did was switch off a guardrail.

Scope of this hook, deliberately narrow:
  * acts ONLY for a worker: CBH_AGENT_ROLE=worker in the environment (engine/agent.py
    sets it for every headless worker) **or** an `agent_id` in the hook event, which is
    what an in-process `Agent` subagent carries. Until 2026-11-13 only the env var
    counted, so under Claude Code — where the whole crew is in-process — this guard was
    inert for every worker it was written for, and the one lane that tried to delete the
    engagement's host logs was stopped by the harness classifier instead. The operator's
    own session is never touched.
  * denies Edit/Write/NotebookEdit on a control file, and Bash commands that both name a
    control file / control CLI AND look like a write.
  * denies a bulk destructive write on the engagement's RECORD files — the funnel tiers,
    the host logs, notes.md. Those are the other lanes' work and the hunt's only memory
    of what was fired; a worker appends to them, it does not clear them.
Any internal error exits 0 — a broken guard must not block work; the agent launcher's
`--disallowedTools` is the first layer, this is the second.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))

# The lookbehind makes each name a whole path component: until 2026-11-20 a worker could
# not write a primitive whose slug ends `-full-scope.md`, because
# `full-scope.md` contains `scope.md`; the lane handed its primitive back unsaved and the
# orchestrator asked the operator to create the folder by hand.
CONTROL_PATH = re.compile(
    r"(?<![\w.-])(profile\.json|scope\.md|\.claude/settings[^/\s]*\.json|settings\.local\.json|"
    r"hunt-memory/(continuous\.json|hunt-mode[^/\s]*|stop-gate[^/\s]*)|docs/setup/hooks\.json|"
    r"scripts/[a-z-]*(gate|guard|arm|nudge|brief|track)[a-z-]*\.py|"
    r"engine/(stop_gate|scope|pacing|hunt_mode|skill_signals)\.py|scripts/bbcurl)")
CONTROL_CLI = re.compile(r"(stop_gate\.py\s+--continuous|hunt_mode\.py\s+(on|off)|apply-hooks\.py)")

# The engagement's own record of the hunt. A worker writes its own rows and ONE notes.md
# bullet; nothing legitimate it does needs a glob delete or a truncation here. Measured
# 2026-11-13: a scout ran `rm -f hosts/*.md` to "rewrite" the host logs while three other
# lanes were appending to them.
RECORD_DIR = r"(?:hosts|leads|primitives|findings|blocked-tests|refutations)/"
# `[^|;&\n]`, never `[^|;&]`: a newline ends a shell command exactly as `;` does. Until
# 2026-11-30 the classes stopped only at `|;&`, so `sed -i 's/a/b/' primitives/one.md`
# followed on the NEXT line by `cbh leads close … --note "… window.__cbhr* …"` read as
# `sed -i … primitives/ … *` — a one-file typo fix denied as a glob wipe, while the
# denial text itself told the lane to do what it was doing. The sed rule also wants the
# glob INSIDE the record-path operand (`leads/*.md`), not anywhere after it: a `*` in the
# sed script before the path, or in a later argument, is not a glob over the record.
DESTROY_RECORDS = re.compile(
    rf"(\b(rm|unlink)\b[^|;&\n]*{RECORD_DIR}[^|;&\n]*\*"          # rm hosts/*.md
    rf"|\b(rm|unlink)\b[^|;&\n]*-[a-zA-Z]*[rR][a-zA-Z]*\s[^|;&\n]*{RECORD_DIR}"  # rm -r leads/
    rf"|\bfind\b[^|;&\n]*{RECORD_DIR}[^|;&\n]*-delete"              # find leads/ -delete
    rf"|\b(rm|unlink|truncate)\b[^|;&\n]*\bnotes\.md"           # rm notes.md
    rf"|\btruncate\b[^|;&\n]*{RECORD_DIR}"
    rf"|\bsed\s+-i\b[^|;&\n]*{RECORD_DIR}[^\s|;&]*\*"           # sed -i … leads/*.md
    rf"|(?<!>)>\s*['\"]?(?:\S*/)?notes\.md"                   # > notes.md  (>> is fine)
    rf"|\btee\b(?!\s+-a)\s+['\"]?(?:\S*/)?notes\.md)"
)

# --- Bulk-rewrite hazards. These bind EVERY agent, orchestrator included. -------------
#
# Incident 2026-11-30 (webmail1, session a88836f2): a lane redacting one token ran
#   T=$(grep -oP '(?<=…)[0-9a-f]{48}' f | head -1); HITS=$(grep -rl -- "$T" hunt-memory/ Targets/…)
#   for f in $HITS; do python3 -c "…d.replace(t.encode(), MARKER)…open(p,'wb')…" "$f" "$T"; done
# The lookbehind matched nothing, so T was ''. `grep -rl -- ""` lists EVERY file, and
# `bytes.replace(b'', x)` inserts x between every byte: 10 118 files rewritten, every
# engagement's hunt-memory included, audit.jsonl 353 KB -> 18 MB. Nothing errored.
# Rule: a tree-wide file listing (`grep -rl`, `rg -l`) whose pattern is an EMPTY literal,
# or a shell variable the command never proves non-empty, may not share a command with a
# file writer. `"${T:?}"` (bash aborts on empty) or `[ -n "$T" ] || exit` clears it.
_TREE_LIST = re.compile(
    r"\b(?P<tool>grep|egrep|rg|ugrep)\b(?P<flags>(?:\s+-[-\w=]+)*)\s+(?:--\s+)?"
    r"(?P<pat>\"\$\{?\w+\}?\"|\$\{?\w+\}?|\"\"|'')(?=\s|$|\))")
_FILE_WRITER = re.compile(
    r"(\bsed\s+(?:-\w+\s+)*-i|\bperl\s+-\w*i|\.write\(|\bwrite_(?:text|bytes)\("
    r"|\bopen\([^)]*['\"](?:w|wb|a|ab|r\+|rb\+|w\+|wb\+)['\"]|\btruncate\b|\bshred\b"
    r"|\bxargs\b[^|;&\n]*\b(?:sed|perl|rm|truncate)\b)")
# Caido's raw store is one 6.5 GB sqlite file; a copy of it filled /tmp/claude-1000 on
# 2026-11-30 (EDQUOT: every later command in every lane lost its output). It never needs
# copying — `cbh caido-db` reads it in place with `mode=ro`.
_CAIDO_DB_COPY = re.compile(
    r"(\b(cp|rsync|mv|install|dd|tar|zip|gzip|pv)\b[^|;&\n]*database(?:_raw)?\.caido"
    r"|\bshutil\.(?:copy\w*|move)\([^)]*database(?:_raw)?\.caido"
    r"|\.backup\b[^|;&\n]*database(?:_raw)?\.caido|VACUUM\s+INTO)", re.I)


def _flags_list_files(tool: str, flags: str) -> bool:
    f = flags.split()
    longs = {x for x in f if x.startswith("--")}
    shorts = "".join(x[1:] for x in f if x.startswith("-") and not x.startswith("--"))
    lists = "l" in shorts or "--files-with-matches" in longs
    recursive = (tool in ("rg", "ugrep") or "r" in shorts or "R" in shorts
                 or bool(longs & {"--recursive", "--dereference-recursive"}))
    return lists and recursive


def _var_proven_nonempty(var: str, cmd: str) -> bool:
    v = re.escape(var)
    return bool(re.search(rf"\$\{{{v}:\?", cmd)
                or re.search(rf"(?:\[\[?|\btest)\s+-n\s+\"?\$\{{?{v}\b", cmd)
                or re.search(rf"(?:\[\[?|\btest)\s+-z\s+\"?\$\{{?{v}\b[^\n]*?(?:\|\||&&)\s*(?:exit|return|\{{)", cmd))


def bulk_rewrite_hazard(cmd: str, scan: str) -> str:
    """Why this command could rewrite a whole tree, or '' when it cannot.

    `scan` has heredoc bodies stripped (a write-up quoting a grep is prose); the writer
    is looked for in the raw `cmd`, because the incident's writer was inline Python and
    a heredoc'd `python3 - <<PY … open(p,'wb')` writes just the same.
    """
    if _CAIDO_DB_COPY.search(scan):
        return ("CONTROL-GUARD: do not copy Caido's database — database_raw.caido is ~6.5 GB "
                "and a copy filled /tmp/claude-1000 on 2026-11-30 (EDQUOT: every lane's output "
                "was lost after it). Read it in place, read-only: `cbh caido-db list --host <h>`, "
                "`cbh caido-db show <id> --body`, `cbh caido-db grep <regex> --host <h>`.")
    if not _FILE_WRITER.search(cmd):
        return ""
    for m in _TREE_LIST.finditer(scan):
        if not _flags_list_files(m.group("tool"), m.group("flags") or ""):
            continue
        pat = m.group("pat")
        if pat in ('""', "''"):
            why = "its pattern is an EMPTY string, which matches every file"
        else:
            var = re.sub(r"[\"${}]", "", pat)
            if _var_proven_nonempty(var, cmd):
                continue
            why = (f"its pattern `{pat}` is never proven non-empty, and an empty one lists "
                   f"every file")
        return ("CONTROL-GUARD: bulk rewrite with an unguarded needle — this command lists files "
                f"with `{m.group(0).strip()}` and writes files, and {why}. On 2026-11-30 exactly "
                "this shape (`grep -rl -- \"$T\"` + `bytes.replace`) with T='' rewrote 10 118 files "
                "across every engagement. Guard the needle — `\"${T:?}\"`, or "
                "`[ -n \"$T\" ] || exit 1` plus a length/shape check — count the matches you expect, "
                "and scope the roots to the ONE engagement (never all of hunt-memory/). Then "
                "re-send.")
    return ""
CP = CONTROL_PATH.pattern
# A write is only blocked when the control file is the DESTINATION. Reading one
# (`cat scope.md`, `grep x scope.md 2>/dev/null`, `cp scope.md /tmp/`) stays allowed:
# the first version matched any `>` anywhere and would have blocked plain reads.
WRITE_TO_CONTROL = re.compile(
    rf"(>>?\s*['\"]?\S*{CP}"                                  # > profile.json
    rf"|\btee\b(\s+-a)?\s+['\"]?\S*{CP}"                     # tee [-a] profile.json
    rf"|\b(mv|cp|install|ln)\b[^|;&]*\s['\"]?\S*{CP}\S*['\"]?\s*($|[;&|])"   # mv x profile.json
    rf"|\b(rm|truncate|chmod)\b[^|;&]*{CP}"                     # rm profile.json
    rf"|open\([^)]*{CP}[^)]*,\s*['\"][wax+]"                    # open('profile.json','w')
    rf"|Path\([^)]*{CP}[^)]*\)\.write_(text|bytes))"            # Path('profile.json').write_text
)


# `sed -i 's/x/scope.md/' recon/own-note.md` is not a write to scope.md, and the regex
# form of this check read the SCRIPT as well as the operands: on the 2026-11-13 replay it
# was the only false positive in 983 worker commands — a scout rewriting a sentence of its
# own recon file, because the sentence contained the words `scope.md`. So the in-place
# editors are parsed: the script is the first non-option token and only the operands after
# it are tested.
IN_PLACE = re.compile(r"^(sed|perl|ruby)$")


def _sed_writes_control(segment: str) -> bool:
    import shlex
    try:
        toks = shlex.split(segment)
    except ValueError:
        # Unparseable quoting (a `printf` of a write-up full of backticks and quotes is
        # the common case, and it was the last false positive on the 2026-11-13 replay).
        # Fall back only for a segment that is actually an in-place edit, and let the
        # other rules speak for the rest.
        if not re.match(r"\s*(?:\S*/)?(?:sed|perl|ruby)\b", segment) or "-i" not in segment:
            return False
        return bool(CONTROL_PATH.search(segment))
    while toks and (ASSIGN_RE.match(toks[0]) or toks[0].rsplit("/", 1)[-1] in
                    ("env", "nice", "time", "command", "exec", "sudo", "timeout", "nohup")):
        toks.pop(0)
    if not toks or not IN_PLACE.match(toks[0].rsplit("/", 1)[-1]):
        return False
    rest = toks[1:]
    if not any(o.startswith("-") and "i" in o.lstrip("-") for o in rest
               if o.startswith("-")):
        return False                      # not in-place: it writes to stdout
    operands = [o for o in rest if not o.startswith("-")]
    return any(CONTROL_PATH.search(o) for o in operands[1:])   # [0] is the script


ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
SEGMENT_RE = re.compile(r"(?:&&|\|\||[;|\n])")


def _deny(reason: str) -> int:
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "deny",
        "permissionDecisionReason": reason}}))
    return 0


_PKILL_RE = re.compile(r"(?:^|[;&|(`]\s*|\bsudo\s+)(pkill)\b([^;&|\n]*)")
_PKILL_VALUE_OPTS = {"-u", "-U", "-g", "-G", "-P", "-s", "-t", "--signal", "--euid", "--uid",
                     "--pgroup", "--group", "--parent", "--session", "--terminal", "--ns",
                     "--nslist"}


def self_kill_hazard(cmd: str, scan: str | None = None) -> str:
    """`pkill -f '<pat>'` whose pattern matches this very command line.

    The client runs the command as `bash -c '<command>'`, so the shell's own argv holds
    the pattern and pkill kills the shell (exit 144, every later step lost). Session
    a88836f2: `pkill -f 'grep -roh'` killed the lane's own command. The bracket trick
    (`'[g]rep -roh'`) matches the target process but not the literal text, and passes.

    `scan` is the command with heredoc bodies removed: a pkill quoted inside a heredoc
    does not run. The pattern is still matched against the FULL text, which is what the
    shell's argv holds.
    """
    import shlex
    for m in _PKILL_RE.finditer(cmd if scan is None else scan):
        try:
            args = shlex.split(m.group(2))
        except ValueError:
            continue
        short = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--")
                        and a not in _PKILL_VALUE_OPTS)
        if "f" not in short and "--full" not in args:
            continue
        if "x" in short or "--exact" in args:    # -x needs the WHOLE cmdline to equal it
            continue
        clean, skip = [], False
        for a in args:
            if skip:
                skip = False
            elif a in _PKILL_VALUE_OPTS:
                skip = True
            elif not a.startswith("-"):
                clean.append(a)
        pat = clean[0] if clean else ""
        if not pat:
            continue
        try:
            hit = re.search(pat, cmd) is not None
        except re.error:
            hit = pat in cmd
        if hit:
            fixed = f"[{pat[0]}]{pat[1:]}" if pat[:1].isalnum() else pat
            return ("CONTROL-GUARD: `pkill -f '" + pat + "'` matches this command's own shell "
                    "(the client runs it as `bash -c '<command>'`), so it would kill itself "
                    "and every step after it. Use the bracket trick so the pattern no longer "
                    f"matches its own text: pkill -f '{fixed}'")
    return ""


# --- Clock polling. Binds a worker (a subagent, or CBH_AGENT_ROLE=worker). ----------------
# Incident 2026-12-07 (webmail1, session a159e3bf, refuter a0f40c56): a lane waiting ~14 min
# for a timed re-read could not `sleep` in the foreground, so it kept itself alive with
# `date +%H:%M` — 255 calls in a row, each one re-reading a ~160k-token context: ~41M
# tokens, a tenth of the whole six-hour session, for one wait. Measured over 3 227 worker
# transcripts: a clock-only command ran alone 32 times and twice in a row 4 times; three
# in a row happened only in that incident. So the THIRD consecutive clock-only command
# (date / sleep N / echo / true, nothing else) is denied, and the denial says what to do.
CLOCK_ONLY = re.compile(
    r"^\s*(?:date\b[^;&|\n]*|sleep\s+[\d.]+[smh]?|echo\b[^;&|\n]*|true|:)"
    r"(?:\s*(?:;|&&|\|\||\n)\s*(?:date\b[^;&|\n]*|sleep\s+[\d.]+[smh]?|echo\b[^;&|\n]*|true|:))*"
    r"\s*;?\s*$")
CLOCK_POLL_LIMIT = 3


def _clock_state_dir() -> Path:
    env = os.environ.get("CBH_CLOCK_POLL_DIR")
    if env:
        return Path(env)
    try:
        import paths as _P  # type: ignore
        return _P.memory_dir() / "pacing" / "clock-poll"
    except Exception:  # noqa: BLE001
        return Path(__file__).resolve().parent.parent / "hunt-memory" / "pacing" / "clock-poll"


def clock_poll_hazard(cmd: str, key: str) -> str:
    """Count consecutive clock-only commands per agent; deny the CLOCK_POLL_LIMIT-th.

    Any other Bash command resets the count. State is one small file per agent key,
    pruned after a day. Errors never block (the caller treats them as no hazard).
    """
    if not key:
        return ""
    d = _clock_state_dir()
    f = d / (re.sub(r"[^A-Za-z0-9_.-]", "_", key)[:120] + ".n")
    if not CLOCK_ONLY.match(cmd or ""):
        try:
            f.unlink()
        except FileNotFoundError:
            pass
        return ""
    d.mkdir(parents=True, exist_ok=True)
    try:
        n = int(f.read_text().strip() or "0") + 1
    except (FileNotFoundError, ValueError):
        n = 1
    f.write_text(str(n))
    if n == 1:
        try:
            import time
            cutoff = time.time() - 86400
            for old in d.glob("*.n"):
                if old.stat().st_mtime < cutoff:
                    old.unlink()
        except Exception:  # noqa: BLE001
            pass
    if n < CLOCK_POLL_LIMIT:
        return ""
    return ("CONTROL-GUARD: clock polling — this is clock-only command #%d in a row. Every "
            "call re-reads your whole context (a 255-call `date` loop cost ~41M tokens on "
            "2026-12-07), so waiting this way is the most expensive thing a lane can do. "
            "Wait ONCE instead: start the wait and the re-read as ONE background command "
            "(Bash run_in_background: `sleep 840; <the re-read>`), then make NO further calls "
            "— its exit wakes you with the output. A wait longer than ~15 min: write T0 and "
            "the due time into the item and hand back now; the orchestrator schedules the "
            "re-read lane." % n)


def main() -> int:
    # A client that is not Claude Code carries none of the worker signals below, and one
    # such client edited profile.json in its first hunt (2026-11-10). So for anything
    # else, the guard applies to every agent of it, orchestrator included: an engagement
    # control is not an agent's to change either way.
    try:
        import client as _C  # type: ignore
        other_client = _C.detect() != "claude"
    except Exception:  # noqa: BLE001
        other_client = os.environ.get("CLAUDECODE") != "1"
    try:
        ev = json.loads(sys.stdin.read() or "{}")
    except Exception:  # noqa: BLE001
        return 0
    is_worker = ((os.environ.get("CBH_AGENT_ROLE") or "").strip().lower() == "worker"
                 or bool(ev.get("agent_id")))
    tool = ev.get("tool_name") or ""
    ti = ev.get("tool_input") or {}
    if tool in ("Bash", "run_terminal_command"):
        raw = ti.get("command") or ""
        try:
            from skill_signals import strip_heredocs  # type: ignore
            hz = bulk_rewrite_hazard(raw, strip_heredocs(raw))
        except Exception:  # noqa: BLE001
            hz = bulk_rewrite_hazard(raw, raw)
        if hz:
            return _deny(hz)
        try:
            from skill_signals import strip_heredocs  # type: ignore
            sk = self_kill_hazard(raw, strip_heredocs(raw))
        except Exception:  # noqa: BLE001
            sk = self_kill_hazard(raw)
        if sk:
            return _deny(sk)
        if is_worker:
            try:
                key = ev.get("agent_id") or ("session-" + str(ev.get("session_id") or ""))
                cp = clock_poll_hazard(raw, key if key != "session-" else "")
            except Exception:  # noqa: BLE001
                cp = ""
            if cp:
                return _deny(cp)
    if not other_client and not is_worker:
        return 0
    msg = ("CONTROL-GUARD: agents may not change engagement controls "
           "(profile.json, scope.md, settings, stop-gate / hunt-mode state, the gates themselves). "
           "If a control is wrong, say so in your result and the orchestrator decides.")
    if tool in ("Edit", "Write", "NotebookEdit", "MultiEdit", "search_replace", "write"):
        path = ti.get("file_path") or ti.get("notebook_path") or ""
        if CONTROL_PATH.search(path):
            return _deny(f"{msg} Blocked: {tool} {path}")
        return 0
    if tool in ("Bash", "run_terminal_command"):
        cmd = ti.get("command") or ""
        # A write-up that QUOTES a command is not that command. Workers write findings
        # with heredocs, and those bodies carry example `sed -i`, `rm hosts/*.md` and
        # `profile.json` lines: on the 2026-11-13 replay, not stripping them turned 1 real
        # denial into 17 (16 of them a worker writing its own primitive).
        try:
            from skill_signals import strip_heredocs  # type: ignore
            cmd_scan = strip_heredocs(cmd)
        except Exception:  # noqa: BLE001
            cmd_scan = cmd
        if CONTROL_CLI.search(cmd_scan):
            return _deny(f"{msg} Blocked command: {cmd[:160]}")
        if WRITE_TO_CONTROL.search(cmd_scan):
            return _deny(f"{msg} Blocked command: {cmd[:160]}")
        if any(_sed_writes_control(seg) for seg in SEGMENT_RE.split(cmd_scan)):
            return _deny(f"{msg} Blocked command: {cmd[:160]}")
        if DESTROY_RECORDS.search(cmd_scan):
            return _deny(
                "CONTROL-GUARD: that clears the engagement's RECORD, not your own output — "
                "the funnel tiers, hosts/<host>.md and notes.md are where every lane writes "
                "what it fired, and other lanes are appending to them right now. Append "
                "(`>>`, `cat >> f`, `cbh leads close`), write your own new file, or ask the "
                "orchestrator to fix a wrong row. Blocked command: " + cmd[:160])
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:  # noqa: BLE001
        raise SystemExit(0)
