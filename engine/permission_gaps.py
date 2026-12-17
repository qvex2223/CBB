#!/usr/bin/env python3
"""permission-gaps — the ledger of what a lane was NOT allowed to do, and what to allow.

The operator's standing order (2026-12-12): the hunt runs without asking. It already has
the authorizations it needs (`cbh autonomy`: four park reasons, nothing else waits for a
human), so a refusal must not turn into a question — it is written down with the remedy
attached and the lane moves on.

Three kinds of refusal exist in this workspace and they are NOT interchangeable:

  classifier   Claude Code's auto mode classifier refused the action with a reason tag
               ("Reason: [Unauthorized Access]"). 86 of these in the 105-transcript
               census of 2026-12-12, 59 on `Agent` spawns of hunting lanes. The remedy is
               a narrow entry in `autoMode.allow` of `.claude/settings.local.json`.
  permission   a Bash/tool pattern is not in `permissions.allow`, so the call waited for
               the operator. The remedy is a pattern, and `scripts/apply-permissions.py`
               is where it goes.
  workspace    OUR OWN gate said no: agent-gate's crew cap, crew-gate (the orchestrator
               does not fire), skill-gate, control-guard, engine/scope.py. These are the
               design and are NEVER widened to clear a row; the ledger records them so a
               repeated one can be read, and says so on the row.

Nothing here edits a config. It writes `hunt-memory/permission-gaps.jsonl` (one row per
distinct gap, with a count) and renders `hunt-memory/permission-gaps.md` for the operator
to read and act on. `cbh gaps`.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

LEDGER = "permission-gaps.jsonl"
RENDER = "permission-gaps.md"
STATE = "permission-gaps.state.json"
HEAD = 160          # how much of the refused command/brief is kept as "what for"
MAX_ROWS = 400      # the ledger is a worklist, not an archive
# A gap older than this is not a worklist item: the toolkit it was refused on has moved.
# Measured 2026-12-12: of 75 classifier denials in the transcripts, 51 were older than a
# week and five of their engagements had not been hunted since November, so `cbh gaps`
# read as a live backlog while two thirds of it was archaeology. The scan REFUSES to add
# one that old, and the render keeps stale rows out of the worklist.
STALE_AFTER_DAYS = 7
# Which engagement the REFUSED call belonged to. `scan_file` used to stamp
# `os.environ["CBH_PROJECT"]`, which is the engagement of whatever process ran the scan,
# so a row carried the scanner's engagement or none at all.
ENGAGEMENT_RE = re.compile(
    r"CBH_PROJECT=([A-Za-z0-9_][A-Za-z0-9_./-]*)|Targets/([A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)?)")

CLASSIFIER_RE = re.compile(
    r"denied by the Claude Code auto mode classifier", re.I)
REASON_RE = re.compile(r"Reason:\s*\[([^\]]+)\]")
# The operator declining a permission prompt, and the harness refusing an unlisted tool.
PERMISSION_RE = re.compile(
    r"requested permissions to use|"
    r"user doesn't want to (?:take this action|proceed)|"
    r"user doesn't want to run this|"
    r"permission to use .* was not granted|"
    r"requires approval", re.I)
# Our own gates. Each prints its own name followed by a colon at the START of a line, and
# the needle is anchored there on purpose: a census script that merely COUNTS the string
# "AGENT GATE" put a false workspace row in the ledger on the first run (2026-12-12), because
# its own stdout carried the words. A gate's refusal names itself in the first column.
WORKSPACE_GATES = (
    (re.compile(r"(?m)^[^\n]{0,80}?\bAGENT GATE:"), "agent-gate"),
    (re.compile(r"(?m)^[^\n]{0,80}?\bCREW GATE:"), "crew-gate"),
    (re.compile(r"(?m)^[^\n]{0,80}?\bSKILL GATE:"), "skill-gate"),
    (re.compile(r"(?m)^[^\n]{0,80}?\bCONTROL-GUARD:"), "control-guard"),
    (re.compile(r"(?m)^[^\n]{0,80}?\bOUT-OF-SCOPE\b"), "scope.py"),
    (re.compile(r"(?m)^[^\n]{0,80}?\bbbcurl: refusing"), "bbcurl"),
    (re.compile(r"(?m)^[^\n]{0,80}?\bMCP GATE:"), "mcp-gate"),
)


# ---------------------------------------------------------------------------
# model fallback — a lane silently moved to a weaker model
# ---------------------------------------------------------------------------
# When a request or something a lane READ trips the cyber filter, Claude Code moves the
# session to a weaker model for the rest of the session (Opus 5 / 5.5 -> Opus 4.8). No hook
# that refuses anything fires, the lane keeps working, and a verdict it reaches afterwards
# ("exhausted", "refuted") was reached by a different model than the one it was briefed on.
# Measured over every transcript of this workspace on 2026-12-17: ONE lane, 2026-11-19,
# `agent-a49b8a22…`, went `claude-opus-5-5` -> `claude-opus-4-8` at 10:56:27Z and stayed
# there for 126 lines; 30 other transcripts changed model, all UPWARD, all the operator's
# own `/model`. So: only a downgrade is filed, and one the operator typed is not.
MODEL_RE = re.compile(r'"model":\s*"(claude-[a-z0-9.-]+)"')
_FAMILY_RANK = {"haiku": 0, "sonnet": 1, "opus": 2, "fable": 3}


def model_rank(name: str) -> tuple[int, tuple[int, ...]] | None:
    """(family, version) for `claude-<family>-<major>-<minor>`; None for anything else."""
    m = re.match(r"claude-([a-z]+)-(\d+)(?:-(\d+))?", name or "")
    if not m or m.group(1) not in _FAMILY_RANK:
        return None
    return (_FAMILY_RANK[m.group(1)], (int(m.group(2)), int(m.group(3) or 0)))


def is_downgrade(before: str, after: str) -> bool:
    a, b = model_rank(before), model_rank(after)
    return bool(a and b and b < a)


def _memdir(memdir: Path | None = None) -> Path:
    if memdir is not None:
        return Path(memdir)
    try:
        from paths import repo_root  # type: ignore
        return Path(repo_root()) / "hunt-memory"
    except Exception:  # noqa: BLE001
        return Path(__file__).resolve().parent.parent / "hunt-memory"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _age_days(ts: str) -> float:
    """Days between `ts` (ISO, with or without a zone) and now. Unparsable = 0 (fresh)."""
    t = str(ts or "").strip().replace("Z", "+00:00")
    for cut in (None, 19, 10):
        try:
            d = datetime.fromisoformat(t if cut is None else t[:cut])
        except ValueError:
            continue
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return max(0.0, (datetime.now(timezone.utc) - d).total_seconds() / 86400.0)
    return 0.0


def is_fresh(row: dict, days: float = STALE_AFTER_DAYS) -> bool:
    """A row whose most recent refusal is within `days`. The worklist is these."""
    return _age_days(str(row.get("last_seen") or row.get("first_seen") or "")) <= days


def engagement_of(text: str) -> str:
    """The engagement named in the refused command or brief, '' if it names none."""
    for m in ENGAGEMENT_RE.finditer(text or ""):
        name = (m.group(1) or m.group(2) or "").strip()
        # The value is usually quoted in prose — "Export `CBH_PROJECT=standoff365/passwork`."
        # — so the sentence's own punctuation is not part of the name.
        name = name.strip("/.,;:)`\"'")
        if name.startswith("Targets/"):
            name = name[len("Targets/"):]
        # `Targets/PROJECTS.md` (the index every session reads first) and the template are
        # not engagements: the first model-fallback row was filed under `PROJECTS`.
        if not name or name.split("/")[0] in ("PROJECTS", "_TEMPLATE"):
            continue
        return name
    return ""


def _scrub(text: str) -> str:
    """Reuse the error log's scrubber: a refused command can carry a token."""
    try:
        from error_log import _scrub as s  # type: ignore
        return s(text)
    except Exception:  # noqa: BLE001
        return text


def bash_pattern(command: str) -> str:
    """The `permissions.allow` pattern a refused shell command would need.

    Only the leading binary (plus a `git`/`python3 -m` style second word) is used: a
    pattern built from the whole command line would never match again.
    """
    cmd = (command or "").strip()
    if not cmd:
        return ""
    # An env prefix is not the command: `CBH_PROJECT=x bbcurl …` is a bbcurl call.
    # `cd <dir> && real-command …` is a call to real-command: the pattern must name the
    # binary that was refused, or the ledger asks for `Bash(cd *)` and clears nothing.
    cmd = re.sub(r"^\s*cd\s+\S+\s*(?:&&|;)\s*", "", cmd)
    parts = cmd.split()
    # An env prefix is stripped only when its value is a plain word: `m0=$(stat -c %Y f)`
    # is a command substitution, and popping it left the pattern `Bash(-c *)` (2026-12-12).
    while (parts and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=[^$`(]*", parts[0])):
        parts.pop(0)
    if not parts:
        return ""
    head = parts[0]
    if head.startswith(("-", "$", "(", "\"", "'")) or "=" in head:
        # Not a binary — a shell construct. No pattern beats a wrong pattern: the row still
        # carries the command in `what`, and the operator writes the rule from that.
        return ""
    if head in ("git", "python3", "python", "npm", "pip", "cbh") and len(parts) > 1:
        second = parts[1]
        if second == "-m" and len(parts) > 2:
            return f"Bash({head} -m {parts[2]} *)"
        if not second.startswith("-"):
            return f"Bash({head} {second}*)"
    return f"Bash({head} *)"


def classify(message: str, tool: str = "", command: str = "",
             gates: bool = True) -> dict | None:
    """What refused this, and what would clear it — or None when nothing refused.

    `gates=False` reads only the classifier and the permission prompt. The transcript scan
    passes it for a result that is not an error: a refusal is delivered as an ERROR result,
    so a successful command whose own OUTPUT quotes a gate (this workspace's censuses do
    exactly that) must not be filed as a refusal of itself.
    """
    text = message or ""
    for needle, name in (WORKSPACE_GATES if gates else ()):
        m = needle.search(text)
        if m:
            return {
                "gate": "workspace", "by": name,
                "reason": name,
                "remedy_kind": "none",
                "remedy": (f"{name} is this workspace's own gate and is the design — do NOT "
                           "widen a config to clear this row. Answer it the way its text "
                           "says (free a slot, load the skill, let a worker fire, pick an "
                           "in-scope host)."),
            }
    if CLASSIFIER_RE.search(text):
        m = REASON_RE.search(text)
        reason = m.group(1) if m else "(none)"
        what = (command or "").strip()[:HEAD]
        return {
            "gate": "classifier", "by": "auto mode classifier",
            "reason": reason,
            "remedy_kind": "autoMode.allow",
            "remedy": (f"Add ONE narrow entry to `autoMode.allow` in "
                       f".claude/settings.local.json stating the fact that makes this "
                       f"authorized — what the action is, on which engagement, and what it "
                       f"does NOT cover. Draft it from the row's `what` field, then apply "
                       f"with scripts/apply-automode.py --apply. Tool: {tool or '?'}."),
            "what": _scrub(what),
        }
    if PERMISSION_RE.search(text):
        if (tool or "") == "AskUserQuestion":
            # Not a gap. The operator's standing order of 2026-12-12 is that the hunt runs
            # unattended, so a refused question is the gate working: the lane decides from
            # `cbh autonomy` and carries on. Widening this would re-open the asking.
            return {
                "gate": "workspace", "by": "AskUserQuestion", "reason": "asked the operator",
                "remedy_kind": "none",
                "remedy": ("Nothing to widen — do NOT allow this tool. The hunt is "
                           "unattended: decide from `cbh autonomy` (PARK only for "
                           "other-user-data, availability, out-of-scope, human-inbox) and "
                           "go on, or close the lane `--as blocked` with a `**Park:**` line."),
                "what": _scrub((command or "").strip()[:HEAD]),
            }
        pat = bash_pattern(command) if (tool or "").lower() == "bash" else ""
        return {
            "gate": "permission", "by": "permissions.allow",
            "reason": "pattern not allowed",
            "remedy_kind": "permissions.allow",
            "remedy": (f"Add `{pat}` to ALLOW in scripts/apply-permissions.py and re-run it "
                       f"with --apply." if pat else
                       f"Allow the tool `{tool or '?'}` in .claude/settings.local.json "
                       "`permissions.allow`."),
            "pattern": pat,
            "what": _scrub((command or "").strip()[:HEAD]),
        }
    return None


def _key(row: dict) -> str:
    # The engagement is part of the identity of a gap: without it every Agent spawn
    # refused as [Unauthorized Access] folded into ONE row, and because `what` and
    # `session_id` are filled only when empty, that row quoted the FIRST brief and
    # misattributed the other 28 to it (measured 2026-12-12: the row read
    # `redprog/brandb x29`, while redprog had exactly 1 such refusal, in November, and the
    # live ones were bluemart 6 and acmeshop 6).
    return "|".join([row.get("gate", ""), row.get("by", ""), row.get("reason", ""),
                     row.get("tool", ""), row.get("pattern", ""),
                     row.get("engagement", "")])


def ledger_path(memdir: Path | None = None) -> Path:
    return _memdir(memdir) / LEDGER


def load(memdir: Path | None = None) -> list[dict]:
    p = ledger_path(memdir)
    if not p.is_file():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def add(row: dict, memdir: Path | None = None) -> dict:
    """Append or fold into the existing row for the same gap. Locked: lanes share it."""
    p = ledger_path(memdir)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.seek(0)
            rows = []
            for line in fh.read().splitlines():
                if line.strip():
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
            k = _key(row)
            for r in rows:
                if _key(r) == k:
                    r["count"] = int(r.get("count") or 1) + 1
                    # A scan reads files in whatever order they are given, so the window is
                    # min/max and not "the last row wins" — that printed a `last_seen`
                    # EARLIER than `first_seen` on the first full scan (2026-12-12).
                    seen = str(row.get("first_seen") or _now())
                    r["first_seen"] = min(str(r.get("first_seen") or seen), seen)
                    r["last_seen"] = max(str(r.get("last_seen") or seen), seen)
                    for field in ("what", "engagement", "session_id"):
                        if row.get(field) and not r.get(field):
                            r[field] = row[field]
                    break
            else:
                row.setdefault("count", 1)
                row.setdefault("last_seen", row.get("first_seen") or _now())
                rows.append(row)
            rows = rows[-MAX_ROWS:]
            fh.seek(0)
            fh.truncate()
            fh.write("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    return row


def record(ev: dict, memdir: Path | None = None) -> dict | None:
    """Hook entry point: one payload in, at most one ledger row out."""
    try:
        from error_log import _message_of  # type: ignore
        message, _exit = _message_of(ev)
    except Exception:  # noqa: BLE001
        message = str(ev.get("error") or "")
    ti = ev.get("tool_input") if isinstance(ev.get("tool_input"), dict) else {}
    command = str(ti.get("command") or ti.get("prompt") or ti.get("file_path")
                  or ti.get("url") or "")
    tool = str(ev.get("tool_name") or "")
    hit = classify(message, tool, command)
    if hit is None:
        return None
    agent_id = ev.get("agent_id") or ""
    hit.update({
        "first_seen": _now(), "tool": tool,
        "session_id": str(ev.get("session_id") or ""),
        "actor": "subagent" if agent_id else (os.environ.get("CBH_AGENT_ROLE") or "main"),
        # The hook fires inside the lane, so its env is usually right; a command or brief
        # that names an engagement itself still wins, because an orchestrator spawning a
        # lane for another programme has its own CBH_PROJECT exported.
        "engagement": engagement_of(command) or os.environ.get("CBH_PROJECT") or "",
    })
    return add(hit, memdir)


# ---------------------------------------------------------------------------
# transcript scan — a classifier denial never reaches a hook
# ---------------------------------------------------------------------------
def _state_path(memdir: Path | None = None) -> Path:
    return _memdir(memdir) / STATE


def _load_state(memdir: Path | None = None) -> dict:
    p = _state_path(memdir)
    try:
        return json.loads(p.read_text())
    except Exception:  # noqa: BLE001
        return {}


def _save_state(state: dict, memdir: Path | None = None) -> None:
    p = _state_path(memdir)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(state, indent=1) + "\n")
    except OSError:
        pass


def scan_file(path: Path, start_line: int = 0, memdir: Path | None = None,
              max_age_days: float = STALE_AFTER_DAYS) -> tuple[int, int]:
    """(rows added, lines consumed) for one transcript, read from `start_line`.

    Only refusals newer than `max_age_days` are added. A transcript is an archive: the
    first full scan walked 105 files and resurrected refusals from 2026-11-12 onward,
    which then rendered as current work. Pass `max_age_days=0` to take whatever the file
    holds (a test fixture, or a deliberate historical census).

    A refusal that the harness delivers as a tool RESULT raises no hook at all — the
    classifier's denials are exactly that shape — so the transcript is the only place
    they exist. The tool_use that was refused is matched by id, so the row says what the
    permission was FOR and not merely that something was refused.
    """
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0, start_line
    tools: dict[str, tuple[str, str]] = {}
    added = 0
    # A refusal line does not always carry `timestamp` — a sidechain (subagent) row often
    # does not. Stamping those with `_now()` made every undated November refusal look like
    # it happened during the scan: the first fresh-only rebuild put redprog/brandb, passwork,
    # tumar/brokerc and itintegrator in TODAY's worklist, all with `last 17:30`, which is
    # when the scan ran. The time of the nearest dated line above it is the honest answer;
    # with none, the refusal is undated and a freshness window must not claim it.
    last_ts = ""
    model = ""            # the model of the last assistant line
    operator_switch = False   # a `/model` the operator typed since that line
    lane_engagement = ""
    for idx, line in enumerate(lines):
        if not lane_engagement and idx < 40:
            lane_engagement = engagement_of(line)
        if "<command-name>/model</command-name>" in line:
            operator_switch = True
        now_model = ""
        if '"assistant"' in line and MODEL_RE.search(line):
            # Parsed, not regexed: a tool RESULT can quote a model name (this file's own
            # census output does), and only the assistant row's own `message.model` counts.
            try:
                row = json.loads(line)
            except Exception:  # noqa: BLE001
                row = {}
            if row.get("type") == "assistant":
                now_model = str((row.get("message") or {}).get("model") or "")
        if now_model:
            if (model and now_model != model and not operator_switch
                    and is_downgrade(model, now_model) and idx >= start_line):
                seen = str(row.get("timestamp") or last_ts)[:19]
                if seen and not (max_age_days and _age_days(seen) > max_age_days):
                    add({"gate": "model", "by": "model fallback",
                         "reason": f"{model} -> {now_model}",
                         "remedy_kind": "none",
                         "remedy": (
                             f"Not a config gap. From {seen}Z this lane ran on "
                             f"{now_model}, not the {model} it was briefed on (the cyber "
                             f"filter moves a session for good). A lead it closed "
                             f"exhausted or refuted after that moment was not closed by "
                             f"the model the queue assumes: `cbh leads reopen <file> "
                             f"--note \"lane fell back to {now_model} at {seen}Z\"` and "
                             f"give it a fresh lane."),
                         "pattern": path.stem,      # one row per lane, never folded
                         "what": f"transcript {path.name}",
                         "first_seen": seen, "tool": "",
                         "session_id": "",
                         "actor": "subagent" if "subagents" in str(path) else "main",
                         "engagement": lane_engagement}, memdir)
                    added += 1
            if model_rank(now_model):
                model = now_model
                operator_switch = False
        if '"timestamp"' in line:
            try:
                ts = json.loads(line).get("timestamp")
            except Exception:  # noqa: BLE001
                ts = None
            if ts:
                last_ts = str(ts)[:19]
        if '"tool_use"' in line:
            try:
                r = json.loads(line)
            except Exception:  # noqa: BLE001
                continue
            for blk in (r.get("message") or {}).get("content") or []:
                if isinstance(blk, dict) and blk.get("type") == "tool_use":
                    inp = blk.get("input") or {}
                    tools[str(blk.get("id"))] = (
                        str(blk.get("name") or ""),
                        str(inp.get("command") or inp.get("prompt")
                            or inp.get("file_path") or inp.get("url") or ""))
            continue
        if idx < start_line:
            continue
        if not (CLASSIFIER_RE.search(line) or PERMISSION_RE.search(line)):
            continue
        try:
            r = json.loads(line)
        except Exception:  # noqa: BLE001
            continue
        for blk in (r.get("message") or {}).get("content") or []:
            if not (isinstance(blk, dict) and blk.get("type") == "tool_result"):
                continue
            txt = blk.get("content")
            if isinstance(txt, list):
                txt = " ".join(str(c.get("text", "")) for c in txt if isinstance(c, dict))
            txt = str(txt or "")
            # Our own census output quotes these strings; only a refusal ADDRESSED to the
            # agent starts with it (measured 2026-12-12: 101 matches, 86 real).
            if not txt.lstrip().startswith("Permission for this action was denied"):
                if not PERMISSION_RE.search(txt):
                    continue
            tool, command = tools.get(str(blk.get("tool_use_id")), ("", ""))
            is_error = bool(blk.get("is_error"))
            starts_refusal = txt.lstrip().startswith((
                "Permission for this action was denied", "PreToolUse", "AGENT GATE",
                "CREW GATE", "SKILL GATE", "CONTROL-GUARD", "MCP GATE", "bbcurl:"))
            if not (is_error or starts_refusal):
                # A result that did not fail is not a refusal of itself. Our own censuses
                # print these very strings (measured 2026-12-12: 3 false rows, two of them
                # `Bash(cat *)` and `Bash(timeout *)` from a transcript scanner's stdout).
                continue
            seen = str(r.get("timestamp") or last_ts or "")[:19]
            if not seen:
                if max_age_days:
                    continue      # undated: never counted as fresh
                seen = _now()
            if max_age_days and _age_days(seen) > max_age_days:
                continue
            hit = classify(txt, tool, command, gates=True)
            if hit is None:
                continue
            hit.update({"first_seen": seen,
                        "tool": tool, "session_id": str(r.get("sessionId") or ""),
                        "actor": "subagent" if "subagents" in str(path) else "main",
                        # The engagement of the REFUSED call, read off its own text; the
                        # scanner's own CBH_PROJECT is not it.
                        "engagement": engagement_of(command) or engagement_of(txt)
                                      or os.environ.get("CBH_PROJECT") or ""})
            if "what" not in hit:
                hit["what"] = _scrub(command[:HEAD])
            add(hit, memdir)
            added += 1
    return added, len(lines)


def scan_session(ev: dict, memdir: Path | None = None) -> int:
    """Scan this session's transcript and its workers', from where the last scan stopped."""
    tp = str(ev.get("transcript_path") or "")
    if not tp:
        return 0
    files = [Path(tp)]
    sid = str(ev.get("session_id") or "")
    if sid:
        sub = Path(tp).parent / sid / "subagents"
        if sub.is_dir():
            files += sorted(sub.glob("*.jsonl"))
    state = _load_state(memdir)
    total = 0
    for f in files:
        key = str(f)
        added, consumed = scan_file(f, int(state.get(key) or 0), memdir)
        state[key] = consumed
        total += added
    _save_state(state, memdir)
    return total


# ---------------------------------------------------------------------------
# render
# ---------------------------------------------------------------------------
def render(rows: list[dict], stale: bool = False) -> str:
    all_rows = list(rows)
    held = [r for r in all_rows if not is_fresh(r)]
    rows = all_rows if stale else [r for r in all_rows if is_fresh(r)]
    out = ["# Permission gaps",
            "",
            "What a lane was refused, what it was for, and what would clear it. Written by "
            "`engine/permission_gaps.py` (hook `scripts/gap-log.py` plus a transcript scan at "
            "every Stop), read with `cbh gaps`. Nothing here was applied: the configs are the "
            "operator's.",
            ""]
    if held and not stale:
        out += [f"Worklist = the {len(rows)} gap(s) refused in the last "
                f"{STALE_AFTER_DAYS} days. {len(held)} older row(s) are kept in the ledger "
                f"and left out: the toolkit and the engagement list have moved since, so "
                f"widening a config for them would be a guess (`cbh gaps --stale` to read "
                f"them, `cbh gaps --prune` to drop them).", ""]
    elif stale and held:
        out += [f"Every row, stale ones included ({len(held)} of {len(all_rows)} have no "
                f"refusal in the last {STALE_AFTER_DAYS} days).", ""]
    order = {"model": 0, "classifier": 1, "permission": 2, "workspace": 3}
    rows = sorted(rows, key=lambda r: (order.get(r.get("gate", ""), 9),
                                       -int(r.get("count") or 1)))
    for gate, title, lead in (
        ("model", "Model fallback",
         "A lane moved to a weaker model mid-run. Nothing to widen: read which verdicts it "
         "reached after the switch, and reopen those leads for a fresh lane."),
        ("classifier", "Auto mode classifier",
         "Remedy: one narrow entry per row in `autoMode.allow`, then "
         "`python3 scripts/apply-automode.py --apply`."),
        ("permission", "Permission patterns",
         "Remedy: add the pattern to `ALLOW` in `scripts/apply-permissions.py`, then "
         "`python3 scripts/apply-permissions.py --apply`."),
        ("workspace", "This workspace's own gates",
         "NOT to be widened. Listed so a gate that keeps firing can be read; the remedy is "
         "to answer the gate, not to change a config."),
    ):
        mine = [r for r in rows if r.get("gate") == gate]
        if not mine:
            continue
        out += [f"## {title} ({len(mine)})", "", lead, ""]
        for r in mine:
            age = _age_days(str(r.get("last_seen") or r.get("first_seen") or ""))
            out.append(f"- **{r.get('reason')}** · {r.get('tool') or '?'} · "
                       f"x{r.get('count') or 1} · first {str(r.get('first_seen'))[:19]} · "
                       f"last {str(r.get('last_seen'))[:19]} ({age:.1f}d ago"
                       + (", STALE)" if age > STALE_AFTER_DAYS else ")")
                       + (f" · engagement {r['engagement']}" if r.get("engagement") else ""))
            if r.get("what"):
                out.append(f"    - for: `{r['what']}`")
            if r.get("pattern"):
                out.append(f"    - pattern: `{r['pattern']}`")
            out.append(f"    - {r.get('remedy')}")
        out.append("")
    if not rows:
        out.append(f"No gap in the last {STALE_AFTER_DAYS} days. Nothing was refused that a "
                   f"config could clear."
                   + (f" ({len(held)} older row(s) in the ledger: `cbh gaps --stale`.)"
                      if held else ""))
    return "\n".join(out) + "\n"


def prune(days: float = STALE_AFTER_DAYS, memdir: Path | None = None) -> int:
    """Drop rows with no refusal in `days`. Returns how many went."""
    p = ledger_path(memdir)
    rows = load(memdir)
    keep = [r for r in rows if is_fresh(r, days)]
    gone = len(rows) - len(keep)
    if gone:
        p.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in keep),
                     encoding="utf-8")
    return gone


def write_render(memdir: Path | None = None, stale: bool = False) -> Path:
    p = _memdir(memdir) / RENDER
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render(load(memdir), stale=stale), encoding="utf-8")
    return p


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="cbh gaps",
        description="what a lane was refused and what would clear it "
                    "(hunt-memory/permission-gaps.jsonl)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--md", action="store_true", help="(re)write hunt-memory/"
                                                      + RENDER + " and print its path")
    ap.add_argument("--scan", default="", metavar="TRANSCRIPT",
                    help="scan one transcript .jsonl for refusals the hooks never saw")
    ap.add_argument("--clear", action="store_true",
                    help="empty the ledger (after the configs were applied)")
    ap.add_argument("--stale", action="store_true",
                    help=f"also print rows with no refusal in {STALE_AFTER_DAYS} days")
    ap.add_argument("--prune", action="store_true",
                    help=f"delete rows with no refusal in {STALE_AFTER_DAYS} days")
    ap.add_argument("--days", type=float, default=STALE_AFTER_DAYS,
                    help="the freshness window --prune uses, in days")
    a = ap.parse_args(argv)
    if a.prune:
        gone = prune(a.days)
        print(f"pruned {gone} row(s) with no refusal in {a.days:g} days; "
              f"{len(load())} left")
        return 0
    if a.clear:
        p = ledger_path()
        if p.is_file():
            p.unlink()
        _save_state({})
        print(f"cleared {p}")
        return 0
    if a.scan:
        added, _ = scan_file(Path(a.scan))
        print(f"{added} gap row(s) from {a.scan}")
    rows = load()
    if a.json:
        print(json.dumps(rows, ensure_ascii=False, indent=1))
        return 0
    if a.md:
        print(write_render(stale=a.stale))
        return 0
    text = render(rows, stale=a.stale)
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
