#!/usr/bin/env python3
"""
hunt-nudge — PostToolUse hook that refuses to let a hunt dead-end silently.

Two failure modes this workspace keeps reproducing, both invisible from inside the
session because they feel like work:

  1. **curl-only tunnel vision.** 62 skills installed, and a hunt that consists of
     hand-rolled requests. Nothing ever told the agent, at the moment it mattered,
     which skill covers what it is currently poking.
  2. **grinding.** Dozens of requests at one host, zero hunt-memory writes, same
     vector, no rotation — then the host gets closed as "hardened".

A hook fires deterministically, unlike a rule in a prompt that competes with ten
other rules. Exit code 2 sends the message straight back into the model's context,
so the nudge arrives attached to the request that triggered it.

Wire as PostToolUse on Bash. Never blocks real work: any internal error exits 0.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))

NUDGE_EVERY = 12          # requests-since-last-finding between two nudges
STUCK_THRESHOLD = 12      # when grinding starts counting as stuck

# The URL->skill table lives in engine/skill_signals.py — shared with skill-gate.py
# (PreToolUse), which blocks on it. One table, two enforcement points.


def _read_event() -> dict:
    try:
        return json.loads(sys.stdin.read() or "{}")
    except Exception:  # noqa: BLE001
        return {}


def _command(ev: dict) -> str:
    ti = ev.get("tool_input") or {}
    return ti.get("command", "") if isinstance(ti, dict) else ""


def _in_engagement(ev: dict | None = None) -> bool:
    """Inside an engagement by the cwd, or by the one this session recorded.

    The cwd alone turned this gate off whenever a `cd` left the session at the repo
    root (2026-11-20). `engine/hunt_mode.engagement_dir` remembers the engagement.
    """
    ev = ev or {}
    try:
        from hunt_mode import engagement_dir  # type: ignore
        return engagement_dir(ev.get("session_id", ""), str(ev.get("cwd") or "")) is not None
    except Exception:  # noqa: BLE001
        return False


def _target_name() -> str:
    try:
        from pacing import find_project_dir  # type: ignore
        p = find_project_dir()
        return p.name if p else ""
    except Exception:  # noqa: BLE001
        return ""


_CORPUS_PATH_RE = re.compile(r"[\w./~-]*responses/[\w./-]+?\.txt")
_CUT_RE = re.compile(rb"\[bbcurl: truncated \S+ stored (\d+) of (\d+) bytes\]")


def truncated_corpus_reads(cmd: str) -> list:
    """Corpus files this command names whose stored copy is a cut prefix."""
    out, seen = [], set()
    for raw in _CORPUS_PATH_RE.findall(cmd or ""):
        path = Path(os.path.expanduser(raw))
        if path in seen or not path.is_file():
            continue
        seen.add(path)
        try:
            with path.open("rb") as fh:
                fh.seek(max(0, path.stat().st_size - 200))
                m = _CUT_RE.search(fh.read())
        except OSError:
            continue
        if m:
            out.append({"path": raw, "stored": int(m.group(1)), "total": int(m.group(2))})
    return out[:3]


def _ledger_key(host: str) -> str:
    """Return `host` if a vector ledger exists for it, else ''."""
    if not host:
        return ""
    try:
        from vectors import _path  # type: ignore
        return host if _path(host).exists() else ""
    except Exception:  # noqa: BLE001
        return ""


def _armed(ev: dict) -> bool:
    """Analysis mode? Skill routing is only useful mid-hunt."""
    try:
        from hunt_mode import armed  # type: ignore
        return armed(ev.get("session_id", ""), ev.get("transcript_path", ""))
    except Exception:  # noqa: BLE001
        return False


def _classify(cmd: str, ev: dict):
    """Signals worth naming — minus the skills this session already loaded.

    Naming a skill that is open in the session is not a nudge, it is noise, and
    noise is what gets a hook switched off.
    """
    try:
        from skill_signals import sends_request, signals_for, skills_loaded  # type: ignore
        if not sends_request(cmd):
            return []
        loaded = skills_loaded(ev.get("session_id", ""), ev.get("transcript_path", ""))
        return [(c, s) for c, s, _block in signals_for(cmd) if s not in loaded]
    except Exception:  # noqa: BLE001
        return []


def _nudge_state_path() -> Path:
    try:
        from memory import resolve_dir  # type: ignore
        base = resolve_dir()
    except Exception:  # noqa: BLE001
        base = REPO.parent / "hunt-memory"
    d = base / "pacing"
    d.mkdir(parents=True, exist_ok=True)
    return d / "nudge_state.json"


def _state() -> dict:
    try:
        return json.loads(_nudge_state_path().read_text())
    except Exception:  # noqa: BLE001
        return {}


def _save_state(**kw) -> None:
    st = _state()
    st.update(kw)
    try:
        _nudge_state_path().write_text(json.dumps(st))
    except Exception:  # noqa: BLE001
        pass


def _should_nudge(count: int) -> bool:
    last = _state().get("last_count", 0)
    if count - last < NUDGE_EVERY:
        return False
    _save_state(last_count=count)
    return True


def _should_alert_repeat(alert: dict) -> bool:
    """Say it once per stretch of sameness, not once per request."""
    prev = _state().get("repeat") or {}
    if prev.get("hash") == alert["hash"] and alert["repeats"] < prev.get("repeats", 0) + 5:
        return False
    _save_state(repeat={"hash": alert["hash"], "repeats": alert["repeats"]})
    return True


def _should_alert_constant(alert: dict) -> bool:
    """Once per path+field set, not once per request."""
    prev = _state().get("constant") or {}
    key = alert["path"] + "|" + ",".join(alert["decisive_fields"])
    if prev.get("key") == key and alert["responses"] < prev.get("responses", 0) + 6:
        return False
    _save_state(constant={"key": key, "responses": alert["responses"]})
    return True


# --- bundle read by grep -----------------------------------------------------
# Three of this workspace's recorded misreads are the same move: fetch a minified
# bundle, grep it, conclude. `framework-sinks-compile-to-runtime-helpers` (the sink
# was the runtime's compiled raw-HTML helper, in no file the grep matched),
# `one-call-name-is-not-a-reader-census` (searchParams.get missed the prefix and
# wholesale readers), `server-load-code-is-not-in-the-client-bundle`. jsluice and
# wakaru were installed 2026-10-21 and answer exactly this; nothing pointed at them
# at the moment the grep was written.
_JS_RE = re.compile(r"https?://[^\s'\"]+\.(?:js|mjs|js\.map|map)(?:\?[^\s'\"]*)?")
_GREP_RE = re.compile(r"(^|[\s;&|])(grep|rg|egrep|zgrep)\b|\bgrep -o")


def _bundle_grep(cmd: str) -> str:
    """Non-empty message when the command greps a JS bundle it just fetched."""
    if not (_JS_RE.search(cmd) and _GREP_RE.search(cmd)):
        return ""
    if re.search(r"\b(jsluice|wakaru)\b", cmd):
        return ""   # already doing it the right way — do not lecture
    return ("GREP ON A BUNDLE is a sample, not a census. A per-file pattern match cannot "
            "see a sink that compiles to a runtime helper, a reader that takes the whole "
            "query object, or code that never ships to the client — three findings were "
            "misread here that way.\n"
            "  jsluice urls <file.js> | jq -c '{url,method,queryParams,bodyParams}'   # AST, "
            "resolves concatenated URLs\n"
            "  jsluice secrets <file.js> | jq -c '{kind,severity,data}'                # "
            "classified, not entropy-guessed\n"
            "  wakaru <file.js> -o /tmp/unbundled/ && grep -rn <sink> /tmp/unbundled/   # "
            "census over resolved modules\n"
            "  wakaru extract <file.js.map> -o /tmp/src/                               # "
            "originals from sourcesContent\n"
            "  methodology: Skill(skill=\"hunt-source-leak\") Phase 7b. Keep the grep, but "
            "report it as a sample unless it ran over resolved modules.")


def main() -> int:
    ev = _read_event()
    if (ev.get("tool_name") or "") != "Bash":
        return 0
    cmd = _command(ev)
    if not cmd:
        return 0

    msgs = []

    # --- bare curl at a live target bypasses scope + pacing + audit ------------
    # Platform / public-data hosts (programme pages, Wayback, CT, NVD) are not targets:
    # flagging them trained the reader to skip the warning (2026-10-20).
    if re.search(r"(^|[;&|]\s*)curl\s", cmd) and "bbcurl" not in cmd:
        if re.search(r"https?://(?!(localhost|127\.0\.0\.1|[a-z0-9.-]*(standoff365\.com|intigriti\.com|hackerone\.com|bugcrowd\.com|web\.archive\.org|crt\.sh|nvd\.nist\.gov|cisa\.gov)\b))", cmd) and _in_engagement(ev):
            msgs.append(
                "GATE BYPASSED: bare `curl` inside an engagement. That request skipped the "
                "scope check, the pacing budget, the program's mandatory headers, and "
                "audit.jsonl — so it is also invisible to the stuck detector and cannot "
                "back a report. Re-run it as `bbcurl` with the same arguments.")

    # --- a census run on a cut copy -------------------------------------------
    # A corpus copy stored before 2026-11-20 kept the first 256 KB only, and the marker
    # sits at the END of the file, where a grep never looks. A worker read a 940 KB
    # chunk's prefix and reported "no list route in the corpus" for routes past the cut.
    for cut in truncated_corpus_reads(cmd):
        msgs.append(
            f"TRUNCATED CORPUS COPY: {cut['path']} holds {cut['stored']} of {cut['total']} "
            "bytes. A route/sink census on it is incomplete, and a miss there is not a "
            "negative. Refetch the URL with `bbcurl` — JS/JSON bodies are now stored whole "
            "and the refetch replaces this copy.")

    # The corpus-wide alerts below describe the *last requests fired*, not this
    # command. Raising them after `ls` or a file edit blamed unrelated work on an old
    # host (2026-10-20: ledger alert after a platform-listing script). Only speak
    # when this command itself sent something.
    try:
        from skill_signals import sends_request as _sends  # type: ignore
        fired = _sends(cmd)
    except Exception:  # noqa: BLE001
        fired = True

    # --- the same answer, over and over ---------------------------------------
    # A request count says "you are working". A response hash says whether anything
    # you sent ever reached something that decides the answer.
    try:
        from responses import repeat_alert  # type: ignore
        alert = repeat_alert() if fired else None
        if alert and _should_alert_repeat(alert):
            where = ", ".join(alert["hosts"]) or alert.get("engagement", "this host")
            msgs.append(
                f"IDENTICAL RESPONSES: {alert['repeats']} of the last {alert['window']} requests "
                f"({where}) returned the *byte-identical* body — status {alert['status']}, "
                f"{alert['bytes']} bytes, sha {alert['hash'][:12]}. Nothing you are sending "
                "reaches anything that decides that answer, so more payloads of the same shape "
                "will not either.\n"
                f"  see it: cbh diff {alert['urls'][-1] if alert['urls'] else '<url>'}\n"
                "  then rotate the SHAPE, not the payload: method swap, content-type swap, "
                "auth strip/downgrade, /v2->/v1, path normalization, X-Original-URL — "
                "`python3 engine/vectors.py rotate <class>`.")
    except Exception:  # noqa: BLE001
        pass

    # --- wire signals on the request just fired --------------------------------
    # bbcurl records them on its audit row (body on a 3xx, data in a refusal, a
    # secret in a body). stderr is often discarded by callers, so say it here too.
    try:
        from responses import last_signals  # type: ignore
        for s in (last_signals() if fired and "bbcurl" in cmd else []):
            extra = ""
            if s.get("keys"):
                extra = f" keys={','.join(s['keys'])}"
            elif s.get("prefix"):
                extra = f" prefix={s['prefix']}"
            elif s.get("bytes"):
                extra = f" bytes={s['bytes']}"
            msgs.append(f"SIGNAL {s['signal'].upper()} (status {s.get('status')}{extra}): {s['next']}")
    except Exception:  # noqa: BLE001
        pass

    # --- the answer that never moved ------------------------------------------
    # Distinct from IDENTICAL RESPONSES above: those bodies are byte-identical.
    # Here every body differs — they echo the varying input back — while the field
    # that carries the verdict is the same in every capture. That is the shape that
    # gets a stub reported as an oracle.
    try:
        from responses import _path_of, constant_field_alert  # type: ignore
        from skill_signals import urls_in  # type: ignore
        # Only while the operator is actually on that surface. The corpus keeps this
        # state forever; nagging about last hour's endpoint during unrelated work is
        # how a useful signal gets tuned out.
        here = {_path_of(u) for u in urls_in(cmd)}
        oracle = constant_field_alert() if here else None
        if oracle and oracle["path"] in here and oracle["decisive_fields"] \
                and _should_alert_constant(oracle):
            fields = ", ".join(f"{k}={oracle['constant_fields'][k]}"
                               for k in oracle["decisive_fields"][:3])
            msgs.append(
                f"ANSWER NEVER MOVED: {oracle['path']} has answered "
                f"{oracle['distinct_requests']} different requests across "
                f"{oracle['responses']} captures, and {fields} in every single one. "
                "A field that does not react to input is a stub, not a disclosure — "
                "whatever you are about to conclude from that boolean, the data says it "
                "would say the same thing for any input you send.\n"
                f"  see it: cbh diff {oracle['path']} --fields\n"
                "  before reporting: find one input that changes it. If none exists, the "
                "finding is the absence of a check, not an oracle.")
    except Exception:  # noqa: BLE001
        pass

    # --- skill routing: name the skill that already covers this surface --------
    # Only mid-hunt. A single request fired to answer the operator's question does
    # not need a skill lecture attached to it.
    bundle = _bundle_grep(cmd)
    if bundle:
        msgs.append(bundle)

    hits = _classify(cmd, ev) if _armed(ev) else []
    if hits and ("bbcurl" in cmd or "curl" in cmd):
        pairs = ", ".join(f"{c} -> {s}" for c, s in hits[:3])
        msgs.append(
            f"SKILL AVAILABLE for what you are probing: {pairs}. "
            "Load it with the Skill tool before hand-rolling more requests — it carries the "
            "bypass tables and chain templates you are otherwise re-deriving one curl at a time.")

    # --- grinding detector ----------------------------------------------------
    try:
        from vectors import CATALOG, mutations_for, next_vectors, stuck_report  # type: ignore
        rep = stuck_report(STUCK_THRESHOLD)
        if rep and _should_nudge(rep["requests_since_last_finding"]):
            # The ledger is keyed by whatever `seed` was called with — usually the
            # host being hunted, not the engagement folder. Prefer a ledger that
            # actually exists so the command printed here is runnable as printed.
            target = _ledger_key(rep.get("top_host", "")) or _target_name()
            lines = [
                f"STUCK: {rep['requests_since_last_finding']} requests fired since the last "
                f"hunt-memory write (top host: {rep['top_host']}). Grinding one vector is not "
                "persistence — rotating is."
                + (f" Of those, {rep.get('responses_recorded')} responses were recorded and only "
                   f"{rep.get('distinct')} were distinct." if rep.get("distinct") else ""),
                "Do these in order, do not close the host:",
                "  1. `python3 engine/vectors.py rotate <class>` — burn the next untried mutation "
                "(method swap, /v1 downgrade, auth strip, content-type swap, header override).",
                f"  2. `python3 engine/vectors.py next {target or '<target>'}` — the impact-ranked "
                "vector you have not touched yet.",
                f"  3. `python3 engine/vectors.py revisit {target or '<target>'}` — old "
                "non-confirmed findings still have untried methods; a rejected result is one "
                "burned mutation, not a closed door.",
                "  4. Log what was tried with `/remember` (result=rejected is a real result) so "
                "this counter resets and the next session does not repeat it.",
            ]
            nxt = next_vectors(target, 3) if target else []
            if nxt:
                lines.append("Untried right now:")
                for v in nxt:
                    lines.append(f"  - [{v['class']}] {v['endpoint']}  (skill: {v['skill']})")
                    if v.get("next_mutation"):
                        lines.append(f"      next move: {v['next_mutation']}")
            else:
                lines.append(
                    f"No vector ledger for {rep.get('top_host') or 'this host'} yet — build one "
                    f"first: `python3 engine/vectors.py seed {rep.get('top_host') or '<host>'} "
                    "--endpoints '<comma-separated paths you already found>'`. Then `next` always "
                    "has an answer and 'stuck' stops being a state you can be in.")
            msgs.append("\n".join(lines))
    except Exception:  # noqa: BLE001
        pass

    # The request-free snapshot, named ONCE every two hours while a hunt is armed. The four
    # passes answer, with zero requests, questions the lanes pay requests for, and over a whole
    # measured session (1250 tool calls) nobody refreshed them by hand; `cbh hunt-start` now
    # refreshes at arm time, and this is the reminder for a session that never ran it.
    try:
        if _armed(ev) and _in_engagement(ev):
            sys.path.insert(0, str(REPO / "engine"))
            import request_free  # type: ignore  # noqa: PLC0415

            proj = os.environ.get("CBH_PROJECT") or ""
            if proj and request_free.enabled():
                st = request_free.staleness(request_free.load(proj), proj)
                last = float((_state().get("request_free") or {}).get("said", 0))
                if st["state"] != "fresh" and (time.time() - last) > 7200:
                    _save_state(request_free={"said": time.time()})
                    msgs.append(
                        f"REQUEST-FREE: the snapshot is {st['state']} ({st['why'] or 'never built'}). "
                        f"`cbh request-free --refresh` — 0 requests, ~40 s, and `cbh leads` then "
                        f"prints what captured history already answers on each lane's own row.")
    except Exception:  # noqa: BLE001 - a broken hook must never block the session
        pass

    if msgs:
        print("\n\n".join(msgs), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:  # noqa: BLE001 - a broken hook must never block the session
        sys.exit(0)
