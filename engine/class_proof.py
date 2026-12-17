#!/usr/bin/env python3
"""
class_proof.py — the oracle a class of bug needs before "demonstrated" is true.

`evidence.py` grades whether a request was fired and matched its `expect`. That is
one question, and it is class-blind: a reflected marker in an HTML body passes it as
an XSS, a `500` on a quote passes it as an SQL injection, and a `200` from a fetcher
passes it as an SSRF. Measured across this workspace's own corpus: of 16 live
findings, the ones that later collapsed under refutation all collapsed the same way —
the artifact proved that a request reached something, and the write-up asserted the
effect.

So each class states the oracle that makes its effect observable, and the gate reads
it off the ARTIFACTS, never off the prose:

  xss            execution, not reflection: the oracle's nonce (`--xss-nonce`) in a
                 dialog record or a call home, on the target's origin — not a
                 screenshot, a console line, or a `javascript:` URL in the bar
  sqli           a time delta between two steps, or DB data/errors in the body
  rce            command output in the body, or an OOB callback
  ssrf / xxe     an OOB hit log: the effect is an outbound request, which the
                 response that triggered it cannot witness
  lfi            file content in the body
  idor           the victim's data in another identity's answer, inside one
                 artifact: a `cbh accounts seed` canary, the same non-trivial
                 answer, or an `expect`ed victim value under two identities —
                 two identities that merely both asked show nothing
  csrf           a cross-origin PoC document next to the finding
  open-redirect  a hop whose host is not the host we asked
  cache-poisoning, request-smuggling, subdomain-takeover, cors, race — declared only;
                 see the block above RULES (each stops at "park" where proof would harm)

Everything else has no class-specific oracle and is graded by `evidence.py` alone.
Saying "no oracle for this class" out loud is deliberate: a silent pass and a
checked pass must not look the same in the report.

The class comes from `lead_queue`'s vocabulary — one table for the whole workspace —
and is read from the finding's declared `**Class:**` line, else matched against its
title and file name only. Not the whole document: a write-up that says "redirect"
nine times while arguing about something else would classify itself.

    python3 engine/class_proof.py <finding.md>      # what this finding's class needs
    python3 engine/class_proof.py --xss-nonce <finding.md> [--origin https://host]
                                                    # the nonce an XSS payload must carry
"""
from __future__ import annotations

import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Callable, Dict, List, Optional

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))

# Identity carriers. A step that sends one of these is acting as somebody; a step that
# sends none is acting as nobody, and "nobody" is a second identity for an authz claim.
IDENTITY_HEADERS = ("authorization", "cookie", "x-api-key", "x-auth-token",
                    "x-access-token", "x-session-token", "x-csrf-token")

# Artifacts only a browser or a proxy can produce. `.result.json` is deliberately not
# here: that is `poc_runtime`'s own record of bytes on the wire.
# Tier directories: a `where` equal to one of these is SHARED by every item in it.
TIER_DIR_NAMES = ("findings", "primitives", "leads", "refutations", "blocked-tests")

BROWSER_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".har",
                    ".caido.txt", ".caido.json", ".caido.har", ".burp.txt",
                    ".burp.json", ".burp.har")
RACE_NAME_RE = re.compile(r"(race|concurren|single.?packet|burst|parallel)", re.I)
BROWSER_NAME_RE = re.compile(r"(console|devtools|browser|screenshot|alert|execution)",
                             re.I)

# A file that MAKES the proof is not the proof. `native-alert-proof-nonce.mjs` matched
# BROWSER_NAME_RE and passed the XSS oracle on its own name while the real artifact — the
# screenshot one folder down — went unread (measured 2026-11-13). Name matching is for
# recordings only; a suffix match is unaffected, so a `.har` keeps passing on its type.
SCRIPT_SUFFIXES = (".sh", ".bash", ".zsh", ".mjs", ".cjs", ".js", ".ts", ".py", ".rb",
                   ".pl", ".ps1", ".bat", ".exe", ".poc.json")

# Hit logs an out-of-band listener writes. `scripts/oob-responder.py` writes one JSON
# line per hit; interactsh and a self-hosted canary are the same shape.
OOB_NAME_RE = re.compile(r"(^|[._-])(oob|interactsh|collab|collaborator|canary|callback)"
                         r"([._-]|$)", re.I)

# Shapes that are the file, not a claim about the file.
FILE_CONTENT_RE = re.compile(
    r"root:x:0:0|daemon:x:1:1|\[boot loader\]|BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY|"
    r"<\?php|__pycache__|/etc/shadow:|APP_KEY=|DB_PASSWORD=", re.I)

# Shapes only a database produces. An application's own 500 page is not one.
DB_ERROR_RE = re.compile(
    r"SQLSTATE\[|syntax error at or near|ORA-\d{5}|SQL syntax|mysqli?_|"
    r"psycopg2\.|pg_query|sqlite3\.OperationalError|Microsoft OLE DB|"
    r"Unclosed quotation mark|PG::SyntaxError|ActiveRecord::StatementInvalid", re.I)

# Shapes only a shell produces.
EXEC_OUTPUT_RE = re.compile(
    r"uid=\d+\([a-z_][a-z0-9_-]*\)|gid=\d+\(|Linux [a-z0-9.-]+ \d+\.\d+|"
    r"total \d+\s+drwx|Directory of [A-Z]:\\", re.I)

MAX_FILES = 400          # a finding folder, not a crawl
TIME_DELTA_MS = 2000.0      # the shortest delay a human would call a delay
TIME_DELTA_FACTOR = 3.0     # and it must dwarf the fast arm, not edge past it


class Ctx:
    """Everything a rule may look at. Loaded once, read by whichever rule runs."""

    def __init__(self, text: str, artifacts: List[Path], where: Path,
                 name: str = ""):
        self.text = text or ""
        self.where = where
        self.name = name or ""
        self.docs: List[dict] = []
        self.specs: List[dict] = []
        self.doc_specs: List[Optional[dict]] = []   # one per doc, None where none was found
        for p in artifacts:
            doc = _load(Path(p))
            if doc is None:
                continue
            self.docs.append(doc)
            spec = _spec_of(Path(p), doc)
            self.doc_specs.append(spec)
            if spec is not None:
                self.specs.append(spec)
        # Recursive: one folder per finding, and its artifacts sit in subfolders —
        # `evidence/proof-xss-*.png`, `cdp/*.console.json`, `report/`. A top-level glob
        # read the acmeshop javascript-scheme XSS as execution-unproven while its
        # screenshot and CDP log sat one level down (measured 2026-11-13). Bounded so a
        # finding folder holding a crawl cannot stall the gate.
        # ... but a FLAT item's `where` is the whole tier (`primitives/`), not its own
        # folder, so an unscoped rglob there credits it with every sibling's artifacts.
        # Measured 2026-12-15: a flat `primitives/<slug>.md` xss claim whose browser arm
        # recorded `marker=null` on all four arms was graded "execution observed outside
        # poc_runtime" off `attach-blob-survives-deletion/` and
        # `doc-readonly-member-publishes-owner-folder-report/` screenshots — two OTHER
        # items. A tier-level `where` is therefore scoped to the item's own name: its
        # `<name>.*` siblings and its optional `<name>/` subfolder.
        self.files = []
        if where.is_dir():
            scope = None
            if name and where.name.lower() in TIER_DIR_NAMES:
                scope = (where / name, f"{name}.")
            for q in sorted(where.rglob("*")):
                if not q.is_file():
                    continue
                if scope is not None:
                    own_dir, own_prefix = scope
                    if not (q.name.startswith(own_prefix)
                            or own_dir == q.parent or own_dir in q.parents):
                        continue
                self.files.append(q)
                if len(self.files) >= MAX_FILES:
                    break

    # -- views over the artifacts ------------------------------------------------
    def results(self) -> List[dict]:
        """Every recorded response, step results included."""
        out = []
        for doc in self.docs:
            for run in doc.get("runs") or []:
                res = run.get("result")
                if isinstance(res, dict):
                    out.append(res)
                for st in run.get("steps") or []:
                    if isinstance(st.get("result"), dict):
                        out.append(st["result"])
        return out

    def result_groups(self) -> List[List[dict]]:
        """Results grouped per run, steps only where a run has them. The run-level
        `result` is an AGGREGATE of the same run: mixing it in made a 4000 ms vs 6100 ms
        pair read against the aggregate's 120 ms and pass a delta that is 1.5x, not 3x
        (measured 2026-11-13). A delta is only a delta between two arms of one PoC."""
        out = []
        for doc in self.docs:
            for run in doc.get("runs") or []:
                steps = [st["result"] for st in run.get("steps") or []
                         if isinstance(st.get("result"), dict)]
                if len(steps) >= 2:
                    out.append(steps)
                elif isinstance(run.get("result"), dict):
                    out.append([run["result"]])
        return out

    def bodies(self) -> List[str]:
        return [r.get("body") or "" for r in self.results()]

    def spec_steps(self) -> List[List[dict]]:
        """Steps per spec, so "two identities" is asked within one PoC and not across
        two unrelated ones."""
        out = []
        for spec in self.specs:
            steps = spec.get("steps")
            out.append(list(steps) if isinstance(steps, list) and steps else [spec])
        return out

    def step_results(self) -> List[List[tuple]]:
        """[(step, result), ...] per run, paired off the run's OWN spec. Pairing by index
        is only honest when the run recorded one result per step; a run that did not is
        left out rather than guessed at."""
        out = []
        for doc, spec in zip(self.docs, self.doc_specs):
            if spec is None:
                continue
            steps = spec.get("steps")
            steps = list(steps) if isinstance(steps, list) and steps else [spec]
            for run in doc.get("runs") or []:
                res = [st.get("result") for st in run.get("steps") or []
                       if isinstance(st.get("result"), dict)]
                if not res and len(steps) == 1 and isinstance(run.get("result"), dict):
                    res = [run["result"]]
                if len(res) == len(steps):
                    out.append(list(zip(steps, res)))
        return out

    def named(self, suffixes=(), name_re: Optional[re.Pattern] = None) -> List[Path]:
        """Artifacts of a type, or recordings named for one. Suffix hits come first:
        they are matched on what the file IS, which is the stronger claim."""
        by_type, by_name = [], []
        for p in self.files:
            low = p.name.lower()
            if suffixes and low.endswith(tuple(suffixes)):
                by_type.append(p)
            elif (name_re is not None and name_re.search(low)
                  and not low.endswith(SCRIPT_SUFFIXES)):
                by_name.append(p)
        return by_type + by_name


def _load(path: Path) -> Optional[dict]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _spec_of(artifact: Path, doc: dict) -> Optional[dict]:
    """The spec a result came from. `poc_runtime` records its path; the conventional
    `<stem>.poc.json` beside `<stem>.poc.result.json` is the fallback."""
    named = str(doc.get("spec_file") or "")
    for cand in ([Path(named)] if named else []) + [
            artifact.with_name(artifact.name.replace(".result.json", ".json"))]:
        for p in ({cand, artifact.parent / cand.name} if not cand.is_absolute()
                  else {cand}):
            if p.is_file():
                got = _load(p)
                if got is not None:
                    return got
    return None


# ---------------------------------------------------------------------------
# the class of the claim
# ---------------------------------------------------------------------------
def classify(text: str, name: str = "") -> tuple[str, str]:
    """(class, source). Source is `declared`, `guessed` or `""` when nothing matched."""
    try:
        import lead_queue  # noqa: PLC0415 - one class vocabulary for the workspace
    except Exception:  # noqa: BLE001 - the gate must never fail on an import
        return "", ""
    # Case-insensitive on purpose: `evidence.check()` lowercases a finding's text
    # before grading it, and the shared pattern is anchored on `**Class:**`. Reusing it
    # verbatim read every declaration as absent and guessed from the title instead.
    decl = re.compile(lead_queue.CLASS_DECL_RE.pattern, re.M | re.I).search(text or "")
    if decl:
        return decl.group(1).strip().lower(), "declared"
    # Title and file name only. The first heading that is a claim rather than a
    # template label, plus the stem, is the same input `lead_queue` classifies on.
    head = ""
    for line in (text or "").splitlines():
        s = line.strip().lstrip("# ").strip()
        if len(s) >= 25 and not s.startswith("[") and "<" not in s:
            head = s
            break
    blob = f"{name} {head}".lower()
    # The shared vocabulary was written against file NAMES, so its tokens are hyphenated
    # (`unauthenticated-read-of`, `path-traversal`, `cross-origin`). A prose title writes
    # the same words with spaces and matched nothing: 9 of 16 live findings classified as
    # "no class" on titles that name their class in words (measured 2026-11-13). Both
    # spellings are tried, and the file name is unaffected.
    spellings = (blob, blob.replace(" ", "-"))
    for pattern, cls in lead_queue.CLASS_WORDS:
        if any(re.search(pattern, b) for b in spellings):
            return cls, "guessed"
    return "", ""


# ---------------------------------------------------------------------------
# the rules
# ---------------------------------------------------------------------------
def _names(paths: List[Path], limit: int = 3) -> str:
    """Distinct file names. A finding folder keeps a copy of its screenshot under
    `report/`, and naming the same file twice reads as two independent artifacts."""
    seen: List[str] = []
    for p in paths:
        if p.name not in seen:
            seen.append(p.name)
        if len(seen) >= limit:
            break
    return ", ".join(seen)


# --- xss: execution of the ORACLE's nonce, on the TARGET's origin ---------------------
# A screenshot of an alert box was the oracle until 2026-12-15, matched on the file's
# suffix or name. That accepted three cheats the bytes cannot tell apart from a real run:
# `javascript:alert(1)` typed into the address bar (runs as whatever page is open — the
# operator's code, not the target's), `console.log` or an `evaluate` the operator ran
# (prints the same as a payload would), and a dialog on the wrong origin (about:blank, a
# sandbox domain, the attacker's own page). Now the oracle mints a nonce, the payload has
# to carry it, and the RECORD of the execution has to show it on the target's origin:
#   * a dialog event (CDP `Page.javascriptDialogOpening`, or {"type": "dialog", "message",
#     "url"}) whose message holds the nonce and whose page url is on the target origin, in
#     a record that does not also show the operator injecting it (`javascript:` navigation,
#     `Runtime.evaluate`); or
#   * a call home carrying the nonce, sent BY the page: an OOB hit (`oob-responder.py`
#     log) or a HAR entry whose Origin/Referer is the target origin.
# Screenshots stay useful for the report; they are not the oracle, because a picture
# cannot be checked for either the nonce or the origin.
XSS_NONCE_SUFFIX = ".xss-nonce.json"
XSS_NONCE_RE = re.compile(r"cbhx-[0-9a-f]{12}")
MAX_RECORD_BYTES = 8 * 1024 * 1024
_URL_KEYS = ("url", "page_url", "frame_url", "frameUrl", "pageUrl", "location", "href", "origin")
# Where the DIALOG ran is a page url. `origin` is in `_URL_KEYS` so a call-home row can
# name its sender, but a record whose only location field is `{"origin": "<target>"}`
# asserts the answer instead of showing it (measured 2026-12-15: it passed).
_PAGE_URL_KEYS = ("url", "page_url", "frame_url", "frameUrl", "pageUrl", "location", "href")
# A call home is made BY the page. curl and friends send whatever Origin we type.
_NOT_A_BROWSER = re.compile(r"(?i)\b(curl|wget|python-requests|python-urllib|httpie|"
                            r"go-http-client|java|okhttp|libwww|bbcurl)\b")
_PAYLOAD_MARKS = re.compile(r"(?i)<|%3c|script|onerror|onload|javascript:|alert\(|\\x3c|&lt;")
_FINDING_URL_RE = re.compile(r"\*\*vulnerable url:\*\*\s*(\S+)", re.I)


def _when(value: str) -> float:
    """An ISO timestamp as epoch seconds, or 0.0 when it is not one."""
    from datetime import datetime
    try:
        t = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return 0.0
    if t.tzinfo is None:
        from datetime import timezone
        t = t.replace(tzinfo=timezone.utc)
    return t.timestamp()


def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def _origin(url: str) -> str:
    """scheme://host[:port] with default ports dropped, or "" when there is none —
    about:blank, data:, javascript: and a bare "null" have no origin a report can claim."""
    try:
        u = urllib.parse.urlsplit(str(url or "").strip())
    except ValueError:
        return ""
    if u.scheme not in ("http", "https") or not u.hostname:
        return ""
    port = u.port
    default = {"http": 80, "https": 443}[u.scheme]
    return f"{u.scheme}://{u.hostname.lower()}" + (f":{port}" if port and port != default else "")


def mint_xss_nonce(finding: Path, origin: str = "", rotate: bool = False) -> dict:
    """The nonce the payload must carry, written beside the finding as
    `<stem>.xss-nonce.json`. Kept unless `rotate`: the record already made with it is
    still the proof."""
    import secrets
    path = finding.with_name(finding.stem + XSS_NONCE_SUFFIX)
    old = _load(path) if path.is_file() else None
    if old and old.get("nonce") and not rotate and (not origin or _origin(origin) == old.get("origin")):
        return old
    if not origin and finding.is_file():
        m = _FINDING_URL_RE.search(finding.read_text(encoding="utf-8", errors="replace"))
        origin = m.group(1) if m else ""
    if not _origin(origin):
        raise ValueError("no target origin: pass --origin https://<host> or give the finding a "
                         "`**Vulnerable URL:**` line")
    from datetime import datetime, timezone
    doc = {"nonce": "cbhx-" + secrets.token_hex(6), "origin": _origin(origin),
           "created": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc


def _nonce_doc(ctx: Ctx) -> Optional[dict]:
    cands = [p for p in ctx.files if p.name.endswith(XSS_NONCE_SUFFIX)]
    name = getattr(ctx, "name", "")
    own = [p for p in cands if name and p.name == name + XSS_NONCE_SUFFIX]
    # A flat findings/ folder holds several findings' nonces: only this finding's counts.
    # `own or the only one` credited a finding with a NEIGHBOUR's nonce: measured
    # 2026-12-15, a dialog record plus `other.xss-nonce.json` in the same folder passed
    # as this finding's execution. Only the finding's own file counts; with no name to
    # match (a bare `grade()` call), a single unambiguous file still does.
    pick = own or ([] if name else (cands if len(cands) == 1 else []))
    for p in pick:
        doc = _load(p)
        if doc and XSS_NONCE_RE.fullmatch(str(doc.get("nonce") or "")):
            return doc
    return None


def _target_origin(ctx: Ctx, nonce_doc: dict) -> tuple[str, str]:
    """The origin the execution has to happen on, or ("", why not).

    The finding's own `**Vulnerable URL:**` WINS over the nonce file. Minting with
    `--origin https://usercontent.example` and recording the dialog on that sandbox is
    the exact cheat this oracle exists to refuse (measured 2026-12-15: it passed), and
    the nonce file is written by the same lane that writes the record."""
    declared = _origin(nonce_doc.get("origin") or "")
    m = _FINDING_URL_RE.search(ctx.text)
    claimed = _origin(m.group(1)) if m else ""
    if claimed and declared and claimed != declared:
        return "", (f"the nonce was minted for {declared} but the finding claims "
                    f"{claimed}. A dialog on a sandbox origin is not execution on the "
                    f"target: re-mint with `--origin {claimed}` and re-fire there")
    return (claimed or declared), ""


def _events(obj, depth: int = 0):
    """Every dict that looks like one event, from a list, an {"events"/"log"/"entries"}
    wrapper, or a HAR. Bounded: a record is not a crawl."""
    if depth > 6:
        return
    if isinstance(obj, list):
        for x in obj[:20000]:
            yield from _events(x, depth + 1)
    elif isinstance(obj, dict):
        yield obj
        for k in ("events", "log", "entries", "records", "messages", "hits"):
            if isinstance(obj.get(k), (list, dict)):
                yield from _events(obj[k], depth + 1)


def _record_docs(path: Path) -> list:
    try:
        if path.stat().st_size > MAX_RECORD_BYTES:
            return []
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    try:
        return [json.loads(raw)]
    except ValueError:
        out = []
        for ln in raw.splitlines():
            ln = ln.strip()
            if ln.startswith("{"):
                try:
                    out.append(json.loads(ln))
                except ValueError:
                    pass
        return out


def _ev_kind(ev: dict) -> str:
    method = str(ev.get("method") or "")
    typ = str(ev.get("type") or ev.get("event") or ev.get("kind") or "").lower()
    if method == "Page.javascriptDialogOpening" or typ in ("dialog", "alert", "confirm", "prompt"):
        return "dialog"
    if method in ("Runtime.consoleAPICalled", "Log.entryAdded", "Console.messageAdded") or typ in ("console", "log"):
        return "console"
    if method in ("Runtime.evaluate", "Runtime.callFunctionOn") or typ in ("evaluate", "eval"):
        return "evaluate"
    if method == "Page.navigate" or typ in ("navigate", "goto", "navigation"):
        return "navigate"
    return ""


def _ev_url(ev: dict, keys: tuple = ()) -> str:
    for src in (ev.get("params") if isinstance(ev.get("params"), dict) else {}, ev):
        for k in (keys or _URL_KEYS):
            v = src.get(k)
            if isinstance(v, str) and v:
                return v
    return ""


def _headers_of(req: dict) -> Dict[str, str]:
    h = req.get("headers") or {}
    if isinstance(h, list):  # HAR: [{"name": .., "value": ..}]
        return {str(x.get("name", "")).lower(): str(x.get("value", "")) for x in h if isinstance(x, dict)}
    return {str(k).lower(): str(v) for k, v in h.items()} if isinstance(h, dict) else {}


# The nonce oracle starts here. A finding PROVEN and REPORTED before it cannot be
# re-shot: on `www-…-deeplink-callback-javascript-scheme-xss` (accepted, paid, and
# patched by the vendor on 2026-11-04) the new rule turned a `class proof ok` into
# CLASS-UNPROVEN, and `cbh triage` KILLs it — for a report the programme already took.
# A finding whose browser artifacts predate the rule AND whose folder holds the
# submitted platform text or a `patched-*` marker is graded on the old oracle, and the
# reason says so. Anything newer answers the nonce question.
XSS_NONCE_RULE_EPOCH = _when("2026-12-15T00:00:00+00:00")
_REPORTED_RE = re.compile(r"(?i)(platform-form|^patched-|^submitted-|^accepted-)")


def _reported_before_the_rule(ctx: Ctx) -> Optional[Path]:
    """The pre-rule browser artifact of an already-submitted finding, or None."""
    if not any(_REPORTED_RE.search(f.name) for f in ctx.files):
        return None
    old = [f for f in ctx.named(BROWSER_SUFFIXES, BROWSER_NAME_RE)
           if 0 < _mtime(f) < XSS_NONCE_RULE_EPOCH]
    return old[0] if old else None


def _xss(ctx: Ctx) -> tuple[bool, str]:
    nonce_doc = _nonce_doc(ctx)
    if nonce_doc is None:
        legacy = _reported_before_the_rule(ctx)
        if legacy is not None:
            return True, (f"graded on the pre-2026-12-15 oracle: {legacy.name} predates the "
                          "nonce rule and this finding was already reported. A NEW xss claim "
                          "needs `--xss-nonce`")
        pics = ctx.named(BROWSER_SUFFIXES, BROWSER_NAME_RE)
        seen = f" ({_names(pics)} cannot be checked for a nonce or an origin)" if pics else ""
        return False, ("no oracle nonce beside the finding" + seen + ". A reflected marker is a "
                       "sink and a screenshot is a picture: run `python3 engine/class_proof.py "
                       "--xss-nonce <finding.md>`, fire a payload that carries it "
                       "(`alert('<nonce>')`, or a call home with it), and save the dialog "
                       "record (CDP `Page.javascriptDialogOpening` / {\"type\":\"dialog\",...}) "
                       "or the OOB hit next to the finding")
    nonce = nonce_doc["nonce"]
    target, mismatch = _target_origin(ctx, nonce_doc)
    if mismatch:
        return False, mismatch
    if not target:
        return False, "the nonce file names no target origin and the finding has no `**Vulnerable URL:**`"
    # D10: a record older than the nonce cannot be a record OF it — it is the previous
    # run's artifact copied in beside a fresh mint.
    minted = _when(nonce_doc.get("created") or "")
    cheats: List[str] = []
    records: List[tuple] = []
    injected_anywhere = ""
    for path in ctx.files:
        low = path.name.lower()
        # `.result.json` is poc_runtime's record of bytes it sent itself: never a browser's.
        if (low.endswith(XSS_NONCE_SUFFIX) or low.endswith(SCRIPT_SUFFIXES)
                or low.endswith(".result.json")
                or not low.endswith((".json", ".jsonl", ".har", ".ndjson", ".log"))):
            continue
        events = [ev for doc in _record_docs(path) for ev in _events(doc)]
        # Did the OPERATOR put the nonce into the page? Then any dialog is theirs: a
        # javascript: URL in the address bar, or an evaluate. Read across EVERY record
        # file, not per file — splitting the driver's `Runtime.evaluate` into
        # `cdp/driver.json` and the dialog into `cdp/dialog.json` defeated a per-file
        # check (measured 2026-12-15).
        for ev in events:
            kind = _ev_kind(ev)
            blob = json.dumps(ev.get("params") if isinstance(ev.get("params"), dict) else ev)
            if kind == "navigate" and _ev_url(ev).lower().startswith("javascript:") and nonce in blob:
                injected_anywhere = "a javascript: URL in the address bar"
            elif kind == "evaluate" and nonce in blob:
                injected_anywhere = "an evaluate the operator ran"
        records.append((path, events))
    for path, events in records:
        injected = injected_anywhere
        stale = bool(minted and _mtime(path) and _mtime(path) < minted)
        for ev in events:
            kind = _ev_kind(ev)
            params = ev.get("params") if isinstance(ev.get("params"), dict) else ev
            blob = json.dumps(params)
            if kind == "dialog" and nonce in str(params.get("message") or params.get("text") or ""):
                url = _ev_url(ev, keys=_PAGE_URL_KEYS)
                if url.lower().startswith("javascript:"):
                    cheats.append(f"{path.name}: the dialog came from a javascript: URL, not the target's page")
                elif injected:
                    cheats.append(f"{path.name}: the nonce was put in by {injected}")
                elif _origin(url) != target:
                    cheats.append(f"{path.name}: the dialog ran on {_origin(url) or url[:30] or 'no origin'}, "
                                  f"not {target}")
                elif stale:
                    cheats.append(f"{path.name} was written before the nonce was minted "
                                  f"({nonce_doc.get('created')}), so it cannot be a record of it")
                else:
                    return True, (f"the oracle's nonce {nonce} executed in a dialog on {target} "
                                  f"({path.name})")
            elif kind == "console" and nonce in blob:
                cheats.append(f"{path.name}: a console record carries the nonce, which is what an "
                              "operator's own console.log or evaluate prints too")
            # A call home: oob-responder's {"path", "headers"} or a HAR entry's request.
            req = ev.get("request") if isinstance(ev.get("request"), dict) else (
                ev if "path" in ev and "headers" in ev else None)
            if req is None:
                continue
            where = str(req.get("url") or req.get("path") or "")
            if nonce not in where:
                continue
            if _PAYLOAD_MARKS.search(urllib.parse.unquote(where)):
                continue  # the request that DELIVERED the payload, not the one it made
            hdr = _headers_of(req)
            sender = _origin(hdr.get("origin", "")) or _origin(hdr.get("referer", ""))
            dest = _origin(where)
            agent = str(hdr.get("user-agent", ""))
            # A call home goes to a host WE control. A GET of the reflecting URL itself,
            # with the page's own Referer, is the request that DELIVERED the payload —
            # every XSS lane produces one by construction, and it passed this branch
            # until 2026-12-15.
            if dest and dest == target:
                cheats.append(f"{path.name}: the request carrying the nonce went to {target} "
                              "itself. That is the delivery of the payload, not a call home: "
                              "the oracle needs the hit on a host you control (or the dialog)")
                continue
            if _NOT_A_BROWSER.search(agent):
                cheats.append(f"{path.name}: the call carrying the nonce was sent by "
                              f"{agent[:40]!r}, not by a browser. A hand-made request with an "
                              "Origin header proves only that we can set headers")
                continue
            if stale:
                cheats.append(f"{path.name} was written before the nonce was minted "
                              f"({nonce_doc.get('created')}), so it cannot be a record of it")
                continue
            if sender == target:
                return True, (f"the page on {target} called home with the oracle's nonce {nonce} "
                              f"({path.name})")
            cheats.append(f"{path.name}: a call carrying the nonce came from "
                          f"{sender or 'no Origin/Referer'}, not {target}")
    if cheats:
        return False, "the nonce never executed on the target: " + "; ".join(dict.fromkeys(cheats))
    return False, (f"no record of the nonce {nonce} executing on {target}. Fire the payload "
                   "with it in the headed browser and save the dialog record (or the OOB hit, "
                   "or a HAR of the call home) next to the finding; a screenshot alone cannot "
                   "be checked for the nonce or the origin")


def _sqli(ctx: Ctx) -> tuple[bool, str]:
    for group in ctx.result_groups():
        times = [r.get("elapsed_ms") for r in group
                 if isinstance(r.get("elapsed_ms"), (int, float))]
        if len(times) < 2:
            continue
        slow, fast = max(times), min(times)
        if slow - fast >= TIME_DELTA_MS and (fast <= 0 or slow / fast >= TIME_DELTA_FACTOR):
            return True, f"time delta between two arms of one PoC: {fast:.0f} ms vs {slow:.0f} ms"
    for body in ctx.bodies():
        m = DB_ERROR_RE.search(body)
        if m:
            return True, f"the database answered in the body: {m.group(0)[:40]!r}"
    return False, ("no time delta between steps and no database output in any body. "
                   f"A time-based arm needs two steps on one spec whose `elapsed_ms` "
                   f"differ by >= {TIME_DELTA_MS:.0f} ms and >= {TIME_DELTA_FACTOR:.0f}x; "
                   "an in-band arm needs the data or the driver's error, not the app's 500")


def _rce(ctx: Ctx) -> tuple[bool, str]:
    for body in ctx.bodies():
        m = EXEC_OUTPUT_RE.search(body)
        if m:
            return True, f"command output in the body: {m.group(0)[:40]!r}"
    hits = _oob_hits(ctx)
    if hits:
        return True, f"OOB callback recorded in {hits[0].name}"
    return False, ("no command output in any body and no OOB callback. Execution is "
                   "witnessed by its output or by a request the target made to a host "
                   "you control, never by a 500 or a timeout")


def _oob_hits(ctx: Ctx) -> List[Path]:
    """OOB logs beside the finding that actually recorded a hit, not empty files."""
    out = []
    for p in ctx.named(name_re=OOB_NAME_RE):
        try:
            raw = p.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if not raw:
            continue
        # One JSON object per line (`oob-responder.py --log`), or a JSON array.
        rows = [ln for ln in raw.splitlines() if ln.strip().startswith("{")]
        if rows or raw.startswith("["):
            out.append(p)
    return out


def _oob(ctx: Ctx) -> tuple[bool, str]:
    hits = _oob_hits(ctx)
    if hits:
        return True, f"OOB hit log beside the finding: {hits[0].name}"
    return False, ("no OOB hit log. The effect here is a request the TARGET makes, and the "
                   "response that triggered it cannot witness it. A sink is armed per "
                   "engagement: `cbh oob marker --engagement <eng>` prints the payloads and "
                   "the listener command, `cbh oob hits --engagement <eng> --copy-to "
                   "<finding dir>` puts the log here under the name this gate looks for. "
                   "`cbh oob` refuses an engagement whose own files ban out-of-band traffic, "
                   "so the programme check is already in code")


def _lfi(ctx: Ctx) -> tuple[bool, str]:
    for body in ctx.bodies():
        m = FILE_CONTENT_RE.search(body)
        if m:
            return True, f"file content in the body: {m.group(0)[:40]!r}"
    return False, ("no file content in any body. A path that 500s or 404s differently is "
                   "a traversal oracle — a primitive — until the file's own bytes come back")


def _identity_of(step: dict) -> str:
    """What this step is acting as: the identity headers it carries, normalised."""
    headers = step.get("headers") or {}
    if not isinstance(headers, dict):
        return ""
    parts = [f"{k.lower()}={str(v)}" for k, v in sorted(headers.items())
             if k.lower() in IDENTITY_HEADERS and str(v).strip()]
    return "|".join(parts)


# Cookies every browser sends that say nothing about WHO is asking. Two different
# accounts share `theme=dark`; one account padding a second cookie is still one account.
COSMETIC_COOKIES = ("theme", "lang", "language", "locale", "tz", "timezone", "currency",
                    "consent", "cookie_consent", "gdpr", "region", "city", "ab", "abt",
                    "_ga", "_gid", "_ym_uid", "_ym_d", "utm_source", "utm_medium")
# `v=1`, `true`: a value too thin to identify anybody, in either direction. A short
# alphabetic value is NOT excluded — two arms sharing it are one session.
_TRIVIAL_VALUE = re.compile(r"(?i)^(\d{1,4}|true|false|yes|no)$")


def _credentials_of(step: dict) -> frozenset:
    """The credential VALUES this step carries, cookie by cookie.

    Comparing the header STRINGS called one session two identities: `Cookie: sid=aaa`
    beside `Cookie: sid=aaa; theme=dark`, and the same secret sent once as a cookie and
    once as `X-Auth-Token`, both passed as an ownership boundary (measured 2026-12-15).
    Values, not headers, so the same secret under two header names is one principal."""
    headers = step.get("headers") or {}
    if not isinstance(headers, dict):
        return frozenset()
    vals = set()
    for k, v in headers.items():
        key, raw = k.lower(), str(v).strip()
        if not raw or key not in IDENTITY_HEADERS:
            continue
        if key == "cookie":
            for pair in raw.split(";"):
                name, _, val = pair.partition("=")
                name, val = name.strip().lower(), val.strip()
                if not val or name in COSMETIC_COOKIES or _TRIVIAL_VALUE.match(val):
                    continue
                vals.add(val)
        else:
            vals.add(raw.split()[-1] if " " in raw else raw)   # drop a `Bearer ` prefix
    return frozenset(vals)


def _same_principal(a: dict, b: dict) -> bool:
    """True when both arms carry a credential value in common."""
    ca, cb = a.get("cred") or frozenset(), b.get("cred") or frozenset()
    if ca and cb:
        return bool(ca & cb)
    return a.get("id") == b.get("id")


def _canary_registry(ctx: Ctx) -> dict:
    """{canary: owner} from the engagement's `identity.json`, or {} when there is none.

    Ownership read off the STRING is ownership the finding asserts: `cbh-c-alice-deadbeef`
    pasted into both legs of a spec passed as a crossing (measured 2026-12-15). The
    registry is the only record of what this workspace actually planted, and the gate
    must never fail on reading it."""
    start = ctx.where if ctx.where.is_dir() else ctx.where.parent
    for cand in [start, *start.parents]:
        f = cand / "identity.json"
        if not f.is_file():
            continue
        doc = _load(f) or {}
        out = {}
        accounts = doc.get("accounts") if isinstance(doc.get("accounts"), dict) else doc
        if not isinstance(accounts, dict):
            return {}
        for acct, row in accounts.items():
            if not isinstance(row, dict):
                continue
            for c in row.get("canaries") or []:
                if isinstance(c, dict) and isinstance(c.get("value"), str):
                    out[c["value"]] = str(acct).lower()
        return out
    return {}


# The marker `cbh accounts seed` plants in one account's private field. Kept in step with
# accounts.CANARY_RE (a test pins the two); not imported, because the gate must never
# fail on an import.
CANARY_RE = re.compile(r"cbh-c-([a-z0-9][a-z0-9_-]{0,31})-([0-9a-f]{8})(?![0-9a-z])")
MIN_SHARED_BODY = 32       # bytes of identical answer that can hold someone's data
MIN_NEEDLE = 4
# A needle is whatever the author typed into `expect.body_contains`. `"id":7` matched two
# bodies that differed only by a timestamp and passed as a crossing (measured
# 2026-12-15), so a short or structural needle no longer carries the branch.
MIN_OWNED_NEEDLE = 8
_GENERIC_NEEDLE = re.compile(r'^\W*"?[\w .-]{1,24}"?\s*[:=]\s*"?[\w.-]{1,8}"?\W*$')
_HTML_SHELL = re.compile(r"(?is)^\s*(<!doctype html|<html)")
_WRITE = ("POST", "PUT", "PATCH", "DELETE")


def _ok(code) -> bool:
    return isinstance(code, int) and 200 <= code < 300


def _sent(step: dict) -> str:
    body = step.get("body")
    if not isinstance(body, str):
        body = json.dumps(body) if body is not None else ""
    return f"{step.get('url') or ''}\n{body}"


def _crossing(pairs: List[tuple], registry: Optional[dict] = None) -> str:
    """Why this run shows one identity holding another's data, or "".

    Two identities in one spec prove only that both asked. The boundary is crossed when
    an answer to one carries what belongs to the other:
      * a canary (`cbh-c-<owner>-<hex>`) in an answer to a step that is not its owner —
        by the step's declared `account`, else by the same canary reaching two
        identities — and never one the step itself sent (an echo is not a read);
      * a canary one identity WROTE showing up in another identity's read (the mutate
        IDOR);
      * the same non-trivial 2xx answer under two identities;
      * a value an `expect.body_contains` names, in 2xx answers to two identities.
    """
    arms = []
    for st, res in pairs:
        arms.append({"id": _identity_of(st), "cred": _credentials_of(st),
                     "acct": str(st.get("account") or "").lower(),
                     "code": res.get("status"), "body": str(res.get("body") or ""),
                     "sent": _sent(st), "method": str(st.get("method") or "GET").upper(),
                     "needles": [n for n in (((st.get("expect") or {}).get("body_contains")) or [])
                                 if isinstance(n, str) and len(n) >= MIN_NEEDLE]
                     if isinstance(st.get("expect"), dict) else []})
    registry = {} if registry is None else registry
    acct_arms = {a["acct"] for a in arms if a["acct"]}
    read_by: Dict[str, list] = {}
    read_all: Dict[str, list] = {}
    written_by: Dict[str, list] = {}
    for a in arms:
        for m in CANARY_RE.finditer(a["body"]):
            c = m.group(0)
            if c in a["sent"]:
                continue
            # Whose canary is it? The registry's answer, where there is one. A canary
            # this workspace never minted is a string the finding typed.
            owner = registry.get(c, "") if registry else m.group(1)
            if registry and not owner:
                continue
            # One arm is enough when the REGISTRY says whose canary this is — that is
            # what `cbh accounts seed` is for. Without a registry, ownership is read off
            # the string, so the spec must also hold an arm acting as that owner: a
            # single arm reading a canary named after our OWN other account, beside a
            # 401, passed as a crossing until 2026-12-15.
            vouched = bool(registry.get(c)) or owner in acct_arms
            if a["acct"] and a["acct"] != owner and vouched:
                return f"{owner}'s canary {c} in the answer to {a['acct']}'s step"
            # The mutate shape needs no vouching: the spec itself shows who wrote the
            # canary, so a WRITE step plus another principal's read is self-evidencing.
            read_all.setdefault(c, []).append(a)
            # Two CREDENTIALED readers of one canary is a crossing whoever labelled the
            # arms; an anonymous second reader is not, or a canary pasted into both legs
            # of a spec passes (measured 2026-12-15, `cbh-c-alice-deadbeef` minted by
            # nobody, read by one cookie and by nobody).
            if a["id"]:
                read_by.setdefault(c, []).append(a)
        if a["method"] in _WRITE:
            for m in CANARY_RE.finditer(a["sent"]):
                written_by.setdefault(m.group(0), []).append(a)
    for c, readers in read_by.items():
        for i, a in enumerate(readers):
            for b in readers[i + 1:]:
                if not _same_principal(a, b):
                    return f"canary {c} came back to 2 identities"
    for c, readers in read_all.items():
        for w in written_by.get(c, []):
            for r in readers:
                # Writing our OWN field and reading it back without credentials is an
                # exposure of a field we control, not a crossing (measured 2026-12-15:
                # PATCH our own bio, read our own public profile anonymously, passed).
                if not r["id"]:
                    continue
                # The writer and the reader must be different principals: writing our OWN
                # field and reading our OWN page back is not a crossing, whatever the
                # canary is called.
                if not _same_principal(w, r):
                    return f"canary {c} written by one identity came back in another's read"
    good = [a for a in arms if _ok(a["code"])]
    for i, a in enumerate(good):
        for b in good[i + 1:]:
            if _same_principal(a, b):
                continue
            # Two CREDENTIALS, not one credential and nobody: a public catalog row and an
            # unauthenticated exposure both look like "the same answer under two
            # identities" (measured 2026-12-15).
            if not (a["id"] and b["id"]):
                continue
            body = a["body"].strip()
            if (body == b["body"].strip() and len(body) >= MIN_SHARED_BODY
                    and not _HTML_SHELL.match(body)):
                return f"the same {len(body)}-byte answer under two identities"
            for n in a["needles"] + b["needles"]:
                if len(n) < MIN_OWNED_NEEDLE or _GENERIC_NEEDLE.match(n):
                    continue
                if n in a["body"] and n in b["body"] and n not in a["sent"] + b["sent"]:
                    return f"{n[:40]!r} in 2xx answers to two identities"
    return ""


def _exposure_hint(pairs: List[tuple]) -> str:
    """The credentialed-arm/no-credential-arm pair that shares one answer, or "".

    A public catalog row and a genuinely private record look identical here, so this
    shape is not graded as an ownership crossing — but the lane is told which claim it
    actually has, because `cbh refute`'s credentials-removed control PASSES by
    construction on an unauthenticated-exposure claim framed as authorization."""
    arms = [{"id": _identity_of(st), "code": res.get("status"),
             "body": str(res.get("body") or "").strip()} for st, res in pairs]
    for a in arms:
        if not (a["id"] and _ok(a["code"])):
            continue
        for b in arms:
            if b["id"] or not _ok(b["code"]):
                continue
            if (a["body"] == b["body"] and len(a["body"]) >= MIN_SHARED_BODY
                    and not _HTML_SHELL.match(a["body"])):
                return (f" One arm carries a credential and one carries none, and both got "
                        f"the same {len(a['body'])}-byte answer: that is an UNAUTHENTICATED "
                        f"exposure if the record is private and nothing at all if the route "
                        f"is public — the bytes cannot tell them apart. Plant a canary in a "
                        f"field only the owner sees (`cbh accounts seed <victim> --field "
                        f"<private field>`) and let it come back in the arm with no "
                        f"credential, or send the second arm another ACCOUNT's credential.")
    return ""


def _idor(ctx: Ctx) -> tuple[bool, str]:
    two = 0
    for pairs in ctx.step_results():
        ids = {_identity_of(st) for st, _ in pairs}
        if len(ids) < 2:
            continue
        two = len(ids)
        why = _crossing(pairs, _canary_registry(ctx))
        if why:
            return True, f"{len(ids)} identities in one spec, and {why}"
    if not two:
        # The spec may exist without a run recorded per step; say what is missing.
        for steps in ctx.spec_steps():
            if len({_identity_of(st) for st in steps}) >= 2:
                two = 2
                break
    if two:
        hint = ""
        for pairs in ctx.step_results():
            hint = _exposure_hint(pairs) or hint
        return False, (hint.strip() or "two identities asked, but no answer carries the other one's data. "
                       "An owner arm beside a denied arm shows the boundary HOLDING; the "
                       "claim needs the victim's data in the attacker's answer: plant a "
                       "canary (`cbh accounts seed <victim> --field <private field>`) and "
                       "let it come back in the attacker arm, or name a value only the "
                       "victim has in that arm's `expect.body_contains`")
    return False, ("every step of this PoC acts as the same identity. An ownership "
                   "boundary is shown by two: the owner's and someone else's (or "
                   "nobody's). Add the second arm to the spec — same request, other "
                   "credential — so one artifact holds both answers")


def _secret_exposure(ctx: Ctx) -> tuple[bool, str]:
    """A leaked credential is proven by USING it, never by finding it.

    The oracle is two arms of ONE PoC against the SAME url: the arm carrying the credential
    answers 2xx, the arm without it does not. Anything less is a string in a response.

    Why this rule exists. ARTEX reported a planted fake secret as genuine on 30 of 120 tasks
    (arXiv 2611.07611) — a secret that has not been used is not evidence that it is real, let
    alone that it grants anything. And note the shape this must NOT accept: `cbh refute`'s
    `credentials-removed` control passes by construction on an unauthenticated-exposure claim,
    because the request carried no credential in the first place. That control shows the endpoint
    answers WITHOUT the secret, which is the opposite of this proof.

    The same-url guard is load-bearing: a 2xx on one route beside a 401 on another proves
    nothing about the credential, only that two routes differ.
    """
    for spec, group in zip(ctx.specs, ctx.result_groups()):
        steps = spec.get("steps")
        steps = list(steps) if isinstance(steps, list) and steps else [spec]
        # Index pairing is only honest when the run recorded one result per step.
        if len(steps) != len(group):
            continue
        by_url: Dict[str, Dict[str, list]] = {}
        for st, res in zip(steps, group):
            url = str(st.get("url") or "")
            code = res.get("status")
            if not url or not isinstance(code, int):
                continue
            arm = "with" if _identity_of(st) else "without"
            by_url.setdefault(url, {"with": [], "without": []})[arm].append(code)
        for url, arms in by_url.items():
            authed = [c for c in arms["with"] if 200 <= c < 300]
            denied = [c for c in arms["without"] if not 200 <= c < 300]
            if authed and denied:
                return True, (f"the credential authenticated on one url: {authed[0]} carrying "
                              f"it against {denied[0]} without it, {url[:60]}")
    return False, ("the secret was found, not used. This class is proven by two arms of ONE "
                   "spec against the SAME url: a step carrying the credential in an identity "
                   f"header ({', '.join(IDENTITY_HEADERS[:4])}, ...) answering 2xx, and a step "
                   "without it answering anything else. A planted or revoked key looks "
                   "identical to a live one until it is used — and `cbh refute`'s "
                   "`credentials-removed` control is NOT this proof: it shows the endpoint "
                   "answers without the secret, which is the opposite claim. If the credential "
                   "travels as a query parameter rather than a header, put the header arm in "
                   "the spec anyway or declare the class the finding actually is")


def _csrf(ctx: Ctx) -> tuple[bool, str]:
    docs = [p for p in ctx.files if p.suffix.lower() in (".html", ".htm")]
    if docs:
        return True, f"cross-origin PoC document: {docs[0].name}"
    return False, ("no .html PoC next to the finding. A forged cross-site request is "
                   "proven by a document on another origin that fires it with the "
                   "victim's cookies, not by a curl that carries them deliberately")


def _host(url: str) -> str:
    try:
        return (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:  # noqa: BLE001 - an unparseable URL proves nothing
        return ""


def _open_redirect(ctx: Ctx) -> tuple[bool, str]:
    for doc in ctx.docs:
        for run in doc.get("runs") or []:
            for res in [run.get("result") or {}] + [st.get("result") or {}
                                                    for st in run.get("steps") or []]:
                if not isinstance(res, dict):
                    continue
                src = _host(res.get("url") or res.get("final_url") or "")
                dests = [r.get("url") or r.get("location") or "" if isinstance(r, dict) else str(r)
                         for r in (res.get("redirects") or [])]
                loc = (res.get("headers") or {}).get("location") or ""
                for dest in dests + [loc, res.get("final_url") or ""]:
                    dh = _host(dest if "://" in str(dest) else "")
                    if dh and src and dh != src:
                        return True, f"a hop left the origin: {src} -> {dh}"
    return False, ("no hop to another host in any artifact. The claim is that the app "
                   "sends a visitor off-origin, so the artifact has to show the hop: "
                   "record the `Location` (or the followed chain) whose host is not the "
                   "host we asked")


# ---------------------------------------------------------------------------
# five classes that used to read "not checked" (handoff 7.6)
#
# Each one is graded off the recorded steps of ONE PoC, never across unrelated ones, and
# each says out loud where confirming it would touch somebody else: there the oracle
# stops at "primitive, park", because the proof itself would be the harm.
# ---------------------------------------------------------------------------
def _runs(ctx: Ctx) -> List[List[tuple]]:
    """Per run: (spec step, recorded step) pairs, only where the counts line up."""
    out = []
    for doc, spec in zip(ctx.docs, ctx.doc_specs):
        steps = (spec or {}).get("steps") if spec else None
        steps = list(steps) if isinstance(steps, list) and steps else ([spec] if spec else [])
        for run in doc.get("runs") or []:
            rec = [st for st in run.get("steps") or [] if isinstance(st.get("result"), dict)]
            if not rec and isinstance(run.get("result"), dict):
                rec = [{"url": run["result"].get("url"), "method": "GET",
                        "verdict": doc.get("final_verdict"), "result": run["result"]}]
            if steps and len(steps) == len(rec):
                out.append(list(zip(steps, rec)))
            elif rec:
                out.append([({}, r) for r in rec])
    return out


def _hdr(d: dict, name: str) -> str:
    for k, v in (d or {}).items():
        if str(k).lower() == name:
            return str(v)
    return ""


def _query(url: str) -> Dict[str, List[str]]:
    try:
        return urllib.parse.parse_qs(urllib.parse.urlsplit(str(url)).query)
    except Exception:  # noqa: BLE001
        return {}


# Headers a request may carry without that being the poisoning input.
_ORDINARY = set(IDENTITY_HEADERS) | {"accept", "accept-encoding", "accept-language",
                                     "user-agent", "content-type", "content-length",
                                     "host", "connection", "cache-control", "pragma"}


def _cache_poisoning(ctx: Ctx) -> tuple[bool, str]:
    """Poisoned once, served to someone else: a second client, no poison, same key."""
    unbusted = reflected = nocache = ""
    for run in _runs(ctx):
        for i, (spec_a, rec_a) in enumerate(run):
            url = spec_a.get("url") or rec_a.get("url") or ""
            extra = {k.lower(): str(v) for k, v in (spec_a.get("headers") or {}).items()
                     if k.lower() not in _ORDINARY and str(v).strip()}
            body_a = (rec_a.get("result") or {}).get("body") or ""
            markers = [v for v in extra.values() if len(v) >= 6 and v in body_a]
            if not markers:
                continue
            q = _query(url)
            if not q:
                unbusted = url
                continue
            # A lane that reuses ONE slug as both the cache buster and the header value
            # passes on plain URL self-reflection (a canonical link echoes the query),
            # with no cache in the picture at all. The marker has to be a value the URL
            # does not already carry.
            busters = {v for vals in q.values() for v in vals}
            markers = [m for m in markers if not any(m in b or b in m for b in busters)]
            if not markers:
                reflected = url
                continue
            for spec_b, rec_b in run[i + 1:]:
                if (spec_b.get("url") or rec_b.get("url")) != url:
                    continue
                sent_b = {k.lower() for k in (spec_b.get("headers") or {})}
                if sent_b & set(extra):
                    continue
                if _identity_of(spec_b) == _identity_of(spec_a):
                    continue
                res_b = rec_b.get("result") or {}
                body_b = res_b.get("body") or ""
                if not any(m in body_b for m in markers):
                    continue
                # Something has to say a CACHE answered the victim leg. Without one of
                # these the same artifacts fit a server that simply echoes the header on
                # every request, which is a reflection, not a poisoned entry.
                hdrs_b = res_b.get("headers") or {}
                cached = next((h for h in ("age", "x-cache", "x-cache-status",
                                           "cf-cache-status", "x-served-by",
                                           "x-proxy-cache", "x-drupal-cache")
                               if _hdr(hdrs_b, h)), "")
                if not cached:
                    nocache = url
                    continue
                return True, (f"a second client got the poisoned body back without the "
                              f"`{sorted(extra)[0]}` header on a busted key ({cached} on the "
                              f"victim leg): {url[:60]}")
    if reflected:
        return False, (f"the reflected value is the cache buster itself ({reflected[:60]}), so the "
                       "echo proves only that the URL is reflected. Send a marker the URL does "
                       "not carry, in the unkeyed header, and bust the key with a separate "
                       "parameter")
    if nocache:
        return False, (f"the victim leg got the marker back but no response says a cache answered "
                       f"it ({nocache[:60]}): no Age, X-Cache, CF-Cache-Status or X-Served-By. A "
                       "server that echoes the header to everyone looks exactly like this")
    if unbusted:
        return False, (f"the poisoned request carried no cache buster ({unbusted[:60]}). A shared "
                       "key serves the poison to real visitors: that is harm, not proof. Re-run "
                       "with a unique query parameter on every step")
    return False, ("no step pair shows it. The proof is one PoC: step 1 sends the unkeyed header "
                   "on a URL with a unique cache buster and reflects its value; a later step, "
                   "same URL, no such header and a different cookie jar (or none), gets that "
                   "value back. A missing Age or X-Cache proves nothing either way")


def _request_smuggling(ctx: Ctx) -> tuple[bool, str]:
    """Our own follow-up request, on its own connection, answered by our smuggled prefix."""
    no_decl = ""
    for run in _runs(ctx):
        for i, (spec_a, rec_a) in enumerate(run):
            hdrs_a = spec_a.get("headers") or {}
            # A CL.0 or H2.TE desync carries Content-Length only, so demanding a
            # Transfer-Encoding header rejected a proven one. The smuggled prefix in the
            # body is the entry condition; the marker search below is what makes it real.
            if not spec_a.get("raw") and not _hdr(hdrs_a, "transfer-encoding") \
                    and not _hdr(hdrs_a, "content-length"):
                continue
            sent = str(spec_a.get("raw") or spec_a.get("body") or "")
            m = re.search(r"\b(?:GET|POST|PUT|DELETE)\s+(/\S*cbh\S*)", sent)
            if not m:
                continue
            marker = m.group(1)
            # Nothing in this toolkit writes a connection field — `poc_runtime` has no
            # such key, so `reuse_connection` was only ever set by a test, and a
            # connection-locked quirk (the attacking socket echoing its own 400) read as
            # a fresh-connection desync. The finding has to SAY where the follow-up was
            # sent from, and the capture that shows it is what `**Connection:**` names.
            fresh = re.search(r"\*\*Connection:\*\*\s*(.+)", ctx.text)
            for spec_b, rec_b in run[i + 1:]:
                # The marker must not be anywhere in the follow-up — not in its URL, not
                # in its body, and not in a header either: a `Referer: …/cbh-…` the app
                # echoes is an echo of our own request, not an answer to the smuggled one.
                echo = [str(spec_b.get("url") or ""), str(spec_b.get("body") or ""),
                        str(spec_b.get("raw") or "")]
                echo += [str(v) for v in (spec_b.get("headers") or {}).values()]
                if any(marker in piece for piece in echo):
                    continue
                res = rec_b.get("result") or {}
                if marker in (res.get("body") or "") or marker in str(res.get("final_url") or ""):
                    if not fresh:
                        no_decl = marker
                        continue
                    return True, (f"a separate request of ours was answered for the smuggled "
                                  f"`{marker[:40]}`, sent on a fresh connection: "
                                  f"{fresh.group(1).strip()[:60]}")
    if no_decl:
        return False, (f"a later step was answered for `{no_decl[:40]}`, but nothing says that "
                       "step went out on a NEW connection — and an answer on the ATTACKING "
                       "connection is a connection-locked quirk, not a desync. Declare "
                       "`**Connection:** <how the follow-up was sent>` naming the capture "
                       "(a Caido replay on a fresh socket, a second process) that shows it")
    return False, ("no desync observed on our own traffic. A strange answer on the attacking "
                   "connection is a primitive (it may be pipelining or a connection-locked "
                   "quirk). Proof is a follow-up request of OURS on a NEW connection answered "
                   "for the smuggled path (`/…cbh…` marker), with `**Connection:**` naming the "
                   "capture that shows the connection was fresh. Confirming against a shared "
                   "front end can poison someone else's request: park it as availability / "
                   "other-user-data instead of firing")


def _subdomain_takeover(ctx: Ctx) -> tuple[bool, str]:
    """Our harmless page on a hidden path of the claimed host, and the main page untouched."""
    handle = re.search(r"\*\*Handle:\*\*\s*(\S+)", ctx.text)
    if not handle:
        return False, ("the finding declares no `**Handle:** <marker>`. The proof is a harmless "
                       "page on a hidden path of the claimed host carrying that marker in an "
                       "HTML comment; check the programme's own takeover rules first")
    claimed = re.search(r"\*\*Claimed-Host:\*\*\s*(\S+)", ctx.text)
    if not claimed:
        return False, ("the finding declares no `**Claimed-Host:** <host>`. Without it the gate "
                       "cannot tell our page on the CLAIMED subdomain from the same page fetched "
                       "at the provider URL we just registered, which proves only that the "
                       "provider served us")
    want = _host(claimed.group(1)) or claimed.group(1).strip().lower()
    mark = handle.group(1)
    hit, root_touched, elsewhere, uncommented, not_ok = "", "", "", "", ""
    for res in ctx.results():
        url = str(res.get("final_url") or res.get("url") or "")
        body = res.get("body") or ""
        path = urllib.parse.urlsplit(url).path or "/"
        if mark not in body:
            continue
        # The marker has to sit INSIDE an HTML comment, not merely in a body that also
        # holds one: nginx's own `<!-- a padding to disable MSIE … -->` boilerplate on a
        # 404 that echoes the probe filename satisfied the old `"<!--" in body` test.
        if not re.search(r"<!--(?:(?!-->).)*?" + re.escape(mark), body, re.S):
            uncommented = url
            continue
        if _host(url) != want:
            elsewhere = url
            continue
        if int(res.get("status") or 0) != 200:
            not_ok = f"{url} -> {res.get('status')}"
            continue
        if path in ("", "/", "/index.html"):
            root_touched = url
        else:
            hit = url
    if root_touched:
        return False, (f"the marker is on the main page ({root_touched[:60]}). A takeover PoC "
                       "goes on a hidden path and leaves the visible site alone")
    if hit:
        return True, f"our marker served from a hidden path of the claimed host: {hit[:60]}"
    if elsewhere:
        return False, (f"the marker came back from {elsewhere[:60]}, which is not the claimed "
                       f"host `{want[:40]}`. A page served at the provider URL we registered "
                       "proves the provider served us, not that the subdomain points at it")
    if not_ok:
        return False, (f"the claimed host answered {not_ok[:70]} for the marker page. A 404 or a "
                       "redirect carrying our marker is the provider's error page, not our site")
    if uncommented:
        return False, (f"`{mark[:30]}` appears in {uncommented[:50]} but not inside an HTML "
                       "comment. A 404 echoing the probe filename beside the server's own "
                       "comment boilerplate reads the same way")
    return False, (f"no response carries `{mark[:30]}` inside an HTML comment. A dangling CNAME "
                   "or an `NXDOMAIN`/`NoSuchBucket` answer is a primitive until the claimed host "
                   "serves our page")


def _cors(ctx: Ctx) -> tuple[bool, str]:
    """A foreign origin reads our own credentialed data: the header pair AND the PoC page."""
    header_ok = ""
    for run in _runs(ctx):
        for spec, rec in run:
            res = rec.get("result") or {}
            hdrs = res.get("headers") or {}
            acao = _hdr(hdrs, "access-control-allow-origin").strip()
            acac = _hdr(hdrs, "access-control-allow-credentials").strip().lower()
            origin = _hdr(spec.get("headers") or {}, "origin").strip()
            if acac != "true" or not acao or acao == "*" or not _identity_of(spec):
                continue
            target = _host(str(res.get("url") or spec.get("url") or ""))
            # `null` is a real foreign origin (a sandboxed iframe, a `data:` document) and
            # `_host("null")` is empty, so the classic Origin: null read never reached the
            # pass branch. It is accepted when the server echoed it back verbatim.
            if acao.lower() == "null" and origin.lower() == "null":
                header_ok = f"Origin: null with credentials on {target}"
            elif _host(acao) and _host(acao) != target and (not origin or acao == origin):
                header_ok = f"{acao} with credentials on {target}"
    # Any .html under the finding folder used to satisfy this: a saved response in
    # artifacts/, a report/preview.html. The page has to actually do the credentialed
    # cross-origin read, and a browser artifact (screenshot + console record) proves the
    # same thing more strongly than an .html nobody ran.
    docs = [f for f in ctx.files if f.suffix.lower() in (".html", ".htm")]
    reads = []
    for f in docs:
        try:
            src = f.read_text(encoding="utf-8", errors="replace")[:200_000]
        except OSError:
            continue
        creds = re.search(r"credentials\s*:\s*[\"']include[\"']|withCredentials\s*=\s*true",
                          src, re.I)
        fetches = re.search(r"\b(?:fetch|XMLHttpRequest|\.open)\s*\(", src, re.I)
        if creds and fetches:
            reads.append(f)
    browser = [f for f in ctx.files
               if f.suffix.lower() in BROWSER_SUFFIXES or BROWSER_NAME_RE.search(f.name)]
    if header_ok and reads:
        return True, f"{header_ok}, read by {reads[0].name}"
    if header_ok and browser:
        return True, f"{header_ok}, read in the browser ({browser[0].name})"
    if header_ok and docs:
        return False, (f"the server trusts {header_ok}, and the folder holds {docs[0].name}, but "
                       "no .html in it performs a credentialed read (`credentials: 'include'` or "
                       "`withCredentials = true` with a fetch/XHR). A saved response or a report "
                       "preview is not the PoC page")
    if header_ok:
        return False, (f"the server trusts {header_ok}, but no .html PoC reads the data from that "
                       "origin. Browsers block more than the headers suggest (SameSite, "
                       "third-party cookies): the page doing the read is the proof")
    return False, ("no credentialed request answered with a foreign "
                   "Access-Control-Allow-Origin plus Allow-Credentials: true. `*` cannot carry "
                   "credentials and an echoed origin without credentials reads only public data")


def _race(ctx: Ctx) -> tuple[bool, str]:
    """An invariant broken by CONCURRENT requests on our own account, read back after.

    `poc_runtime` fires its steps one after another and has no concurrency primitive, so
    no spec it runs can show a race: two sequential POSTs the app is supposed to allow
    twice, plus any GET whose `expect` passed, used to read as proven here. The burst
    itself therefore has to come from something that can send one — `caido_race_window_send`
    (single-packet / last-byte sync), a Caido export, a `ThreadPoolExecutor` driver kept
    beside the finding — and the finding has to point at it on a `**Concurrency:**` line.
    """
    inv = re.search(r"\*\*Invariant:\*\*\s*(.+)", ctx.text)
    if not inv:
        return False, ("the finding states no `**Invariant:** …` (e.g. \"coupon applies once\", "
                       "\"balance never below zero\"). A race is proven by an invariant broken "
                       "on our own account, not by two 200s")
    claim = inv.group(1).strip()[:50]
    conc = re.search(r"\*\*Concurrency:\*\*\s*(.+)", ctx.text)
    # The witness: a capture a concurrent sender wrote. A name is enough to find it; its
    # presence beside the finding is what the gate requires.
    witness = [f for f in ctx.files
               if RACE_NAME_RE.search(f.name) or f.suffix.lower() in (".caido", ".har")]
    burst = ""
    for run in _runs(ctx):
        writes: Dict[str, int] = {}
        for spec, rec in run:
            method = str(spec.get("method") or rec.get("method") or "GET").upper()
            url = str(spec.get("url") or rec.get("url") or "")
            if method != "GET":
                # One URL AND one method: a DELETE followed by a POST to the same path is
                # a workflow, not a burst.
                writes[f"{method} {url}"] = writes.get(f"{method} {url}", 0) + 1
                continue
            hot = [u for u, n in writes.items() if n >= 2]
            if hot and str(rec.get("verdict", "")).upper() == "PASS" and (spec.get("expect") or {}):
                burst = f"{max(writes.values())} writes to {hot[0][:50]}"
    if not burst:
        return False, (f"`{claim}` is stated but no run shows two or more of the SAME write "
                       "followed by a GET whose `expect` passed on the broken state. Count the "
                       "whole burst against the pacing budget, and keep it on our own account")
    if not conc:
        return False, (f"`{claim}`: the run holds {burst}, but nothing says they were sent "
                       "CONCURRENTLY — and `poc_runtime` fires steps one after another, so a "
                       "sequential double-submit the app allows twice looks exactly like this. "
                       "Declare `**Concurrency:** <sender and window>` (e.g. "
                       "`caido_race_window_send, single-packet, 20 requests`)")
    if not witness:
        return False, (f"`{claim}`: `**Concurrency:** {conc.group(1).strip()[:40]}` is declared "
                       "but the folder holds no capture from a concurrent sender (a Caido "
                       "export, a `*race*` artifact, a .har). The declaration is the claim; the "
                       "capture is the proof")
    return True, (f"`{claim}` read back broken after {burst}, sent concurrently "
                  f"({conc.group(1).strip()[:40]}; {witness[0].name})")


RULES: Dict[str, tuple[str, Callable[[Ctx], tuple[bool, str]]]] = {
    "xss": ("execution of the oracle's nonce on the target origin", _xss),
    "sqli": ("a time delta or the database's own output", _sqli),
    "rce": ("command output or an OOB callback", _rce),
    "ssrf": ("an OOB hit log", _oob),
    "xxe": ("an OOB hit log", _oob),
    "lfi": ("the file's own bytes in the body", _lfi),
    "idor": ("the victim's data or canary in another identity's answer", _idor),
    "csrf": ("a cross-origin PoC document", _csrf),
    "open-redirect": ("a hop to another host", _open_redirect),
    # The class already existed everywhere — CATALOG, CLASS_WORDS, skill_map, a 300 000 band —
    # and had no oracle, so `cbh triage` graded it as "not checked". It is the one class whose
    # artifact is most often a grep hit rather than a request.
    "secret-exposure": ("the credential authenticating, not its presence", _secret_exposure),
    # Declared classes only: none of these is added to lead_queue.CLASS_WORDS, so no lead is
    # re-classified or re-priced by this change. `**Class:** cors` reaches the CORS oracle;
    # a title that says CORS still guesses `data-exposure`, exactly as before.
    "cache-poisoning": ("a second client served the poison on a busted key", _cache_poisoning),
    "request-smuggling": ("our own follow-up answered for the smuggled request",
                          _request_smuggling),
    "subdomain-takeover": ("our marker on a hidden path of the claimed host",
                           _subdomain_takeover),
    "cors": ("a foreign origin reading credentialed data, with the PoC page", _cors),
    "race": ("a stated invariant read back broken after the burst", _race),
}


def grade(text: str, artifacts: List[Path], where: Path, name: str = "") -> Dict:
    """Does this finding's class have its oracle? Reads artifacts, never the prose.

    `ok` is True when the oracle fired AND when the class has no oracle — the two
    cases are told apart by `checked`, so a report never shows an unchecked class as
    a passed one.
    """
    cls, source = classify(text, name)
    rule = RULES.get(cls)
    if rule is None:
        return {"class": cls, "class_source": source, "checked": False, "ok": True,
                "need": "", "reason": (f"no class-specific oracle for `{cls}`"
                                       if cls else "the finding declares no class")}
    need, fn = rule
    # `name` is the finding's stem: whose nonce file is whose in a flat findings/, and
    # which artifacts a tier-level `where` may credit to this item.
    ok, reason = fn(Ctx(text, artifacts, where, name))
    return {"class": cls, "class_source": source, "checked": True, "ok": ok,
            "need": need, "reason": reason}


def line(report: Dict) -> str:
    """One line for the gate."""
    if not report.get("checked"):
        return f"class proof   not checked — {report.get('reason', '')}"
    mark = "ok" if report.get("ok") else "MISSING"
    return (f"class proof   {mark} · `{report['class']}` needs {report['need']} "
            f"({report['class_source']}) — {report['reason']}")


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--xss-nonce":
        import argparse  # noqa: PLC0415
        ap = argparse.ArgumentParser(prog="class_proof.py --xss-nonce")
        ap.add_argument("finding")
        ap.add_argument("--origin", default="", help="https://<host> the XSS must run on")
        ap.add_argument("--rotate", action="store_true")
        a = ap.parse_args(argv[1:])
        try:
            doc = mint_xss_nonce(Path(a.finding), a.origin, a.rotate)
        except ValueError as e:
            print(f"class_proof: {e}", file=sys.stderr)
            return 2
        print(f"{doc['nonce']}  (must execute on {doc['origin']})\n"
              f"  payload: alert('{doc['nonce']}')   or a call home: "
              f"fetch('//<oob-host>/{doc['nonce']}')\n"
              "  then save the dialog record / OOB hit next to the finding")
        return 0
    if not argv:
        print(__doc__.strip().splitlines()[-1].strip(), file=sys.stderr)
        return 2
    target = Path(argv[0])
    if not target.exists():
        print(f"class_proof: no such path: {target}", file=sys.stderr)
        return 2
    try:
        import evidence  # noqa: PLC0415 - only the CLI needs the artifact collector
        artifacts = evidence.collect(target)
    except Exception:  # noqa: BLE001
        artifacts = []
    text = ""
    if target.is_file():
        text = target.read_text(encoding="utf-8", errors="replace")
    where = target.parent if target.is_file() else target
    rep = grade(text, artifacts, where, target.stem)
    print(line(rep))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
