#!/usr/bin/env python3
"""
refute.py — try to KILL a finding before a triager does.

Everything else in this workspace is built to confirm: `poc_runtime` fires the
exploit and asks "did it work", `evidence.py` asks "is there a PASS behind this
claim", `triage` asks the seven questions. All of those reward a yes, and the model
that wrote the finding is the one answering them. The hunters who measured this
(rez0 + xssdoctor, July 2026) only moved their false-positive rate — 80% down to
60% — when they ran a separate pass whose reward was *disproving* the finding.

So this module fires the controls instead of the exploit. Each control is a request
whose PASS means the finding is wrong, and none of them is a judgement call:

  * **credentials-removed** — the same request with the session stripped. A PASS
    means the result never depended on being authenticated, so an authorization
    claim is mis-framed (the resource may well be a finding, as unauthenticated
    exposure, but not the one that was written).
  * **control-value** — the same request with the attack value swapped for the
    tester's own, judged against the ORIGINAL `expect`. A PASS means the response
    does not react to the input at all: the oracle is a stub and the finding is
    dead. (Not substituting inside `expect` is the whole trick — substitute there
    and the control degenerates into "does my own object return my own data".)
  * **exploit-removed** — multi-step chains only: run login and verify with the
    exploit step deleted. A PASS on verify means the state the finding claims to
    have caused was already there.
  * **answer-never-moved** — no request at all: the response corpus already knows
    whether the decisive field ever changed for this path. A constant one across
    enough captures means the same thing as a control-value PASS, for free.

The two value-based controls need the spec to say what the attack value is, because
guessing which token in a URL is the payload is exactly the kind of inference that
produces a confident wrong answer:

    "refute": {"attack": "124", "control": "123"}

Without it those controls are reported SKIPPED, with the line to add. Nothing is
silently assumed.

Verdicts: KILLED · MIS-FRAMED · SURVIVED · INCOMPLETE. A KILLED or MIS-FRAMED
result is written to `<finding>.refute.json`, which `engine/evidence.py` reads, so
`cbh triage` and `/validate` see it without being told. The finding itself is never
deleted: `cbh triage <finding> --demote` moves it down the funnel to `leads/` or
`primitives/`, because the observation was usually real even when the claim was not.

Every control goes out through `poc_runtime`, so scope, pacing, mandatory headers,
the audit log and the response corpus all apply exactly as they do to the exploit.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ENGINE = Path(__file__).resolve().parent
sys.path.insert(0, str(ENGINE))

# Headers that carry identity. Stripped by the credentials-removed control; the
# program's own mandatory headers are NOT in here and are never touched.
AUTH_HEADERS = {"cookie", "authorization", "x-api-key", "x-auth-token", "x-session",
                "x-csrf-token", "x-xsrf-token", "x-access-token", "api-key",
                "authentication", "proxy-authorization", "x-amz-security-token"}

# Step names that are setup or read-back rather than the attack itself.
SETUP_NAMES = ("login", "auth", "signin", "sign-in", "session", "setup", "own", "control")
VERIFY_NAMES = ("verify", "readback", "read-back", "confirm", "check")
# A step that PUTS THE TARGET BACK is never the attack. Measured 2026-12-12 on
# standoff365/social_sn `mvk-site-fragment-loader-ato`: the spec's last non-setup,
# non-verify step was `teardown-disarm`, so `exploit-removed` deleted the DISARM instead of
# the mint — a vacuous KILLED that would also have left the test community armed.
TEARDOWN_NAMES = ("teardown", "disarm", "unarm", "cleanup", "restore", "revert")


def _names_step(name: str, hints: Tuple[str, ...]) -> bool:
    """Does a step NAME carry one of these hints as a whole token?

    Substring matching here silently drops the load-bearing arm. Measured
    2026-11-30 on a doc.webmail.example finding: `own` matched `member-read-only-
    publishes-the-OWNer-folder`, so every owner-side step was classed as setup,
    the attack step was never selected, and `exploit-removed` was scored against
    a step that could not fail. `auth` does the same to `unauthenticated-read`
    and `control` to `control-value`. Token boundaries, not substrings.
    """
    low = name.lower()
    return any(
        re.search(r"(?<![a-z0-9])" + re.escape(h) + r"(?![a-z0-9])", low)
        for h in hints
    )

KILLED, MISFRAMED, SURVIVED, INCOMPLETE = "KILLED", "MIS-FRAMED", "SURVIVED", "INCOMPLETE"


# --------------------------------------------------------------------------- inputs
def find_spec(target: Path) -> Optional[Path]:
    """The exploit spec behind a finding: its sibling, or whatever its artifact names.

    Every candidate is confined to the target's OWN folder. Measured 2026-11-02: two lanes
    each had a spec named `poc.poc.json`, resolution reached the other finding's copy, and
    `cbh refute` fired THAT chain's controls — including its `DELETE` leg — against objects
    the calling lane had never heard of, then overwrote its `refutations/` directory. A
    refutation that can fire another finding's requests is worse than no refutation: it
    spends a live programme's budget, mutates someone else's evidence, and both verdicts
    become unattributable. A spec outside the folder is refused rather than guessed at.
    """
    target = Path(target)
    if target.is_dir():
        # A folder-per-finding target: its own spec, never a sibling finding's.
        here = sorted(q for q in target.glob("*.poc.json") if q.is_file())
        return here[0] if len(here) == 1 else None
    if target.name.endswith(".poc.json"):
        return target
    stem = target.name[:-len(".result.json")] if target.name.endswith(".result.json") else target.stem
    for cand in (target.with_name(stem + ".poc.json"), target.with_name(stem + ".json")):
        if cand.is_file() and cand.suffix == ".json" and not cand.name.endswith(".result.json"):
            return cand
    artifact = target.with_name(stem + ".result.json")
    if artifact.is_file():
        try:
            named = json.loads(artifact.read_text(encoding="utf-8")).get("spec_file")
        except (OSError, ValueError):
            named = None
        if named:
            cand = Path(named)
            if cand.is_file() and cand.resolve().parent == target.resolve().parent:
                return cand
    # Last resort inside the finding's own folder only — a uniquely named spec beside it.
    here = sorted(q for q in target.parent.glob("*.poc.json") if q.is_file())
    return here[0] if len(here) == 1 else None


def project_of(path: Path) -> Optional[Path]:
    for parent in path.resolve().parents:
        if parent.parent.name == "Targets":
            return parent
        if (parent / "profile.json").is_file() and any(a.name == "Targets" for a in parent.parents):
            return parent
    return None


# --------------------------------------------------------------------------- controls
def _strip_auth(headers: Optional[Dict]) -> Dict:
    return {k: v for k, v in (headers or {}).items() if k.lower() not in AUTH_HEADERS}


def _swap(value, attack: str, control: str):
    if isinstance(value, str):
        return value.replace(attack, control)
    if isinstance(value, dict):
        return {k: _swap(v, attack, control) for k, v in value.items()}
    if isinstance(value, list):
        return [_swap(v, attack, control) for v in value]
    return value


def _exploit_step_indices(steps: List[Dict], attack: str = "") -> List[int]:
    """Which steps ARE the attack — plural, because a differential has more than one.

    Measured 2026-12-02: on a claim whose impact IS a byte-count differential between two
    arms (`…-unprovisioned-id-answers-48-bytes` vs `…-provisioned-id-answers-51-bytes`),
    picking only the LAST non-setup/non-verify step deleted one arm and RETAINED the oracle
    itself, so 6 of 7 steps matched and `exploit-removed` passed BY CONSTRUCTION, printing a
    vacuous KILLED on a live primitive with perfectly clean artifact mtimes. On a
    differential, BOTH arms are the exploit.

    So: every candidate step that carries the claim's own declared load-bearing `attack`
    value is the attack. The declaration is what makes this answerable — `refute.attack` is
    required of a spec, and the value must be load-bearing. With no declaration, or no
    candidate carrying it, fall back to the previous behaviour (the last candidate) so a
    spec that predates this rule keeps the verdict it had.
    """
    candidates = []
    for i, st in enumerate(steps):
        name = str(st.get("name", "")).lower()
        if (_names_step(name, SETUP_NAMES) or _names_step(name, VERIFY_NAMES)
                or _names_step(name, TEARDOWN_NAMES)):
            continue
        candidates.append(i)
    if not candidates:
        return []
    if attack:
        carrying = [i for i in candidates
                    if attack in json.dumps(steps[i], ensure_ascii=False)]
        # One carrier is the attack just as plainly as several are. Before 2026-12-12 a single
        # carrier fell through to `candidates[-1]`, which on a spec ending in a restore step was
        # the restore, not the attack.
        if carrying:
            return carrying
    return [candidates[-1]]


def _exploit_step_index(steps: List[Dict]) -> Optional[int]:
    """Back-compatible single-index form; callers that grade a differential use the plural."""
    idx = _exploit_step_indices(steps)
    return idx[-1] if idx else None


def build_controls(spec: Dict) -> List[Dict]:
    """The control specs, each with what a PASS of it would mean."""
    out: List[Dict] = []
    refute = spec.get("refute") or {}
    attack, control = str(refute.get("attack") or ""), str(refute.get("control") or "")
    steps = spec.get("steps") or []

    # ---- credentials removed
    if steps:
        # TOKEN boundaries, not substrings — `_names_step` exists for exactly this and this
        # control was not using it. Measured 2026-12-02: `auth` matched *preauth* in
        # `attack-preauth-read-of-the-organisation-appointment-dictionary`, so
        # `credentials-removed` DELETED THE ATTACK STEP and fired only the walled sibling,
        # which answered 401 as recorded and scored the control PASS by construction. On a
        # pre-auth claim that control is vacuous anyway; dropping the attack made it invisible.
        kept = [st for st in steps
                if not _names_step(str(st.get("name", "")).lower(),
                                   ("login", "auth", "signin", "sign-in"))]
        naked = dict(spec)
        naked["steps"] = [dict(st, headers=_strip_auth(st.get("headers"))) for st in kept]
        naked["headers"] = _strip_auth(spec.get("headers"))
        # Compare NORMALISED header maps: `_strip_auth(None)` returns `{}`, and `{} != None`
        # is true for every step that carries no headers at all, which marked this control
        # runnable on specs with no credential anywhere (measured 2026-12-01 on
        # tbank/autoru's antibot primitive: a 2-step, credential-free spec).
        had_auth = any((st.get("headers") or {}) != (n.get("headers") or {})
                       for st, n in zip(kept, naked["steps"])) or len(kept) != len(steps)
    else:
        naked = dict(spec, headers=_strip_auth(spec.get("headers")))
        had_auth = naked["headers"] != (spec.get("headers") or {})
    naked["note"] = "REFUTE control: same request with every credential header removed"
    out.append({
        "name": "credentials-removed",
        "spec": naked,
        "runnable": had_auth,
        "skip_reason": None if had_auth else
            "the exploit spec carries no credential header, so there is nothing to strip — "
            "this finding is already an unauthenticated claim",
        "pass_means": MISFRAMED,
        "pass_text": "the same result comes back with no credentials at all, so the result "
                     "never depended on the identity the finding is written around",
    })

    # ---- attack value swapped for the tester's own
    runnable = bool(attack and control)
    swapped = dict(spec)
    if runnable:
        for key in ("url", "body", "headers", "vars"):
            if key in swapped:
                swapped[key] = _swap(swapped[key], attack, control)
        if steps:
            swapped["steps"] = [
                dict(st, **{k: _swap(st[k], attack, control)
                            for k in ("url", "body", "headers") if k in st})
                for st in steps
            ]
        # `expect` is deliberately NOT swapped: the control asks whether the original
        # expectation still holds when the attack value is gone.
        swapped["note"] = (f"REFUTE control: attack value {attack!r} replaced with own "
                           f"{control!r}, judged against the ORIGINAL expect")
    out.append({
        "name": "control-value",
        "spec": swapped,
        "runnable": runnable,
        "skip_reason": None if runnable else
            'the spec does not declare the attack value. Add  "refute": {"attack": '
            '"<the value that makes this an attack>", "control": "<your own equivalent>"}  '
            "to the spec and run this again — guessing which token is the payload is not "
            "something this tool gets to do for you",
        "pass_means": KILLED,
        "pass_text": "the original expectation still holds with the attack value removed, so "
                     "the response does not react to the input: the oracle is a stub",
    })

    # ---- the chain without its exploit step
    # PLURAL: on a differential claim both arms are the exploit, and deleting only one leaves
    # the oracle standing (2026-12-02). `attack` is the claim's own declared load-bearing value.
    idxs = _exploit_step_indices(steps, attack) if steps else []
    idx = idxs[-1] if idxs else None
    # "the verification still passes with the exploit step deleted" is only a claim about
    # anything if a VERIFICATION step is left to judge. Without one, the surviving steps are
    # whatever the spec happened to list - typically the author's own NEGATIVE CONTROL, whose
    # `expect` passes by construction - and this control then prints a vacuous KILLED.
    # Measured 2026-12-01 on tbank/autoru: a 2-step spec named `arm` + `control` had its
    # `arm` deleted, left the control standing, and scored its by-construction PASS as the
    # kill. Guessing which of two unnamed steps verifies the finding is not something this
    # tool gets to do, so it skips and says what to add.
    removed = set(idxs)
    verify_left = any(
        _names_step(str(st.get("name", "")).lower(), VERIFY_NAMES)
        for i, st in enumerate(steps) if i not in removed
    ) if removed else False
    # Deleting EVERY non-setup/non-verify step leaves nothing but setup and the read-back, so
    # there is no chain left to re-run and the control is not a measurement. Require a step to
    # survive that is not part of the removal.
    can_remove = bool(removed) and len(steps) > len(removed) and verify_left
    trimmed = dict(spec)
    if can_remove:
        trimmed["steps"] = [st for i, st in enumerate(steps) if i not in removed]
        names = ", ".join(str(steps[i].get("name") or i) for i in sorted(removed))
        trimmed["note"] = (f"REFUTE control: chain re-run with the exploit step"
                           f"{'s' if len(removed) > 1 else ''} ({names}) deleted")
    out.append({
        "name": "exploit-removed",
        "spec": trimmed,
        "runnable": can_remove,
        "skip_reason": None if can_remove else
            "single-request PoC, a chain with no identifiable exploit step, or a chain with no "
            "step NAMED as the verification (" + "/".join(VERIFY_NAMES) + "): deleting a step "
            "only refutes something when a read-back is left to judge, or the control scores "
            "its own negative arm as the kill. A `steps` chain with login/exploit/verify names "
            "makes this control work",
        "pass_means": KILLED,
        "pass_text": "the verification still passes with the exploit step deleted, so the "
                     "state the finding claims to have caused was already there",
    })
    return out


# --------------------------------------------------------------------------- offline
def answer_never_moved(spec: Dict, project: Optional[Path]) -> Optional[Dict]:
    """Ask the response corpus whether the decisive field for this path ever changed."""
    try:
        import responses  # type: ignore
    except Exception:  # noqa: BLE001
        return None
    steps = spec.get("steps") or []
    url = spec.get("url") or ""
    if not url and steps:
        # Ask the corpus about the EXPLOIT step, never the first one. A multi-step spec opens
        # with setup (a login, a mint, a token refresh), and a setup response's fields are
        # constant by design -- `is_banned` and `logout_hash` on `login.social.example/?act=web_token`
        # do not move, whatever the exploit does. Measured 2026-12-12 on
        # standoff365/social_sn: TWO independent refuter lanes
        # (`silent-token-cross-session-redeem`, `login-vk-ru-web-token-cors-origin-map`) printed
        # KILLED off that mint step while every control that bears on the claim FAILED, i.e. the
        # claim held. The oracle lives in the step that carries the attack.
        exploit = _exploit_step_indices(steps)
        order = exploit + [i for i in range(len(steps)) if i not in set(exploit)]
        url = next((steps[i].get("url") for i in order if steps[i].get("url")), "")
    if not url:
        return None
    # Match on HOST + path, never the bare path. `responses.rows()` filters by
    # substring over the whole URL, so a bare path matched every host in the
    # engagement: on 2026-11-27 a refute of a `files.itintegrator.example` spec reported its
    # `answer-never-moved` CONSTANT against a `camp.example` URL, because both
    # hosts in that engagement serve the same path string. A constant read off
    # another host's corpus is evidence about a different application.
    host = urllib.parse.urlsplit(url).netloc
    path = re.sub(r"^https?://[^/]+", "", url).split("?")[0]
    if not host:
        return None
    try:
        res = responses.constant_field_alert(url_substr=f"{host}{path}",
                                             engagement=project.name if project else "")
    except Exception:  # noqa: BLE001
        return None
    if res is not None:
        # `constant_field_alert` still filters by SUBSTRING, so host+path is a PREFIX match and
        # a shallow route borrows a deeper route's corpus. Measured 2026-12-17 on
        # standoff365/paywallet: a claim whose spec fires `https://paycheckout.ru/integration/`
        # was KILLED off 60 captures of `https://paycheckout.ru/integration/simplepay/shop/info`
        # -- a different application, whose constant `success` field the claim does not have
        # and never relied on. The 2026-11-27 fix added the host and stopped the cross-HOST
        # case; this stops the same error one level down, on the path. A corpus for a route the
        # spec did not fire is evidence about a different request, so it is no oracle at all.
        got = str(res.get("path") or res.get("url") or "")
        got_path = re.sub(r"^https?://[^/]+", "", got).split("?")[0].rstrip("/")
        if got_path and got_path != path.rstrip("/"):
            return None
        # Name the host the constant came from, so a verdict can be read back later
        # without re-deriving which application was measured.
        res.setdefault("host", host)
    return res


# --------------------------------------------------------------------------- firing
def fire(control: Dict, outdir: Path, scope_md: Optional[Path]) -> Dict:
    """Run one control through poc_runtime and read its verdict back."""
    outdir.mkdir(parents=True, exist_ok=True)
    spec_path = outdir / f"{control['name']}.poc.json"
    spec_path.write_text(json.dumps(control["spec"], indent=2, ensure_ascii=False) + "\n",
                         encoding="utf-8")
    cmd = [sys.executable, str(ENGINE / "poc_runtime.py"), str(spec_path)]
    if scope_md and scope_md.is_file():
        cmd += ["--md", str(scope_md)]
    # The spec we just wrote is the freshness floor: an artifact older than it belongs to an
    # EARLIER arm, not to this run. Session 2026-12-02 measured the failure this guards against --
    # an arm that could not even be built (`BLOCKED ... unresolved {{wl1}}/{{wl2}}`, "Nothing was
    # sent.", zero requests) was scored `PASS` off a stale `.result.json` on disk, which printed a
    # vacuous KILLED on a live finding. Use the spec's own mtime, not wall clock: same filesystem,
    # no clock-skew term.
    spec_mtime = spec_path.stat().st_mtime
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    artifact = spec_path.with_name(spec_path.stem + ".result.json")
    verdict = "ERROR"
    stale = False
    fresh = False
    if artifact.is_file():
        try:
            fresh = artifact.stat().st_mtime >= spec_mtime
        except OSError:
            fresh = False
        stale = not fresh
        if fresh:
            try:
                verdict = json.loads(artifact.read_text(encoding="utf-8")).get("final_verdict",
                                                                               "ERROR")
            except (OSError, ValueError):
                pass
    row = {"name": control["name"], "verdict": verdict, "spec": str(spec_path),
           "artifact": str(artifact) if fresh else None,
           "pass_means": control["pass_means"], "pass_text": control["pass_text"],
           "stdout_tail": (proc.stdout or proc.stderr or "").strip().splitlines()[-3:]}
    # Say WHY a row is ERROR, so a reader does not have to re-derive it from the tail.
    if verdict == "ERROR":
        row["error_reason"] = ("stale artifact ignored (predates this run's spec): "
                               + str(artifact)) if stale else (
            "no artifact written" if not artifact.is_file() else "artifact unreadable")
        row["returncode"] = proc.returncode
    return row


def _decisive_fields(corpus) -> list:
    """The constant decisive fields a corpus block reports, under either key name.

    `engine/responses.py::constant_field_alert()` writes `decisive_fields`; this module
    asked for `decisive` and therefore never saw them, so the KILLED escalation below
    could not fire and the summary line always printed "varied". That failed LENIENT —
    a finding resting on a field that never reacts to input would survive its own
    refute pass. Both key names are accepted so older corpus blocks still read.
    """
    if not corpus:
        return []
    return list(corpus.get("decisive_fields") or corpus.get("decisive") or [])


# The report template's own declaration of what the finding is about. The claim is
# a CHAIN on these findings — authorize, then token, then the call that proves the
# capability — and a spec usually covers one hop of it.
CLAIM_URL_FIELDS = (
    "vulnerable url", "vulnerable urls", "vulnerable endpoint", "endpoint",
    "\u0443\u044f\u0437\u0432\u0438\u043c\u044b\u0439 url", "\u0443\u044f\u0437\u0432\u0438\u043c\u044b\u0435 url",
)
CLAIM_FIELD_RE = re.compile(
    r"^[ \t]*[-*]?[ \t]*\*\*(?P<label>[^*:]{2,40}?):?\*\*:?[ \t]*(?P<value>.+)$", re.M)
URL_RE = re.compile(r"https?://[^\s`'\"<>)\]}|]+")
# Credential markers that mean the write-up's own steps are authenticated. Checked
# against the write-up, not the spec, because the whole failure being guarded here
# is a spec that does not cover the authenticated hop.
CLAIM_AUTH_MARKERS = ("bearer ", "authorization:", "cookie:", "access_token",
                      "session cookie", "logged in", "own account", "aimsid",
                      "x-api-key", "credential")
# ... but those same words appear in a write-up whose claim is that an UNAUTHENTICATED
# request steals a credential. There the words name the attack's OBJECT, not an
# authenticated step, and the hold below can never clear: the spec correctly carries no
# credential, so `credentials-removed` is skipped as "nothing to strip", and adding a
# credential to clear the hold would make that control pass BY CONSTRUCTION, which is a
# fake KILL (the trap behind the operator directive of 2026-11-12). Measured on
# a live engagement 2026-11-25: a token-theft claim sat at INCOMPLETE with no arm in
# existence that could move it, and the engagement-wide confirm-first banner rode on it.
CLAIM_UNAUTH_RE = re.compile(
    r"unauthenticated|no session|without (?:a )?(?:session|login|credential)|"
    r"no credential|not logged in|zero[- ]click|"
    r"\u0431\u0435\u0437 \u0430\u0443\u0442\u0435\u043d\u0442\u0438\u0444\u0438\u043a\u0430\u0446\u0438\u0438|"
    r"\u0431\u0435\u0437 \u0430\u0432\u0442\u043e\u0440\u0438\u0437\u0430\u0446\u0438\u0438", re.I)
# Of those markers, the ones that can only describe a step the write-up says IT performs.
# An object word (`access_token`, `credential`, `session cookie`, `bearer `) appears in any
# token-theft claim and says nothing about whether the PoC was authenticated.
CLAIM_AUTH_STEP_MARKERS = ("authorization:", "cookie:", "logged in", "own account",
                           "aimsid", "x-api-key")
CLAIM_THEFT_RE = re.compile(
    r"(steal|stolen|steals|theft|exfiltrat\w*|collect\w*|harvest\w*|leak\w*|read|"
    r"\u043a\u0440\u0430\u0434\w*|\u043f\u043e\u0445\u0438\u0449\w*|\u0447\u0438\u0442\u0430\w*|\u0441\u043e\u0431\u0438\u0440\u0430\w*|\u0443\u0442\u0435\u043a\w*|\u0443\u0433\u043e\u043d\w*)"
    r"[^.\n]{0,60}?(access[_ ]?token|refresh[_ ]?token|bearer|credential|session cookie|"
    r"\bjwt\b|\u0442\u043e\u043a\u0435\u043d)", re.I)


def _claim_doc(target: Path) -> Optional[Path]:
    """The finding write-up behind a refute target, or None.

    Only inside the target's own folder, for the same reason `find_spec` is: a
    write-up from another finding would make the coverage verdict unattributable.
    """
    target = Path(target)
    # The FLAT form of an item IS its write-up: `primitives/<slug>.md`. Looking only
    # inside the holding folder made `len(here) == 1` false for every flat item (that
    # folder holds every other item too), so coverage came back `not checked` and
    # `judge` could never downgrade a partial SURVIVED to INCOMPLETE — the precise
    # failure this function exists to stop, silently off for the whole flat tier.
    # Measured 2026-11-30: `miniapps-internal-api-name-inventory.md` sat right beside
    # its own `.poc.json` and printed "no finding write-up beside the spec".
    if target.is_file() and target.suffix.lower() == ".md":
        return target
    folder = target if target.is_dir() else target.parent
    # Folder-per-item names, in `engine/funnel.py`'s order of precedence.
    for name in ("finding.md", "report.md", "README.md", folder.name + ".md"):
        cand = folder / name
        if cand.is_file():
            return cand
    here = sorted(q for q in folder.glob("*.md") if q.is_file())
    return here[0] if len(here) == 1 else None


def _norm_url(url: str) -> str:
    """scheme://host/path, query and fragment dropped, trailing slash normalised.

    The query is dropped because a spec routinely carries the live
    `code_challenge`/`state` the write-up does not, and a claim hop is the same
    hop whether or not those are present.
    """
    url = url.strip().rstrip(".,;:\u2014\u2013)>\"'`")
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return ""
    host = (parts.hostname or "").lower()
    if not host:
        return ""
    path = parts.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    return f"{parts.scheme.lower()}://{host}{path}"


def _spec_urls(spec: Dict) -> List[str]:
    raw = []
    if spec.get("url"):
        raw.append(str(spec["url"]))
    for st in spec.get("steps") or []:
        if isinstance(st, dict) and st.get("url"):
            raw.append(str(st["url"]))
    seen, out = set(), []
    for u in raw:
        # A spec URL may carry `{{var}}` placeholders; the host and the fixed path
        # prefix still identify the hop, which is all the comparison needs.
        n = _norm_url(re.sub(r"\{\{[^}]*\}\}", "", u))
        if n and n not in seen:
            seen.add(n)
            out.append(n)
    return out


def _claim_urls(text: str) -> List[str]:
    """Every URL on the write-up's declared claim line(s).

    Deliberately NOT every URL in the document: a write-up cites precedent
    reports, platform pages and programme links, and none of those is an arm of
    the claim. The template's `**Vulnerable URL:**` line is the claim.
    """
    out, seen = [], set()
    for m in CLAIM_FIELD_RE.finditer(text or ""):
        label = m.group("label").strip().lower().strip("* ")
        if label not in CLAIM_URL_FIELDS:
            continue
        for raw in URL_RE.findall(m.group("value")):
            n = _norm_url(raw)
            if n and n not in seen:
                seen.add(n)
                out.append(n)
    return out


def claim_coverage(target: Path, spec: Dict, controls: Optional[List[Dict]] = None) -> Dict:
    """Which arms of the finding's own claim the refuted spec actually reaches.

    Why this exists. `standoff365/webmail1`, 2026-11-12: a finding whose claim is
    "the consent screen says the app cannot send or read mail, and the issued
    token then sends and reads mail" was refuted against
    `authorize-302.poc.json` — the UNAUTHENTICATED first hop, which only shows
    `mail.api.messages.send` inside a `Location` header. The arm that carries the
    claim (`POST /mcp` `tools/call mail-send`, Bearer attached) had no spec at
    all, so it was never attacked. One control fired, `credentials-removed` was
    SKIPPED as "this finding is already an unauthenticated claim", and the result
    was reported `SURVIVED`. Nothing in that sentence was false and the whole of
    it was misleading.

    So a refutation now has to say which hops it covered. A `SURVIVED` verdict
    over a partial spec is downgraded to `INCOMPLETE` by `judge`, with the
    untested hop named. No inference about which hop matters: the comparison is
    between the write-up's own declared claim line and the spec's own URLs.
    """
    doc = _claim_doc(target)
    if doc is None:
        return {"checked": False, "reason": "no finding write-up beside the spec"}
    try:
        text = doc.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return {"checked": False, "reason": f"{doc.name}: unreadable ({e})"}
    claim = _claim_urls(text)
    if not claim:
        return {"checked": False, "doc": doc.name,
                "reason": f"{doc.name} declares no `**Vulnerable URL:**` line to compare against"}
    fired = _spec_urls(spec)
    # A finding often keeps one spec per hop — `finding.poc.json` for the sink and
    # `refutations/hop/<name>.poc.json` for the navigation that carries the claim. Grading
    # a single spec then reports a hop as untested while the spec that fires it sits in the
    # same folder, and the SURVIVED verdict is downgraded for a gap that does not exist
    # (measured on a live engagement 2026-11-25: coverage read 0/1 with the hop's own
    # spec one directory away). Sibling specs count, and only inside this finding's own
    # folder — a spec from another finding would make the verdict unattributable, which is
    # the same reason `find_spec` and `_claim_doc` are confined to it.
    siblings = []
    base = target if target.is_dir() else target.parent
    for other in sorted(base.rglob("*.poc.json")):
        try:
            if other.resolve() == target.resolve():
                continue
            extra = _spec_urls(json.loads(other.read_text(encoding="utf-8", errors="replace")))
        except (OSError, ValueError):
            continue
        new = [u for u in extra if u not in fired]
        if new:
            fired = fired + new
            siblings.append(other.name)
    untested = []
    for hop in claim:
        if any(f == hop or f.startswith(hop + "/") or hop.startswith(f + "/") for f in fired):
            continue
        untested.append(hop)
    low = text.lower()
    auth_markers = sorted({m.strip() for m in CLAIM_AUTH_MARKERS if m in low})
    spec_has_auth = any(
        str(k).lower() in AUTH_HEADERS
        for src in [spec.get("headers") or {}] + [st.get("headers") or {}
                                                  for st in (spec.get("steps") or [])
                                                  if isinstance(st, dict)]
        for k in src)
    creds_skipped = any(c.get("name") == "credentials-removed" and not c.get("runnable")
                        for c in (controls or []))
    # Does the write-up describe authenticated STEPS, or a credential as the thing the
    # attack takes? In the second case the credential words are the claim's object and the
    # authenticated-arm hold is unfalsifiable, so it is recorded as vacuous instead of
    # holding the verdict for ever.
    # Does the write-up describe authenticated STEPS, or only a credential as the thing the
    # attack takes? Two conditions must BOTH hold before the authenticated-arm hold is
    # written off, because this guard exists to catch a real unattacked arm:
    #   1. the write-up declares its own claim unauthenticated, and
    #   2. none of its credential words is a STEP marker — "logged in", "own account", an
    #      `Authorization:`/`Cookie:` header it says IT sends — but only object words like
    #      `access_token`, which a theft claim cannot avoid using.
    # The theft phrasing alone is NOT enough: one engagement's consent finding says
    # the issued token "sends and reads mail" while its own steps DO carry a Bearer, and
    # that is the finding this guard was written for. Checked 2026-11-25 against every spec
    # on disk: the hold stays on that claim and lifts on the unauthenticated one.
    step_markers = [m for m in auth_markers if m in CLAIM_AUTH_STEP_MARKERS]
    vacuous_reason = ""
    if auth_markers and not spec_has_auth and creds_skipped and not step_markers:
        if CLAIM_UNAUTH_RE.search(text):
            vacuous_reason = ("the write-up declares the claim unauthenticated and its "
                              "credential words name what the attack STEALS, so there is no "
                              "credential of ours to strip")
    auth_hold_vacuous = bool(vacuous_reason)
    return {
        "checked": True,
        "doc": doc.name,
        "claim_hops": claim,
        "spec_hops": fired,
        "untested_hops": untested,
        # The write-up describes an authenticated arm, the refuted spec carries no
        # credential, and the credential control was therefore skipped as "nothing
        # to strip". That skip reason is about the SPEC and reads as a statement
        # about the FINDING, which is how an authorization claim goes unexamined.
        "auth_claim_unrefuted": bool(auth_markers and not spec_has_auth and creds_skipped
                                     and not auth_hold_vacuous),
        "auth_markers": auth_markers,
        # Stated, never silent: an arm that cannot be fired without passing by construction
        # is not evidence for the finding either. A reader must see that it was not run and
        # why, so it can never be mistaken for a control that was overturned.
        "auth_claim_vacuous": auth_hold_vacuous,
        "auth_vacuous_reason": vacuous_reason,
        "fired_from_siblings": siblings,
    }


def judge(results: List[Dict], skipped: List[Dict], corpus: Optional[Dict],
          coverage: Optional[Dict] = None) -> Dict:
    passed = [r for r in results if r["verdict"] == "PASS"]
    killers = [r for r in passed if r["pass_means"] == KILLED]
    misframe = [r for r in passed if r["pass_means"] == MISFRAMED]
    if killers:
        verdict, why = KILLED, killers[0]["pass_text"]
    elif misframe:
        verdict, why = MISFRAMED, misframe[0]["pass_text"]
    elif results:
        # Count only arms that actually PRODUCED A VERDICT. `len(results)` counted every arm
        # ATTEMPTED, so an arm that errored and sent nothing was reported as a control that
        # fired: measured 2026-12-02, a SURVIVED read "3 control(s) fired" when two did and
        # the third was unrunnable. A SURVIVED resting on fewer controls than it attempted
        # must say so, because that gap is exactly what a triager would otherwise not see.
        graded = [r for r in results if r["verdict"] != "ERROR"]
        errored = [r for r in results if r["verdict"] == "ERROR"]
        if graded:
            why = (f"{len(graded)} control(s) fired and none of them passed: "
                   "the finding's mechanism is the best explanation left")
            if errored:
                why += ("; " + str(len(errored)) + " control(s) could NOT be fired and are "
                        "UNMEASURED, not passed (" +
                        ", ".join(str(r.get("name")) for r in errored) + ")")
            verdict = SURVIVED
        else:
            verdict = INCOMPLETE
            why = ("no control produced a verdict: " + str(len(errored)) +
                   " arm(s) errored and sent nothing (" +
                   ", ".join(str(r.get("name")) for r in errored) +
                   "), so nothing has been measured either way")
    else:
        verdict, why = INCOMPLETE, "no control could be built from this spec"
    _dec = _decisive_fields(corpus)
    if _dec and verdict == SURVIVED:
        verdict = KILLED
        why = (f"the corpus already answers it: {', '.join(_dec[:3])} never changed "
               f"across {corpus.get('responses')} captures of {corpus.get('path')} — a field that "
               f"does not react to input cannot be the oracle the finding relies on")
    # Coverage gate. A KILLED/MIS-FRAMED verdict stands on its own: a control that
    # passed on ONE hop of the claim is a real refutation of that hop. Only
    # SURVIVED is downgraded, because "nothing killed it" is a claim about the
    # whole finding and cannot be made from a spec that covered part of it.
    cov = coverage or {}
    if verdict == SURVIVED and cov.get("checked"):
        reasons = []
        if cov.get("untested_hops"):
            reasons.append(
                f"the claim's own `Vulnerable URL` line names "
                f"{len(cov['claim_hops'])} hop(s) and this spec fires "
                f"{len(cov['spec_hops'])} of them — untested: "
                f"{', '.join(cov['untested_hops'][:3])}")
        if cov.get("auth_claim_unrefuted"):
            reasons.append(
                "the write-up describes an authenticated arm "
                f"({', '.join(cov.get('auth_markers') or [])[:80]}) but the refuted spec "
                "carries no credential, so `credentials-removed` was skipped as "
                "'nothing to strip' — that is a fact about this spec, not about the finding")
        if cov.get("auth_claim_vacuous"):
            # Not a reason: a note. It changes no verdict, and it exists so the skip is
            # never read as a control that fired and failed to kill anything.
            why = (why + (" " if why else "")
                   + "`credentials-removed` was NOT run and cannot be: "
                   + str(cov.get("auth_vacuous_reason") or "")
                   + ", and attaching a credential to run it would make that control pass "
                     "by construction. Treat that arm as unfired, not as overturned.")
        if reasons:
            verdict = INCOMPLETE
            why = ("the controls that fired did not reach the claim: " + "; ".join(reasons)
                   + ". Write a spec for the untested hop and refute that, or say in the "
                     "report which arm is unrefuted.")
    return {"verdict": verdict, "why": why, "controls": results, "skipped": skipped,
            "corpus": corpus, "coverage": cov or None}


# --------------------------------------------------------------------------- cli
def _report(target: Path, spec_path: Path, out: Dict) -> None:
    print(f"refute — {target.name}   (spec: {spec_path.name})")
    print()
    for r in out["controls"]:
        mark = "PASSED" if r["verdict"] == "PASS" else r["verdict"]
        print(f"  {r['name']:<20} {mark:<13} would mean: {r['pass_means']}")
        if r["verdict"] == "PASS":
            print(f"      -> {r['pass_text']}")
    for s in out["skipped"]:
        print(f"  {s['name']:<20} SKIPPED")
        print(f"      {s['skip_reason']}")
    if out.get("corpus"):
        c = out["corpus"]
        print(f"  answer-never-moved   {'CONSTANT' if _decisive_fields(c) else 'varied':<13} "
              f"{c.get('path')} over {c.get('responses')} captures")
    cov = out.get("coverage") or {}
    if cov.get("checked"):
        hops, fired = cov.get("claim_hops") or [], cov.get("spec_hops") or []
        print(f"  claim coverage       {len(hops) - len(cov.get('untested_hops') or [])}"
              f"/{len(hops)} hop(s)   (from {cov.get('doc')}'s Vulnerable URL line)")
        for hop in cov.get("untested_hops") or []:
            print(f"      UNTESTED  {hop}")
        if cov.get("auth_claim_unrefuted"):
            print("      UNTESTED  the authenticated arm: this spec carries no credential, "
                  "so credentials-removed could not run")
    elif cov.get("reason"):
        print(f"  claim coverage       not checked — {cov['reason']}")
    print()
    print(f"VERDICT: {out['verdict']}")
    print(f"  {out['why']}")
    if out["verdict"] in (KILLED, MISFRAMED):
        print()
        print("  Do not report it as written. `cbh triage <finding> --demote` moves it to")
        print("  leads/ or primitives/ with the reason attached — the observation keeps its")
        print("  place in the funnel, and findings/ holds only what survived this.")
        print("  `/remember --result rejected` so the next session does not repeat the move.")
    elif out["verdict"] == SURVIVED:
        print("  Controls fired and failed as they should. That is not proof of impact —")
        print("  `cbh evidence <finding>` still has to say DEMONSTRATED.")
    elif out["verdict"] == INCOMPLETE and (out.get("coverage") or {}).get("checked"):
        print()
        print("  This is NOT a refutation of the finding — it is a refutation of one hop of it.")
        print("  Write a spec for each UNTESTED hop above (`cbh spec` can build one from a")
        print("  request that already flew) and run `cbh refute` on that spec too. Until then")
        print("  the report must say which arm is unrefuted; `SURVIVED` would have claimed")
        print("  the whole claim was attacked.")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="refute",
        description="fire the controls that would disprove a finding, and judge them")
    ap.add_argument("target", help="finding markdown, its .poc.json, or its .result.json")
    ap.add_argument("--plan", action="store_true",
                    help="build and print the controls without firing anything")
    ap.add_argument("--scope-md", help="scope.md to check against (default: the engagement's)")
    ap.add_argument("--out", help="where to write the refute JSON "
                                  "(default: <finding>.refute.json)")
    a = ap.parse_args(argv)

    target = Path(a.target)
    if not target.exists():
        print(f"not found: {target}", file=sys.stderr)
        return 2
    spec_path = find_spec(target)
    if spec_path is None:
        print(f"no PoC spec found for {target.name}.")
        print("refute works off the request that was actually fired, not off the write-up.")
        print("Expected a sibling <stem>.poc.json, or a <stem>.result.json naming its spec.")
        print("`cbh spec <url-substring> --out <stem>.poc.json` rebuilds one from a request")
        print("that already flew.")
        return 2
    spec = json.loads(spec_path.read_text(encoding="utf-8"))

    project = project_of(target) or project_of(spec_path)
    scope_md = Path(a.scope_md) if a.scope_md else (project / "scope.md" if project else None)

    controls = build_controls(spec)
    runnable = [c for c in controls if c["runnable"]]
    skipped = [{"name": c["name"], "skip_reason": c["skip_reason"]}
               for c in controls if not c["runnable"]]

    if a.plan:
        print(f"refute plan — {target.name}   ({len(runnable)} control(s) would fire)")
        for c in runnable:
            print(f"\n  {c['name']}  — a PASS would mean {c['pass_means']}")
            print("  " + json.dumps(c["spec"], indent=2, ensure_ascii=False)[:800].replace("\n", "\n  "))
        for s in skipped:
            print(f"\n  {s['name']}  SKIPPED: {s['skip_reason']}")
        return 0

    # Name the artifacts after the SPEC, not the target's slug-up-to-first-dot. Measured
    # 2026-11-06: two lanes refuted two different specs that shared a slug prefix
    # (`<slug>.poc.json` and `<slug>.invisible.poc.json`), both resolved to stem `<slug>`,
    # and the second run SILENTLY OVERWROTE the first's `<slug>.refute.json` and its
    # `refutations/<slug>/` directory. Both verdicts happened to be SURVIVED, so nothing
    # looked wrong — the earlier lane's artifact was simply gone. A refutation is evidence;
    # evidence must not be addressable by a name two specs can share.
    spec_name = spec_path.name
    if spec_name.endswith(".poc.json"):
        stem = spec_name[:-len(".poc.json")]
    elif spec_name.endswith(".json"):
        stem = spec_name[:-len(".json")]
    else:
        stem = spec_path.stem
    # ... and that 2026-11-06 fix is NOT enough on its own, because the funnel's
    # folder-per-item form names every item's spec `finding.poc.json`
    # (`findings/<slug>/finding.poc.json`), so EVERY folder-form finding resolves to
    # stem `finding` and they all shared one `refutations/finding/`. Measured
    # 2026-11-30: a doc.webmail.example claim whose own controls fired 0 requests was printed
    # `PASSED -> KILLED` off a cloud.webmail.example weblink artifact another finding had left
    # there 2 hours earlier. The artifact directory is therefore keyed on the ITEM, not
    # on the spec basename. `dest` keeps the `<stem>.refute.json` name, because the
    # freshness checks in `autohunt` and `stop_gate` look for it beside the claim.
    tiers = {"findings", "primitives", "leads", "blocked-tests", "refutations"}
    holder = spec_path.parent.name
    art_key = stem if (not holder or holder in tiers or holder == stem) else f"{holder}__{stem}"
    outdir = (project / "refutations" / art_key) if project else spec_path.parent / f"refute-{art_key}"
    results = [fire(c, outdir, scope_md) for c in runnable]
    coverage = claim_coverage(target, spec, controls)
    out = judge(results, skipped, answer_never_moved(spec, project), coverage)
    out["target"] = str(target)
    out["spec_file"] = str(spec_path)

    # A SURVIVED is a claim about the MECHANISM, and `judge` never sees the attack arm --
    # it reads controls only. So when the exploit spec itself did not reproduce, "no control
    # killed it" says nothing: the controls had nothing to kill. Measured 2026-12-17 on
    # standoff365/paywallet: a claim that a field lands unescaped in an inline script printed
    # `VERDICT: SURVIVED` while its own attack arm had FAILED
    # (`body missing expected string: 'cbhka3</script>'`, status 200) and the one control that
    # ran FAILED for that same cause -- the escaping was in fact context-correct, so read
    # alone the verdict would have kept a false claim alive. The lane caught it by hand; the
    # gate should not need a lane to. Only SURVIVED is touched: a KILLED or MIS-FRAMED control
    # that PASSED is a real refutation of that hop whether or not the attack arm reproduced.
    attack_art = spec_path.with_name(spec_path.stem + ".result.json")
    if attack_art.is_file():
        try:
            _av = json.loads(attack_art.read_text(encoding="utf-8")).get("final_verdict")
        except (OSError, ValueError):
            _av = None
        if _av is not None:
            out["attack_arm"] = {"artifact": attack_art.name, "verdict": _av}
            if _av != "PASS" and out["verdict"] == SURVIVED:
                out["verdict"] = INCOMPLETE
                out["why"] = (
                    f"the exploit spec's OWN arm did not reproduce ({attack_art.name}: "
                    f"{_av}), so there was no mechanism for a control to kill: "
                    "'no control passed' is UNMEASURED here, not a surviving finding"
                    + ("; prior reading: " + str(out.get("why")) if out.get("why") else ""))

    # Stamp WHAT THE CLAIM SAID when the arms fired, so a later gate can tell an
    # append from an edit. Without this, `stop_gate._refute_gap` compares mtimes and
    # every refutation re-stales itself: the worker writes this record, then appends
    # its own verdict section to the write-up, which makes the write-up newer than the
    # record that just covered it. Measured 2026-11-30: a finding refuted SURVIVED
    # with six arms was re-listed as "the claim was edited after it was refuted" the
    # same minute, i.e. an endless re-refutation loop on every finding.
    doc = _claim_doc(target)
    if doc is not None:
        try:
            raw = doc.read_bytes()
            out["claim_doc"] = doc.name
            out["claim_bytes"] = len(raw)
            out["claim_sha256"] = hashlib.sha256(raw).hexdigest()
        except OSError:
            pass

    dest = Path(a.out) if a.out else target.with_name(stem + ".refute.json")
    dest.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    _report(target, spec_path, out)
    print(f"\nWritten: {dest}")
    return {KILLED: 2, MISFRAMED: 2, SURVIVED: 0, INCOMPLETE: 1}[out["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
