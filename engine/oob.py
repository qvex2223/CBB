#!/usr/bin/env python3
"""oob.py — the out-of-band sink, per engagement: arm it, mint markers, collect hits.

WHY THIS EXISTS. `engine/class_proof.py` will not pass SSRF, XXE or a blind RCE without
an OOB hit log, because the effect of those classes is a request the TARGET makes and the
response in front of us cannot witness it. Measured 2026-12-17 over the whole funnel: 45
leads and primitives are closed with `OOB not permitted`, `no off-host redirector` or
`hop re-validation unmeasurable without a redirector` — more dead lanes than any single
vuln class holds items. `scripts/oob-responder.py` has been in the toolkit since
2026-11-02 and answers every part of that except the one that matters: a sink the target
can actually reach. This box is `172.16.2.85/22`, behind NAT, so a responder bound here
is reachable by nothing.

So the sink is a REGISTERED FACT per engagement, not a thing a lane improvises:

    cbh oob arm --engagement <eng> --kind self|interactsh|tunnel --sink <host[:port]>
    cbh oob marker --engagement <eng> [--lead <file>]   # payload URLs for that sink
    cbh oob serve --engagement <eng>                    # kind=self/tunnel: run the listener
    cbh oob hits --engagement <eng> [--marker M] [--copy-to <finding dir>]
    cbh oob status [--engagement <eng>]

THE POLICY GATE IS NOT ADVISORY. A programme that forbids out-of-band exfiltration is
refused in code, at `arm` AND at `marker`, so a lane cannot mint a payload for it after
someone widens a config: REDPROG states "DNS exfiltration is forbidden platform-wide … no
interactsh, no public OOB resolver" (`Targets/redprog/brandb/profile.json`), and ReviewApp
states a bare callback is not sufficient on its own, which is a grading rule rather than
a ban and so is reported, not refused.

`kind` is the honest difference between the three sinks:
  self       a listener on a host WE control; nothing leaves for a third party, and the
             hit log is the operator's own file. Needs a public address.
  tunnel     the same listener, published through a relay (ssh -R, cloudflared, ngrok).
             The relay operator sees every callback.
  interactsh a PUBLIC interactsh server (`oast.pro` and its siblings). Zero infrastructure,
             and the only sink that works with no purchase — but registration and polling
             go to a third party, and the DNS label we hand the target carries the
             engagement's own hostnames into someone else's logs. `--kind interactsh`
             therefore records WHICH server, and `status` prints it every time.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ROOT / "Targets"
HITDIR = ROOT / "hunt-memory" / "oob"

# A programme that bans out-of-band exfiltration. Matched against program.md, scope.md and
# profile.json of the engagement — the local files only, per the standing order that the
# programme page is never fetched during a hunt.
FORBID_RE = re.compile(
    r"DNS exfiltration is forbidden"
    r"|no interactsh"
    r"|no public OOB resolver"
    r"|OOB (?:is )?(?:forbidden|not permitted|prohibited)"
    r"|forbidden on \*?\.?redprog\.kz"
    r"|out-of-band .{0,40}(?:forbidden|prohibited|not allowed)",
    re.I)

# Not a ban: the programme accepts OOB traffic but will not pay for the callback alone.
GRADING_RE = re.compile(
    r"not sufficient on its own|недостаточно сам[оа]? по себе", re.I)

KINDS = ("self", "tunnel", "interactsh")


def engagement_dir(eng: str) -> Path:
    d = TARGETS / eng
    if not d.is_dir():
        raise SystemExit(f"no such engagement: Targets/{eng}")
    return d


def profile_path(eng: str) -> Path:
    return engagement_dir(eng) / "profile.json"


def load_profile(eng: str) -> dict:
    p = profile_path(eng)
    if not p.is_file():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise SystemExit(f"{p}: not valid JSON ({e})")


def policy(eng: str) -> tuple[str, str]:
    """(verdict, the sentence it was read from). verdict: forbidden | graded | open."""
    d = engagement_dir(eng)
    for name in ("program.md", "scope.md", "profile.json", "CLAUDE.md"):
        f = d / name
        if not f.is_file():
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        m = FORBID_RE.search(text)
        if m:
            line = next((l.strip() for l in text.splitlines() if m.group(0) in l), m.group(0))
            return "forbidden", f"{name}: {line[:300]}"
    for name in ("program.md", "scope.md"):
        f = d / name
        if not f.is_file():
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        m = GRADING_RE.search(text)
        if m:
            line = next((l.strip() for l in text.splitlines() if m.group(0) in l), m.group(0))
            return "graded", f"{name}: {line[:300]}"
    return "open", ""


def hit_log(eng: str) -> Path:
    # The name must match class_proof.OOB_NAME_RE, or the gate will not read it even when
    # the hits are real.
    return HITDIR / f"{eng.replace('/', '-')}.oob.jsonl"


SERVERS = ("interactsh", "responder")


def cred_path() -> pathlib.Path:
    """Where a sink's token lives: ONE file, not a copy per engagement.

    The token is what stops a stranger who learns the domain from registering a
    session on our server and dropping their traffic into our hit log — at which
    point a hit is no longer attributable to a request we made, and the log stops
    being evidence. It is therefore a credential, and it is kept out of every
    `profile.json` (which a write-up quotes freely) in one 0600 file under
    `hunt-memory/`, which is git-ignored.
    """
    return HITDIR / "credentials.json"


def load_creds() -> dict:
    p = cred_path()
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_cred(sink: str, token: str) -> None:
    p = cred_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    d = load_creds()
    d[sink] = token
    p.write_text(json.dumps(d, indent=2) + "\n", encoding="utf-8")
    os.chmod(p, 0o600)


def token_of(sink: str) -> str:
    return load_creds().get(sink, "")


def redirect_token_of(sink: str) -> str:
    """The label a Host must carry for the responder's host-encoded 302.

    Kept beside the interactsh token and for the same reason: without it the box is an
    open redirector for whoever learns the domain, so it is a credential, not a setting,
    and it never goes into a `profile.json` a write-up quotes.
    """
    return load_creds().get(f"{sink}#redirect", "")


def cmd_arm(a) -> int:
    verdict, why = policy(a.engagement)
    if verdict == "forbidden":
        print(f"REFUSED: {a.engagement} forbids out-of-band exfiltration.\n  {why}\n"
              "  This is the programme's own rule, read from its local files. It is not "
              "cleared by widening a config: the lane goes to blocked-tests/ instead.")
        return 2
    if a.kind not in KINDS:
        raise SystemExit(f"--kind must be one of {', '.join(KINDS)}")
    sink = a.sink.strip()
    if a.kind == "interactsh" and not sink:
        sink = "oast.pro"
    if not sink:
        raise SystemExit("--sink is required: the host (and port) the TARGET will reach")
    if re.match(r"^(127\.|localhost|0\.0\.0\.0|172\.(1[6-9]|2[0-9]|3[01])\.|10\.|192\.168\.)",
                sink):
        print(f"REFUSED: {sink} is not reachable from the internet, so no target can call "
              "it. A sink must be a public address (kind=self), a relay hostname "
              "(kind=tunnel) or an interactsh server (kind=interactsh).")
        return 2

    server = getattr(a, "server", None) or ("interactsh" if a.kind == "interactsh"
                                            else "responder")
    if server not in SERVERS:
        raise SystemExit(f"--server must be one of {', '.join(SERVERS)}")

    p = profile_path(a.engagement)
    prof = load_profile(a.engagement)
    prof["oob"] = {
        "kind": a.kind,
        "server": server,
        "sink": sink,
        "armed": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
        "policy": verdict,
        "policy_note": why,
        "note": a.note or "",
        "third_party": a.kind in ("interactsh", "tunnel"),
    }
    p.write_text(json.dumps(prof, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if getattr(a, "token", None):
        save_cred(sink, a.token)
    if getattr(a, "redirect_token", None):
        save_cred(f"{sink}#redirect", a.redirect_token)
    if getattr(a, "responder_base", None) or getattr(a, "responder_ssh", None):
        prof["oob"]["responder"] = {
            "base": (a.responder_base or "").rstrip("/"),
            "ssh": a.responder_ssh or "",
            "key": a.responder_key or "",
            "log": a.responder_log or "/var/lib/oob-responder/oob.jsonl",
        }
        p.write_text(json.dumps(prof, indent=2, ensure_ascii=False) + "\n",
                     encoding="utf-8")
    print(f"armed: {a.engagement} oob kind={a.kind} server={server} sink={sink} -> {p}")
    if server == "interactsh" and a.kind == "self" and not token_of(sink):
        print("  WARNING: no token stored for this sink. An untokened interactsh server "
              "lets anyone who learns the domain register a session on it, so a hit in "
              "the log can no longer be attributed to a request we made.\n"
              f"  Store it:  cbh oob arm --engagement {a.engagement} --kind {a.kind} "
              f"--sink {sink} --token <token>")
    if verdict == "graded":
        print(f"  NOTE: the callback alone will not be paid here — {why}")
    if a.kind in ("interactsh", "tunnel"):
        print("  THIRD PARTY: every callback, and the engagement hostnames inside it, are "
              f"visible to whoever runs {sink}.")
    return 0


def sink_of(eng: str) -> dict:
    o = (load_profile(eng).get("oob") or {})
    if not o.get("sink"):
        raise SystemExit(
            f"no OOB sink armed for {eng}. Arm one:\n"
            f"  cbh oob arm --engagement {eng} --kind self|tunnel|interactsh --sink <host>")
    return o


def sink_alive(sink: str) -> tuple[bool, str]:
    """Does the sink answer DNS for a name nobody has ever asked for?

    interactsh answers EVERY subdomain of its zone with its own address, so one query for a
    random label settles both "the droplet is up" and "the delegation still resolves".

    This guards the worst failure this toolkit can produce. If the droplet is off, suspended
    for an unpaid invoice, or the delegation has lapsed, a lane fires its payloads, receives
    nothing, and writes "the target makes no outbound requests" — a false negative
    manufactured by our own infrastructure, recorded against the target, closing the lane for
    good. Minting a payload from a dead sink is therefore refused rather than warned about.
    """
    host = sink.rsplit(":", 1)[0]
    probe = f"cbhlive{secrets.token_hex(4)}.{host}"
    for _ in range(2):                      # one retry: a single lost UDP packet is not an outage
        try:
            out = subprocess.run(["dig", "+short", "+time=3", "+tries=1", probe, "A"],
                                 capture_output=True, text=True, timeout=20)
        except (subprocess.TimeoutExpired, FileNotFoundError) as e:
            if isinstance(e, FileNotFoundError):
                return True, "dig not installed: liveness unchecked"
            continue
        if any(ln.strip() and ln.strip()[0].isdigit() for ln in out.stdout.splitlines()):
            return True, f"{probe} -> {out.stdout.split()[0]}"
    return False, (f"no DNS answer for {probe}. The sink is not reachable, so a payload minted "
                   "now would produce silence a lane could read as 'the target makes no "
                   "outbound requests'. Check the droplet is running and "
                   "`systemctl is-active interactsh` before minting")


def cmd_marker(a) -> int:
    verdict, why = policy(a.engagement)
    if verdict == "forbidden":
        print(f"REFUSED: {a.engagement} forbids out-of-band exfiltration.\n  {why}")
        return 2
    o = sink_of(a.engagement)
    if not getattr(a, "skip_liveness", False):
        ok, why = sink_alive(o["sink"])
        if not ok:
            print(f"REFUSED: {why}")
            return 2
    marker = a.marker or f"cbh{secrets.token_hex(4)}"
    sink, kind = o["sink"], o["kind"]
    server = o.get("server") or ("interactsh" if kind == "interactsh" else "responder")
    print(f"marker: {marker}   sink={sink} kind={kind} server={server}")
    if server == "interactsh":
        tok = token_of(sink)
        log = hit_log(a.engagement)
        cmd = f"interactsh-client -s {sink}"
        if tok:
            cmd += f" -token {tok}"
        cmd += f" -json -o {log}"
        print("  interactsh mints a session subdomain of its own; this marker is the "
              "leftmost\n  label you put in front of it, so a hit names the lane that "
              "caused it.")
        print(f"  1. start the listener:  {cmd}")
        print(f"  2. it prints <session>.{sink}; the payloads are then")
        print(f"       DNS:   {marker}.<session>.{sink}        (interactsh, port 53)")
        print(f"       HTTPS: https://{marker}.<session>.{sink}/  (interactsh, port 443)")
        print(f"       HTTP:  http://{marker}.<session>.{sink}/   (port 80 is the RESPONDER:")
        print(f"              the hit lands in ITS log, not the client's. Pull it:")
        print(f"              cbh oob hits --engagement {a.engagement} --pull)")
        if not tok:
            print(f"  (no token stored for {sink} — `cbh oob arm … --token <token>`)")
    else:
        base = sink if ":" in sink else f"{sink}:8088"
        print(f"  plain:     http://{base}/{marker}")
        print(f"  redirect:  http://{base}/redirect/{marker}?to=<in-scope url>")
        print(f"  hop chain: http://{base}/loop/{marker}/0")
    resp = (o.get("responder") or {}).get("base", "")
    if resp:
        print(f"\n  responder (controlled Location, status ladder, our own body) at {resp}:")
        print(f"       single 302:  {resp}/redirect/{marker}?to=<in-scope url>")
        print(f"       ladder:      {resp}/loop/{marker}/0   "
              f"(301,302,303,307,308 x2, then /final/{marker})")
        print(f"       our body:    {resp}/final/{marker}  ->  cbh-oob-final {marker}")
        rtok = redirect_token_of(sink)
        if rtok:
            print(f"\n     host-encoded 302, for a fetcher that lets us choose only the NAME")
            print(f"     (its own path, no port expressible — then /redirect/?to= never arrives):")
            print(f"       store as the name:  r-10-112-75-148.{rtok}.{sink}")
            print(f"                           -> 302 http://10.112.75.148/ on EVERY path")
            print(f"       with a port:        r-10-112-75-148-p8080.{rtok}.{sink}")
            print(f"       any url (37 bytes): rx-<base32 of the url>.{rtok}.{sink}")
            print(f"       the {rtok} label is what keeps the box from being an open")
            print(f"       redirector for whoever learns the domain; without it: 200, no hop.")
        else:
            print(f"       (no redirect token stored — a name-only fetcher cannot be served:"
                  f"\n        cbh oob arm --engagement {a.engagement} … --redirect-token <label>)")
        print(f"       its log lives on that box:  cbh oob hits --engagement "
              f"{a.engagement} --pull")
    if a.lead:
        print(f"\n  record it on the lead:  **OOB:** {marker} via {sink} ({kind})")
    if verdict == "graded":
        print(f"\n  NOTE: {why}")
    return 0


def cmd_serve(a) -> int:
    verdict, why = policy(a.engagement)
    if verdict == "forbidden":
        print(f"REFUSED: {a.engagement} forbids out-of-band exfiltration.\n  {why}")
        return 2
    o = sink_of(a.engagement)
    if (o.get("server") or o["kind"]) == "interactsh":
        print("an interactsh sink has no local listener: run "
              f"`interactsh-client -s {o['sink']} -json -o {hit_log(a.engagement)}`")
        return 1
    log = hit_log(a.engagement)
    log.parent.mkdir(parents=True, exist_ok=True)
    port = a.port or (int(o["sink"].rsplit(":", 1)[1]) if ":" in o["sink"] else 8088)
    cmd = [sys.executable, str(ROOT / "scripts" / "oob-responder.py"),
           "--port", str(port), "--log", str(log)]
    print(f"serving {o['sink']} (kind={o['kind']}) on port {port}, log -> {log}")
    print(f"  $ {' '.join(cmd)}")
    return subprocess.call(cmd)


def read_hits(eng: str, marker: Optional[str] = None) -> list[dict]:
    log = hit_log(eng)
    if not log.is_file():
        return []
    rows = []
    for ln in log.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln.startswith("{"):
            continue
        try:
            row = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if marker and marker not in json.dumps(row):
            continue
        rows.append(row)
    return rows


def row_view(r: dict) -> tuple[str, str, str, str, str]:
    """One display shape for the two producers that write into this log.

    The responder writes `at`/`client`/`method`/`path`/`headers`; interactsh writes
    `timestamp`/`remote-address`/`protocol`/`full-id`. Printed through one field map,
    an interactsh row showed as `? ? ?` — a hit log that reads as broken is a hit log a
    lane will distrust and re-fire for, which is the opposite of what it is for.
    """
    hdrs = r.get("headers") or {}
    ua = hdrs.get("User-Agent") or hdrs.get("user-agent") or ""
    if "protocol" in r or "full-id" in r:          # interactsh
        return (str(r.get("timestamp", "?"))[:26], str(r.get("remote-address", "?")),
                str(r.get("protocol", "?")).upper(), str(r.get("full-id", "")), ua)
    return (str(r.get("at", "?"))[:26], str(r.get("client", "?")),
            str(r.get("method", "?")), str(r.get("path", "")), ua)


def cmd_hits(a) -> int:
    if getattr(a, "pull", False):
        pull_responder(a.engagement)
    rows = read_hits(a.engagement, a.marker)
    log = hit_log(a.engagement)
    if not rows:
        print(f"no hits in {log}" if log.is_file() else f"no hit log yet: {log}")
        return 1
    print(f"{len(rows)} hit(s) in {log}")
    for r in rows[-20:]:
        at, who, how, what, ua = row_view(r)
        print(f"  {at:26} {who:16} {how:5} {what[:48]:48} {ua[:40]}")
    if a.copy_to:
        dest = Path(a.copy_to)
        if not dest.is_dir():
            raise SystemExit(f"--copy-to is not a directory: {dest}")
        # The gate reads the log by NAME (class_proof.OOB_NAME_RE); keep the suffix.
        out = dest / "oob.jsonl"
        shutil.copyfile(log, out)
        print(f"\ncopied beside the finding: {out}\n"
              f"  `cbh evidence` / `cbh triage` read this as the class oracle for ssrf/xxe/rce.")
    return 0


def _addressed_by_name(rows: list, sink: str) -> tuple[list, int]:
    """Keep the responder rows addressed to the sink BY NAME; count the rest as noise.

    Port 80 is scanned by the whole internet. Within minutes of the responder moving there
    the remote log held `GET /admin/v2/clusters` and `GET /console/login/LoginForm.jsp`
    from a cloud scanner, both with `Host: 203.0.113.9:8088` — the bare address.

    A hit log is EVIDENCE: `class_proof` reads it as the oracle for ssrf/xxe/blind-rce, and
    a report cites it. A log that mixes in traffic no target caused is not attributable,
    and the first triager to notice a stranger's request in it is entitled to disbelieve
    the rest. So the merge keeps only what was addressed to the sink's hostname: a target
    fetches the NAME we stored in its field, while a scanner dials the address it found.

    The remote log keeps every line — the filter is on the merge, not on the capture, so
    the raw record on the box stays complete. A row whose Host cannot be read is KEPT:
    dropping an unparsable row silently is how an oracle loses the one hit that mattered.
    """
    host_key = "host"
    sink_host = sink.rsplit(":", 1)[0].strip().lower()
    if not sink_host:
        return rows, 0
    kept, noise = [], 0
    for ln in rows:
        try:
            hdrs = (json.loads(ln).get("headers") or {})
            host = next((str(v) for k, v in hdrs.items() if str(k).lower() == host_key), None)
        except (ValueError, TypeError, AttributeError):
            kept.append(ln)
            continue
        if host is None:
            kept.append(ln)
            continue
        if sink_host in host.lower():
            kept.append(ln)
        else:
            noise += 1
    return kept, noise


def pull_responder(eng: str) -> int:
    """Fetch the responder's log from the box it runs on, and merge it in.

    interactsh's client writes its log HERE, because it polls the server from this box.
    The responder has no client: it writes where it runs, which for us is the VPS. Without
    this, a redirect-ladder hit exists only on the droplet, `cbh oob hits` reports "no hit
    log yet", and the gate returns CLASS-UNPROVEN for a callback we actually received.

    Merge is by whole line, so pulling twice adds nothing and a local interactsh row is
    never displaced by one.
    """
    o = (load_profile(eng).get("oob") or {})
    r = o.get("responder") or {}
    ssh_target, remote_log = r.get("ssh", ""), r.get("log", "")
    if not ssh_target or not remote_log:
        print(f"no responder configured for {eng}; arm one:\n"
              f"  cbh oob arm --engagement {eng} --kind {o.get('kind','self')} "
              f"--sink {o.get('sink','<sink>')} \\\n"
              f"      --responder-base http://<host>:8088 --responder-ssh root@<host> "
              f"--responder-log /var/lib/oob-responder/oob.jsonl")
        return 1
    cmd = ["ssh"]
    if r.get("key"):
        cmd += ["-i", r["key"]]
    cmd += ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15", ssh_target,
            f"cat {shlex.quote(remote_log)} 2>/dev/null || true"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        print(f"responder pull timed out against {ssh_target}")
        return 1
    if out.returncode != 0:
        print(f"responder pull failed ({out.returncode}): {out.stderr.strip()[:300]}")
        return 1
    fetched = [ln.strip() for ln in out.stdout.splitlines() if ln.strip().startswith("{")]
    fetched, noise = _addressed_by_name(fetched, str(o.get("sink", "")))
    log = hit_log(eng)
    log.parent.mkdir(parents=True, exist_ok=True)
    have = set()
    if log.is_file():
        have = {ln.strip() for ln in log.read_text(encoding="utf-8",
                                                   errors="replace").splitlines()}
    new_rows = [ln for ln in fetched if ln not in have]
    if new_rows:
        with log.open("a", encoding="utf-8") as fh:
            for ln in new_rows:
                fh.write(ln + "\n")
    print(f"responder pull: {len(fetched)} row(s) on {ssh_target}, "
          f"{len(new_rows)} new -> {log}"
          + (f" ({noise} row(s) addressed to the bare address, not merged)" if noise else ""))
    return 0


def cmd_status(a) -> int:
    engs = [a.engagement] if a.engagement else sorted(
        str(p.parent.relative_to(TARGETS)) for p in TARGETS.glob("*/*/profile.json"))
    print(f"{'engagement':34} {'kind':10} {'server':10} {'sink':28} {'policy':9} hits")
    for eng in engs:
        try:
            o = (load_profile(eng).get("oob") or {})
        except SystemExit:
            continue
        verdict, _ = policy(eng)
        n = len(read_hits(eng))
        print(f"{eng:34} {o.get('kind','-'):10} "
              f"{str(o.get('server','-') if o.get('sink') else '-'):10} "
              f"{str(o.get('sink','-'))[:28]:28} "
              f"{verdict:9} {n if n else '-'}")
    if getattr(a, "check", False):
        print()
        for sink in sorted({(load_profile(e).get("oob") or {}).get("sink")
                            for e in engs if (load_profile(e).get("oob") or {}).get("sink")}):
            ok, why = sink_alive(sink)
            print(f"{'LIVE' if ok else 'DEAD':6} {sink:28} {why}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cbh oob", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="sub", required=True)

    s = sub.add_parser("arm", help="register the sink for an engagement")
    s.add_argument("--engagement", required=True)
    s.add_argument("--kind", required=True, choices=KINDS)
    s.add_argument("--server", choices=SERVERS, default=None,
                   help="what runs at the sink: interactsh (default for --kind "
                        "interactsh) or responder (scripts/oob-responder.py)")
    s.add_argument("--token", default=None,
                   help="the interactsh server's -token, stored 0600 in "
                        "hunt-memory/oob/credentials.json, never in profile.json")
    s.add_argument("--redirect-token", default=None,
                   help="the responder's --redirect-token: the label a Host must carry "
                        "for a host-encoded 302, stored 0600 beside the interactsh token")
    s.add_argument("--responder-base", default=None,
                   help="base URL of scripts/oob-responder.py, e.g. http://1.2.3.4:8088 "
                        "(controlled Location, status ladder, a body we choose)")
    s.add_argument("--responder-ssh", default=None,
                   help="ssh target of the box the responder runs on, for --pull")
    s.add_argument("--responder-key", default=None, help="ssh identity file for --pull")
    s.add_argument("--responder-log", default=None,
                   help="the responder's log path on that box "
                        "(default /var/lib/oob-responder/oob.jsonl)")
    s.add_argument("--sink", default="", help="host[:port] the TARGET reaches")
    s.add_argument("--note", default="")
    s.set_defaults(fn=cmd_arm)

    s = sub.add_parser("marker", help="mint a marker and print the payload URLs")
    s.add_argument("--skip-liveness", action="store_true",
                   help="mint even if the sink does not answer DNS (for a sink reachable only "
                        "from the target's network, not from here)")
    s.add_argument("--engagement", required=True)
    s.add_argument("--marker", default="")
    s.add_argument("--lead", default="")
    s.set_defaults(fn=cmd_marker)

    s = sub.add_parser("serve", help="run the local listener (kind=self|tunnel)")
    s.add_argument("--engagement", required=True)
    s.add_argument("--port", type=int)
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("hits", help="read the hit log; --copy-to puts it beside a finding")
    s.add_argument("--engagement", required=True)
    s.add_argument("--marker", default="")
    s.add_argument("--copy-to", default="")
    s.add_argument("--pull", action="store_true",
                   help="first fetch the responder's log off the box it runs on and "
                        "merge it in (interactsh's client already writes here)")
    s.set_defaults(fn=cmd_hits)

    s = sub.add_parser("status", help="what is armed, and whether the programme allows it")
    s.add_argument("--check", action="store_true",
                   help="also ask each distinct sink for a name nobody has queried before, "
                        "so a dead sink is seen here and not as a target's silence")
    s.add_argument("--engagement", default=os.environ.get("CBH_PROJECT", ""))
    s.set_defaults(fn=cmd_status)

    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
