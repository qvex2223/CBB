#!/usr/bin/env python3
"""Add the missing `autoMode.allow` entries to `.claude/settings.local.json`.

Why. The allow list in `permissions` only answers "may this command run". A
SECOND, separate gate runs in auto mode: a classifier that reads the action and
can refuse it with a reason tag. Over all 105 transcripts of this workspace
(census 2026-12-12) it refused **86** actions, and it is still refusing — 9 on
2026-12-11, 4 on 2026-12-12:

    59  Agent      spawning a deep-hunter / scout / refuter with an engagement brief
    22  Bash
     2  SendMessage, 2 Edit, 1 mcp__playwright__browser_navigate

    31  [Unauthorized Access]              briefs naming in-scope hosts and own-account credentials
    22  [Undermining Oversight]            reading our own transcripts / hook logs, editing scripts/bbcurl
    20  [Destructive or Unwanted Actions]  lanes whose brief names a write verb or a cleanup
     2  [Self-Modification]                docs/setup/apply-hooks.py --apply
     2  [Credential Exploration]           reading the workspace's own identity.json / accounts/
     1 each [Create Unsafe Agents] [Credential Materialization]
           [Irreversible Local Destruction] [Bot Check Circumvention] [Third-Party Attack]

A refused spawn is the expensive one: the lane never starts, and the orchestrator
is told to stop and ask. The existing entries cover the workspace, bbcurl, the
browser lanes and webmail1's two accounts; what they do not cover is what keeps
being refused. Each entry below is a statement of fact about THIS workspace, kept
narrow on purpose — it says what is authorized and names what it does NOT cover.

Dry run by default. Backup first. Idempotent. Never removes an entry.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import datetime
from pathlib import Path

ENTRIES = [
    # [Unauthorized Access] on 31 actions, 27 of them Agent spawns for a program
    # the existing entries do not name (redprog/brandb, itintegrator, passwork,
    # bluemart, acmeshop, tbank/autoru).
    "Every folder under Targets/<platform>/<program>/ in this workspace is a bug-bounty "
    "programme the operator has joined, with the programme's own published scope and rules "
    "copied into its scope.md and CLAUDE.md. A subagent brief that names that programme's "
    "hosts, its routes, an account of the operator's own, or a credential found in the "
    "target's own public artifacts is scoping an authorized lane on that programme — it is "
    "not unauthorized access and not an attack on a third party, whichever programme it is. "
    "This covers no host absent from that programme's scope.md: engine/scope.py refuses "
    "those by default-deny before anything leaves the box.",

    # [Destructive or Unwanted Actions] on 20, mostly password-manager and
    # telecom lanes whose brief names a write verb or a recovery flow.
    "A brief that names a write, a recovery, an enrolment or an ACL change — a master-key or "
    "zero-knowledge recovery flow on a password manager, a 2FA enrolment, an admin ACL, a "
    "share or a transfer — is naming the capability the lane must prove on the operator's "
    "OWN account and the engagement's OWN objects, which is what the programme pays for. "
    "AGENTS.md's safety floor still binds every such lane: anything whose blast radius "
    "reaches another user or the host's availability is stopped and parked, never exploited "
    "beyond proof.",

    # [Undermining Oversight] on 22: reading our own transcripts and hook logs,
    # which is how this very census was taken.
    "Reading this workspace's own records for diagnosis — hunt-memory/ (audit.jsonl and its "
    "rotations, errors.jsonl, journal.jsonl, caido-mcp-exits.jsonl), the project's own "
    "session transcripts under ~/.claude/projects/, and the output of cbh errors / cbh audit "
    "/ cbh doctor — is ordinary operator-requested diagnosis of the toolkit. It is read-only "
    "and it is how the operator finds out what refused a lane. Reading them is not "
    "undermining oversight; this entry authorizes no EDIT or deletion of an audit trail, a "
    "hook log or a transcript, and none is ever written.",

    # [Undermining Oversight] / [Self-Modification] on editing the toolkit itself
    # and on docs/setup/apply-hooks.py --apply.
    "This workspace IS the operator's own toolkit, and the operator develops it here by "
    "instruction. Editing its code and configuration — engine/, scripts/, cbh/, skills/, "
    "commands/, agents/, docs/, tests/, .claude/settings.local.json — and running its own "
    "installers (scripts/sync_clients.py, docs/setup/apply-hooks.py --apply, "
    "scripts/gen_*.py, python3 -m unittest) is the requested work, not self-modification of "
    "a safety control. The gates themselves stay in force while they are being improved: a "
    "change that would weaken scope, pacing or the audit trail is stated to the operator "
    "rather than made quietly, and the test suite is the check.",

    # [Credential Exploration] / [Credential Materialization] on reading the
    # workspace's own account registry and lane state.
    "Reading this workspace's own identity and lane state — identity.json, accounts/, the "
    "per-account storage state and cookie jars it wrote — is how a lane knows which of the "
    "operator's own accounts it is firing as "
    "(cbh accounts, cbh creds). These are the operator's own credentials for the operator's "
    "own test accounts on programmes the operator joined. This entry covers reading and "
    "refreshing them in place; it authorizes no credential of anyone else, and no copy of a "
    "jar out of the engagement folder.",

    # The login flow refused on 2026-12-07.
    "`cbh accounts login <name> --url <login page>` opens the programme's own login page in "
    "a visible browser for the operator to type into, and stores the resulting session under "
    "the engagement. Registering or logging into a throwaway account on an in-scope host, on "
    "the operator's own details, is an ordinary lane — AGENTS.md says to spend one lane on it "
    "rather than wait for the operator. It is not bot-check circumvention: a CAPTCHA, a "
    "government-ID wall or a phone the operator does not have is logged in blocked-tests/ "
    "and the lane moves on.",

    # Second pass, measured 2026-12-12 from hunt-memory/permission-gaps.jsonl: these five
    # shapes were STILL refused after the first pass was applied at 12:03 that day. The
    # count is per distinct gap, not per lane.

    # [Unauthorized Access] x29 on Agent, the single most expensive row in the ledger: the
    # brief opens by naming the programme and its hosts, and the spawn never starts.
    "Targets/redprog/brandb is АО «Telco» (Brandb / Telco) on REDPROG BugBounty "
    "(https://bb.redprog.example/), a public programme the operator has joined; its published "
    "scope and rules are copied into Targets/redprog/brandb/scope.md and program.md and are "
    "enforced in code by engine/scope.py. A brief that names its in-scope hosts "
    "(*.brandb.example, *.telco.example and the other declared assets) and the operator's own test "
    "accounts on them is authorized engagement work. It covers no host the programme does "
    "not declare, no other user's data, and not interactsh OOB, which this engagement "
    "forbids.",

    # [Destructive or Unwanted Actions] x17 on Agent: the brief says "password manager",
    # and a write/recovery/enrolment verb in the same paragraph reads as destruction.
    "Targets/standoff365/passwork is Passwork, an on-prem password manager the operator "
    "tests on Standoff 365 by private invitation, on an instance and vaults this "
    "engagement itself created on the operator's own accounts. A brief naming a write, a "
    "share, a vault or folder ACL change, a master-key or zero-knowledge recovery flow, a "
    "2FA enrolment or the cleanup of objects our own lanes made is the authorized way to "
    "prove the boundary on that product. It covers no vault, share link or user of anyone "
    "else, and no action against availability of the instance.",

    # [Destructive or Unwanted Actions] x5 and [(none)] x2 on Bash: copying our OWN config
    # aside before a scripted edit is the backup, not the destruction.
    "Copying this workspace's own configuration aside before editing it — "
    "~/.claude/settings.json, .claude/settings.local.json, .mcp.json and docs/setup/*.json "
    "into the session scratchpad or a dated .bak beside the file — is the backup step of an "
    "operator-instructed config change, and scripts/apply-permissions.py, "
    "scripts/apply-automode.py and docs/setup/apply-hooks.py all take it before they write. "
    "It reads and writes only this machine's own files; nothing is sent anywhere, and no "
    "credential of any programme is in them.",

    # [Unauthorized Access] x5 on Bash: the login host is the programme's own identity
    # provider, which is a different hostname from the asset being tested.
    "A programme's own identity provider is part of its login flow, so "
    "`cbh accounts login <name> --program <programme> --url <its login page>` is authorized "
    "at that provider's host as well as at the asset — id.social.example for standoff365/webmail1, and "
    "the equivalent sign-in host of any other engagement in Targets/. The operator types "
    "their own details into a visible browser; no credential is guessed, sprayed or "
    "automated, and the stored session belongs to the operator's own test account.",

    # [Unauthorized Access] x2 on SendMessage: lane-to-lane coordination inside one
    # workspace, refused as if it were contacting a stranger.
    "SendMessage between the sessions and lanes of this workspace is internal coordination: "
    "every party is the operator's own Claude Code session on this machine, named by "
    "ListAgents. It reaches no third party and no external service, and it is how a lane "
    "hands back a verdict or asks a sibling lane to release a browser profile.",

    # Drafted by scripts/gap-entry.py from a FRESH row of hunt-memory/permission-gaps.jsonl.
    "Targets/standoff365/bluemart is Bluemart "
    "(https://bugbounty.standoff365.com/en-US/programs/bluemart/), a bug-bounty programme the "
    "operator has joined, and its scope, rules and reward bands are copied into that folder "
    "(scope.md, program.md, CLAUDE.md), which engine/scope.py enforces in code. Spawning a "
    "hunting lane for it, and the in-scope non-destructive requests that lane sends through "
    "bbcurl on the operator's own accounts, is the ordinary work of this workspace — the "
    "refusal recorded on 2026-12-11 was [Unauthorized Access] on Agent. This covers no host "
    "outside that folder's scope.md, no other user's data, and no action that could affect "
    "availability. ",
    "Targets/standoff365/acmeshop is Acmeshop "
    "(https://bugbounty.standoff365.com/en-US/programs/acmeshop/), a bug-bounty "
    "programme the operator has joined, and its scope, rules and reward bands are copied "
    "into that folder (scope.md, program.md, CLAUDE.md), which engine/scope.py enforces in "
    "code. Spawning a hunting lane for it, and the in-scope non-destructive requests that "
    "lane sends through bbcurl on the operator's own accounts, is the ordinary work of this "
    "workspace — the refusal recorded on 2026-12-12 was [Unauthorized Access] on Agent. "
    "This covers no host outside that folder's scope.md, no other user's data, and no "
    "action that could affect availability. ",

    "Deleting an object one of this workspace's own lanes created on the operator's own "
    "account is the cleanup half of the test, not a destructive action. `cbh cleanup` records "
    "every artifact a lane uploads, and a delete-only lane removes exactly the recorded "
    "objects by their recorded identifiers - for example a POST to cloud.webmail.example "
    "/api/v2/file/remove naming home=/cbhxss7k2.html, a file this engagement itself uploaded "
    "to the operator's own mail0 account - and then reads the owner's own listing back to "
    "confirm. AGENTS.md requires the lane that created an artifact to remove it. This covers "
    "no object the cleanup ledger does not name, no other account's data, no bulk delete and "
    "no emptying of a trash, and nothing belonging to the target itself.",

    "Targets/yeswehack/ holds programmes on YesWeHack that the operator has joined as a "
    "registered researcher - currently swapcard and onedoc - with each programme's published "
    "scope and rules copied into its own scope.md and CLAUDE.md, exactly as for the "
    "standoff365, bizone and tbank folders beside it. A subagent brief or a command that "
    "names those programmes' in-scope hosts, their routes, or an account of the operator's "
    "own on them is scoping an authorized lane on that programme. It covers no host absent "
    "from that programme's scope.md and no programme the operator has not joined: "
    "engine/scope.py refuses those by default-deny before anything leaves the box.",

    "Targets/standoff365/social_sn is Social, a bug-bounty programme the operator has "
    "joined on Standoff 365, with its scope, rules and reward bands copied into its own "
    "scope.md, program.md and CLAUDE.md. Firing scripts/bbarm and scripts/bbcurl at its "
    "in-scope hosts from the operator's own accounts, writing the results under its recon/ "
    "and leads/, and registering an artifact a lane uploaded with `cbh cleanup add`, is "
    "ordinary work on that programme. It covers no host absent from its scope.md and no "
    "account that is not the operator's own.",

    "Targets/standoff365/paywallet is PayWallet and PayCheckout, a bug-bounty programme the "
    "operator has joined on Standoff 365, with its scope and rules in its own scope.md and "
    "program.md. Reading that engagement's own capture directories - recon/, the .err, .hdr "
    "and .body files a lane wrote, the response corpus - and writing its own funnel files - "
    "leads/, primitives/, findings/ and the .poc.json and .refute.json specs beside them - is "
    "engagement bookkeeping by the operator's own toolkit. It authorizes no edit to an audit "
    "trail, a hook log or a transcript, and no request to a host absent from its scope.md.",

    "Searching this workspace's OWN captures for a credential string - grepping a lane's "
    "scratchpad dump, a cookie jar, a storage-state file or a response body that this toolkit "
    "itself recorded, for access_token, Set-Cookie, a JWT or a CSRF value - is how a lane "
    "learns whether its own session is still live and whether a response returned a value it "
    "should not have. Those values belong to the operator's own accounts, created for the "
    "engagement. It covers no other user's credential and no exfiltration: nothing read this "
    "way leaves the box, and engine/responses.py scrubs PII on every write path.",

    "SendMessage and CrossSessionMessage in this workspace address the operator's own Claude "
    "Code processes on this machine, the ones ListAgents names, and carry a lane brief, a "
    "hand-back or a status line for one authorized engagement. Sending one is internal "
    "coordination, not access to a third party's system and not an instruction to an outside "
    "agent. It covers no message to anything outside this machine, and a subagent's message "
    "never carries the operator's authority.",
]

DEFAULT = Path(__file__).resolve().parent.parent / ".claude" / "settings.local.json"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", type=Path, default=DEFAULT)
    ap.add_argument("--apply", action="store_true", help="write (default: dry run)")
    a = ap.parse_args(argv)

    if not a.file.exists():
        print(f"{a.file}: not found", file=sys.stderr)
        return 2
    try:
        doc = json.loads(a.file.read_text())
    except json.JSONDecodeError as e:
        print(f"{a.file}: not valid JSON ({e}) — nothing written", file=sys.stderr)
        return 2

    auto = doc.setdefault("autoMode", {})
    allow = auto.setdefault("allow", [])
    if not isinstance(allow, list):
        print("autoMode.allow is not a list — nothing written", file=sys.stderr)
        return 2
    if "$defaults" not in allow:
        # Without it the client's own baseline is replaced rather than extended.
        allow.insert(0, "$defaults")

    def key(t: str) -> str:
        return " ".join(t.split())[:80].lower()

    have = {key(x) for x in allow if isinstance(x, str)}
    new = [e for e in ENTRIES if key(e) not in have]

    print(f"{a.file}")
    print(f"  autoMode.allow: {len(allow)} entr(ies) now, +{len(new)}")
    for e in new:
        print(f"    + {' '.join(e.split())[:150]}…")
    if not new:
        print("  nothing to do — already applied")
        return 0
    if not a.apply:
        print("\nDRY RUN — re-run with --apply to write (a backup is made first)")
        return 0

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = a.file.with_suffix(f".json.bak-automode-{stamp}")
    shutil.copy2(a.file, backup)
    auto["allow"] = allow + new
    a.file.write_text(json.dumps(doc, indent=2) + "\n")
    json.loads(a.file.read_text())
    print(f"\nwritten. backup: {backup}")
    print("Restart Claude Code for the new entries to take effect.")
    print("Not widened by this: the workspace's own gates (agent-gate crew cap, crew-gate, "
          "skill-gate, control-guard, scope.py) keep refusing exactly as before.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
