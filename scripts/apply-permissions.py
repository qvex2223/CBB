#!/usr/bin/env python3
"""Add the permission patterns that a hunt actually trips over, to
`.claude/settings.local.json`.

Why this exists. A permission prompt in the middle of a lane stops the worker,
and a worker with no tool call for ~5 minutes is treated as dead and killed —
its work is lost with it. Measured over the 40 most recent transcripts of this
workspace (105 files, 12 841 tool_use blocks, 2026-12-12): 3 737 shell segments
matched no pattern in the allow list, and the top of that list is not risky
work, it is the record-keeping the doctrine demands —

    1041  python3 - <<EOF ...      every corpus read and every hosts/*.md write
    ~1300  bare `head`/`sort`/...  a pipe tail with no argument never matches `head *`
     248  timeout <n> <cmd>        our own five-minute rule
     209  sed -i                   scan-log rows and notes.md
       9  flock notes.md -c ...     the concurrency primitive six lanes write through

What is deliberately NOT granted, and must keep prompting:
    rm (except inside the session scratchpad)  — the 2026-11-30 bulk rewrite
                                                 touched 10 118 files
    git add / git commit                       — commit only when the operator asks
    chmod                                      — it changes modes under .secrets/
    nohup / setsid / kill / tar / docker       — processes outliving the session
    sleep                                      — the harness blocks foreground sleep

And `curl` goes to DENY, not allow: bare curl is a scope/pacing/audit bypass and
cannot back a report (AGENTS.md safety floor). `bbcurl` stays allowed.

Idempotent: adds only what is missing, keeps every other key, writes a
timestamped backup first. Prints the diff and changes nothing without --apply.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import datetime
from pathlib import Path

ALLOW = [
    # python with a heredoc, a test file, or a scratchpad script
    "Bash(python3 -)", "Bash(python3 - *)", "Bash(python3 tests/*)", "Bash(python3 /tmp/*)",
    # a pipe tail with no argument: `head *` does not match a bare `head`
    "Bash(head)", "Bash(echo)", "Bash(sort)", "Bash(ls)", "Bash(grep)", "Bash(env)",
    "Bash(wc)", "Bash(cut)", "Bash(uniq)", "Bash(tr)", "Bash(cat)", "Bash(true)",
    "Bash(test *)",
    # an absolute path does not match the bare-name pattern
    "Bash(/bin/grep *)", "Bash(/usr/bin/grep *)",
    # the five-minute rule's own tool
    "Bash(timeout *)",
    # record keeping: scan-log rows, notes.md, funnel files
    "Bash(sed -i *)", "Bash(sed *)", "Bash(flock *)",
    # diagnostics a lane runs on itself
    "Bash(diff *)", "Bash(cmp *)", "Bash(xargs *)", "Bash(which *)",
    "Bash(command -v *)", "Bash(ps *)", "Bash(pgrep *)", "Bash(df *)",
    # git, read-only only (check-ignore is how .secrets stays out of a commit)
    "Bash(git check-ignore*)", "Bash(git show*)", "Bash(git ls-tree*)",
    "Bash(git ls-files*)",
    # --demote, promotion between tiers, a backup before an edit
    "Bash(cp *)", "Bash(mv *)",
    # second pass, measured after the first was applied (2026-12-12): 661 segments
    # still unmatched, and these are the ones that are plain work
    "Bash([ *)",                      # shell test, 81 hits
    "Bash(git checkout-index*)", "Bash(git rev-parse*)", "Bash(git worktree list*)",
    "Bash(python3 -m cbh.cli *)",     # the CLI invoked as a module, 42 hits
    "Bash(./scripts/cbh *)", "Bash(scripts/cbh *)",
    "Bash(claude --version*)", "Bash(ip route*)",
    # `cbh autohunt` prints the wave; refused on tbank/autoru 2026-12-11
    "Bash(cbh autohunt*)",
]

DENY = [
    # bare curl bypasses scope, pacing, the mandatory headers and the audit row
    "Bash(curl *)", "Bash(/usr/bin/curl *)", "Bash(/bin/curl *)",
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

    perms = doc.setdefault("permissions", {})
    allow = perms.setdefault("allow", [])
    deny = perms.setdefault("deny", [])
    if not isinstance(allow, list) or not isinstance(deny, list):
        print("permissions.allow/deny is not a list — nothing written", file=sys.stderr)
        return 2

    new_allow = [p for p in ALLOW if p not in allow]
    new_deny = [p for p in DENY if p not in deny]
    # An allow pattern that contradicts a deny we are adding would be read
    # before it in some clients; drop it so bare curl cannot slip through.
    stale = [p for p in allow if p.startswith(("Bash(curl", "Bash(/usr/bin/curl",
                                               "Bash(/bin/curl"))]

    print(f"{a.file}")
    print(f"  allow: {len(allow)} now, +{len(new_allow)}")
    for p in new_allow:
        print(f"    + {p}")
    print(f"  deny:  {len(deny)} now, +{len(new_deny)}")
    for p in new_deny:
        print(f"    + {p}")
    for p in stale:
        print(f"    - {p}   (removed from allow: it is being denied)")
    if not (new_allow or new_deny or stale):
        print("  nothing to do — already applied")
        return 0
    if not a.apply:
        print("\nDRY RUN — re-run with --apply to write (a backup is made first)")
        return 0

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = a.file.with_suffix(f".json.bak-{stamp}")
    shutil.copy2(a.file, backup)

    perms["allow"] = [p for p in allow if p not in stale] + new_allow
    perms["deny"] = deny + new_deny
    a.file.write_text(json.dumps(doc, indent=2) + "\n")
    json.loads(a.file.read_text())   # refuse to leave a broken file behind
    print(f"\nwritten. backup: {backup}")
    print("Restart Claude Code (or /config reload) for the new patterns to take effect.")
    print("Still prompting on purpose: rm, chmod, git add/commit, nohup, setsid, kill, "
          "tar, docker. curl is now DENIED — use `CBH_PROJECT=<name> bbcurl`.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
