#!/usr/bin/env python3
"""replay_compare.py — the whole before/after decision replay in one command.

    python3 scripts/replay_compare.py                 # HEAD vs the working tree
    python3 scripts/replay_compare.py --before HEAD~2 --only standoff365/webmail1

AGENTS.md asks for a decision replay before any change to lead_queue / stop_gate /
evidence / class_proof / refute / autohunt. The hand recipe (`git worktree add` + `cp -al`)
failed on 2026-11-30 twice in a row: `cp -al` refuses to hardlink files we do not own
(`fs.protected_hardlinks=1`; standoff365/passwork/recon/install is docker volume data owned
by uid 1001), and the fallback target `/tmp/claude-1000` was out of quota. This script:

  1. snapshots ONLY what the replay reads (`*.md *.json *.jsonl *.txt` under Targets/ and
     hunt-memory/) onto the home volume, hardlinking where it may and copying where the
     kernel refuses a link (EPERM, EXDEV) — unreadable files are skipped and counted;
  2. checks out `--before` in a worktree beside it and copies THIS decision_replay.py in,
     so only engine/ differs between the runs;
  3. runs both sides on the same snapshot with the same pinned flags
     (`--corpus`, `--client`, `--as-of`, CBH_TARGETS_ROOT, CBH_MEMORY_DIR — see the
     replay's own docstring for why each one must be pinned);
  4. prints the diff and removes the worktree and the snapshot (`--keep` keeps them).

It sends nothing.
"""
from __future__ import annotations

import argparse
import datetime as dt
import difflib
import errno
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
KEEP_EXT = (".md", ".json", ".jsonl", ".txt")
BASE = Path(os.environ.get("CBH_REPLAY_DIR") or Path.home() / ".cache" / "cbh-replay")


def snapshot(src: Path, dst: Path) -> tuple[int, int, int]:
    """(linked, copied, skipped). Walks without following symlinks."""
    linked = copied = skipped = 0
    for root, dirs, files in os.walk(src):
        rel = Path(root).relative_to(src)
        for name in files:
            if not name.endswith(KEEP_EXT) and ".jsonl." not in name:
                continue
            s = Path(root) / name
            if s.is_symlink():
                continue
            d = dst / rel / name
            d.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.link(s, d)
                linked += 1
            except OSError as e:
                if e.errno in (errno.EPERM, errno.EXDEV, errno.EMLINK, errno.EACCES):
                    try:
                        shutil.copy2(s, d)
                        copied += 1
                    except OSError:
                        skipped += 1
                elif e.errno == errno.EEXIST:
                    pass
                else:
                    skipped += 1
    return linked, copied, skipped


def run_replay(tree: Path, corpus: Path, mem: Path, out: Path, a) -> int:
    cmd = [sys.executable, str(tree / "scripts" / "decision_replay.py"), "--out", str(out),
           "--corpus", str(corpus), "--client", a.client, "--as-of", a.as_of]
    if a.only:
        cmd += ["--only", a.only]
    env = dict(os.environ, CBH_TARGETS_ROOT=str(corpus), CBH_MEMORY_DIR=str(mem),
               CBH_CAIDO_AUTOSTART="off",
               # both runs answer DNS from one recording: live lookups flap next_hosts=
               CBH_REPLAY_DNS_CACHE=str(out.parent / "dns.json"))
    return subprocess.run(cmd, cwd=tree, env=env).returncode


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--before", default="HEAD", help="commit to compare against (default HEAD)")
    ap.add_argument("--only", default="", help="one engagement, platform/program")
    ap.add_argument("--client", default="generic")
    ap.add_argument("--as-of", default=dt.date.today().isoformat())
    ap.add_argument("--keep", action="store_true", help="keep the snapshot and worktree")
    a = ap.parse_args(argv)

    work = BASE / dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    snap, before = work / "snap", work / "before"
    work.mkdir(parents=True, exist_ok=True)
    try:
        tgt = (REPO / "Targets").resolve()
        mem = (REPO / "hunt-memory").resolve()
        if a.only:
            t = snapshot(tgt / a.only, snap / "Targets" / a.only)
        else:
            t = snapshot(tgt, snap / "Targets")
        m = snapshot(mem, snap / "hunt-memory")
        print(f"snapshot {snap}: Targets linked/copied/skipped {t}, hunt-memory {m}", file=sys.stderr)
        subprocess.run(["git", "-C", str(REPO), "worktree", "add", "-q", "--detach", str(before),
                        a.before], check=True)
        shutil.copy2(REPO / "scripts" / "decision_replay.py", before / "scripts" / "decision_replay.py")
        corpus, smem = (snap / "Targets").resolve(), (snap / "hunt-memory").resolve()
        rb = run_replay(before, corpus, smem, work / "before.txt", a)
        ra = run_replay(REPO, corpus, smem, work / "after.txt", a)
        if rb or ra:
            print(f"replay exit codes: before={rb} after={ra}", file=sys.stderr)
        b = (work / "before.txt").read_text(errors="replace").splitlines(keepends=True)
        n = (work / "after.txt").read_text(errors="replace").splitlines(keepends=True)
        diff = list(difflib.unified_diff(b, n, f"before ({a.before})", "after (working tree)"))
        sys.stdout.writelines(diff)
        print(f"\n{len(diff)} diff line(s); before {len(b)} / after {len(n)} report lines",
              file=sys.stderr)
        return 1 if diff else 0
    finally:
        subprocess.run(["git", "-C", str(REPO), "worktree", "remove", "--force", str(before)],
                       capture_output=True)
        subprocess.run(["git", "-C", str(REPO), "worktree", "prune"], capture_output=True)
        if not a.keep:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print(f"kept: {work}", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
