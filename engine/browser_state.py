#!/usr/bin/env python3
"""Who holds a browser lane right now, and whether it goes through Caido.

Two consumers, one source of truth:

  * `scripts/mcp-gate.py` refuses to pause Caido's intercept queue while a live
    browser is proxied through it. A paused queue HOLDS every request instead of
    forwarding it, so the browser retries until Chromium gives up with
    `net::ERR_TOO_MANY_RETRIES`. Measured 2026-11-11:
    four navigations failed, the agent read the intercept status, paused the queue
    looking for the request, and every navigation after that failed the same way in
    under half a second.
  * `engine/browser_doctor.py` prints the same state when a navigation has failed
    and the next move has to be chosen from facts rather than from retrying.

The lock file is written by `runtime/browser-lock.mjs` (`.cbh-browser.lock` inside
`Targets/<platform>/<program>/browser-profile/`): `{pid, label, started_at, profile}`.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

LOCK_NAME = ".cbh-browser.lock"
PROFILE_DIR_NAME = "browser-profile"
# Every profile directory this workspace creates starts with PROFILE_DIR_NAME: the chromium
# default (`browser-profile`), one per engine (`browser-profile-firefox`), one per account
# (`accounts/<name>/browser-profile-firefox`) and the per-account engine lanes written by
# scripts/browser-run (`browser-profile-firefox-buyer1`). Globbing the bare constant found
# only the first of those: on 2026-11-26 `cbh browser doctor` printed
# "live lanes none - the profile is free" while a 929-minute-old MCP server held
# `browser-profile-firefox-buyer1`, whose lock file was the ONLY live lock on the box, and a
# cleanup lane that needed that profile read the reassurance and then failed to bind it.
LOCK_GLOB = f"**/{PROFILE_DIR_NAME}*/{LOCK_NAME}"
ENGINE_ENV = "CBH_PLAYWRIGHT_BROWSER"
ENGINES = ("chromium", "firefox", "webkit")


def engine_name(env=None) -> str:
    """Which Playwright engine this engagement's browser lane runs.

    Same knob and same default as runtime/playwright-mcp.mjs: CBH_PLAYWRIGHT_BROWSER,
    chromium unless told otherwise. An unknown value reads as the default here rather
    than exiting, because this is a reporting path; the wrapper is the one that refuses.
    """
    env = os.environ if env is None else env
    name = (env.get(ENGINE_ENV) or "").strip().lower()
    return name if name in ENGINES else "chromium"


def profile_dir_name(engine=None, env=None) -> str:
    """A Chromium user-data-dir is not a Firefox profile, so each engine gets its own.

    Mirrors runtime/playwright-mcp.mjs exactly: `browser-profile` for chromium,
    `browser-profile-<engine>` otherwise. Anything that resolves the profile dir by
    the bare constant hands the operator's login to the wrong engine's directory.
    """
    eng = (engine or engine_name(env)).lower()
    return PROFILE_DIR_NAME if eng == "chromium" else f"{PROFILE_DIR_NAME}-{eng}"


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _targets_root() -> Path:
    try:
        from paths import targets_root  # type: ignore
        return Path(targets_root())
    except Exception:  # noqa: BLE001
        return _repo_root() / "Targets"


def _proc_state(pid) -> str:
    """The single-letter process state from /proc/<pid>/stat, or "" when unreadable.

    The comm field can contain spaces and parentheses, so the fields after it are read
    from the LAST ")" rather than by splitting the whole line.
    """
    try:
        stat = Path(f"/proc/{int(pid)}/stat").read_text(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return ""
    tail = stat.rpartition(")")[2].split()
    return tail[0] if tail else ""


def pid_alive(pid) -> bool:
    """Whether a pid is a LIVE process, zombies excluded.

    `os.kill(pid, 0)` succeeds for a zombie — a process that has exited but whose parent
    has not reaped it — so a holder that died while its parent kept running read as a live
    lane, the lock was treated as honest, and the profile stayed unusable until someone
    noticed by hand. A zombie holds no browser.
    """
    try:
        pid = int(pid)
    except Exception:  # noqa: BLE001
        return False
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except PermissionError:          # exists, owned by someone else
        return True
    except OSError:
        return False
    return _proc_state(pid) != "Z"


def engagement_is_direct(project_dir: Path) -> bool:
    """True when this engagement's browser bypasses Caido (playwright-direct marker).

    `runtime/playwright-mcp.mjs` reads the same two paths: the marker is how an
    engagement whose target RSTs a MITM'd HTTP/2 connection keeps a working browser.
    """
    return ((project_dir / "playwright-direct").exists()
            or (project_dir / PROFILE_DIR_NAME / "direct").exists())


def caido_off() -> bool:
    """True when this process's environment takes the browser off Caido anyway."""
    if os.environ.get("CBH_PLAYWRIGHT_PROXY"):
        return True
    return (os.environ.get("CBH_PLAYWRIGHT_CAIDO") or "on").lower() == "off"


def _engagement_dir_of(profile_dir: Path) -> Path:
    """The engagement folder a profile directory belongs to.

    `lock.parent.parent` is right only for a profile at the engagement root. An account
    profile lives at `Targets/<platform>/<program>/accounts/<name>/browser-profile-<engine>`,
    so the same arithmetic named the ACCOUNT (`buyer1`) as the engagement. Walk up to the
    first directory that carries a `scope.md` instead, and fall back to the old behaviour
    when nothing on the way up has one.
    """
    for cand in list(profile_dir.parents)[:4]:
        if (cand / "scope.md").is_file():
            return cand
    return profile_dir.parent


def _account_of(profile_dir: Path, project_dir: Path) -> str:
    """The account a profile belongs to, or "" for an engagement-wide profile.

    Two layouts are in use: `accounts/<name>/browser-profile-<engine>` (engine/accounts.py)
    and `browser-profile-<engine>-<account>` at the engagement root (scripts/browser-run).
    """
    rel = profile_dir.relative_to(project_dir) if profile_dir.is_relative_to(project_dir) else None
    if rel and len(rel.parts) >= 2 and rel.parts[0] == "accounts":
        return rel.parts[1]
    name = profile_dir.name
    for eng in ENGINES:
        marker = f"{PROFILE_DIR_NAME}-{eng}-"
        if name.startswith(marker):
            return name[len(marker):]
    return ""


def live_lanes(root: Path | None = None) -> list[dict]:
    """Every engagement browser profile whose lock is held by a live process.

    Covers EVERY profile directory, not just the chromium default — see LOCK_GLOB.
    """
    base = Path(root) / "Targets" if root else _targets_root()
    lanes: list[dict] = []
    try:
        locks = sorted(base.glob(LOCK_GLOB))
    except Exception:  # noqa: BLE001
        return lanes
    for lock in locks:
        try:
            holder = json.loads(lock.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        if not pid_alive(holder.get("pid")):
            continue                  # stale: browser-lock.mjs breaks it on next use
        profile_dir = lock.parent
        project_dir = _engagement_dir_of(profile_dir)
        lanes.append({
            "pid": holder.get("pid"),
            "label": holder.get("label") or "unlabelled lane",
            "started_at": holder.get("started_at") or "",
            "profile": str(profile_dir),
            "profile_name": profile_dir.name,
            "account": _account_of(profile_dir, project_dir),
            "project_dir": str(project_dir),
            "engagement": project_dir.name,
            "via_caido": not (engagement_is_direct(project_dir) or caido_off()),
        })
    return lanes


def holder_of(profile_dir) -> dict | None:
    """The live holder of one profile directory, or None when it is free.

    A lock whose pid is gone reads as free here, exactly as runtime/browser-lock.mjs
    treats it: it breaks a stale lock on the next acquire.
    """
    lock = Path(profile_dir) / LOCK_NAME
    try:
        holder = json.loads(lock.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None
    if not pid_alive(holder.get("pid")):
        return None
    return dict(holder, lock=str(lock))


# A pid may only be signalled when its own command line proves it is one of THIS
# workspace's browser lanes. Anything else - a shell, an editor, a reused pid - is left
# alone, so `--force` cannot become a general process killer.
LANE_MARKERS = ("runtime/playwright-mcp.mjs", "@playwright/mcp/cli.js",
                "scripts/operator-login.mjs", "runtime/browser-run.mjs")
FORCE_MIN_AGE_MINUTES = 30


def _abs(path) -> str:
    """One spelling for a profile path, so two spellings of it compare equal."""
    try:
        return str(Path(path).resolve()).rstrip("/")
    except Exception:  # noqa: BLE001
        return str(path).rstrip("/")


def _argv(pid) -> list[str]:
    try:
        raw = Path(f"/proc/{int(pid)}/cmdline").read_bytes()
    except Exception:  # noqa: BLE001
        return []
    return [a.decode("utf-8", "replace") for a in raw.split(b"\x00") if a]


def _cmdline(pid) -> str:
    return " ".join(_argv(pid))


def _binds_profile(argv: list[str], profile_dir: str) -> bool:
    """True when this argv BINDS that profile, not merely mentions it.

    A substring test over the whole command line was too wide in both directions: it
    matched a process that only names the path in an unrelated flag (`--output-dir`,
    a task file argument), and `browser-profile-services` matched inside
    `browser-profile-services-2`. So compare whole tokens, and only the tokens that
    actually bind a profile: `--user-data-dir` for a Playwright server, and a positional
    path for `scripts/operator-login.mjs`, which takes the profile as argv[2].

    Both sides are resolved first: the launcher passes an ABSOLUTE `--user-data-dir`
    while callers here hold a repo-relative path, so a bare string comparison found
    nothing at all.
    """
    want = _abs(profile_dir)
    for i, a in enumerate(argv):
        if a == "--user-data-dir" and i + 1 < len(argv):
            if _abs(argv[i + 1]) == want:
                return True
        elif a.startswith("--user-data-dir="):
            if _abs(a.split("=", 1)[1]) == want:
                return True
    if any("operator-login.mjs" in a for a in argv):
        return any(_abs(a) == want for a in argv[1:] if "/" in a)
    return False


def _is_lane_process(pid) -> bool:
    cmd = _cmdline(pid)
    return any(m in cmd for m in LANE_MARKERS)


def _holder_age_minutes(holder: dict) -> float:
    """Minutes since the lock was taken, or -1.0 when the file does not say.

    Read from the lock's own `started_at`, not from the process, because that is the
    value the refusal message quotes back and the one an operator can check.
    """
    raw = str(holder.get("started_at") or "")
    if not raw:
        return -1.0
    try:
        from datetime import datetime, timezone
        started = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - started).total_seconds() / 60.0
    except Exception:  # noqa: BLE001
        return -1.0


def descendant_lane_pids(profile_dir) -> list[int]:
    """Live lane processes that bound this exact profile directory.

    The lock is taken by `runtime/playwright-mcp.mjs`, but the browser lives in the
    `@playwright/mcp/cli.js` child it spawns. Signalling only the parent frees the lock
    and leaves the child holding the browser, which is the `served-without-lock` state
    `cbh browser doctor` now prints: the next lane's lock succeeds and its browser then
    stalls behind the orphan's singleton. So both are collected here.
    """
    want = _abs(profile_dir)
    out: list[int] = []
    proc = Path("/proc")
    if not proc.is_dir():
        return out
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        argv = _argv(entry.name)
        if not argv or not any(m in a for a in argv for m in LANE_MARKERS):
            continue
        if _binds_profile(argv, want):
            out.append(int(entry.name))
    return out


def release_profile(profile_dir, force: bool = False,
                    min_age_minutes: float = FORCE_MIN_AGE_MINUTES,
                    grace_seconds: float = 8.0) -> dict:
    """Free one profile directory so a login or a lane can bind it.

    Returns `{"freed": bool, "reason": str, "signalled": [pid, ...], "holder": {...}|None}`
    and never raises. Without `force` it only REPORTS - the refusal that sent a cleanup
    lane home on 2026-11-26 came with no way to act on it, and `cbh accounts login` had
    no flag at all. With `force` it signals a holder only when all three hold:

      * the lock's pid is alive (a dead one is stale and removed here, as the JS does),
      * that pid's command line is one of this workspace's browser lanes (LANE_MARKERS),
      * the lock is at least `min_age_minutes` old - a live lane someone is using right
        now is never taken away from them.

    SIGTERM, not SIGKILL: `runtime/playwright-mcp.mjs` releases the lock on SIGTERM, and
    an MCP server comes back on the client's next /mcp reconnect.
    """
    import os as _os
    import signal as _signal
    import time as _time

    profile_dir = Path(profile_dir)
    lock = profile_dir / LOCK_NAME
    holder = holder_of(profile_dir)
    if holder is None:
        orphans = descendant_lane_pids(profile_dir)
        if lock.exists():
            try:
                lock.unlink()
            except OSError:
                pass
        if orphans and not force:
            return {"freed": False, "holder": None, "signalled": [],
                    "reason": f"no lock, but pid(s) {orphans} still hold this profile — "
                              "a lock taken now would stall behind them; re-run with force"}
        if not orphans:
            return {"freed": True, "holder": None, "signalled": [],
                    "reason": "profile is free (no live lock, no live lane process)"}
    else:
        pid = holder.get("pid")
        if not force:
            return {"freed": False, "holder": holder, "signalled": [],
                    "reason": f"held by pid {pid} ({holder.get('label') or 'unlabelled lane'})"
                              f" since {holder.get('started_at')} — "
                              f"{int(max(0.0, _holder_age_minutes(holder)))} min; "
                              "pass force to take it"}
        if not _is_lane_process(pid):
            return {"freed": False, "holder": holder, "signalled": [],
                    "reason": f"REFUSED: pid {pid} is not a browser lane of this workspace "
                              f"({_cmdline(pid)[:80] or 'no command line'}) — not signalled"}
        age = _holder_age_minutes(holder)
        if age >= 0 and age < min_age_minutes:
            return {"freed": False, "holder": holder, "signalled": [],
                    "reason": f"REFUSED: the lock is {int(age)} min old, under the "
                              f"{int(min_age_minutes)} min floor — this looks like a lane in "
                              "use, not a stale one"}

    targets = sorted(set(descendant_lane_pids(profile_dir)) |
                     ({int(holder["pid"])} if holder and str(holder.get("pid", "")).isdigit()
                      else set()))
    signalled: list[int] = []
    for pid in targets:
        if not pid_alive(pid) or not _is_lane_process(pid):
            continue
        try:
            _os.kill(pid, _signal.SIGTERM)
            signalled.append(pid)
        except OSError as exc:
            return {"freed": False, "holder": holder, "signalled": signalled,
                    "reason": f"SIGTERM to pid {pid} failed: {exc}"}
    deadline = _time.time() + grace_seconds
    while _time.time() < deadline and any(pid_alive(p) for p in signalled):
        _time.sleep(0.25)
    still = [p for p in signalled if pid_alive(p)]
    if still:
        return {"freed": False, "holder": holder, "signalled": signalled,
                "reason": f"SIGTERM sent, pid(s) {still} still alive after "
                          f"{int(grace_seconds)} s — not escalating, and the lock is left "
                          "in place because it is still honest"}
    if lock.exists():
        try:
            lock.unlink()
        except OSError as exc:
            return {"freed": False, "holder": holder, "signalled": signalled,
                    "reason": f"holder gone but the lock could not be removed: {exc}"}
    return {"freed": True, "holder": holder, "signalled": signalled,
            "reason": f"released: signalled {signalled or 'nothing'}, lock cleared"}


def caido_proxied_lanes(root: Path | None = None) -> list[dict]:
    return [lane for lane in live_lanes(root) if lane["via_caido"]]


__all__ = ["LOCK_NAME", "LOCK_GLOB", "PROFILE_DIR_NAME", "FORCE_MIN_AGE_MINUTES",
           "live_lanes", "holder_of", "release_profile", "descendant_lane_pids",
           "caido_proxied_lanes", "engagement_is_direct", "caido_off", "pid_alive"]
