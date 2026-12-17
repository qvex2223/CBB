#!/usr/bin/env python3
"""accounts — one browser profile per account, remembered across sessions.

Why this exists (2026-11-20, standoff365/acmeshop): the operator handed the hunt two
accounts. There was one browser profile per engagement, so the orchestrator invented
`browser-profile-firefox-buyer1`, `browser-state-buyer2.json` and `.secrets/buyer1-*`
by hand, wrote half of it into identity.json under ad-hoc keys, and the next session had
no way to know which file was whose. The first lane of that session also found account 1's
stored token dead only after firing at it.

One account = one folder `Targets/<eng>/accounts/<name>/`:

    browser-profile-<engine>/   the persistent profile the operator logged into
    browser-state.json          Playwright storage state (cookies + localStorage)
    cookies.txt                 the same cookies as a curl jar  (bbcurl -b/-c)
    localstorage.json           {origin: {key: value}} — bearer tokens an SPA keeps there

and one row in identity.json under "accounts". Everything is credential material: the
folder is 0700, files 0600, and the whole of Targets/ is git-ignored.

    cbh accounts list [program]
    cbh accounts login [<name>] [--url <in-scope login page>] [--cookie NAME] [--role R]
                                     # name and url default to the next free name and the
                                     # login page this engagement used before
    cbh accounts adopt <name> --state <file> [--profile <dir>]   # register what exists
    cbh accounts export <name>       # re-derive cookies.txt + localstorage.json
    cbh accounts use <name>          # the account the Playwright MCP lane opens
    cbh accounts paths <name>        # the files a brief hands a worker
    cbh accounts seed <name> [--slot A|B] [--field bio] [--put URL] [--verify URL]
                                     # this account's canary `cbh-c-<name>-<hex>`: put it in
                                     # a private field; `cbh sweep --canary-a/-b` and
                                     # class_proof's idor rule read it as the IDOR oracle

A login on an existing profile reuses it: if the session is still alive the session
cookie is already there, the window closes at once and the state is refreshed.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

ACCOUNTS_DIR = "accounts"
STATE_FILE = "browser-state.json"
COOKIES_FILE = "cookies.txt"
LOCALSTORAGE_FILE = "localstorage.json"
ACCOUNT_ENV = "CBH_BROWSER_ACCOUNT"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.(eyJ[A-Za-z0-9_-]{8,})\.[A-Za-z0-9_-]*")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def engagement_dir(program: str = "") -> Path | None:
    import lead_queue  # type: ignore
    if program:
        return lead_queue.resolve_engagement(program)
    found = lead_queue.resolve_engagement("")
    if found is not None:
        return found
    try:
        from hunt_mode import engagement_dir as session_eng  # type: ignore
        return session_eng(os.environ.get("CBH_SESSION_ID", ""), "")
    except Exception:  # noqa: BLE001
        return None


# --- registry (identity.json "accounts") -----------------------------------------
def _identity_path(eng: Path) -> Path:
    return eng / "identity.json"


def _load_identity(eng: Path) -> dict:
    p = _identity_path(eng)
    if not p.is_file():
        return {}
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {"_legacy": doc}
    except (OSError, ValueError):
        return {}


def _save_identity(eng: Path, doc: dict) -> None:
    p = _identity_path(eng)
    p.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    p.chmod(0o600)


def registry(eng: Path) -> dict:
    rows = _load_identity(eng).get("accounts")
    return rows if isinstance(rows, dict) else {}


def default_account(eng: Path) -> str:
    return str(_load_identity(eng).get("browser_account") or "")


def check_name(name: str) -> str:
    name = (name or "").strip().lower()
    if not NAME_RE.match(name):
        raise ValueError(f"account name {name!r}: use 1-32 of [a-z0-9_-], e.g. buyer1")
    return name


def upsert(eng: Path, name: str, **fields) -> dict:
    name = check_name(name)
    doc = _load_identity(eng)
    rows = doc.get("accounts") if isinstance(doc.get("accounts"), dict) else {}
    row = dict(rows.get(name) or {})
    row.setdefault("created", _now())
    row.update({k: v for k, v in fields.items() if v not in (None, "")})
    rows[name] = row
    doc["accounts"] = rows
    _save_identity(eng, doc)
    return row


def set_default(eng: Path, name: str) -> None:
    name = check_name(name)
    if name not in registry(eng):
        raise KeyError(f"no account {name!r} — `cbh accounts list`")
    doc = _load_identity(eng)
    doc["browser_account"] = name
    _save_identity(eng, doc)


# --- paths -------------------------------------------------------------------------
def account_dir(eng: Path, name: str) -> Path:
    return eng / ACCOUNTS_DIR / check_name(name)


def _rel_or_abs(eng: Path, value: str) -> Path:
    p = Path(value).expanduser()
    return p if p.is_absolute() else eng / p


def paths(eng: Path, name: str, engine: str = "") -> dict:
    """Where this account's files live. A registered override (an adopted legacy
    profile) wins over the default layout, so nothing has to be moved."""
    import browser_state  # type: ignore
    row = registry(eng).get(check_name(name)) or {}
    base = account_dir(eng, name)
    engine = engine or row.get("engine") or browser_state.engine_name()
    out = {
        "dir": base,
        "profile": base / browser_state.profile_dir_name(engine),
        "state": base / STATE_FILE,
        "cookies": base / COOKIES_FILE,
        "localstorage": base / LOCALSTORAGE_FILE,
    }
    for key in ("profile", "state", "cookies", "localstorage"):
        if row.get(key):
            out[key] = _rel_or_abs(eng, row[key])
    return out


def _ensure_dir(d: Path) -> None:
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    parent = d.parent
    if parent.name == ACCOUNTS_DIR:
        os.chmod(parent, 0o700)


# --- export ------------------------------------------------------------------------
def _jar_line(c: dict) -> str:
    domain = str(c.get("domain") or "")
    sub = "TRUE" if domain.startswith(".") else "FALSE"
    if c.get("httpOnly"):
        domain = "#HttpOnly_" + domain
    exp = c.get("expires")
    exp = int(exp) if isinstance(exp, (int, float)) and exp > 0 else 0
    return "\t".join([domain, sub, str(c.get("path") or "/"),
                      "TRUE" if c.get("secure") else "FALSE", str(exp),
                      str(c.get("name") or ""), str(c.get("value") or "")])


# The live profile's own cookie store, per engine. `export` only re-serialises the
# storage-state SNAPSHOT (`browser-state.json`); it never reads the profile. So when a
# navigation mints a new cookie in the live browser and nothing re-writes that snapshot,
# `export` faithfully writes the OLD value — twice in a row if asked twice. Measured
# 2026-12-15 on standoff365/webmail1: a browser lane watched `calendar.webmail.example` render the
# full authenticated UI off a fresh `.calendar.webmail.example sdcs`, while two consecutive
# `cbh accounts export mail0` runs emitted the previous value and the wire arm kept
# answering `no_sdc`. Three lanes that day wrote "the session is half-dead" into the
# record when only the export was behind. The cure is not to guess — it is to say so.
STALE_TOLERANCE_S = 5.0

_COOKIE_STORES = (
    "cookies.sqlite",                 # firefox
    "Default/Network/Cookies",        # chromium, current layout
    "Default/Cookies",
    "Network/Cookies",
    "Cookies",
)


def _profile_cookie_store(profile: Path):
    """The newest cookie store inside a browser profile, or None if it holds none."""
    """Returns a Path, or None when the profile holds no cookie store at all."""
    found = [q for q in (profile / rel for rel in _COOKIE_STORES) if q.is_file()]
    if not found:
        return None
    return max(found, key=lambda q: q.stat().st_mtime)


def state_staleness(eng: Path, name: str) -> dict:
    """Is the storage-state snapshot behind the live profile? Offline, reads no values.

    Returns `{}` when the question cannot be asked (no snapshot, no profile, or a profile
    with no cookie store — an in-memory/isolated lane, for instance). Otherwise reports
    both mtimes, the gap in seconds, and `stale` when the profile's cookie store is the
    newer of the two. `stale` means the snapshot is a snapshot: anything derived from it,
    `cookies.txt` included, describes the session as it was, not as it is.
    """
    p = paths(eng, name)
    state, profile = p["state"], p["profile"]
    if not state.is_file() or not profile.is_dir():
        return {}
    store = _profile_cookie_store(profile)
    if store is None:
        return {}
    s_m, p_m = state.stat().st_mtime, store.stat().st_mtime
    # A snapshot written in the same moment as the store it came from is not behind it.
    # Without this tolerance mail1 reported `stale` on a 0.1 s rounding gap on 2026-12-15,
    # and a warning that fires on a healthy export is a warning nobody reads.
    return {
        "stale": (p_m - s_m) > STALE_TOLERANCE_S,
        "behind_s": round(p_m - s_m, 1),
        "state_mtime": _iso(s_m),
        "profile_mtime": _iso(p_m),
        "profile_store": store.name,
    }


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def export(eng: Path, name: str) -> dict:
    """storage state -> curl jar + {origin: {key: value}}. Returns counts, never values."""
    p = paths(eng, name)
    state = json.loads(p["state"].read_text(encoding="utf-8"))
    cookies = [c for c in state.get("cookies") or [] if isinstance(c, dict)]
    _ensure_dir(p["cookies"].parent)
    jar = ["# Netscape HTTP Cookie File", f"# account {name} — exported {_now()}", ""]
    jar += [_jar_line(c) for c in cookies]
    p["cookies"].write_text("\n".join(jar) + "\n", encoding="utf-8")
    p["cookies"].chmod(0o600)
    ls: dict = {}
    for o in state.get("origins") or []:
        items = {str(i.get("name")): str(i.get("value"))
                 for i in o.get("localStorage") or [] if isinstance(i, dict)}
        if items:
            ls[str(o.get("origin"))] = items
    p["localstorage"].write_text(json.dumps(ls, indent=2, ensure_ascii=False) + "\n",
                                 encoding="utf-8")
    p["localstorage"].chmod(0o600)
    upsert(eng, name, exported=_now())
    out = {"cookies": len(cookies), "origins": len(ls),
           "keys": sum(len(v) for v in ls.values())}
    # Say whether what we just wrote is the session or a photograph of it.
    stale = state_staleness(eng, name)
    if stale:
        out["snapshot"] = stale
    return out


# --- freshness ---------------------------------------------------------------------
def _jwt_exp(value: str) -> list[int]:
    out = []
    for m in _JWT_RE.finditer(value or ""):
        seg = m.group(1)
        try:
            claims = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
        except Exception:  # noqa: BLE001
            continue
        if isinstance(claims, dict) and isinstance(claims.get("exp"), (int, float)):
            out.append(int(claims["exp"]))
    return out


def freshness(eng: Path, name: str) -> dict:
    """What the saved state can say about itself without sending a request.

    Read-only and offline: the JWT `exp` claims in cookies and localStorage, the
    latest cookie expiry, the state file's age. A live session is still proven by one
    server read-back — this only says which account is certainly dead already.
    """
    p = paths(eng, name)
    out = {"state": p["state"].is_file(), "profile": p["profile"].is_dir()}
    if not out["state"]:
        return out
    out["state_age_h"] = round((time.time() - p["state"].stat().st_mtime) / 3600, 1)
    try:
        state = json.loads(p["state"].read_text(encoding="utf-8"))
    except (OSError, ValueError):
        out["state"] = False
        return out
    blobs = [str(c.get("value") or "") for c in state.get("cookies") or []]
    blobs += [str(i.get("value") or "") for o in state.get("origins") or []
              for i in o.get("localStorage") or []]
    exps = [e for b in blobs for e in _jwt_exp(b)]
    now = time.time()
    if exps:
        out["jwt_live"] = sum(1 for e in exps if e > now)
        out["jwt_dead"] = sum(1 for e in exps if e <= now)
        live = [e for e in exps if e > now]
        if live:
            out["jwt_latest_h"] = round((max(live) - now) / 3600, 1)
            out["jwt_soonest_h"] = round((min(live) - now) / 3600, 1)
    out["cookies"] = len(state.get("cookies") or [])
    return out


def token_text(f: dict) -> str:
    """'tokens EXPIRED' / '2 of 3 tokens live, soonest 0.4h' — never a value."""
    live, dead = f.get("jwt_live", 0), f.get("jwt_dead", 0)
    if not (live or dead):
        return ""
    if not live:
        return "tokens EXPIRED"
    text = f"{live} of {live + dead} tokens live, soonest {f['jwt_soonest_h']}h"
    return text if f["jwt_soonest_h"] == f["jwt_latest_h"] else text + f", latest {f['jwt_latest_h']}h"


def summary_line(eng: Path) -> str:
    """One line for the session brief: which accounts exist, and which is the browser's."""
    rows = registry(eng)
    if not rows:
        return ""
    default = default_account(eng)
    parts = []
    for name in sorted(rows):
        row, f = rows[name], freshness(eng, name)
        bits = [row.get("role") or "user"]
        if not f.get("state"):
            bits.append("NO SESSION")
        elif token_text(f):
            bits.append(token_text(f))
        if name == default:
            bits.append("browser")
        parts.append(f"{name} ({', '.join(bits)})")
    return (f"ACCOUNTS {len(rows)}: " + " · ".join(parts) +
            " · files `cbh accounts paths <name>` · re-login `cbh accounts login <name> --url …`")


# --- login -------------------------------------------------------------------------
_NUMBERED_RE = re.compile(r"^([a-z_-]*?[a-z])(\d+)$")


def next_name(eng: Path, role: str = "") -> str:
    """The next free name: buyer1, buyer2 -> buyer3; nothing yet -> <role>1 / acct1."""
    rows = registry(eng)
    prefixes: dict = {}
    for n in rows:
        m = _NUMBERED_RE.match(n)
        if m:
            prefixes.setdefault(m.group(1), []).append(int(m.group(2)))
    want = (role or "").strip().lower()
    if want and want in prefixes:
        prefix = want
    elif not want and prefixes:
        prefix = max(prefixes, key=lambda k: len(prefixes[k]))
    else:
        prefix = want if want and NAME_RE.match(want + "1") else "acct"
    n = max(prefixes.get(prefix, [0])) + 1
    while f"{prefix}{n}" in rows:
        n += 1
    return f"{prefix}{n}"


def remembered_login(eng: Path) -> tuple[str, str]:
    """(login url, session cookie) an earlier account of this engagement used, or the
    profile's `login_url` / `login_cookie`. The operator gives the URL once."""
    rows = sorted(registry(eng).values(), key=lambda r: str(r.get("logged_in") or ""),
                  reverse=True)
    url = next((r["login_url"] for r in rows if r.get("login_url")), "")
    cookie = next((r["login_cookie"] for r in rows if r.get("login_cookie")), "")
    try:
        prof = json.loads((eng / "profile.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        prof = {}
    return (url or str(prof.get("login_url") or ""),
            cookie or str(prof.get("login_cookie") or ""))


def free_profile(profile: Path, force: bool = False, force_after: float | None = None) -> int:
    """Make sure `profile` can be bound, and say who is in the way when it cannot.

    Measured 2026-11-26: `cbh accounts login buyer1` hit
    "the browser profile ... is held by pid 689497 (unlabelled lane) since
    2026-11-25T14:23:24.831Z. Waited 25 s and did not get it." and exited WITHOUT opening a
    window, so there was nothing for the operator to type into and the command had no flag
    that could clear the holder. A 929-minute-old MCP server is not a lane in use.

    Returns 0 when the profile is bindable, 3 when a live holder is in the way.
    """
    import browser_state  # type: ignore
    kw = {} if force_after is None else {"min_age_minutes": force_after}
    res = browser_state.release_profile(profile, force=force, **kw)
    if res["freed"]:
        if res["signalled"]:
            print(f"PROFILE       released {profile} — SIGTERM to {res['signalled']}; "
                  "an MCP server returns on the next /mcp reconnect")
        return 0
    print(f"PROFILE       {profile}", file=sys.stderr)
    print(f"              {res['reason']}", file=sys.stderr)
    if not force:
        print("              `cbh accounts login <name> --force` signals a holder that is a "
              "browser lane of", file=sys.stderr)
        print("              this workspace and at least "
              f"{int(browser_state.FORCE_MIN_AGE_MINUTES)} min old. Nothing else is ever "
              "signalled;", file=sys.stderr)
        print("              `--force-after <min>` moves that floor. `cbh browser doctor` "
              "names the holder.", file=sys.stderr)
    return 3


def login(eng: Path, name: str, url: str = "", cookie: str = "", role: str = "",
          user: str = "", note: str = "", port: int = 9222, wait_min: int = 15,
          force: bool = False, force_after: float | None = None) -> int:
    import browser_doctor  # type: ignore
    name = check_name(name or next_name(eng, role))
    row = registry(eng).get(name) or {}
    known_url, known_cookie = remembered_login(eng)
    url = url or row.get("login_url") or known_url
    if not url:
        print("accounts login: no login page known for this engagement yet — pass "
              "--url <in-scope login page> once; it is remembered", file=sys.stderr)
        return 2
    print(f"ACCOUNT       {name}")
    engine = browser_doctor._engine(browser_doctor.mcp_server_env())
    p = paths(eng, name, engine)
    _ensure_dir(p["dir"])
    cookie = cookie or row.get("login_cookie") or known_cookie or "refresh_token"
    upsert(eng, name, role=role or row.get("role") or "user", user=user, note=note,
           engine=engine, login_url=url, login_cookie=cookie)
    # The window is worthless if the profile cannot be bound, and the holder has to be
    # named BEFORE the 25 s wait inside the launcher, not after it.
    rc = free_profile(p["profile"], force=force, force_after=force_after)
    if rc:
        return rc
    rc = browser_doctor.login(str(eng), url, cookie, port, wait_min,
                              profile=p["profile"], state=p["state"])
    if rc == 0 and p["state"].is_file():
        p["state"].chmod(0o600)
        counts = export(eng, name)
        upsert(eng, name, logged_in=_now(), status="ok")
        print(f"ACCOUNT {name}: profile {p['profile']}")
        print(f"  jar {p['cookies']} ({counts['cookies']} cookies) · "
              f"localStorage {p['localstorage']} ({counts['keys']} keys)")
        if not default_account(eng):
            set_default(eng, name)
            print(f"  {name} is now the account the Playwright MCP lane opens "
                  "(`cbh accounts use <name>` to change; takes effect on the next /mcp).")
    return rc


# --- canaries ----------------------------------------------------------------------
# A canary is a marker only ONE account owns: `cbh-c-<account>-<8 hex>`, planted by the
# operator (or `seed --put`) into a private field of that account — bio, address line 2,
# a note title. Then the authz oracle stops being "did the body change" and becomes
# "account X's canary is in a response to account Y's session", which an owner-scoped
# endpoint can never produce and a public object never carries. The registry is the
# `canaries` list on the account's identity.json row; the value is not a secret.
CANARY_RE = re.compile(r"cbh-c-([a-z0-9][a-z0-9_-]{0,31})-([0-9a-f]{8})(?![0-9a-z])")
WRITE_METHODS = ("PATCH", "PUT", "POST")


def mint_canary(name: str) -> str:
    import secrets
    return f"cbh-c-{check_name(name)}-{secrets.token_hex(4)}"


def canaries(eng: Path, name: str = "") -> dict:
    """{account: [canary values, newest first]} — or one account's list under its name."""
    out = {}
    for acct, row in registry(eng).items():
        if name and acct != name:
            continue
        vals = [c.get("value") for c in row.get("canaries") or [] if isinstance(c, dict)]
        vals = [v for v in vals if isinstance(v, str) and CANARY_RE.fullmatch(v)]
        if vals:
            out[acct] = list(reversed(vals))
    return out


def canary_slots(eng: Path, names: dict | None = None) -> dict:
    """{"A": [...], "B": [...]} for sweep's principal-swap axis. An explicit
    {"A": "buyer1"} wins; otherwise the slot an account was seeded for (`--slot A`)."""
    names = {k: v for k, v in (names or {}).items() if v}
    reg = registry(eng)
    by_acct = canaries(eng)
    out: dict = {}
    for slot in ("A", "B"):
        accts = [check_name(names[slot])] if slot in names else [
            a for a, row in sorted(reg.items()) if str(row.get("slot") or "").upper() == slot]
        vals = [v for a in accts for v in by_acct.get(a, [])]
        if vals:
            out[slot] = vals
    return out


def owner_of(canary: str) -> str:
    m = CANARY_RE.fullmatch(canary or "")
    return m.group(1) if m else ""


def seed(eng: Path, name: str, slot: str = "", field: str = "", rotate: bool = False) -> str:
    """The account's canary, minted on first use and kept until `rotate`. Old values stay
    in the registry: a canary already copied into a response elsewhere is still evidence."""
    name = check_name(name)
    slot = (slot or "").strip().upper()
    if slot and slot not in ("A", "B"):
        raise ValueError(f"slot {slot!r}: A or B (the principal-swap sides)")
    row = registry(eng).get(name) or {}
    rows = [c for c in row.get("canaries") or [] if isinstance(c, dict)]
    if rows and not rotate:
        value = rows[-1]["value"]
        if field and rows[-1].get("field") != field:
            rows[-1]["field"] = field
    else:
        value = mint_canary(name)
        rows.append({"value": value, "field": field, "created": _now(), "placed": False})
    upsert(eng, name, canaries=rows, slot=slot or None)
    return value


def mark_placed(eng: Path, name: str, value: str, how: str) -> None:
    row = registry(eng).get(check_name(name)) or {}
    rows = [c for c in row.get("canaries") or [] if isinstance(c, dict)]
    for c in rows:
        if c.get("value") == value:
            c["placed"] = how
            c["placed_at"] = _now()
    upsert(eng, name, canaries=rows)


def _jar_cookie_header(eng: Path, name: str, host: str) -> str:
    """Cookie header for `host` from the account's curl jar (`export` writes it)."""
    jar = paths(eng, name)["cookies"]
    if not jar.is_file():
        return ""
    pairs = []
    for line in jar.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("#HttpOnly_"):
            line = line[len("#HttpOnly_"):]
        elif not line.strip() or line.startswith("#"):
            continue
        f = line.split("\t")
        if len(f) < 7:
            continue
        dom = f[0].lstrip(".").lower()
        if host == dom or host.endswith("." + dom):
            pairs.append(f"{f[5]}={f[6]}")
    return "; ".join(pairs)


def _headers_for(eng: Path, name: str, url: str, auth_env: str = "") -> dict:
    import urllib.parse
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    headers = {}
    cookie = _jar_cookie_header(eng, name, host)
    if cookie:
        headers["Cookie"] = cookie
    if auth_env:
        tok = os.environ.get(auth_env if auth_env.startswith("CBH_") else "CBH_" + auth_env)
        if not tok:
            raise ValueError(f"{auth_env}: not set in the environment")
        headers["Authorization"] = "Bearer " + tok
    if not headers:
        raise ValueError(f"no credentials for {name} on {host}: `cbh accounts login {name}` "
                         "or pass --auth-env TOKEN_A")
    return headers


def verify(eng: Path, name: str, url: str, *, auth_env: str = "", broker=None,
           fire_fn=None) -> dict:
    """GET `url` as the account and record whether its canary came back (a read)."""
    import sweep  # noqa: PLC0415
    from request_broker import RequestBroker  # noqa: PLC0415
    value = seed(eng, name)
    if fire_fn is None:
        broker = broker or RequestBroker.detect(source="accounts-seed")
        fire_fn = lambda spec: sweep.fire(broker, spec)  # noqa: E731
    r = fire_fn({"method": "GET", "url": url, "headers": _headers_for(eng, name, url, auth_env),
                 "body": None})
    out = {"canary": value, "verify_status": r["status"], "verified": value in r["body"]}
    if out["verified"]:
        mark_placed(eng, name, value, "verified")
    return out


def place(eng: Path, name: str, url: str, field: str, *, method: str = "PATCH",
          verify_url: str = "", auth_env: str = "", broker=None, fire_fn=None) -> dict:
    """Write the account's canary into its own `field` and read it back.

    A write to OUR OWN account, and still a write: it goes through RequestBroker (scope,
    pacing, mandatory headers, audit) and only when the engagement profile sets
    `allow_write_probes`, never on a destructive-looking path, same gate as sweep."""
    import urllib.parse
    import sweep  # noqa: PLC0415
    from request_broker import RequestBroker  # noqa: PLC0415
    method = method.upper()
    if method not in WRITE_METHODS:
        raise ValueError(f"method {method}: one of {', '.join(WRITE_METHODS)}")
    if not field:
        raise ValueError("--field: the account's own private field to hold the canary")
    broker = broker or RequestBroker.detect(source="accounts-seed")
    if not broker.allow_writes:
        raise ValueError("the engagement profile has allow_write_probes off: place the canary "
                         "by hand in the account's settings, then `cbh accounts seed "
                         f"{name} --verify <url>`")
    if sweep.DESTRUCTIVE.search(urllib.parse.urlsplit(url).path):
        raise ValueError(f"{url}: destructive-looking path, refused")
    value = seed(eng, name, field=field)
    headers = {"Content-Type": "application/json", **_headers_for(eng, name, url, auth_env)}
    fire_fn = fire_fn or (lambda spec: sweep.fire(broker, spec))
    w = fire_fn({"method": method, "url": url, "headers": headers,
                 "body": json.dumps({field: value})})
    out = {"canary": value, "write_status": w["status"]}
    if verify_url:
        out.update(verify(eng, name, verify_url, auth_env=auth_env, fire_fn=fire_fn))
    return out


# --- CLI ---------------------------------------------------------------------------
def _print_list(eng: Path) -> int:
    rows = registry(eng)
    if not rows:
        print(f"no accounts registered for {eng.name} — "
              "`cbh accounts login <name> --url <login page>`")
        return 1
    default = default_account(eng)
    print(f"{'account':<12}{'role':<8}{'user':<12}{'profile':<9}{'lane':<5}session")
    for name in sorted(rows):
        row, f = rows[name], freshness(eng, name)
        if not f.get("state"):
            sess = "none"
        else:
            sess = f"state {f.get('state_age_h')}h old" + (
                f"; {token_text(f)}" if token_text(f) else "")
        print(f"{name:<12}{str(row.get('role') or 'user'):<8}{str(row.get('user') or '-'):<12}"
              f"{'yes' if f.get('profile') else 'no':<9}"
              f"{'MCP' if name == default else '-':<5}{sess}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cbh accounts", description=__doc__.splitlines()[1])
    sub = ap.add_subparsers(dest="cmd")
    p_list = sub.add_parser("list")
    p_list.add_argument("program_pos", nargs="?", default="", metavar="program")
    p_login = sub.add_parser("login")
    p_login.add_argument("name", nargs="?", default="",
                         help="default: the next free one (buyer1, buyer2 -> buyer3)")
    p_login.add_argument("--url", default="", help="login page; remembered per engagement")
    p_login.add_argument("--cookie", default="")
    p_login.add_argument("--role", default="")
    p_login.add_argument("--user", default="")
    p_login.add_argument("--note", default="")
    p_login.add_argument("--port", type=int, default=9222)
    p_login.add_argument("--wait", type=int, default=15)
    p_login.add_argument("--force", action="store_true",
                         help="take the profile from a stale browser lane of this workspace "
                              "(SIGTERM, then the lock is cleared)")
    p_login.add_argument("--force-after", type=float, default=None, metavar="MIN",
                         help="with --force: minimum lock age to signal (default 30)")
    p_adopt = sub.add_parser("adopt")
    p_adopt.add_argument("name")
    p_adopt.add_argument("--state", required=True)
    p_adopt.add_argument("--profile", default="")
    p_adopt.add_argument("--cookies", default="")
    p_adopt.add_argument("--localstorage", default="")
    p_adopt.add_argument("--role", default="")
    p_adopt.add_argument("--user", default="")
    p_adopt.add_argument("--note", default="")
    p_seed = sub.add_parser("seed", help="mint (or show) this account's canary for the IDOR oracle")
    p_seed.add_argument("name")
    p_seed.add_argument("--slot", default="", help="A or B: the principal-swap side it plays")
    p_seed.add_argument("--field", default="", help="the private field that holds it (bio, address2, ...)")
    p_seed.add_argument("--rotate", action="store_true", help="mint a new value (old ones stay registered)")
    p_seed.add_argument("--put", default="", metavar="URL",
                        help="write it there as JSON {field: canary} (needs allow_write_probes)")
    p_seed.add_argument("--method", default="PATCH")
    p_seed.add_argument("--verify", default="", metavar="URL", help="GET that must show it back")
    p_seed.add_argument("--auth-env", default="", help="bearer from CBH_<NAME> instead of the cookie jar")
    p_seed.add_argument("--list", action="store_true", help="every registered canary")
    for name in ("export", "use", "paths"):
        sp = sub.add_parser(name)
        sp.add_argument("name")
    for sp in sub.choices.values():
        if "program" not in [a.dest for a in sp._actions]:
            sp.add_argument("--program", default="")
    a = ap.parse_args(argv)
    if a.cmd is None:
        a = ap.parse_args(["list", *(argv or [])])

    eng = engagement_dir(getattr(a, "program", "") or getattr(a, "program_pos", "") or "")
    if eng is None:
        print("accounts: no engagement — pass --program <platform/program> or set CBH_PROJECT",
              file=sys.stderr)
        return 2
    try:
        if a.cmd in (None, "list"):
            return _print_list(eng)
        if a.cmd == "login":
            return login(eng, a.name, a.url, a.cookie, a.role, a.user, a.note, a.port,
                         a.wait, force=a.force, force_after=a.force_after)
        if a.cmd == "adopt":
            def rel(v):
                if not v:
                    return ""
                p = Path(v).expanduser().resolve()
                return str(p.relative_to(eng.resolve())) if eng.resolve() in p.parents else str(p)
            for v in (a.state, a.profile, a.cookies, a.localstorage):
                if v and not Path(v).expanduser().exists():
                    print(f"accounts adopt: {v} does not exist", file=sys.stderr)
                    return 2
            row = upsert(eng, a.name, state=rel(a.state), profile=rel(a.profile),
                         cookies=rel(a.cookies), localstorage=rel(a.localstorage),
                         role=a.role or "user", user=a.user, note=a.note, status="ok")
            if not a.cookies or not a.localstorage:
                # No jar/localStorage of its own: derive them into the account folder.
                export(eng, a.name)
            print(f"adopted {a.name}: " + ", ".join(f"{k}={row[k]}" for k in
                  ("state", "profile", "cookies", "localstorage") if row.get(k)))
            return 0
        if a.cmd == "seed":
            if a.list:
                for acct, vals in sorted(canaries(eng).items()):
                    slot = (registry(eng).get(acct) or {}).get("slot") or "-"
                    print(f"{acct:<12}{slot:<3}{' '.join(vals)}")
                return 0
            if a.put:
                got = place(eng, a.name, a.put, a.field, method=a.method,
                            verify_url=a.verify, auth_env=a.auth_env)
                if a.slot:
                    seed(eng, a.name, slot=a.slot)
                print(json.dumps(got))
                return 0 if got.get("verified", True) and 200 <= got["write_status"] < 300 else 1
            value = seed(eng, a.name, slot=a.slot, field=a.field, rotate=a.rotate)
            if a.verify:
                got = verify(eng, a.name, a.verify, auth_env=a.auth_env)
                print(f"{value}  {'seen' if got['verified'] else 'NOT seen'} in {a.verify} "
                      f"({got['verify_status']})")
                return 0 if got["verified"] else 1
            print(f"{value}\n  put it in {a.name}'s own {a.field or 'private field (bio, address line 2, a note)'}"
                  f", then `cbh accounts seed {a.name} --verify <url that shows it>`;"
                  " `cbh sweep ... --canary-a <A> --canary-b <B>` reads it as the IDOR oracle")
            return 0
        if a.cmd == "export":
            counts = export(eng, a.name)
            print(json.dumps(counts))
            snap = counts.get("snapshot") or {}
            if snap.get("stale"):
                behind = snap.get("behind_s", 0)
                print(
                    f"WARNING: {a.name}'s browser-state.json is {behind:g}s BEHIND the live "
                    f"profile's {snap.get('profile_store')} "
                    f"(snapshot {snap.get('state_mtime')}, profile {snap.get('profile_mtime')}).\n"
                    "  `export` re-serialises the SNAPSHOT, never the live profile, so the jar it "
                    "just wrote describes the session as it WAS.\n"
                    "  A cookie the browser minted since then -- an `sdc`/`sdcs` value above all -- "
                    "is NOT in this jar, and an arm fired with it can answer `no_sdc`/`nosdc` while "
                    "the session itself is healthy.\n"
                    "  Do not read that as a dead session or an authorization wall. Re-save the "
                    "state from the live lane (`scripts/browser-run`, `context.storageState()`), or "
                    "work the host through the browser lane, whose fetch carries the real profile.",
                    file=sys.stderr)
            return 0
        if a.cmd == "use":
            set_default(eng, a.name)
            print(f"{a.name} is the Playwright MCP lane's account for {eng.name}. "
                  "A running MCP server keeps its profile until `/mcp` reconnects it.")
            return 0
        if a.cmd == "paths":
            p = paths(eng, a.name)
            for k in ("profile", "state", "cookies", "localstorage"):
                print(f"{k:<13}{p[k]}{'' if p[k].exists() else '   (missing)'}")
            return 0
    except (ValueError, KeyError, FileNotFoundError) as e:
        print(f"accounts: {e}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
