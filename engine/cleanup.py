#!/usr/bin/env python3
"""cleanup — what our lanes created on our own accounts, and proof it was deleted.

Operator, 2026-11-21: "он что то делает а потом меня просит удалить убрать — раз он создал
пусть сам и удаляет". Measured on social_sn (session ae9dd6c7, 2026-11-20/21): lanes created
test apps, a community, a public page, a chat, a poll, a service message and a public article,
then handed five of them to the operator to delete by hand. The causes:
  * nothing recorded what was created, so the next lane did not know what to remove;
  * each object was created before anyone knew how to delete it (the poll has no API delete,
    the community and the page are not deletable through the API, the article only through the
    editor's UI);
  * a cleanup lane was denied by agent-gate because the lead it named was already closed.

The ledger is `Targets/<eng>/cleanup.jsonl`, one JSON object per line, appended only:
  {"op": "add", "id", "ts", "account", "what", "delete", "lead", "note"}
  {"op": "done", "id", "ts", "check"}        — deleted, and `check` is the read-back
  {"op": "stuck", "id", "ts", "why"}         — tried; stays OPEN for the next cleanup lane

An item is open until a `done` row with a read-back exists. `stuck` does not close it — a
deletion our tools could not do is the next cleanup lane's job (the browser UI is a tool),
never the operator's.

    cbh cleanup add  <eng> --account vk1 --what "article social.example/@x" --delete "editor UI: ⋯ → Удалить"
    cbh cleanup done <eng> <id> --check "GET social.example/@x without session -> 404"
    cbh cleanup stuck <eng> <id> --why "no delete button in the card; try the editor menu"
    cbh cleanup list [<eng>]
    cbh cleanup brief [<eng>]       — the brief for ONE cleanup lane over every open item
"""
from __future__ import annotations

import argparse
import json
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

LEDGER = "cleanup.jsonl"
# agent-gate lets a brief through on a closed lead when it carries this marker: removing
# what a closed lane created is not re-firing settled work.
LANE_MARKER = "CLEANUP LANE"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _path(eng: Path) -> Path:
    return Path(eng) / LEDGER


def rows(eng: Path) -> list[dict]:
    p = _path(eng)
    if not p.is_file():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if isinstance(d, dict) and d.get("id"):
            out.append(d)
    return out


def _append(eng: Path, row: dict) -> dict:
    with _path(eng).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return row


def add(eng: Path, account: str, what: str, delete: str, lead: str = "", note: str = "") -> dict:
    if not what.strip():
        raise ValueError("--what names the object (type + id/URL)")
    return _append(eng, {"op": "add", "id": "c" + secrets.token_hex(3), "ts": _now(),
                         "account": account, "what": what.strip(), "delete": delete.strip(),
                         "lead": lead, "note": note})


def _known(eng: Path, item_id: str) -> None:
    if not any(r["id"] == item_id and r.get("op") == "add" for r in rows(eng)):
        raise KeyError(f"no cleanup item {item_id} in {_path(eng)}")


def done(eng: Path, item_id: str, check: str) -> dict:
    if not check.strip():
        raise ValueError("--check is the read-back that shows the object is gone")
    _known(eng, item_id)
    return _append(eng, {"op": "done", "id": item_id, "ts": _now(), "check": check.strip()})


def stuck(eng: Path, item_id: str, why: str) -> dict:
    _known(eng, item_id)
    return _append(eng, {"op": "stuck", "id": item_id, "ts": _now(), "why": why.strip()})


# A cleanup lane that has tried the same object this many times has measured that it
# cannot go: 2026-12-12 on standoff365/acmeshop four items stood at 12 attempts each,
# 220 attempts over 38 items, and `brief()` was 122 451 characters — every one of those
# attempts re-read to the next lane, which then spent requests re-discovering the same
# wall. Past the cap an item stays in `list` and in the ledger, is still never handed to
# the operator, and is simply no longer briefed or counted as outstanding work.
PARK_AFTER_ATTEMPTS = 4
# How many of an item's earlier attempts the brief repeats, newest last.
BRIEF_ATTEMPTS = 2


def open_items(eng: Path) -> list[dict]:
    """Every added item with no `done` row, with its `stuck` attempts attached."""
    items: dict[str, dict] = {}
    for r in rows(eng):
        op = r.get("op")
        if op == "add":
            items[r["id"]] = dict(r, attempts=[])
        elif op == "done":
            items.pop(r["id"], None)
        elif op == "stuck" and r["id"] in items:
            items[r["id"]]["attempts"].append(r.get("why", ""))
    return list(items.values())


def parked(items: list[dict]) -> list[dict]:
    """Items whose attempts have reached the cap: measured undeletable, not briefed."""
    return [i for i in items if len(i.get("attempts") or []) >= PARK_AFTER_ATTEMPTS]


def workable(items: list[dict]) -> list[dict]:
    return [i for i in items if len(i.get("attempts") or []) < PARK_AFTER_ATTEMPTS]


def summary_line(eng: Path) -> str:
    """One line for the session brief / stop gate; "" when nothing is outstanding."""
    try:
        items = open_items(Path(eng))
    except Exception:  # noqa: BLE001
        return ""
    live = workable(items)
    held = parked(items)
    if not live:
        if not held:
            return ""
        return (f"CLEANUP: nothing workable — {len(held)} object(s) have been tried "
                f"{PARK_AFTER_ATTEMPTS}+ times each and no delete route was found "
                f"(`cbh cleanup list {Path(eng).name}`). They are not the operator's to clear.")
    accts = sorted({i.get("account") or "?" for i in live})
    tail = (f"; {len(held)} more parked at {PARK_AFTER_ATTEMPTS}+ failed attempts"
            if held else "")
    return (f"CLEANUP: {len(live)} object(s) our lanes created are still live "
            f"(accounts: {', '.join(accts)}){tail} — "
            f"`cbh cleanup brief {Path(eng).name}` is the lane. "
            "Deleting them is ours, never the operator's.")


def brief(eng: Path) -> str:
    all_items = open_items(eng)
    items = workable(all_items)
    held = parked(all_items)
    if not items:
        return ""
    lines = [
        f"{LANE_MARKER} — engagement {eng.parent.name}/{eng.name}. Delete every object below "
        "that our own lanes created, on our own accounts, and nothing else.",
        "",
        "For each item:",
        "  1. Delete it with the path given. If the API has no delete, use the site's own UI in",
        "     Playwright on that account's profile (`cbh accounts paths <account>`): find the",
        "     menu (⋯ / Настройки / Управление) — an object a user can create, a user can remove.",
        "  2. Read it back WITHOUT and WITH the session; only then:",
        f"       cbh cleanup done {eng.name} <id> --check \"<what the read-back returned>\"",
        f"  3. If it truly cannot go: cbh cleanup stuck {eng.name} <id> --why \"<what you tried>\"",
        "     It stays open for the next cleanup lane. Never hand it to the operator.",
        "Fire every request through `CBH_PROJECT=<eng> bbcurl` or the gated browser. Touch no",
        "object that is not on this list, and no other user's data.",
        "",
        "Items:",
    ]
    for i in items:
        lines.append(f"  - {i['id']}  [{i.get('account') or '?'}]  {i['what']}")
        if i.get("delete"):
            lines.append(f"      delete: {i['delete']}")
        if i.get("lead"):
            lines.append(f"      created by: {i['lead']}")
        att = i.get("attempts") or []
        for a in att[-BRIEF_ATTEMPTS:]:
            lines.append(f"      tried before: {a}")
        if len(att) > BRIEF_ATTEMPTS:
            lines.append(f"      ({len(att) - BRIEF_ATTEMPTS} earlier attempt(s) not repeated "
                         f"here — `cbh cleanup list {eng.name}` has them all)")
    if held:
        lines += [
            "",
            f"NOT in this lane: {len(held)} item(s) have been tried "
            f"{PARK_AFTER_ATTEMPTS}+ times each with no delete route found. Do not re-attempt "
            "them; they stay in the ledger. If you learn a route that would work, say so in the "
            "hand-back instead of firing at them again.",
        ]
    return "\n".join(lines)


def _engagement(program: str) -> Path | None:
    from accounts import engagement_dir  # type: ignore
    return engagement_dir(program)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cbh cleanup", description=__doc__.splitlines()[1])
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("add")
    p.add_argument("program")
    p.add_argument("--account", required=True)
    p.add_argument("--what", required=True)
    p.add_argument("--delete", default="", help="API method or UI path that removes it")
    p.add_argument("--lead", default="")
    p.add_argument("--note", default="")
    for name, flag in (("done", "--check"), ("stuck", "--why")):
        sp = sub.add_parser(name)
        sp.add_argument("program")
        sp.add_argument("id")
        sp.add_argument(flag, required=True, dest="text")
    for name in ("list", "brief"):
        sp = sub.add_parser(name)
        sp.add_argument("program", nargs="?", default="")
    a = ap.parse_args(argv)
    if a.cmd is None:
        a = ap.parse_args(["list"])
    eng = _engagement(a.program)
    if eng is None:
        print("cleanup: no engagement — pass <platform/program> or set CBH_PROJECT", file=sys.stderr)
        return 2
    try:
        if a.cmd == "add":
            r = add(eng, a.account, a.what, a.delete, a.lead, a.note)
            print(f"{r['id']}  recorded — delete it before the lane hands back")
            return 0
        if a.cmd == "done":
            done(eng, a.id, a.text)
            print(f"{a.id} closed")
            return 0
        if a.cmd == "stuck":
            stuck(eng, a.id, a.text)
            print(f"{a.id} stays open for the next cleanup lane")
            return 0
        if a.cmd == "brief":
            b = brief(eng)
            print(b or f"cleanup: nothing outstanding on {eng.name}")
            return 0
        items = open_items(eng)
        if not items:
            print(f"cleanup: nothing outstanding on {eng.name}")
            return 0
        for i in items:
            tail = f"  (tried {len(i['attempts'])}x)" if i.get("attempts") else ""
            print(f"{i['id']}  [{i.get('account') or '?'}]  {i['what']}{tail}")
            if i.get("delete"):
                print(f"         delete: {i['delete']}")
        return 0
    except (ValueError, KeyError) as e:
        print(f"cleanup: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
