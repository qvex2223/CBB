#!/usr/bin/env python3
"""Read Caido's captured history straight from its sqlite store — in place, read-only.

`cbh caido-db` is the route when the Caido MCP server is down, and the cheaper route when a
lane only needs bytes Caido already holds (a bundle, a response body, a redirect chain):
nothing is sent, nothing passes through the scope gate because nothing leaves the host.

Why it exists (session a88836f2, 2026-11-30): the Caido MCP server died mid-hunt and six
lanes each hand-rolled a sqlite read. Three of them first COPIED the store —
`database_raw.caido` is ~6.5 GB — into /tmp/claude-1000, which hit the quota (EDQUOT): every
later command in every lane lost its output. Others guessed the schema
(`no such column: body_position` on the wrong table). This reads the two files with
`mode=ro` URIs, never copies them, and knows the join:

    requests.raw_id      -> database_raw.requests_raw.id   (data, body_position)
    requests.response_id -> responses.id -> responses.raw_id -> responses_raw.id

Usage:
    cbh caido-db info
    cbh caido-db list  [--host H] [--path P] [--method M] [--status N] [--since-id N] [--limit 50] [--json]
    cbh caido-db show  <id> [--request|--response] [--headers-only|--body] [--decode] [--max 4000] [--out FILE]
    cbh caido-db grep  <regex> [--host H] [--in response|request] [--limit 20] [--scan 5000] [--decode]

`--out` writes the body to a file you name (keep it inside the engagement's recon/ or your
own scratch dir); without it at most `--max` bytes are printed. Bodies can carry session
tokens and PII: print the slice you need, not the whole store.
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import sqlite3
import sys
import zlib
from datetime import datetime, timezone
from pathlib import Path

PROJECTS = Path(os.environ.get("CBH_CAIDO_DATA_DIR",
                               Path.home() / ".local" / "share" / "caido" / "projects"))


def project_dir(explicit: str = "") -> Path:
    """The project whose store was written last — the one Caido is recording into."""
    if explicit or os.environ.get("CBH_CAIDO_PROJECT_DIR"):
        d = Path(explicit or os.environ["CBH_CAIDO_PROJECT_DIR"]).expanduser()
        if not (d / "database.caido").exists():
            raise SystemExit(f"caido-db: no database.caido in {d}")
        return d
    cands = [p.parent for p in PROJECTS.glob("*/database.caido")]
    if not cands:
        raise SystemExit(f"caido-db: no Caido project under {PROJECTS} "
                         "(set CBH_CAIDO_PROJECT_DIR)")
    return max(cands, key=lambda d: (d / "database.caido").stat().st_mtime)


def _ro(path: Path) -> sqlite3.Connection:
    # mode=ro, never immutable=1: Caido may be writing, and immutable would let sqlite
    # skip the WAL and read a torn page. Nothing here ever opens the file for writing.
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
    con.execute("PRAGMA query_only = 1")
    return con


class Store:
    def __init__(self, d: Path):
        self.dir = d
        self.meta = _ro(d / "database.caido")
        self.raw = _ro(d / "database_raw.caido")

    def rows(self, a) -> list[dict]:
        where, args = ["1=1"], []
        if a.host:
            where.append("r.host LIKE ?"); args.append(f"%{a.host}%")
        if a.path:
            where.append("(r.path || CASE WHEN r.query<>'' THEN '?'||r.query ELSE '' END) LIKE ?")
            args.append(f"%{a.path}%")
        if a.method:
            where.append("r.method = ?"); args.append(a.method.upper())
        if a.status:
            where.append("s.status_code = ?"); args.append(int(a.status))
        if a.since_id:
            where.append("r.id > ?"); args.append(int(a.since_id))
        if getattr(a, "id_eq", None):
            where.append("r.id = ?"); args.append(int(a.id_eq))
        sql = ("SELECT r.id, r.method, r.is_tls, r.host, r.port, r.path, r.query, r.created_at, "
               "r.source, r.raw_id, s.status_code, s.length, s.raw_id "
               "FROM requests r LEFT JOIN responses s ON s.id = r.response_id "
               f"WHERE {' AND '.join(where)} ORDER BY r.id DESC LIMIT ?")
        out = []
        for (rid, m, tls, host, port, path, q, ts, src, rraw, st, ln, sraw) in \
                self.meta.execute(sql, args + [int(a.limit)]):
            scheme = "https" if tls else "http"
            dport = "" if (tls and port == 443) or (not tls and port == 80) else f":{port}"
            out.append({"id": rid, "method": m, "url": f"{scheme}://{host}{dport}{path}"
                        + (f"?{q}" if q else ""), "status": st, "length": ln,
                        "source": src, "at": _ts(ts), "req_raw": rraw, "resp_raw": sraw})
        return out

    def one(self, rid: int) -> dict:
        class A:  # noqa: D401 - a filter that matches exactly one id
            host = path = method = status = None
            since_id = 0
            id_eq = rid
            limit = 1
        r = self.rows(A)
        if not r or r[0]["id"] != rid:
            raise SystemExit(f"caido-db: no request id {rid}")
        return r[0]

    def raw_bytes(self, table: str, raw_id) -> tuple[bytes, int]:
        if raw_id is None:
            return b"", 0
        row = self.raw.execute(f"SELECT data, body_position FROM {table} WHERE id = ?",
                               (raw_id,)).fetchone()
        if not row:
            return b"", 0
        data, pos = row
        if pos is None:
            i = data.find(b"\r\n\r\n")
            pos = i + 4 if i >= 0 else len(data)
        return bytes(data), int(pos)


def _ts(ms) -> str:
    try:
        return datetime.fromtimestamp(int(ms) / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        return ""


def _header(head: bytes, name: str) -> str:
    m = re.search(rb"(?im)^" + re.escape(name.encode()) + rb":\s*([^\r\n]*)", head)
    return m.group(1).decode("latin-1").strip().lower() if m else ""


def decode_body(head: bytes, body: bytes) -> tuple[bytes, str]:
    """Undo chunked transfer and gzip/deflate/br, as far as the stdlib (or brotli) allows."""
    note = []
    if "chunked" in _header(head, "transfer-encoding"):
        out, i = bytearray(), 0
        try:
            while True:
                j = body.index(b"\r\n", i)
                size = int(body[i:j].split(b";")[0], 16)
                if size == 0:
                    break
                out += body[j + 2:j + 2 + size]
                i = j + 2 + size + 2
            body = bytes(out); note.append("de-chunked")
        except Exception:  # noqa: BLE001
            note.append("chunked-parse-failed")
    enc = _header(head, "content-encoding")
    try:
        if enc == "gzip":
            body = gzip.decompress(body); note.append("gunzipped")
        elif enc == "deflate":
            try:
                body = zlib.decompress(body)
            except zlib.error:
                body = zlib.decompress(body, -zlib.MAX_WBITS)
            note.append("inflated")
        elif enc == "br":
            try:
                import brotli  # type: ignore
                body = brotli.decompress(body); note.append("brotli-decoded")
            except ImportError:
                note.append("br-not-decoded(no brotli module)")
        elif enc == "zstd":
            note.append("zstd-not-decoded")
    except Exception as e:  # noqa: BLE001
        note.append(f"{enc}-decode-failed:{type(e).__name__}")
    return body, ",".join(note)


def _part(store: Store, rec: dict, which: str, decode: bool) -> tuple[bytes, bytes, str]:
    table, key = (("requests_raw", "req_raw") if which == "request"
                  else ("responses_raw", "resp_raw"))
    data, pos = store.raw_bytes(table, rec[key])
    head, body = data[:pos], data[pos:]
    note = ""
    if decode:
        body, note = decode_body(head, body)
    return head, body, note


def cmd_info(store: Store, a) -> int:
    n, mx = store.meta.execute("SELECT count(*), max(id) FROM requests").fetchone()
    size = sum(p.stat().st_size for p in store.dir.glob("database*.caido"))
    print(f"project dir : {store.dir}")
    print(f"requests    : {n} (max id {mx})")
    print(f"store size  : {size / 1e9:.2f} GB — read in place, never copy it")
    return 0


def cmd_list(store: Store, a) -> int:
    rows = store.rows(a)
    if a.json:
        print(json.dumps([{k: v for k, v in r.items() if not k.endswith("_raw")} for r in rows],
                         ensure_ascii=False, indent=1))
        return 0
    for r in rows:
        st = r["status"] if r["status"] is not None else "-"
        ln = r["length"] if r["length"] is not None else "-"
        print(f"{r['id']:>7}  {r['at']}  {r['method']:<7} {st!s:>4} {ln!s:>8}  {r['url'][:160]}")
    if not rows:
        print("caido-db: no request matches", file=sys.stderr)
    return 0


def cmd_show(store: Store, a) -> int:
    rec = store.one(int(a.id))
    parts = ["request", "response"]
    if a.request:
        parts = ["request"]
    elif a.response:
        parts = ["response"]
    print(f"# {rec['id']}  {rec['method']} {rec['url']}  status={rec['status']}  at={rec['at']}")
    for which in parts:
        head, body, note = _part(store, rec, which, a.decode)
        if a.out and which == parts[-1]:
            Path(a.out).expanduser().write_bytes(body if a.body else head + body)
            print(f"## {which}: {len(head)} B head + {len(body)} B body -> {a.out}"
                  + (f" ({note})" if note else ""))
            continue
        print(f"## {which}  head={len(head)} B  body={len(body)} B" + (f"  ({note})" if note else ""))
        if not a.body:
            sys.stdout.write(head.decode("utf-8", "replace"))
        if not a.headers_only:
            chunk = body[: int(a.max)]
            sys.stdout.write(chunk.decode("utf-8", "replace"))
            if len(body) > len(chunk):
                sys.stdout.write(f"\n… {len(body) - len(chunk)} more bytes (--max / --out)")
        print()
    return 0


def cmd_grep(store: Store, a) -> int:
    rx = re.compile(a.regex.encode(), re.I if a.ignore_case else 0)

    class F:
        host, path, method, status, since_id = a.host, a.path, None, None, a.since_id
        limit = a.scan
    hits = 0
    for rec in store.rows(F):
        _, body, _ = _part(store, rec, a.in_, a.decode)
        m = rx.search(body)
        if not m:
            continue
        s = max(0, m.start() - 60)
        ctx = body[s:m.end() + 60].decode("utf-8", "replace").replace("\n", " ")
        print(f"{rec['id']:>7}  {rec['status']!s:>4}  {rec['url'][:110]}\n         …{ctx}…")
        hits += 1
        if hits >= int(a.limit):
            break
    print(f"caido-db: {hits} hit(s) in the newest {a.scan} matching request(s)", file=sys.stderr)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cbh caido-db", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--project-dir", default="", help="Caido project folder (default: newest)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info")
    flt = argparse.ArgumentParser(add_help=False)
    flt.add_argument("--host"); flt.add_argument("--path")
    flt.add_argument("--since-id", type=int, default=0)
    p = sub.add_parser("list", parents=[flt])
    p.add_argument("--method"); p.add_argument("--status")
    p.add_argument("--limit", type=int, default=50); p.add_argument("--json", action="store_true")
    p = sub.add_parser("show")
    p.add_argument("id")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--request", action="store_true"); g.add_argument("--response", action="store_true")
    g2 = p.add_mutually_exclusive_group()
    g2.add_argument("--headers-only", action="store_true"); g2.add_argument("--body", action="store_true")
    p.add_argument("--decode", action="store_true", help="undo chunked + gzip/deflate/br")
    p.add_argument("--max", type=int, default=4000); p.add_argument("--out")
    p = sub.add_parser("grep", parents=[flt])
    p.add_argument("regex"); p.add_argument("--in", dest="in_", default="response",
                                            choices=["response", "request"])
    p.add_argument("-i", "--ignore-case", action="store_true")
    p.add_argument("--decode", action="store_true")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--scan", type=int, default=5000, help="newest N matching requests to scan")
    a = ap.parse_args(argv)
    store = Store(project_dir(a.project_dir))
    return {"info": cmd_info, "list": cmd_list, "show": cmd_show, "grep": cmd_grep}[a.cmd](store, a)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)
