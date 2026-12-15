#!/usr/bin/env python3
"""
js_recon.py — deep JavaScript recon: lazy chunks, source maps, call-site endpoint extraction.

`recon.spa_recon` reads the <script src> bundles a page names (at most 20) and mines
them with one regex that wants a quoted literal starting with a known word (`/api`,
`/v1`, ...). Three kinds of surface never reach it:

  * routes that live in LAZY CHUNKS — webpack `__webpack_require__.u` chunk maps,
    vite `import()` / `__vite__mapDeps` / `.vite/manifest.json`, Next.js
    `_buildManifest.js` — fetched by the browser only when a user opens that screen;
  * routes that survive only in SOURCE MAPS (`sourcesContent`): dead-code-eliminated
    or feature-flagged-off calls, and the readable original of every minified call;
  * routes that are built rather than written: template literals
    (`/v2/teams/${id}/members`), concatenation (`"/billing/" + id + "/pdf"`),
    `"".concat(...)`, and any path handed to fetch/axios/XHR/$.ajax that does not
    start with one of the regex's known words.

This module walks the chunk graph (bounded, same-origin, GET-only, through the same
`recon._get` + RequestBroker path recon uses, so scope/pacing/audit apply), pulls
`sourcesContent` out of each map, and extracts endpoints at the token level:

  * `jsluice` (BishopFox) when it is on PATH — a real JS parser;
  * otherwise a built-in tokenizer (strings, template literals, regex literals and
    comments are lexed properly, so a `/` in a regex or a URL in a comment is not
    mistaken for a route) plus call-site recognition: fetch, axios[.verb],
    XMLHttpRequest.open, $.ajax/$.get/$.post, `<obj>.get/post/...` (Angular
    HttpClient style), new Request/URL/EventSource/WebSocket, sendBeacon, and
    `url:`/`endpoint:`/`path:` object keys.

    What the fallback does NOT do (jsluice does part of this): no scope analysis, so
    a URL assembled through variables defined elsewhere (`const B = "/api"; get(B +
    x)`) yields `{B}{x}` rather than `/api/{x}`; no constant folding across functions;
    no JSX/TypeScript type syntax awareness beyond lexing (works on most TS sources,
    but a `<T>` generic before a regex can mislex); a regex literal right after `}`
    is read as division; method detection only from the call site itself (`fetch(u,
    opts)` where `opts` is a variable gives method "?").

Every endpoint carries an evidence ledger: which file, which discovery path (bundle,
webpack chunk, vite chunk, import(), sourcemap source), which call site, and — when
`probe=True` — what the server answered to a GET (status, bytes, content-type, and
whether that answer is the SPA catch-all shell). `to_manifest()` emits a CBH
api_manifest (schema 2.0) that `api_manifest.py` / `diff_matrix.py` take as input.

CLI:
    python3 engine/js_recon.py https://app.example.com/ [--seed URL ...] [--probe]
        [--max-scripts 60] [--bruteforce 0] [--no-guess-maps] [--out manifest.json]
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

_WS = set(" \t\r\n\f\v ﻿  ")
_IDENT_START = re.compile(r"[A-Za-z_$\u0080-￿]")
_IDENT = re.compile(r"[A-Za-z0-9_$\u0080-￿]*")
_NUM = re.compile(r"(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|\d[\d_]*\.?\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)n?")
_REGEX_AFTER_WORDS = {"return", "typeof", "instanceof", "in", "of", "new", "delete", "void",
                      "throw", "case", "do", "else", "yield", "await"}
_SIMPLE_ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def _read_escape(src: str, i: int) -> Tuple[str, int]:
    """src[i] is the char after a backslash. Returns (decoded, next index)."""
    if i >= len(src):
        return "", i
    c = src[i]
    if c in _SIMPLE_ESC and not (c == "0" and i + 1 < len(src) and src[i + 1].isdigit()):
        return _SIMPLE_ESC[c], i + 1
    if c == "x":
        h = src[i + 1:i + 3]
        if re.fullmatch(r"[0-9a-fA-F]{2}", h):
            return chr(int(h, 16)), i + 3
    if c == "u":
        if src[i + 1:i + 2] == "{":
            j = src.find("}", i + 2)
            if j > 0 and re.fullmatch(r"[0-9a-fA-F]{1,6}", src[i + 2:j]):
                try:
                    return chr(int(src[i + 2:j], 16)), j + 1
                except ValueError:
                    pass
        h = src[i + 1:i + 5]
        if re.fullmatch(r"[0-9a-fA-F]{4}", h):
            return chr(int(h, 16)), i + 5
    if c == "\r" and src[i + 1:i + 2] == "\n":
        return "", i + 2
    if c in "\n  ":
        return "", i + 1
    return c, i + 1


def _read_string(src: str, i: int) -> Tuple[int, str]:
    q = src[i]
    out = []
    j = i + 1
    n = len(src)
    while j < n:
        c = src[j]
        if c == "\\":
            s, j = _read_escape(src, j + 1)
            out.append(s)
            continue
        if c == q:
            return j + 1, "".join(out)
        if c == "\n":                      # unterminated: stop, never run away
            return j, "".join(out)
        out.append(c)
        j += 1
    return n, "".join(out)


def _skip_expr(src: str, j: int) -> int:
    """From just inside `${`, return the index just after the matching `}`."""
    depth = 0
    n = len(src)
    while j < n:
        c = src[j]
        if c in "\"'":
            j, _ = _read_string(src, j)
            continue
        if c == "`":
            j, _ = _read_template(src, j)
            continue
        if src.startswith("//", j):
            k = src.find("\n", j)
            j = n if k < 0 else k
            continue
        if src.startswith("/*", j):
            k = src.find("*/", j + 2)
            j = n if k < 0 else k + 2
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            if depth == 0:
                return j + 1
            depth -= 1
        j += 1
    return n


def _expr_name(expr: str) -> str:
    expr = expr.strip()
    m = re.fullmatch(r"[\w$.?\s]+", expr)
    if m:
        last = re.split(r"[.?\s]+", expr.strip(". ?"))[-1]
        return last or "expr"
    return "expr"


def _read_template(src: str, i: int) -> Tuple[int, str]:
    """Template literal starting at src[i] == '`'. `${x.y}` becomes `{y}`."""
    out = []
    j = i + 1
    n = len(src)
    while j < n:
        c = src[j]
        if c == "\\":
            s, j = _read_escape(src, j + 1)
            out.append(s)
            continue
        if c == "`":
            return j + 1, "".join(out)
        if c == "$" and src[j + 1:j + 2] == "{":
            k = _skip_expr(src, j + 2)
            out.append("{" + _expr_name(src[j + 2:k - 1]) + "}")
            j = k
            continue
        out.append(c)
        j += 1
    return n, "".join(out)


def _read_regex(src: str, i: int) -> int:
    j = i + 1
    n = len(src)
    in_class = False
    while j < n:
        c = src[j]
        if c == "\\":
            j += 2
            continue
        if c == "\n":
            return j
        if in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
        elif c == "/":
            j += 1
            while j < n and (src[j].isalnum() or src[j] in "_$"):
                j += 1
            return j
        j += 1
    return n


def tokenize(src: str) -> List[tuple]:
    """(kind, value, start, end) for kind in str|tpl|ident|num|punct|regex."""
    toks: List[tuple] = []
    i, n = 0, len(src or "")
    prev = None
    while i < n:
        c = src[i]
        if c in _WS:
            i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            k = src.find("\n", i)
            i = n if k < 0 else k
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            k = src.find("*/", i + 2)
            i = n if k < 0 else k + 2
            continue
        if c in "\"'":
            j, val = _read_string(src, i)
            tok = ("str", val, i, j)
        elif c == "`":
            j, val = _read_template(src, i)
            tok = ("tpl", val, i, j)
        elif c == "/" and (prev is None or (prev[0] == "punct" and prev[1] not in ")]}")
                           or (prev[0] == "ident" and prev[1] in _REGEX_AFTER_WORDS)):
            j = _read_regex(src, i)
            tok = ("regex", src[i:j], i, j)
        elif _IDENT_START.match(c):
            m = _IDENT.match(src, i + 1)
            j = m.end()
            tok = ("ident", src[i:j], i, j)
        elif c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            m = _NUM.match(src, i)
            j = m.end() if m and m.end() > i else i + 1
            tok = ("num", src[i:j], i, j)
        elif src.startswith("=>", i):
            j = i + 2
            tok = ("punct", "=>", i, j)
        elif src.startswith("...", i):
            j = i + 3
            tok = ("punct", "...", i, j)
        else:
            j = i + 1
            tok = ("punct", c, i, j)
        toks.append(tok)
        prev = tok
        i = j
    return toks


# ---------------------------------------------------------------------------
# Endpoint extraction (fallback)
# ---------------------------------------------------------------------------

HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options"}
_ASSET_EXT = re.compile(r"(?i)\.(?:png|jpe?g|gif|svg|webp|ico|bmp|avif|woff2?|ttf|otf|eot|css|scss|less|"
                        r"mp4|webm|mp3|wav|ogg|pdf|zip|map|m?js|cjs|tsx?|jsx|vue|svelte|html?|md|txt)$")
_API_WORDS = ("api", "rest", "graphql", "gql", "auth", "oauth", "users", "user", "account", "admin",
              "internal", "webhook", "webhooks", "upload", "download", "files", "file", "proxy", "fetch",
              "search", "query", "session", "token", "export", "import", "report", "reports", "invoice",
              "invoices", "order", "orders", "billing", "payments", "v1", "v2", "v3", "v4")
_PATHISH = re.compile(r"^/[A-Za-z0-9_\-.~{}%:@$!*+,;=/]*(?:\?[^\s\"'<>`]*)?$")
_ABS = re.compile(r"^(?:(?:https?|wss?):)?//[A-Za-z0-9.\-]+(?::\d+)?(?:/[^\s\"'<>`]*)?$")
_NOISE = re.compile(
    r"w3\.org|schema\.org|googleapis|gstatic|fonts?\.|sentry|google-?analytics|googletagmanager|"
    r"cloudflare|jsdelivr|unpkg|npmjs|github\.com|mozilla|react\.dev|reactjs\.org|nextjs\.org|vimeo|"
    r"example\.(com|org)|doubleclick|hotjar|segment|intercom|facebook|linkedin|twitter|youtube|"
    r"webpack\.js\.org|vitejs\.dev|fb\.me|tc39|ecma-international", re.I)


def looks_like_endpoint(v: str, call_site: bool = False) -> bool:
    """Is this string a route/URL? Looser when it is the URL argument of a request call."""
    v = (v or "").strip()
    if not v or len(v) > 400 or any(ch in v for ch in " \t\n<>\"'`\\") or v.startswith(("webpack:", "data:", "blob:")):
        return False
    if v.startswith(("http://", "https://", "ws://", "wss://", "//")):
        if not _ABS.match(v) or _NOISE.search(v):
            return False
        return True
    path = v.split("?", 1)[0]
    if "/node_modules/" in path:
        return False
    if _ASSET_EXT.search(path) and not call_site:
        return False
    if v.startswith("/"):
        if len(v) < 2 or v[1] in "/*":
            return False
        if not _PATHISH.match(v):
            return False
        # `/` + one letter, `/g`, `/i` ... are almost always regex flags or division leftovers
        if re.fullmatch(r"/[A-Za-z]{1,2}", path) and not call_site:
            return False
        return True
    if v.startswith("{") and "}/" in v:          # `${base}/api/x` -> `{base}/api/x`
        return looks_like_endpoint("/" + v.split("}/", 1)[1], call_site) or call_site
    if call_site:
        return ("/" in v or v.startswith(".") or "?" in v) and bool(re.match(r"^[\w.{}\-~/?=&%]+$", v))
    first = path.split("/", 1)[0].lower()
    return "/" in path and first in _API_WORDS


def string_constants(toks: List[tuple]) -> Dict[str, str]:
    """`NAME = "literal"` assignments made exactly once in the file (no other assignment
    to NAME). Minifiers reuse short names across scopes, so a name assigned twice — to
    anything — is not trusted. This is the whole of the fallback's data flow."""
    seen: Dict[str, List[Optional[str]]] = {}
    n = len(toks)
    for i in range(n - 2):
        t = toks[i]
        if t[0] != "ident" or toks[i + 1][1] != "=" or (i + 2 < n and toks[i + 2][1] in ("=", ">")):
            continue
        if i > 0 and toks[i - 1][1] == ".":
            continue
        v = toks[i + 2]
        end = toks[i + 3][1] if i + 3 < n else ";"
        val = v[1] if v[0] in ("str", "tpl") and "{" not in v[1] and end in (",", ";", "}", ")") else None
        seen.setdefault(t[1], []).append(val)
    return {k: vs[0] for k, vs in seen.items() if len(vs) == 1 and vs[0] is not None}


def _join_value(toks: List[tuple], k: int, consts: Optional[Dict[str, str]] = None) -> Tuple[str, int]:
    """Concatenate a string-ish expression starting at toks[k]. Returns (value, next index)."""
    parts: List[str] = []
    n = len(toks)
    consts = consts if consts is not None else {}

    def operand(i: int) -> Tuple[Optional[str], int]:
        if i >= n:
            return None, i
        t = toks[i]
        if t[0] == "tpl" and consts:
            return re.sub(r"\{([\w$]+)\}", lambda m: consts.get(m.group(1), m.group(0)), t[1]), i + 1
        if t[0] in ("str", "tpl"):
            return t[1], i + 1
        if t[0] == "num":
            return "{n}", i + 1
        if t[0] == "ident":
            j = i + 1
            name = t[1]
            while j + 1 < n and toks[j][1] in (".", "?") and toks[j][0] == "punct":
                if toks[j][1] == "?" and j + 1 < n and toks[j + 1][1] == ".":
                    j += 1
                if j + 1 < n and toks[j + 1][0] == "ident":
                    name = toks[j + 1][1]
                    j += 2
                else:
                    break
            if j < n and toks[j][1] == "(":
                j = _skip_balanced(toks, j)
            elif j == i + 1 and t[1] in consts:
                return consts[t[1]], j
            return "{" + name + "}", j
        if t[1] == "(":
            j = _skip_balanced(toks, i)
            return "{expr}", j
        return None, i

    v, i = operand(k)
    if v is None:
        return "", k
    parts.append(v)
    while i < n:
        t = toks[i]
        if t[0] == "punct" and t[1] == "+":
            v, j = operand(i + 1)
            if v is None:
                break
            parts.append(v)
            i = j
            continue
        if (t[1] == "." and i + 2 < n and toks[i + 1][1] == "concat" and toks[i + 2][1] == "("):
            j = i + 3
            while j < n and toks[j][1] != ")":
                v, j2 = operand(j)
                if v is None:
                    j = _skip_balanced_arg(toks, j)
                    parts.append("{expr}")
                else:
                    parts.append(v)
                    j = j2
                if j < n and toks[j][1] == ",":
                    j += 1
            i = j + 1
            continue
        break
    return "".join(parts), i


def _skip_balanced(toks: List[tuple], i: int) -> int:
    """toks[i] is an opener; return index after its matching closer."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = []
    n = len(toks)
    while i < n:
        v = toks[i][1] if toks[i][0] == "punct" else None
        if v in pairs:
            stack.append(pairs[v])
        elif v and stack and v == stack[-1]:
            stack.pop()
            if not stack:
                return i + 1
        i += 1
    return n


def _skip_balanced_arg(toks: List[tuple], i: int) -> int:
    n = len(toks)
    while i < n and toks[i][1] not in (",", ")"):
        if toks[i][0] == "punct" and toks[i][1] in "([{":
            i = _skip_balanced(toks, i)
        else:
            i += 1
    return i


def _object_keys(toks: List[tuple], i: int) -> List[str]:
    """Top-level keys of the object literal whose `{` is at toks[i]."""
    if i >= len(toks) or toks[i][1] != "{":
        return []
    end = _skip_balanced(toks, i)
    keys, j, depth = [], i + 1, 0
    expect_key = True
    while j < end - 1:
        t = toks[j]
        if t[0] == "punct" and t[1] in "([{":
            j = _skip_balanced(toks, j)
            expect_key = False
            continue
        if t[0] == "punct" and t[1] == ",":
            expect_key = True
            j += 1
            continue
        if expect_key and t[0] in ("ident", "str", "num"):
            nxt = toks[j + 1][1] if j + 1 < end else ""
            if nxt in (":", ",", "}", "(") or j + 1 == end - 1:
                keys.append(t[1])
            expect_key = False
        elif expect_key and t[1] == "...":
            expect_key = False
        j += 1
    return keys


def _find_in_object(toks: List[tuple], i: int, names: Iterable[str]) -> Dict[str, Tuple[int, int]]:
    """{key: (value_start, value_end)} for top-level keys of the object at toks[i]."""
    want = set(names)
    out: Dict[str, Tuple[int, int]] = {}
    if i >= len(toks) or toks[i][1] != "{":
        return out
    end = _skip_balanced(toks, i)
    j = i + 1
    while j < end - 1:
        t = toks[j]
        if t[0] == "punct" and t[1] in "([{":
            j = _skip_balanced(toks, j)
            continue
        if t[0] in ("ident", "str") and t[1] in want and j + 1 < end and toks[j + 1][1] == ":":
            vs = j + 2
            ve = _skip_balanced_arg(toks, vs)
            while ve < end - 1 and toks[ve][1] not in (",",) and toks[ve][1] != "}":
                ve += 1
            out.setdefault(t[1], (vs, min(ve, end - 1)))
            j = ve
            continue
        j += 1
    return out


def _call_args(toks: List[tuple], open_idx: int) -> List[Tuple[int, int]]:
    """[(start, end)] token ranges of each argument of the call whose `(` is at open_idx."""
    end = _skip_balanced(toks, open_idx)
    args, j = [], open_idx + 1
    while j < end - 1:
        k = _skip_balanced_arg(toks, j)
        k = min(k, end - 1)
        args.append((j, k))
        j = k + 1
    return args


def _str_at(toks: List[tuple], rng: Tuple[int, int], consts: Optional[Dict[str, str]] = None) -> Optional[str]:
    s, e = rng
    if s < e and toks[s][0] in ("str", "tpl", "ident", "num") or (s < e and toks[s][1] == "("):
        v, j = _join_value(toks, s, consts)
        if v and (toks[s][0] in ("str", "tpl") or any(t[0] in ("str", "tpl") for t in toks[s:j])
                  or (consts and toks[s][0] == "ident" and toks[s][1] in consts)):
            return v
    return None


def _method_from_options(toks: List[tuple], rng: Tuple[int, int]) -> Tuple[str, List[str], List[str]]:
    """method, body field names, query param names from a fetch/axios options object."""
    s, _ = rng
    if s >= len(toks) or toks[s][1] != "{":
        return "", [], []
    found = _find_in_object(toks, s, ("method", "type", "body", "data", "params", "url"))
    method = ""
    if "method" in found or "type" in found:
        vs, _ve = found.get("method") or found.get("type")
        if toks[vs][0] == "str" and toks[vs][1].lower() in HTTP_VERBS:
            method = toks[vs][1].upper()
    fields: List[str] = []
    for key in ("body", "data"):
        if key in found:
            vs, ve = found[key]
            # body: JSON.stringify({...}) or data: {...}
            for k in range(vs, ve + 1):
                if k < len(toks) and toks[k][1] == "{":
                    fields = _object_keys(toks, k)
                    break
    params: List[str] = []
    if "params" in found:
        vs, _ = found["params"]
        params = _object_keys(toks, vs)
    return method, fields, params


_REQUEST_CTORS = {"Request", "URL", "EventSource", "WebSocket"}
_GENERIC_VERB_OBJECTS = re.compile(r"^(?:axios|http|https|\$http|httpClient|client|api|request|req|ajax|"
                                   r"instance|service|fetcher|apiClient|_?http\w*|\w*[Aa]pi\w*|\w*[Cc]lient)$")


def _line_of(src: str, pos: int) -> int:
    return src.count("\n", 0, pos) + 1


def extract_fallback(src: str) -> List[dict]:
    """Endpoint findings from JS source with no external tool."""
    toks = tokenize(src)
    n = len(toks)
    consts = string_constants(toks)
    out: List[dict] = []
    claimed: set = set()                 # token indices already used by a call site

    def emit(value, method, call, pos, fields=(), params=(), call_site=True):
        if not looks_like_endpoint(value, call_site=call_site):
            return
        out.append({"url": value, "method": method or "", "call": call, "line": _line_of(src, pos),
                    "body_fields": sorted(set(fields)), "query_params": sorted(set(params)),
                    "extractor": "fallback"})

    for i, t in enumerate(toks):
        if t[0] != "punct" or t[1] != "(" or i == 0:
            continue
        prev = toks[i - 1]
        callee = prev[1] if prev[0] == "ident" else ""
        obj = toks[i - 3][1] if i >= 3 and toks[i - 2][1] == "." and toks[i - 3][0] == "ident" else ""
        if not callee:
            continue
        args = _call_args(toks, i)
        if not args:
            continue
        call, method, url_rng, opt_rng = "", "", None, None
        if callee == "fetch" and not obj or (callee == "fetch" and obj in ("window", "self", "globalThis")):
            call, url_rng = "fetch", args[0]
            opt_rng = args[1] if len(args) > 1 else None
        elif callee == "axios" or (obj == "axios" and callee == "request"):
            call = "axios"
            if toks[args[0][0]][1] == "{":
                f = _find_in_object(toks, args[0][0], ("url",))
                if "url" in f:
                    url_rng = f["url"]
                opt_rng = args[0]
            else:
                url_rng = args[0]
                opt_rng = args[1] if len(args) > 1 else None
        elif callee.lower() in HTTP_VERBS and obj:
            # `client.get("/x")`, minified `n.Z.post("/x", {...})`. A non-HTTP-looking
            # object (`map.get("/x")`) only counts when the argument is a strict route.
            call, method, url_rng = f"{obj}.{callee}", callee.upper(), args[0]
            if not (_GENERIC_VERB_OBJECTS.match(obj) or obj == "$"):
                v0 = _str_at(toks, url_rng, consts)
                if not v0 or not looks_like_endpoint(v0, call_site=False):
                    continue
            if callee in ("post", "put", "patch") and len(args) > 1 and toks[args[1][0]][1] == "{":
                fields = _object_keys(toks, args[1][0])
                opt_m, _f, params = _method_from_options(toks, args[2]) if len(args) > 2 else ("", [], [])
                v = _str_at(toks, url_rng, consts)
                if v:
                    claimed.update(range(*url_rng))
                    emit(v, method, call, toks[url_rng[0]][2], fields, params)
                continue
            opt_rng = args[1] if len(args) > 1 else None
        elif callee in ("getJSON",) and obj == "$":
            call, method, url_rng = "$.getJSON", "GET", args[0]
        elif callee == "ajax" and obj in ("$", "jQuery"):
            call = "$.ajax"
            if toks[args[0][0]][1] == "{":
                f = _find_in_object(toks, args[0][0], ("url",))
                url_rng = f.get("url")
                opt_rng = args[0]
            else:
                url_rng, opt_rng = args[0], (args[1] if len(args) > 1 else None)
        elif callee == "open" and len(args) >= 2 and toks[args[0][0]][0] == "str" \
                and toks[args[0][0]][1].lower() in HTTP_VERBS:
            call, method, url_rng = "XMLHttpRequest.open", toks[args[0][0]][1].upper(), args[1]
        elif callee in _REQUEST_CTORS and i >= 2 and toks[i - 2][1] == "new":
            call, url_rng = f"new {callee}", args[0]
            opt_rng = args[1] if len(args) > 1 and callee == "Request" else None
        elif callee == "sendBeacon":
            call, method, url_rng = "sendBeacon", "POST", args[0]
        else:
            continue
        if not url_rng:
            continue
        v = _str_at(toks, url_rng, consts)
        if not v:
            continue
        fields, params = [], []
        if opt_rng:
            m2, fields, params = _method_from_options(toks, opt_rng)
            method = method or m2
        if call == "fetch" and not method:
            # fetch() defaults to GET; an options VARIABLE may set any method
            method = "GET" if not opt_rng or toks[opt_rng[0]][1] == "{" else ""
        claimed.update(range(*url_rng))
        emit(v, method, call, toks[url_rng[0]][2], fields, params)

    # `url: "/x"`, `endpoint: "/x"`, `path: "/x"`, `baseURL: "..."` object keys
    for i in range(n - 2):
        t = toks[i]
        if t[0] in ("ident", "str") and t[1] in ("url", "endpoint", "path", "baseURL", "baseUrl", "href", "action", "uri") \
                and toks[i + 1][1] == ":" and toks[i + 2][0] in ("str", "tpl") and (i + 2) not in claimed:
            v, j = _join_value(toks, i + 2, consts)
            claimed.update(range(i + 2, j))
            emit(v, "", f"key:{t[1]}", toks[i + 2][2], call_site=False)

    # any remaining string expression that looks like a route
    i = 0
    while i < n:
        t = toks[i]
        if t[0] in ("str", "tpl") and i not in claimed:
            v, j = _join_value(toks, i, consts)
            if j > i + 1:
                claimed.update(range(i, j))
            emit(v, "", "literal", t[2], call_site=False)
            i = max(j, i + 1)
            continue
        i += 1
    return _dedup_findings(out)


def _dedup_findings(found: List[dict]) -> List[dict]:
    best: Dict[Tuple[str, str], dict] = {}
    for f in found:
        k = (f["url"], f.get("method") or "")
        cur = best.get(k)
        if cur is None or (cur["call"] == "literal" and f["call"] != "literal"):
            best[k] = f
    # a bare literal with no method is redundant once the same URL has a call site
    with_call = {u for (u, m), f in best.items() if f["call"] != "literal"}
    return [f for (u, m), f in best.items() if not (f["call"] == "literal" and u in with_call and not m)]


# ---------------------------------------------------------------------------
# jsluice (preferred when installed)
# ---------------------------------------------------------------------------

def jsluice_available() -> Optional[str]:
    if os.environ.get("CBH_JSLUICE", "").lower() in ("0", "off", "no", "false"):
        return None
    return shutil.which("jsluice")


def extract_jsluice(src: str, binary: str, timeout: int = 60) -> Optional[List[dict]]:
    """Run `jsluice urls` on the text; None if it fails (the caller falls back)."""
    # The bytes handed to jsluice are the TARGET's: they belong under the workspace's own
    # memory dir, not in the shared system tempdir, where a killed run leaves them behind
    # for every account on the box to find.
    scratch = None
    try:
        from memory import Memory  # noqa: PLC0415
        scratch = Path(Memory().dir) / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
    except Exception:  # noqa: BLE001 - no memory dir: the system tempdir is the fallback
        scratch = None
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8",
                                     dir=str(scratch) if scratch else None) as fh:
        fh.write(src)
        path = fh.name
    try:
        r = subprocess.run([binary, "urls", path], capture_output=True, text=True, timeout=timeout)
    except Exception:  # noqa: BLE001
        return None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    if r.returncode != 0:
        return None
    out = []
    for line in r.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = d.get("url") or ""
        url = re.sub(r"EXPR", "{expr}", url)
        if not looks_like_endpoint(url, call_site=True):
            continue
        out.append({"url": url, "method": (d.get("method") or "").upper(), "call": d.get("type") or "jsluice",
                    "line": 0, "body_fields": sorted(set(d.get("bodyParams") or [])),
                    "query_params": sorted(set(d.get("queryParams") or [])), "extractor": "jsluice"})
    return _dedup_findings(out)


def extract(src: str) -> List[dict]:
    """Endpoints in one JS text: jsluice when on PATH, else the built-in fallback."""
    binary = jsluice_available()
    if binary:
        got = extract_jsluice(src, binary)
        if got is not None:
            return got
    return extract_fallback(src)


# ---------------------------------------------------------------------------
# Lazy-chunk discovery
# ---------------------------------------------------------------------------

_PUBLIC_PATH = re.compile(r"""(?:__webpack_require__|\b[a-zA-Z_$][\w$]{0,3})\.p\s*=\s*(["'])([^"']*)\1""")
_CHUNK_FN = re.compile(r"""(?:\.u\s*=\s*(?:function\s*\(\s*([\w$]+)\s*\)|\(?\s*([\w$]+)\s*\)?\s*=>)|"""
                       r"""function\s+jsonpScriptSrc\s*\(\s*([\w$]+)\s*\))""")


def _parse_map(toks: List[tuple], i: int) -> Tuple[Dict[str, str], int]:
    """`{12:"abc","x":"y"}` at toks[i] -> ({"12": "abc", ...}, index after `}`)."""
    end = _skip_balanced(toks, i)
    m: Dict[str, str] = {}
    j = i + 1
    while j < end - 1:
        if toks[j][0] in ("num", "str", "ident") and j + 2 < end and toks[j + 1][1] == ":" \
                and toks[j + 2][0] == "str":
            m[toks[j][1]] = toks[j + 2][1]
            j += 3
        else:
            j += 1
    return m, end


def _chunk_terms(toks: List[tuple], i: int, end: int, var: str) -> Optional[List[tuple]]:
    """Parse `a + b + c` (depth 0) into terms. None when a term is not understood."""
    terms: List[tuple] = []
    while i < end:
        t = toks[i]
        if t[0] == "str":
            terms.append(("lit", t[1]))
            i += 1
        elif t[0] == "ident" and t[1] == var:
            terms.append(("id",))
            i += 1
        elif t[0] == "ident":
            # public path: `__webpack_require__.p`, `r.p`, `n.p`
            j = i
            chain = [t[1]]
            while j + 2 < end + 1 and toks[j + 1][1] == "." and toks[j + 2][0] == "ident":
                chain.append(toks[j + 2][1])
                j += 2
            if chain[-1] == "p" and len(chain) >= 2:
                terms.append(("pub",))
                i = j + 1
            else:
                return None
        elif t[1] == "(":
            close = _skip_balanced(toks, i)
            inner = toks[i + 1:close - 1]
            # ({..}[e] || e)   or   ({..})[e]
            if inner and inner[0][1] == "{":
                mp, k = _parse_map(inner, 0)
                rest = [x[1] for x in inner[k:]]
                if rest[:3] == ["[", var, "]"] and rest[3:5] == ["||", var] or rest[3:6] == ["|", "|", var]:
                    terms.append(("map_or_id", mp))
                    i = close
                elif rest[:3] == ["[", var, "]"] and len(rest) == 3:
                    terms.append(("map", mp))
                    i = close
                elif not rest and close + 2 < end + 1 and [x[1] for x in toks[close:close + 3]] == ["[", var, "]"]:
                    terms.append(("map", mp))
                    i = close + 3
                else:
                    return None
            else:
                return None
        elif t[1] == "{":
            mp, k = _parse_map(toks, i)
            if [x[1] for x in toks[k:k + 3]] == ["[", var, "]"]:
                terms.append(("map", mp))
                i = k + 3
            else:
                return None
        else:
            return None
        if i < end:
            if toks[i][1] != "+":
                return None
            i += 1
    return terms or None


def webpack_chunk_paths(src: str, bruteforce: int = 0) -> Tuple[List[str], Optional[str], bool]:
    """Relative chunk file names from a webpack runtime, and its public path (or None).

    Understands webpack 4 `jsonpScriptSrc` and webpack 5 `__webpack_require__.u`:
    `"static/js/" + ({1:"name"}[e]||e) + "." + {1:"hash"}[e] + ".chunk.js"`. With no
    hash/name map the ids are unknown; `bruteforce=N` then tries ids 0..N-1 (the
    jxscout move), which costs one GET each and is off by default.
    """
    pub = None
    guessed = False
    m = _PUBLIC_PATH.search(src)
    if m:
        pub = m.group(2)
    paths: List[str] = []
    for fm in _CHUNK_FN.finditer(src):
        var = fm.group(1) or fm.group(2) or fm.group(3)
        sub = src[fm.end():fm.end() + 6000]
        toks = tokenize(sub)
        if not toks:
            continue
        i = 0
        if toks[0][1] == "{":
            # function body: find `return`
            body_end = _skip_balanced(toks, 0)
            ret = next((k for k in range(1, body_end) if toks[k][1] == "return"), None)
            if ret is None:
                continue
            i = ret + 1
            end = i
            while end < body_end - 1 and toks[end][1] not in (";", "}"):
                if toks[end][0] == "punct" and toks[end][1] in "([{":
                    end = _skip_balanced(toks, end)
                else:
                    end += 1
        else:
            end = i
            while end < len(toks) and toks[end][1] not in (",", ";", "}", ")"):
                if toks[end][0] == "punct" and toks[end][1] in "([{":
                    end = _skip_balanced(toks, end)
                else:
                    end += 1
        terms = _chunk_terms(toks, i, end, var)
        if not terms:
            continue
        keys: List[str] = []
        for term in terms:
            if term[0] in ("map", "map_or_id"):
                for k in term[1]:
                    if k not in keys:
                        keys.append(k)
        if not any(t[0] in ("map", "map_or_id") for t in terms):
            keys = [str(x) for x in range(max(0, bruteforce))]
            guessed = guessed or bool(keys)
        for key in keys:
            s, ok = "", True
            for term in terms:
                if term[0] == "lit":
                    s += term[1]
                elif term[0] == "id":
                    s += key
                elif term[0] == "pub":
                    continue
                elif term[0] == "map":
                    if key not in term[1]:
                        ok = False
                        break
                    s += term[1][key]
                elif term[0] == "map_or_id":
                    s += term[1].get(key, key)
            if ok and s and s not in paths:
                paths.append(s)
    return paths, pub, guessed


_IMPORT_CALL = re.compile(r"""\bimport\s*\(\s*(["'`])([^"'`$]+?\.m?js)\1\s*\)""")
_STATIC_IMPORT = re.compile(r"""(?:\bfrom|\bimport)\s*(["'])(\.{1,2}/[^"']+?\.m?js)\1""")
_CHUNK_LITERAL = re.compile(r"""["'`]((?:\.{1,2}/|/)?(?:[\w\-@.]+/)*[\w\-@.~]+\.m?js)["'`]""")
_CHUNK_DIRS = re.compile(r"(?:^|/)(?:assets|static|chunks|js|_next|dist|build|bundles?)/")


def import_chunk_refs(src: str) -> List[Tuple[str, str]]:
    """[(ref, how)] — `import("./x.js")` relative to this file, and vite's
    `__vite__mapDeps` / preload arrays (base-relative `assets/x.js`)."""
    out: List[Tuple[str, str]] = []
    seen = set()
    for m in _IMPORT_CALL.finditer(src):
        ref = m.group(2)
        if ref not in seen:
            seen.add(ref)
            out.append((ref, "import()"))
    for m in _STATIC_IMPORT.finditer(src):
        ref = m.group(2)
        if ref not in seen:
            seen.add(ref)
            out.append((ref, "static-import"))
    if "__vite__mapDeps" in src or "__vitePreload" in src or "modulepreload" in src:
        for m in _CHUNK_LITERAL.finditer(src):
            ref = m.group(1)
            if ref not in seen and _CHUNK_DIRS.search(ref):
                seen.add(ref)
                out.append((ref, "vite-deps"))
    return out


def vite_manifest_files(doc) -> List[str]:
    """Chunk files listed in a vite build manifest (`.vite/manifest.json`)."""
    if not isinstance(doc, dict) or not doc:
        return []
    files = []
    for key, entry in doc.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("file"), str):
            return []                       # not a vite manifest (a PWA manifest has no `file`)
        f = entry["file"]
        if re.search(r"\.m?js$", f) and f not in files:
            files.append(f)
    return files


def next_build_manifest(src: str) -> Tuple[List[str], List[str]]:
    """(page routes, chunk paths relative to /_next/) from `_buildManifest.js`."""
    routes, chunks = [], []
    for t in tokenize(src):
        if t[0] != "str":
            continue
        v = t[1]
        if v.startswith("static/") and v.endswith(".js"):
            if v not in chunks:
                chunks.append(v)
        elif v.startswith("/") and not v.startswith("/_"):
            r = re.sub(r"\[{1,2}(?:\.\.\.)?([^\]]+)\]{1,2}", r"{\1}", v)    # /admin/[id] -> /admin/{id}
            if looks_like_endpoint(r, call_site=True) and r not in routes:
                routes.append(r)
    return routes, chunks


# ---------------------------------------------------------------------------
# Source maps
# ---------------------------------------------------------------------------

_SMU = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*(\S+)\s*(?:\*/)?\s*$")


def sourcemap_ref(js: str, headers: Optional[dict] = None) -> Optional[str]:
    h = {k.lower(): v for k, v in (headers or {}).items()}
    if h.get("sourcemap") or h.get("x-sourcemap"):
        return h.get("sourcemap") or h.get("x-sourcemap")
    tail = js[-2000:] if js else ""
    found = None
    for line in tail.splitlines():
        m = _SMU.search(line.strip())
        if m:
            found = m.group(1)
    return found


def decode_inline_map(ref: str) -> Optional[dict]:
    if not ref.startswith("data:"):
        return None
    head, _, data = ref.partition(",")
    try:
        raw = base64.b64decode(data) if ";base64" in head else data.encode()
        return json.loads(raw)
    except Exception:  # noqa: BLE001
        return None


def sourcemap_sources(doc, include_vendor: bool = False) -> List[Tuple[str, str]]:
    """[(source path, content)] from a map's `sourcesContent` (index maps included)."""
    out: List[Tuple[str, str]] = []
    if not isinstance(doc, dict):
        return out
    for sec in doc.get("sections") or []:
        out += sourcemap_sources((sec or {}).get("map"), include_vendor)
    srcs = doc.get("sources") or []
    contents = doc.get("sourcesContent") or []
    for i, path in enumerate(srcs):
        content = contents[i] if i < len(contents) else None
        if not isinstance(content, str) or not content:
            continue
        if not include_vendor and "node_modules/" in str(path):
            continue
        out.append((str(path), content))
    return out


# ---------------------------------------------------------------------------
# The crawl
# ---------------------------------------------------------------------------

_SCRIPT_SRC = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.I)
_PRELOAD = re.compile(r"""<link\b[^>]*\brel\s*=\s*["']?(?:modulepreload|preload)["']?[^>]*\bhref\s*=\s*["']([^"']+\.m?js[^"']*)["']""", re.I)
_PRELOAD2 = re.compile(r"""<link\b[^>]*\bhref\s*=\s*["']([^"']+\.m?js[^"']*)["'][^>]*\brel\s*=\s*["']?(?:modulepreload|preload)""", re.I)
_INLINE_SCRIPT = re.compile(r"<script\b(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)</script>", re.I)
_NEXT_BUILD_ID = re.compile(r'"buildId"\s*:\s*"([^"]+)"')
VITE_MANIFEST_PATHS = (".vite/manifest.json", "manifest.json")


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def _same_origin(a: str, b: str) -> bool:
    return _origin(a) == _origin(b)


def _norm_route(u: str) -> str:
    """Comparison key: path with `{x}` placeholders collapsed and the query dropped."""
    p = urlsplit(u)
    path = p.path if p.scheme else u.split("?", 1)[0]
    path = re.sub(r"\{[^}/]*\}", "{}", path)
    path = re.sub(r"/{2,}", "/", path)
    return (f"{p.scheme}://{p.netloc}" if p.scheme else "") + (path.rstrip("/") or "/")


class JsRecon:
    def __init__(self, broker=None, scope=None, fetch=None, max_scripts: int = 60,
                 guess_maps: bool = True, bruteforce: int = 0, include_vendor: bool = False,
                 max_requests: int = 150, log=print):
        self.broker = broker
        self.max_requests = max(1, int(max_requests))
        self.scope = scope
        self._fetch = fetch
        self.max_scripts = max_scripts
        self.guess_maps = guess_maps
        self.bruteforce = bruteforce
        self.include_vendor = include_vendor
        self.log = log
        self.requests = 0
        self.budget_stop = ""
        self.fetched: Dict[str, Tuple[str, dict]] = {}
        self.scripts: Dict[str, dict] = {}            # url -> {"via", "status", "bytes", "map"}
        self.endpoints: Dict[Tuple[str, str], dict] = {}
        self.routes_only: List[dict] = []              # e.g. Next.js page routes

    # -- transport -------------------------------------------------------
    def fetch(self, url: str) -> Tuple[str, dict]:
        """GET once through recon's broker-gated path. Returns (body, headers incl. status).

        Three rules the crawl used to leave to the caller: NOTHING is sent without a
        broker (scope, pacing, audit) unless the caller injected its own `fetch`; the run
        has a request budget, because one bundle with two script tags and `--probe` fired
        18 requests off a flag that said `--max-scripts 2`; and one URL is fetched once —
        the same endpoint appeared in two call sites and was probed twice."""
        if self.scope is not None and not self.scope.in_scope_host(url):
            return "", {"x-cbh-blocked": "out of scope"}
        if url in self.fetched:
            return self.fetched[url]
        if self._fetch is None and self.broker is None:
            self.budget_stop = self.budget_stop or "no broker"
            return "", {"x-cbh-blocked": "no RequestBroker: js_recon never sends ungated "
                                        "(pass broker=RequestBroker.detect(...))"}
        if self.requests >= self.max_requests:
            if not self.budget_stop:
                self.budget_stop = f"max_requests={self.max_requests}"
                self.log(f"js-recon: stopped at max_requests={self.max_requests}")
            return "", {"x-cbh-blocked": f"max_requests={self.max_requests} reached"}
        self.requests += 1
        if self._fetch is not None:
            out = self._fetch(url)
        else:
            import recon
            body, _final, headers = recon._get(url, broker=self.broker)
            out = (body, headers)
        self.fetched[url] = out
        return out

    @staticmethod
    def _status(headers: dict) -> int:
        try:
            return int(headers.get("__cbh_status__", 0) or 0)
        except (TypeError, ValueError):
            return 0

    # -- ledger ------------------------------------------------------------
    def _add(self, finding: dict, file_url: str, via: str, source: str = ""):
        raw = finding["url"]
        if raw.startswith("//"):
            raw = urlsplit(file_url).scheme + ":" + raw
        base_var = ""
        m = re.match(r"^\{([^}/]*)\}(/.*)$", raw)
        if m:
            # `${API}/reports` — the base lives in a variable the token scan cannot follow.
            # Assume the page's own origin and SAY so in the evidence: it may be another host.
            base_var, raw = m.group(1), m.group(2)
        if raw.startswith(("http://", "https://", "ws://", "wss://")):
            absolute = raw
        elif raw.startswith("/"):
            absolute = _origin(file_url) + raw
        else:
            absolute = urljoin(_origin(file_url) + "/", raw)
        key = (absolute, finding.get("method") or "")
        ev = {"file": file_url, "via": via, "call": finding.get("call", ""),
              "line": finding.get("line", 0), "extractor": finding.get("extractor", "")}
        if source:
            ev["source"] = source
        if base_var:
            ev["base_assumed_same_origin"] = base_var
        cur = self.endpoints.get(key)
        if cur is None:
            cur = self.endpoints[key] = {"url": absolute, "raw": finding["url"],
                                         "method": finding.get("method") or "",
                                         "body_fields": [], "query_params": [], "evidence": []}
        cur["body_fields"] = sorted(set(cur["body_fields"]) | set(finding.get("body_fields") or []))
        qp = set(finding.get("query_params") or [])
        if "?" in raw:
            qp |= {kv.split("=", 1)[0] for kv in raw.split("?", 1)[1].split("&") if kv and "{" not in kv.split("=", 1)[0]}
        cur["query_params"] = sorted(set(cur["query_params"]) | qp)
        if ev not in cur["evidence"]:
            cur["evidence"].append(ev)

    def _mine(self, text: str, file_url: str, via: str, source: str = ""):
        for f in extract(text):
            self._add(f, file_url, via, source)

    # -- crawl -------------------------------------------------------------
    def run(self, seeds: Iterable[str]) -> dict:
        queue: List[Tuple[str, str]] = []
        seen: set = set()
        seed_list = list(seeds)

        def enqueue(u: str, via: str, page: str):
            u = u.split("#", 1)[0]
            if not u or u in seen or not _same_origin(u, page):
                return
            if self.scope is not None and not self.scope.in_scope_host(u):
                return
            seen.add(u)
            queue.append((u, via))

        for seed in seed_list:
            html, h = self.fetch(seed)
            if not html:
                continue
            for m in _SCRIPT_SRC.findall(html):
                enqueue(urljoin(seed, m), "html-script", seed)
            for m in _PRELOAD.findall(html) + _PRELOAD2.findall(html):
                enqueue(urljoin(seed, m), "modulepreload", seed)
            for inline in _INLINE_SCRIPT.findall(html):
                if inline.strip():
                    self._mine(inline, seed, "inline-script")
            bid = _NEXT_BUILD_ID.search(html)
            if bid:
                enqueue(urljoin(seed, f"/_next/static/{bid.group(1)}/_buildManifest.js"), "next-build-manifest", seed)
            # vite manifest next to the page and at the origin root
            bases = {urljoin(seed, "./"), _origin(seed) + "/"}
            for b in sorted(bases):
                for p in VITE_MANIFEST_PATHS:
                    mu = urljoin(b, p)
                    if mu in seen:
                        continue
                    seen.add(mu)
                    body, mh = self.fetch(mu)
                    if self._status(mh) not in (0, 200) or not body.lstrip().startswith("{"):
                        continue
                    try:
                        files = vite_manifest_files(json.loads(body))
                    except json.JSONDecodeError:
                        files = []
                    if files:
                        self.log(f"js-recon: vite manifest {mu} lists {len(files)} chunk(s)")
                    for f in files:
                        enqueue(urljoin(b, f), "lazy-chunk:vite-manifest", seed)

        while queue and len(self.scripts) < self.max_scripts:
            url, via = queue.pop(0)
            js, h = self.fetch(url)
            st = self._status(h)
            info = self.scripts[url] = {"via": via, "status": st, "bytes": len(js or ""), "map": None}
            if not js or (st and st >= 400) or js.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
                info["skipped"] = "no JavaScript (error or SPA shell)"
                continue
            if url.endswith("_buildManifest.js"):
                routes, chunks = next_build_manifest(js)
                for r in routes:
                    self.routes_only.append({"url": _origin(url) + r, "evidence": [{"file": url, "via": via}]})
                for c in chunks:
                    enqueue(_origin(url) + "/_next/" + c, "lazy-chunk:next", url)
                continue
            self._mine(js, url, via)
            # chunk graph
            paths, pub, guessed = webpack_chunk_paths(js, bruteforce=self.bruteforce)
            if paths:
                base = urljoin(url, pub) if pub not in (None, "auto") else urljoin(url, "./")
                self.log(f"js-recon: webpack runtime in {url} names {len(paths)} chunk(s)"
                         + (" (ids brute-forced)" if guessed else ""))
                for p in paths:
                    enqueue(urljoin(base, p), "lazy-chunk:webpack" + ("-bruteforce" if guessed else ""), url)
            for ref, how in import_chunk_refs(js):
                if how == "vite-deps" and not ref.startswith((".", "/")):
                    # vite deps are relative to the app base, i.e. one level above /assets/
                    base = urljoin(url, "../") if "/assets/" in url else urljoin(url, "./")
                    enqueue(urljoin(base, ref), "lazy-chunk:" + how, url)
                else:
                    enqueue(urljoin(url, ref), "lazy-chunk:" + how, url)
            # source map
            ref = sourcemap_ref(js, h)
            doc = None
            if ref and ref.startswith("data:"):
                doc = decode_inline_map(ref)
                map_url = url + " (inline map)"
            else:
                map_url = urljoin(url, ref) if ref else (url + ".map" if self.guess_maps else None)
                if map_url and _same_origin(map_url, url):
                    body, mh = self.fetch(map_url)
                    if self._status(mh) in (0, 200) and body.lstrip().startswith("{"):
                        try:
                            doc = json.loads(body)
                        except json.JSONDecodeError:
                            doc = None
            if isinstance(doc, dict):
                srcs = sourcemap_sources(doc, self.include_vendor)
                info["map"] = {"url": map_url, "sources": len(srcs)}
                for spath, content in srcs:
                    self._mine(content, url, "sourcemap", source=spath)
        if queue:
            self.log(f"js-recon: stopped at max_scripts={self.max_scripts}; {len(queue)} script(s) not fetched")
        return self.result()

    # -- probing -------------------------------------------------------------
    def probe(self, limit: int = 80) -> int:
        """GET each concrete, in-scope endpoint once and record the answer.

        Templated (`{id}`) routes are not guessed at, write-looking paths and routes
        whose call site uses another verb are not touched with GET, and a random sibling path is fetched once per origin
        so an SPA catch-all shell is not mistaken for a live route.
        """
        import diff_matrix
        controls: Dict[str, Tuple[int, int, str]] = {}
        done = 0
        for ep in sorted(self.endpoints.values(), key=lambda e: e["url"]):
            if done >= limit:
                break
            u = ep["url"]
            if "{" in u or not u.startswith(("http://", "https://")):
                ep["answer"] = {"skipped": "templated or unresolved base"}
                continue
            if diff_matrix.ACTION_WORDS.search(urlsplit(u).path):
                ep["answer"] = {"skipped": "destructive-looking path (not probed)"}
                continue
            if (ep.get("method") or "GET").upper() not in ("GET", "HEAD"):
                # a GET to a POST-only route usually lands on the SPA shell and would be
                # misread as catch-all; the write itself is not ours to send here
                ep["answer"] = {"skipped": f"call site uses {ep['method']}; probe is GET-only"}
                continue
            if self.scope is not None and not self.scope.in_scope_host(u):
                ep["answer"] = {"skipped": "out of scope"}
                continue
            origin = _origin(u)
            if origin not in controls:
                cu = origin + "/cbh-nx-" + secrets.token_hex(4)
                cb, ch = self.fetch(cu)
                controls[origin] = (self._status(ch), len(cb), cb[:2000])
            body, h = self.fetch(u)
            done += 1
            st = self._status(h)
            cst, clen, cbody = controls[origin]
            shell = st == cst and (body[:2000] == cbody or abs(len(body) - clen) < 8)
            ep["answer"] = {"status": st, "bytes": len(body),
                            "content_type": h.get("content-type", ""),
                            "catch_all": bool(shell)}
        return done

    def result(self) -> dict:
        eps = sorted(self.endpoints.values(), key=lambda e: (e["url"], e["method"]))
        return {"endpoints": eps, "routes": self.routes_only, "scripts": self.scripts,
                "requests": self.requests,
                "extractor": "jsluice" if jsluice_available() else "fallback"}


def unique_routes(result: dict) -> List[str]:
    return sorted({_norm_route(e["url"]) for e in result["endpoints"]} |
                  {_norm_route(r["url"]) for r in result.get("routes") or []})


def to_manifest(result: dict, target: str = "") -> dict:
    """CBH api_manifest (schema 2.0) — api_manifest.py reads it back as an input."""
    import api_manifest as AM
    ops: List[dict] = []
    for ep in result["endpoints"]:
        u = ep["url"]
        if not u.startswith(("http://", "https://")):
            continue
        url = re.sub(r"\{([^}/]*)\}", lambda m: "{" + (m.group(1) or "x") + "}", u)
        op = AM.make_operation(ep.get("method") or "GET", url, "js-recon",
                               fields=ep.get("body_fields"), parameters=ep.get("query_params"),
                               metadata={"evidence": ep["evidence"], "answer": ep.get("answer"),
                                         "method_known": bool(ep.get("method"))})
        ops.append(op)
    ops = AM.merge_operations([ops])
    return {"schema_version": AM.SCHEMA_VERSION, "generated_at": AM._now(), "target": target,
            "sources": ["js-recon"], "operations": ops,
            "counts": {"operations": len(ops), "hosts": len({o["host"] for o in ops})},
            "js_recon": {"scripts": result["scripts"], "requests": result["requests"],
                         "extractor": result["extractor"], "routes": result.get("routes") or []}}


def deep_js_recon(seeds, broker=None, scope=None, probe: bool = False, log=print, **kw) -> dict:
    if broker is None and "fetch" not in kw:
        from request_broker import RequestBroker  # noqa: PLC0415
        broker = RequestBroker.detect(source="js_recon")
        scope = scope if scope is not None else broker.scope
    probe_limit = kw.pop("probe_limit", 80)
    jr = JsRecon(broker=broker, scope=scope, log=log, **kw)
    res = jr.run(seeds)
    if probe:
        jr.probe(limit=probe_limit)
        res = jr.result()
    log(f"js-recon: {len(res['endpoints'])} endpoint(s) ({len(unique_routes(res))} unique route(s)) "
        f"from {len(res['scripts'])} script(s), {res['requests']} request(s), extractor={res['extractor']}")
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("seeds", nargs="+", help="page URL(s) to start from")
    ap.add_argument("--probe", action="store_true", help="GET each concrete endpoint once and record the answer")
    ap.add_argument("--max-scripts", type=int, default=60)
    ap.add_argument("--max-requests", type=int, default=150,
                    help="hard ceiling on requests for the whole run, probe included")
    ap.add_argument("--probe-limit", type=int, default=80,
                    help="at most this many endpoints are probed (--probe)")
    ap.add_argument("--bruteforce", type=int, default=0,
                    help="webpack runtime with no chunk map: try chunk ids 0..N-1 (one GET each)")
    ap.add_argument("--no-guess-maps", action="store_true", help="only fetch maps a bundle names")
    ap.add_argument("--include-vendor", action="store_true", help="also mine node_modules sources in maps")
    ap.add_argument("--out", help="write the api_manifest (with evidence ledger) here")
    a = ap.parse_args(argv)
    from request_broker import RequestBroker
    broker = RequestBroker.detect(source="js_recon")
    res = deep_js_recon(a.seeds, broker=broker, scope=broker.scope, probe=a.probe,
                        max_scripts=a.max_scripts, bruteforce=a.bruteforce,
                        guess_maps=not a.no_guess_maps, include_vendor=a.include_vendor,
                        max_requests=a.max_requests, probe_limit=a.probe_limit)
    man = to_manifest(res, target=urlsplit(a.seeds[0]).hostname or "")
    if a.out:
        import filelock  # noqa: PLC0415
        filelock.write_atomic(Path(a.out), json.dumps(man, indent=2, ensure_ascii=False) + "\n")
        print(f"{a.out}: {man['counts']['operations']} operation(s)")
    for ep in res["endpoints"]:
        ans = ep.get("answer") or {}
        vias = ",".join(sorted({e["via"] for e in ep["evidence"]}))
        print(f"  {ep.get('method') or '?':6s} {ep['url']}  [{vias}]"
              + (f"  -> {ans.get('status')}{' (catch-all)' if ans.get('catch_all') else ''}" if "status" in ans else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
