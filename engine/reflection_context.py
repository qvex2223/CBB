#!/usr/bin/env python3
"""
reflection_context.py — where does my input land, and what survives? (before any payload)

hunt-xss / hunt-ssti start by throwing payloads. Most of those requests are wasted: the
answer to "can this reflection run script?" is decided by two facts that a benign marker
can establish deterministically in two GET requests:

  1. CONTEXT — for every occurrence of the marker, which parser owns it: HTML text,
     RCDATA (<title>/<textarea>), an attribute value (double-, single- or un-quoted), a
     URL attribute (and whether the marker is at the start, i.e. controls the scheme),
     an event-handler attribute (JavaScript, after HTML-entity decoding), a style
     attribute, <script> code / '...' / "..." / `...` / ${...} / comment, <style> CSS
     (string or not), an HTML comment, a tag or attribute name, or a non-HTML response
     (JSON / text: not rendered).
  2. ENCODING — for each probe character (< > " ' ` / \\ = space ( { $ - : ; * &), how the
     server wrote it back at THAT occurrence: raw, HTML entity, URL-encoded, backslash-
     escaped, JS \\x/\\u escape, or stripped.

Request 1 sends an alphanumeric marker (survives any encoder) to find the occurrences
and parse their context. Request 2 sends `S0<S1>S2"S3'...` — each probe character
between numbered alphanumeric sentinels — and reads, per occurrence, what came back
between each pair. If a filter drops the composite (WAF / truncation), the missing
characters are probed one request each.

The verdict per occurrence (`breakout`) names the characters that context needs and
whether they came back usable: e.g. an event-handler attribute decodes `&#39;` back to
`'` before the JavaScript runs, so an HTML-entity-encoded quote still breaks out there,
while in a plain quoted attribute it does not. `ssti` lists which template delimiters
(`{{ }}`, `${ }`, `<% %>`, `#{ }`) came back intact — hunt-ssti's first question.

Everything is GET through `RequestBroker` (`sweep.fire`): scope, pacing, mandatory
headers, audit and the response corpus apply. Nothing executes, nothing is stored.

CLI:
    python3 engine/reflection_context.py URL --param q [--param name ...] [--json]
"""
from __future__ import annotations

import argparse
import html
import json
import re
import secrets
import sys
import urllib.parse
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

PROBE_CHARS = ["<", ">", '"', "'", "`", "/", "\\", "=", " ", "(", "{", "}", "$", "-", ":", ";", "*", "&", "%"]

URL_ATTRS = {"href", "src", "action", "formaction", "data", "poster", "background", "cite", "codebase",
             "longdesc", "usemap", "xlink:href", "ping", "srcset", "manifest", "icon", "lowsrc", "dynsrc"}
RAWTEXT_TAGS = {"script", "style", "xmp", "iframe", "noembed", "noframes", "noscript"}
RCDATA_TAGS = {"textarea", "title"}


# ---------------------------------------------------------------------------
# HTML context at an offset
# ---------------------------------------------------------------------------

def _html_regions(doc: str) -> List[Tuple[int, int, dict]]:
    """Split a document into (start, end, context) regions with a small HTML tokenizer.

    Not a full HTML5 parser (no html5lib here), but it follows the tokenizer states that
    decide context: tags and their attributes (quoted / unquoted), comments, bogus
    comments, and the raw-text / RCDATA elements that swallow everything up to their
    own end tag.
    """
    regions: List[Tuple[int, int, dict]] = []
    i, n = 0, len(doc)
    text_start = 0
    lower = doc.lower()
    while i < n:
        if doc.startswith("<!--", i):
            if i > text_start:
                regions.append((text_start, i, {"type": "html-text"}))
            j = doc.find("-->", i + 4)
            j2 = doc.find("--!>", i + 4)
            if j < 0 or (0 <= j2 < j):
                j = j2 if j2 >= 0 else -1
                end = n if j < 0 else j + 4
            else:
                end = j + 3
            regions.append((i, end, {"type": "html-comment"}))
            i = text_start = end
            continue
        if doc[i] == "<" and i + 1 < n and (doc[i + 1].isalpha() or doc[i + 1] in "/!?"):
            if i > text_start:
                regions.append((text_start, i, {"type": "html-text"}))
            if doc[i + 1] in "!?":                       # doctype / bogus comment
                end = doc.find(">", i)
                end = n if end < 0 else end + 1
                regions.append((i, end, {"type": "html-comment", "bogus": True}))
                i = text_start = end
                continue
            closing = doc[i + 1] == "/"
            j = i + (2 if closing else 1)
            m = re.compile(r"[^\s/>]*").match(doc, j)
            tag = m.group(0).lower()
            regions.append((j, m.end(), {"type": "tag-name", "tag": tag}))
            j = m.end()
            # attributes
            while j < n and doc[j] != ">":
                if doc[j] in " \t\n\r\f/":
                    j += 1
                    continue
                m = re.compile(r"[^\s/>=]+").match(doc, j)
                if not m:
                    j += 1
                    continue
                aname = m.group(0).lower()
                regions.append((m.start(), m.end(), {"type": "attr-name", "tag": tag, "attr": aname}))
                j = m.end()
                k = j
                while k < n and doc[k] in " \t\n\r\f":
                    k += 1
                if k < n and doc[k] == "=":
                    k += 1
                    while k < n and doc[k] in " \t\n\r\f":
                        k += 1
                    if k < n and doc[k] in "\"'":
                        q = doc[k]
                        e = doc.find(q, k + 1)
                        e = n if e < 0 else e
                        regions.append((k + 1, e, {"type": "attr", "quote": q, "tag": tag, "attr": aname,
                                                   "value_start": k + 1}))
                        j = e + 1
                    else:
                        m2 = re.compile(r"[^\s>]*").match(doc, k)
                        regions.append((k, m2.end(), {"type": "attr", "quote": "", "tag": tag, "attr": aname,
                                                      "value_start": k}))
                        j = m2.end()
                else:
                    j = k
            end = j + 1 if j < n else n
            i = text_start = end
            if not closing and tag in RAWTEXT_TAGS | RCDATA_TAGS:
                close = lower.find("</" + tag, end)
                close = n if close < 0 else close
                kind = "rcdata" if tag in RCDATA_TAGS else ("script" if tag == "script" else
                                                            "style" if tag == "style" else "rawtext")
                regions.append((end, close, {"type": kind, "tag": tag, "content_start": end}))
                i = text_start = close
            continue
        i += 1
    if text_start < n:
        regions.append((text_start, n, {"type": "html-text"}))
    return regions


def js_state(code: str, upto: int) -> str:
    """Lexer state of JavaScript `code` at offset `upto`:
    code | string-sq | string-dq | template | comment-line | comment-block | regex."""
    i = 0
    stack = ["code"]                   # template `${` pushes "code" with a brace counter
    braces = [0]
    prev_sig = ""
    while i < upto:
        st = stack[-1]
        c = code[i]
        if st == "code":
            if code.startswith("//", i):
                e = code.find("\n", i)
                if e < 0 or e >= upto:
                    return "comment-line"
                i = e
                continue
            if code.startswith("/*", i):
                e = code.find("*/", i + 2)
                if e < 0 or e + 2 > upto:
                    return "comment-block"
                i = e + 2
                continue
            if c == "'":
                stack.append("string-sq")
            elif c == '"':
                stack.append("string-dq")
            elif c == "`":
                stack.append("template")
            elif c == "/" and (not prev_sig or prev_sig in "(,=:[!&|?{};+-*%<>~^"):
                stack.append("regex")
            elif c == "{":
                braces[-1] += 1
            elif c == "}":
                if braces[-1] == 0 and len(stack) > 1:
                    stack.pop()
                    braces.pop()           # back into the template literal
                    i += 1
                    continue
                braces[-1] -= 1
            if not c.isspace():
                prev_sig = c
            i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if st == "string-sq" and c == "'" or st == "string-dq" and c == '"':
            stack.pop()
            prev_sig = "a"
        elif st in ("string-sq", "string-dq") and c == "\n":
            stack.pop()
        elif st == "template":
            if c == "`":
                stack.pop()
                prev_sig = "a"
            elif code.startswith("${", i):
                stack.append("code")
                braces.append(0)
                i += 2
                continue
        elif st == "regex":
            if c == "/":
                stack.pop()
                prev_sig = "a"
            elif c == "\n":
                stack.pop()
        i += 1
    st = stack[-1]
    if st == "code" and len(stack) > 1 and "template" in stack:
        return "template-expr"
    return st


def css_state(css: str, upto: int) -> str:
    i, st = 0, "css"
    while i < upto:
        c = css[i]
        if st == "css":
            if css.startswith("/*", i):
                e = css.find("*/", i + 2)
                if e < 0 or e + 2 > upto:
                    return "css-comment"
                i = e + 2
                continue
            if c in "\"'":
                st = "css-string-" + ("dq" if c == '"' else "sq")
        elif c == "\\":
            i += 2
            continue
        elif (st == "css-string-dq" and c == '"') or (st == "css-string-sq" and c == "'"):
            st = "css"
        i += 1
    return st


def context_at(doc: str, pos: int, regions=None) -> dict:
    regions = regions if regions is not None else _html_regions(doc)
    for s, e, ctx in regions:
        if s <= pos < e or (s == e == pos):
            c = dict(ctx)
            t = c["type"]
            if t == "attr":
                attr = c["attr"]
                raw_prefix = doc[c["value_start"]:pos]
                if attr.startswith("on"):
                    c["sub"] = "js-" + js_state(html.unescape(raw_prefix), len(html.unescape(raw_prefix)))
                    c["context"] = "attr-event"
                elif attr == "style":
                    c["context"] = "attr-style"
                elif attr in URL_ATTRS:
                    c["context"] = "attr-url"
                    c["at_start"] = raw_prefix.strip() == ""
                else:
                    c["context"] = {"\"": "attr-dq", "'": "attr-sq", "": "attr-unquoted"}[c["quote"]]
                c["quoted"] = c["quote"]
                return c
            if t == "script":
                js = doc[c["content_start"]:e]
                c["context"] = "js-" + js_state(js, pos - c["content_start"])
                return c
            if t == "style":
                c["context"] = css_state(doc[c["content_start"]:e], pos - c["content_start"])
                return c
            c["context"] = t
            return c
    return {"type": "html-text", "context": "html-text"}


# ---------------------------------------------------------------------------
# Encoding of one probe character
# ---------------------------------------------------------------------------

def classify_encoding(sent: str, got: str) -> str:
    if got == sent:
        return "raw"
    if got == "":
        return "stripped"
    if got == "\\" + sent:
        return "backslash"
    if got.startswith("&") and html.unescape(got) == sent:
        return "html-entity"
    if got.startswith("%") and urllib.parse.unquote(got) == sent:
        return "url-encoded"
    if sent == " " and got == "+":
        return "url-encoded"
    if re.fullmatch(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]+\})", got):
        return "js-escape"
    if re.fullmatch(r"\\[0-9a-fA-F]{1,6}\s?", got):
        return "css-escape"
    if got == "\\\\" and sent == "\\":
        return "backslash"
    return "other"


# ---------------------------------------------------------------------------
# Verdicts
# ---------------------------------------------------------------------------

def _usable(enc: Dict[str, str], ch: str, entity_ok: bool = False) -> bool:
    e = enc.get(ch)
    return e == "raw" or (entity_ok and e == "html-entity")


def breakout(ctx: dict, enc: Dict[str, str], content_type: str = "text/html") -> dict:
    """Can this occurrence leave its context? Names the characters that decide it."""
    ct = (content_type or "").lower()
    if ct and "html" not in ct and "xml" not in ct:
        return {"possible": False, "needs": [], "why": f"response is {ct.split(';')[0]}, not rendered as HTML"}
    c = ctx.get("context", "")
    u = lambda ch, ent=False: _usable(enc, ch, ent)  # noqa: E731
    if c in ("html-text",):
        ok = u("<")
        return {"possible": ok, "needs": ["<"], "why": "a new tag needs a raw `<`"}
    if c == "rcdata":
        ok = u("<") and u("/")
        return {"possible": ok, "needs": ["<", "/"], "why": f"leave <{ctx.get('tag')}> with `</{ctx.get('tag')}>`"}
    if c == "rawtext":
        ok = u("<") and u("/")
        return {"possible": ok, "needs": ["<", "/"], "why": f"leave <{ctx.get('tag')}> with its end tag"}
    if c == "html-comment":
        ok = u("-") and u(">") and u("<")
        return {"possible": ok, "needs": ["-", ">", "<"], "why": "`-->` then a new tag"}
    if c == "tag-name":
        ok = u(" ") and u("=")
        return {"possible": ok, "needs": [" ", "="], "why": "inside the tag: add an event-handler attribute"}
    if c == "attr-name":
        ok = u("=")
        return {"possible": ok, "needs": ["="], "why": "attribute-name position: add an event handler"}
    if c in ("attr-dq", "attr-sq", "attr-unquoted", "attr-url", "attr-style", "attr-event"):
        q = ctx.get("quoted", "")
        if q:
            quote_out = u(q)
        else:
            quote_out = u(" ") or u(">")
        res = {"possible": False, "needs": [q] if q else [" "], "why": ""}
        if quote_out:
            # Ending the attribute is half of it. A new event handler needs `=` as well,
            # and a new TAG needs `>` and `<`: an unquoted value whose `=` is encoded
            # cannot carry a handler, and the old rule called that possible anyway
            # (measured 2026-12-15).
            new_attr = (u(q) if q else u(" ")) and u("=")
            new_tag = u(">") and u("<")
            if new_attr or new_tag:
                route = ("a new attribute: `" + (q or " ") + " onerror=`" if new_attr
                         else "closing the tag and opening a new one: `" + (q or "") + "><svg>`")
                res.update(possible=True,
                           needs=([q] if q else [" "]) + (["="] if new_attr else [">", "<"]),
                           why=f"the {'`' + q + '`' if q else 'space / `>`'} that ends the "
                               f"attribute comes back raw, and so does what {route} needs")
                return res
            res.update(possible=False, needs=([q] if q else [" "]) + ["=", "<", ">"],
                       why=f"the {'`' + q + '`' if q else 'space'} that ends the attribute comes "
                           "back raw, but `=` does not (no new handler) and neither do `<`/`>` "
                           "(no new tag): the value ends and nothing can be started")
            return res
        if c == "attr-url" and ctx.get("at_start"):
            ok = u(":")
            res.update(possible=ok, needs=[":"], why="marker starts a URL attribute: `javascript:` scheme")
            return res
        if c == "attr-event":
            sub = ctx.get("sub", "js-code")
            if sub == "js-code":
                res.update(possible=True, needs=[], why="marker is JavaScript code in an event handler")
            elif sub == "js-string-sq":
                ok = u("'", True)
                res.update(possible=ok, needs=["'"], why="JS '...' string in an event handler; the attribute "
                                                       "value is entity-decoded before the JS runs, so `&#39;` counts")
            elif sub == "js-string-dq":
                ok = u('"', True)
                res.update(possible=ok, needs=['"'], why='JS "..." string in an event handler (entities decoded first)')
            elif sub == "js-template":
                ok = u("`", True) or (u("$", True) and u("{", True))
                res.update(possible=ok, needs=["`", "${"], why="JS template literal in an event handler")
            else:
                res["why"] = f"event handler, {sub}"
            return res
        res["why"] = "the quote that ends the attribute is encoded" if q else "space and `>` are encoded"
        return res
    if c.startswith("js-"):
        end_tag = u("<") and u("/")
        sub = c[3:]
        if sub in ("code", "template-expr"):
            return {"possible": True, "needs": [], "why": "marker is executable JavaScript already"}
        if sub in ("string-sq", "string-dq"):
            q = "'" if sub == "string-sq" else '"'
            quote = u(q) or (enc.get(q) == "backslash" and u("\\"))
            return {"possible": quote or end_tag, "needs": [q, "or </"],
                    "why": f"close the {q}...{q} string" + (" (backslash not escaped)" if enc.get(q) == "backslash"
                                                               and u("\\") else "") + " or `</script>`"}
        if sub == "template":
            ok = u("`") or (u("$") and u("{")) or end_tag
            return {"possible": ok, "needs": ["`", "or ${", "or </"], "why": "template literal: `${...}` runs code"}
        if sub == "comment-block":
            ok = (u("*") and u("/")) or end_tag
            return {"possible": ok, "needs": ["*/", "or </"], "why": "close the /* comment"}
        if sub == "comment-line":
            return {"possible": end_tag, "needs": ["</"], "why": "line comment: only `</script>` leaves it"}
        if sub == "regex":
            ok = u("/") or end_tag
            return {"possible": ok, "needs": ["/"], "why": "close the regex literal"}
    if c.startswith("css"):
        end_tag = u("<") and u("/")
        return {"possible": end_tag, "needs": ["<", "/"],
                "why": "leave <style> with `</style>` (otherwise CSS injection only, not script)"}
    return {"possible": False, "needs": [], "why": f"unknown context {c}"}


SSTI_DELIMS = {"{{ }}": ["{", "}"], "${ }": ["$", "{", "}"], "<% %>": ["<", "%", ">"], "#{ }": ["{", "}"]}


def ssti_view(enc: Dict[str, str]) -> List[str]:
    return [d for d, chars in SSTI_DELIMS.items() if all(enc.get(c) == "raw" for c in chars)]


# ---------------------------------------------------------------------------
# Probing
# ---------------------------------------------------------------------------

def _with_param(url: str, param: str, value: str) -> str:
    p = urllib.parse.urlsplit(url)
    q = [(k, v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True) if k != param]
    q.append((param, value))
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, urllib.parse.urlencode(q), p.fragment))


def _ctype(resp: dict) -> str:
    h = resp.get("headers") or {}
    for k, v in h.items():
        if k.lower() == "content-type":
            return v
    return ""


def map_param(url: str, param: str, fire_fn: Callable[[dict], dict], chars=PROBE_CHARS) -> dict:
    """Context + per-character encoding for every reflection of `param`."""
    requests = 0

    def get(value):
        nonlocal requests
        requests += 1
        return fire_fn({"method": "GET", "url": _with_param(url, param, value), "headers": {}, "body": None})

    marker = "cbhr" + secrets.token_hex(4)
    r1 = get(marker)
    body = r1["body"]
    ctype = _ctype(r1)
    positions = [m.start() for m in re.finditer(re.escape(marker), body)]
    if not positions:
        return {"url": url, "param": param, "reflected": False, "occurrences": [], "requests": requests,
                "status": r1["status"]}
    regions = _html_regions(body) if ("html" in ctype.lower() or not ctype) else []
    occ = []
    for pos in positions:
        if regions:
            ctx = context_at(body, pos, regions)
        else:
            ctx = {"type": "non-html", "context": "non-html"}
        occ.append({"offset": pos, "context": ctx.get("context"), "detail": {k: v for k, v in ctx.items()
                                                                          if k in ("tag", "attr", "quoted", "sub",
                                                                                   "at_start")},
                    "snippet": body[max(0, pos - 40):pos + len(marker) + 20]})
    # composite character probe
    sent = "s" + secrets.token_hex(3)
    sentinels = [f"{sent}{i:02d}x" for i in range(len(chars) + 1)]
    value = "".join(sentinels[i] + chars[i] for i in range(len(chars))) + sentinels[-1]
    r2 = get(value)
    chain = r"".join(re.escape(sentinels[i]) + r"(.{0,16}?)" for i in range(len(chars))) + re.escape(sentinels[-1])
    found = list(re.finditer(chain, r2["body"], re.S))
    # Which occurrence a probe's reflection belongs to is decided by the CONTEXT it landed
    # in, not by its place in the list: a page that reflects a parameter twice can echo one
    # probe in both places and the next in only one, and matching by index then reads the
    # second occurrence's encoding off the first (measured 2026-12-15 on a two-occurrence
    # page: one false positive and one false negative).
    def _sigs_at(probe_body: str, starts: List[int]) -> List[tuple]:
        regs = _html_regions(probe_body) if ("html" in ctype.lower() or not ctype) else []
        out = []
        for pos in starts:
            if regs:
                c = context_at(probe_body, pos, regs)
                out.append((c.get("context"), c.get("tag"), c.get("attr"), c.get("quoted")))
            else:
                out.append(("non-html", None, None, None))
        return out

    want = [(o["context"], o["detail"].get("tag"), o["detail"].get("attr"), o["detail"].get("quoted"))
            for o in occ]

    def _by_context(probe_body: str, starts: List[int], values: list) -> list:
        """One value per OCCURRENCE, or None where this probe did not reach it."""
        res: list = [None] * len(occ)
        taken: set = set()
        for sig, val in zip(_sigs_at(probe_body, starts), values):
            for k in range(len(occ)):
                if k not in taken and want[k] == sig:
                    res[k] = val
                    taken.add(k)
                    break
        return res

    composite = [{chars[i]: classify_encoding(chars[i], m.group(i + 1)) for i in range(len(chars))}
                 for m in found]
    placed = _by_context(r2["body"], [m.start() for m in found], composite)
    partial = any(e is None for e in placed)
    encodings: List[Dict[str, str]] = [e or {} for e in placed]
    if partial:
        # the composite was filtered, truncated or reflected in only some of the places:
        # one request per character, each placed by the context it landed in
        per_char: List[Dict[str, str]] = [dict(e or {}) for e in placed]
        for ch in chars:
            a, b = f"{sent}a", f"{sent}b"
            r = get(a + ch + b)
            pat = re.compile(re.escape(a) + r"(.{0,16}?)" + re.escape(b), re.S)
            ms = list(pat.finditer(r["body"]))
            vals = [classify_encoding(ch, m.group(1)) for m in ms]
            got = _by_context(r["body"], [m.start() for m in ms], vals)
            for k in range(len(occ)):
                if placed[k] is None or ch not in per_char[k]:
                    per_char[k][ch] = got[k] if got[k] is not None else "blocked-or-missing"
        encodings = per_char
    for k, o in enumerate(occ):
        enc = encodings[k] if k < len(encodings) else {}
        o["encoding"] = enc
        o["breakout"] = breakout({"context": o["context"], **o["detail"]}, enc, ctype)
        o["ssti_delimiters_raw"] = ssti_view(enc)
    return {"url": url, "param": param, "reflected": True, "status": r1["status"], "content_type": ctype,
            "occurrences": occ, "requests": requests, "per_char_fallback": partial}


def run(url: str, params: List[str], broker=None, fire_fn=None) -> List[dict]:
    if fire_fn is None:
        import sweep
        from request_broker import RequestBroker
        broker = broker or RequestBroker.detect(source="reflection_context")
        fire_fn = lambda spec: sweep.fire(broker, spec)  # noqa: E731
    return [map_param(url, p, fire_fn) for p in params]


def summary_line(res: dict) -> str:
    if not res["reflected"]:
        return f"{res['param']}: not reflected ({res['requests']} request(s))"
    parts = []
    for o in res["occurrences"]:
        b = o["breakout"]
        raw = "".join(c for c, e in o["encoding"].items() if e == "raw").replace(" ", "␠")
        parts.append(f"{o['context']}{'(' + o['detail'].get('attr', '') + ')' if o['detail'].get('attr') else ''}"
                     f" breakout={'YES' if b['possible'] else 'no'} raw[{raw}]")
    return f"{res['param']}: " + "; ".join(parts) + f"  ({res['requests']} request(s))"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("url")
    ap.add_argument("--param", action="append", required=True, help="query parameter to map (repeatable)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    res = run(a.url, a.param)
    if a.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        for r in res:
            print(summary_line(r))
            for o in r["occurrences"]:
                print(f"    {o['context']}: {o['breakout']['why']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
