# The declarations five classes need (`engine/class_proof.py`)

No artifact in this toolkit records which host we claimed, which connection a step went out on,
or whether two steps flew together, so for five classes the finding itself has to say it. The
gate returns `CLASS-UNPROVEN` while the line is missing, and the matching `hunt-*` skill carries
the full rule for its class.

| Class | Declaration the finding must carry | What the gate also checks |
|---|---|---|
| subdomain-takeover | `**Handle:** <marker>` and `**Claimed-Host:** <host>` | the response comes from the claimed host (not the provider URL), status 200, and the marker sits inside an HTML comment |
| request-smuggling | `**Connection:** <how the follow-up was sent>` | the smuggled path appears in a LATER step, and not in our own request's URL, body, raw text or header values; a `content-length`-only entry (CL.0 / H2.TE) is gradable |
| race-condition | `**Invariant:** <what cannot happen>` and `**Concurrency:** <sender and window>` | two or more of the SAME write keyed on `METHOD url`, plus a capture beside the finding (a `race`/`concurren`/`single-packet`/`burst`/`parallel` named file, or `.caido`/`.har`) |
| cache-poisoning | — (the buster is read off the PoC) | the marker is not the cache-buster value itself, and the victim leg carries a cache indicator (`age`, `x-cache`, `cf-cache-status`, …) |
| cors | — (the PoC page is read) | an `.html` beside the finding performs a credentialed read (`credentials: 'include'` / `withCredentials` plus `fetch`/`XMLHttpRequest`), or a browser artifact stands in; `Origin: null` with `ACAO: null` counts |

An honest finding of one of these classes without its declaration is a primitive, not a finding:
add the line, re-run `cbh triage <finding>.md`, and the gate grades the class it declares.
