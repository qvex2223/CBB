# `scripts/browser-run` — an account-aware browser lane with no `/mcp` reconnect

## The problem it removes

`runtime/playwright-mcp.mjs` passes the profile to the upstream Playwright MCP server as
`--user-data-dir` **once, at server start**. The account a lane browses as is therefore fixed for
the server's lifetime: `cbh accounts use <name>` only records the choice, and it takes effect on the
next `/mcp` reconnect — which the operator has to perform, and which a worker cannot do at all.

Measured on `standoff365/acmeshop`, 2026-11-25, that cost real lanes:

- the live server was bound to `browser-profile-firefox` (the base profile, logged out), so
  `https://www.acmeshop.example/wallet` rendered the public shell and the wallet lane's browser arm was
  unavailable;
- three lanes recorded "needs a browser" verdicts they could not fire;
- every two-identity browser arm was impossible, because one server can hold only one profile.

## What it is

One invocation, one account, chosen by argument:

```bash
scripts/browser-run --account buyer1 --task /path/task.mjs --engine firefox
scripts/browser-run --account buyer2 --task /path/task.mjs --engine firefox   # same lane, other identity
scripts/browser-run --isolated --task /path/task.mjs                          # unauthenticated render
scripts/browser-run --account buyer1 --dry-run                                # resolve only, send nothing
```

Flags: `--account <name>` · `--isolated` · `--copy-profile` · `--engine chromium|firefox|webkit` ·
`--headed` / `--headless` · `--timeout <ms>` · `--keep-open` · `--dry-run`.

**`--copy-profile`** is for the case this tool hits most often: the live Playwright MCP server holds
the account's profile for its whole lifetime, so "wait for the holder" can mean "wait for the session
to end". The copy carries the session (11 cookies including `.id.acmecdn.example` when measured on
2026-11-25), lives at 0700 under `Targets/<name>/browser-profile-copies/`, and is deleted on exit —
so a READ-ONLY lane runs concurrently with MCP, and anything the lane changes in the browser is
discarded with the copy. Lock files are stripped from the copy (ours plus `parent.lock`,
`SingletonLock`), or the copy would refuse itself with the original holder's pid.

The task file is an ESM module whose default export is `async (ctx) => result`, and whatever it
returns is printed as JSON on stdout, so a worker reads a verdict instead of browser noise:

```js
export default async function ({ goto, evaluate, page, log }) {
  await goto('https://target.example/path');            // gated navigation
  const found = await evaluate(() => Boolean(window.someGlobal));
  return { found };
}
```

`ctx` holds: `goto`, `evaluate`, `gate(tool, input)`, `page`, `context`, `browser`, `account`,
`profileDir`, `statePath`, `engine`, `viaCaido`, `headless`, `log`.

## It is not a way around the gate

Every navigation and every evaluated snippet goes through **`scripts/mcp-gate.py`** — the same file,
with the same event shape `runtime/inline-gate.mjs` sends for an MCP tool call — so the URL is
scope-checked, the engagement's pacing budget is waited out, and the audit row is written before
anything leaves. A script that sends must audit.

Specifics worth knowing:

- `page.goto` and `page.evaluate` are wrapped, not just the `ctx` helpers, so a task reaching for the
  raw Playwright method still gets gated.
- A gate that cannot start, or that returns no verdict, is a **refusal** (exit 4 on a denial, 1 on a
  task error). Allow-on-error would turn a missing `python3` into an open channel.
- Browser control URLs (`about:blank`, `data:`, `blob:`, `chrome://`, `file://`) pass ungated because
  they send nothing — that is the gate's own rule, not a local exception.
- Caido is on by default (`127.0.0.1:8080`, started by `scripts/caido-up.sh` if down, and the run
  **refuses** rather than falling back to a proxy-less browser), so the wire is capturable and a
  replay through `caido_edit_request` is available. `CBH_PLAYWRIGHT_CAIDO=off` or a
  `playwright-direct` marker in the engagement folder opts out.
- One browser per profile, via `runtime/browser-lock.mjs`. Unlike the MCP wrapper, an **account** lane
  refuses when the profile is busy instead of falling back to an in-memory profile: a logged-out
  context answers the lane's question wrongly rather than not at all. Pass `--isolated` if an
  unauthenticated render is what you actually want.

## When to use which channel

| | channel |
|---|---|
| authenticated work as a named account, or two identities in one lane | `scripts/browser-run --account <name>` |
| unauthenticated render while another lane holds the profile | `scripts/browser-run --isolated`, or MCP with `CBH_PLAYWRIGHT_ISOLATED=1` |
| interactive poking, snapshots, the MCP tool surface | the Playwright MCP server (`mcp__playwright__*`) |
| the operator typing credentials | `cbh accounts login <name> --url <login page>` |

## Gotchas its first users hit

- A page's top-level `const X = …` is a **lexical** binding, not a `window` property, so
  `ctx.evaluate(() => X)` and `eval('X')` both report it undefined. Read the carrier script's
  `textContent` instead. Taken literally, a brief that says "read `__redoc_state`" produces a
  false negative (measured on `dev.acmeshop.example`, 2026-11-25).
- When comparing two renders, a length-plus-content-signature equality beats hunting named
  fields through escaped JSON — the fields come back `null` while the equality still holds.
- An antibot interstitial self-solves on the first navigation ON SOME HOSTS ONLY — see 'Which engine solves the challenge' below: the first `goto` gets the
  `498` and mints `x_cdnaas_token`, the next one gets `200`. Budget two navigations per arm.
- A captured request replayed through `caido_edit_request` outlives the lane, so for pure
  HTTP arms the replay is often cheaper than a second browser run.

Tests: `tests/test_browser_run.py` (gate wiring, refusal-on-gate-failure, one profile per account).

## Which engine solves the antibot challenge (measured 2026-11-25)

**The claim "the challenge self-solves on the first navigation" is engine- AND host-specific.** Do not
carry it between hosts.

- `--engine firefox` solved it on `www.acmeshop.example` and `pastebin.acmeshop.example` (one lane
  carried 85 same-origin fetches from a single booted page).
- `--engine firefox` did **NOT** solve it on `tingli.acmeshop.example` or `pulse.acmecdn.example`: the page stayed
  on `Проверяем браузер` through 3 navigations x 20 `page.content()` polls. `--engine chromium
  --headed` booted on the first navigation on both.
- So: if a boot does not complete within a couple of polls, switch engine rather than re-firing the
  same one. Record which engine booted which host in that host's file.

Two more facts about the in-page `fetch` channel, both measured twice:

- `credentials: 'same-origin'` is load-bearing. `credentials: 'omit'` strips `x_cdnaas_token` and every
  fetch reads `498`, which is as blind as `bbcurl`. Two lanes each wasted a run on this.
- A minted challenge cookie does not always admit an XHR on the host that minted it: on `tingli` a
  navigation to `/` returned 85,659 B while `fetch('/')` from the booted page was still `498`. On
  `pulse` the same pattern worked. Measure, do not assume.
- The in-page channel has its own warm-up of variable length (2 fetches in one run, 14 in another), so
  a fetch loop must poll to a `200` before its measured arms start, or the whole block reads `498`.

