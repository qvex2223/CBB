---
name: hunt-invariants
description: "TRIGGER — the target moves money, quota, entitlement or workflow state, and the question is whether you can make something impossible happen: a negative balance… SKIP — cases owned by hunt-idor, bb-methodology go there."
routing: "TRIGGER — the target moves money, quota, entitlement or workflow state, and the question is whether you can make something impossible happen: a negative balance, a double-applied refund, a discount larger than the cart, a revoked share that still opens, a cancelled order that transitions again. SKIP — the bug is object access rather than object state (hunt-idor); the bug is a class with payloads (use that hunt-* skill); you are still mapping surface (bb-methodology)."
sources: operator
report_count: 0
---

# hunt-invariants — hunt the property, not the class

## Why this is where the business-logic money is

A class-based hunt asks "is there XSS here". An invariant hunt asks something
that pays better: **"can I make the application do something that must never
be true?"** Almost every high-payout business-logic bug is a broken invariant,
and none of them have a payload list, because they are properties of *this*
application's money and state.

The other reason: invariants are **falsifiable and non-ambiguous**. "Refund
exceeds payment" is either true of the ledger or it is not. There is no
"maybe the sink is safe" grey zone, which is exactly where Low-severity
reports get closed as N/A.

## The invariants

Generated for the surface at hand by `engine/anomaly.py`, filtered to what the
manifest actually shows. The complete list:

| Invariant | Statement | Probe |
|---|---|---|
| `balance-never-negative` | a balance is never driven below zero | concurrent or boundary debit; read balance back |
| `no-double-spend` | one-time value applies exactly once | replay the apply with the same idempotency key; verify ledger |
| `refund-le-payment` | refunded never exceeds paid | partial then full, or two partials past the total |
| `no-access-after-revoke` | revoking takes effect on the next request | reuse the old token/scope after revoke |
| `total-equals-lines` | total equals the sum of line items | mutate a line after the total is set; re-read |
| `discount-le-subtotal` | a discount never exceeds what it discounts | stack, negative or oversized discount |
| `terminal-state-is-terminal` | cancelled/refunded/settled do not move again | repeat the transition on a terminal object |
| `ownership-survives-mutation` | owner/tenant is never a client-side write | write `owner_id` on an update; read as the old owner |

### Identity, linking and grants (added 2026-12-12)

The rows above ask a ledger whether it can be made inconsistent. These ask the same
of an identity broker, and in the 2026-11/12 disclosure corpus that was the
highest-paying single family — PORTA paid 33 bugs on one broker, Homebox
(CVE-2026-144598) auto-linked an OIDC identity by email address with
`HBOX_OIDC_VERIFY_EMAIL=false`, and two of these rows were proven in this workspace.

| Invariant | Statement | Probe |
|---|---|---|
| `unverified-email-cannot-link` | an unverified IdP email never links to an existing account | register at the IdP with the victim address, leave it unverified, finish the login, read which account the session lands on |
| `linking-key-is-issuer-sub` | linking keys on issuer+sub, never a fallback lookup by email/phone/username | log in twice with one email under two different `sub` values; both landing on one local account means the key is the address |
| `granted-scope-equals-requested` | a token carries the scopes asked for and no others | mint with a narrow `scope=`, then read the token's own scope list off introspection/consent, not off the request |
| `revocation-survives-a-remint` | revoking stays revoked when the same flow runs again | revoke, then re-fire the original mint; grade on the re-fire, never on the first 200 |
| `auth-cache-expires-with-the-token` | a cached decision never outlives the credential it was made for | act once to populate the cache, let `exp` pass or revoke, repeat the same call inside the cache window |
| `fail-closed-under-exhaustion` | a limit, timeout or deadline denies and never falls back to a trusted branch | drive the documented limit on our own account and read what the refusal says |
| `anonymous-caller-adds-no-secret` | a proxy or token endpoint never attaches a credential the caller did not present | call the proxied route with no credential; read whether the upstream answer is authenticated |

**Declare `**Class:** idor` on an item from this block.** `engine/class_proof.py` has no
`oauth` or `sso` rule, so an item titled as an SSO bug is graded "not checked" and passes
the gate saying nothing. The oracle these rows actually need is IDOR's — **two identities
in one spec** — because every one of them is proven by showing that identity A's request
reached identity B's state. `granted-scope-equals-requested` and
`fail-closed-under-exhaustion` are the two exceptions: their oracle is the server's own
read-back of what it granted (`**Class:** secret_exposure` when the extra scope reads
data, otherwise state the oracle in the write-up).

`fail-closed-under-exhaustion` is the one row with a blast-radius problem. Drive the limit
on our own account, our own object, one connection at a time; the moment the pressure could
reach another user or the host's availability, stop and park it `**Park:** availability`.
Proving the fallback branch exists is the finding — exhausting the service is not.

## The probe shape, always the same

```
1. reach a known state          (create/read; note the ids and the balances)
2. attempt to break the invariant   (ONE thing — boundary, replay, reorder, race)
3. READ THE STATE BACK               ← this step is the point
4. if the invariant broke, capture the ledger/object evidence
```

Step 3 is where PoCs die. A 200 on step 2 proves nothing. If you cannot read
the state back, the finding is **unproven** and stays a draft — see the
"write-only API" rule: give triage exact ids and timestamps so they can verify
internally, or the report gets closed.

## Running it

```
python3 engine/anomaly.py manifest.json --format md --engagement <name>
```

Read the `invariants` section. Each row carries `not_a_finding_until`: the
state was read back after the probe and the invariant was actually violated.

For the money ones, `engine/workflow_graph.py` is the co-pilot — it derives the
business-state transitions and, with `--responses <engagement>`, attaches the
**real object ids** the target has already handed back. A hypothesis with real
material behind it outranks the same hypothesis with a `{{OBJECT_ID}}`
placeholder, because only one of them can be fired this session.

## Severity discipline (this is where inflation happens)

The safety floor is not a dial. An invariant that broke in a test mode, on a
sandbox amount, or that needs a second user's identity to demonstrate is
**not** automatically High.

- Rank by **victim impact**, not by what you managed to write. A proven
  unauth registry write that harms nobody is still not a High.
- "Primitive confirmed, impact inferred" stays unsubmittable. Pull data or
  perform an action that matters, or drop it.
- Never submit Low/Info — keep hunting instead.
- A boundary value that produced a weird number but no state change is an
  observation, not a finding.

## Races and concurrency

`no-double-spend` and `refund-le-payment` are the race-shaped ones. Rules that
keep a race report from being closed:

- the **smallest authorised parallel pair** — two requests, not two hundred.
  Anything else is DoS-shaped and out of policy.
- state the invariant first ("one redemption per voucher"), then show it
  applied twice, then the ledger showing both.
- rate-limit bypass and race without business impact are rejected by most
  programs; check `Targets/<name>/scope.md` before spending a session on one.

## Chaining

A broken invariant is often only half of a finding. `/chain` it:

- broken discount + missing auth on the checkout endpoint → unauth free order
- double-refund + webhook replay → money out of thin air
- terminal-state re-entry + a notification trigger → secondary fraud

Read `/chain`'s A→B table before closing the thread. A broken invariant found
and parked as Low is exactly the case that table exists for.

## What this is not

Not a licence to move real money, ship real goods, or affect other users.
Minimal PoC only — if a check could affect another user or availability, stop
and get program approval first. And not a substitute for the class skills once
the broken invariant has a class name.

---

## Invariant — revocation is total

*Every grant that depended on a relationship ends when the relationship ends.*

Break it by moving the object rather than the identity. Trust keyed on a permanent object id
(`repo_id`, `project_id`, `source_id`) outlives a change of owner, because the revocation path
walks the owner's current objects and the dispatch path loads the object by id
(CVE-2026-118535). The same shape covers access revoked from a collaborator while a fork, a
cached clone or a server-emitted parameter still reaches the private source (CVE-2026-123009).

The test is one sentence: **after the grant is gone, fire the request again.** Not the UI — the
app's own API, with the credential that should no longer work.

**SKIP** — `api-security` carries the transfer walkthrough; `hunt-idor` carries the mutation.

