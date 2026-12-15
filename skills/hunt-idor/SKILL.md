---
name: hunt-idor
description: "TRIGGER — an endpoint takes a user-controllable identifier (numeric ID, UUID, filename, order/invoice number) in a URL, body… SKIP — cases owned by hunt-graphql, hunt-business-logic go there."
routing: "TRIGGER — an endpoint takes a user-controllable identifier (numeric ID, UUID, filename, order/invoice number) in a URL, body, or header and returns or modifies data scoped to a user or tenant. SKIP — hunt-graphql once the identifier is a GraphQL global ID / `node()` argument; hunt-business-logic once access is technically authorized but the *logic* (price, quantity, workflow state) is what's actually broken, not the object reference."
sources: github, hackerone_public
report_count: 26
---

## Crown Jewel Targets

**Why IDOR pays big:**
- Direct access to other users' data without authentication bypass — clear, demonstrable impact
- Chains easily with privilege escalation, financial fraud, and account takeover
- Affects virtually every application with user-owned resources

**Highest-value asset types (by payout potential):**

| Asset Type | Why It Pays |
|---|---|
| Financial documents / billing APIs | PII + financial data exposure (Shopify, Uber, PayPal) |
| Private repositories / source code | IP theft, critical data loss (GitHub) |
| User messages / DMs | Privacy violation at scale (Reddit) |
| Account management endpoints | User addition, deletion, privilege escalation (PayPal, Mozilla) |
| Business/org administration | Cross-tenant escalation, employee PII (Uber) |
| Content moderation/admin actions | Operational sabotage (Reddit mod logs) |

**Programs that pay most for IDOR:**
- Platforms with multi-tenancy (SaaS, B2B tools)
- Fintech and payment processors
- Social platforms with private content
- Developer tools with org/repo isolation

---

## Attack Surface Signals

**URL patterns that scream IDOR:**
```
/api/v1/users/{id}/
/api/v*/orders/{order_id}
/invoices/download?id=
/reports/{uuid}/
/messages/{thread_id}
/admin/orgs/{org_id}/members
/migration/{migration_id}/files
/graphql (query params with IDs)
/api/business/{business_id}/
/vouchers/{voucher_id}/policy
```

**Response header signals:**
- `Content-Type: application/json` on endpoints accepting raw IDs
- No `X-Frame-Options` or CORS misconfigs paired with ID params
- `Authorization: Bearer` tokens that are user-scoped but hit org-level resources

**JavaScript source patterns:**
```javascript
// Look for hardcoded or interpolated IDs in JS
fetch(`/api/v1/users/${userId}/profile`)
axios.get('/invoices/' + invoiceId)
graphql query { billingDocument(id: $docId) }
// Redux/state stores exposing foreign IDs
state.currentUser.organizationId
```

**Tech stack signals:**
- GraphQL endpoints (query-based IDORs are often missed)
- REST APIs with sequential integer IDs (most vulnerable)
- UUIDs that are predictable or leaked in other responses
- Multi-tenant SaaS apps with `org_id`, `account_id`, `business_id` params
- Mobile apps (Burp the APK — mobile APIs often skip authorization checks)

---

## First, the record you already have: `cbh passive-authz --engagement <eng>`

0 requests. It reads captured history (audit trail, HAR, Caido) for canary crossings,
anonymous writes, existence oracles and same-object answers, and prints a RETEST list of the
exact exchanges worth re-firing as a second principal. Two rules it enforces, so a lane does
not chase them: a canary the request ITSELF sent is an echo, not a leak, and an object an
anonymous caller reads 2xx is `public_object` — ownership was never the boundary there, so
the claim to prove is unauthenticated exposure, not a crossing. Write the boundary down with
`cbh policy draft` once you know it, and `cbh policy check` grades every later sweep against it.

## Step-by-Step Hunting Methodology

1. **Map all object references in the application**
   - Browse every feature authenticated as User A
   - Capture all requests in Burp Suite
   - Filter for requests containing: `id=`, `_id=`, `uuid=`, `/v1/{noun}/{id}`, query params with numeric/UUID values

2. **Enumerate ID types**
   - Sequential integers → enumerate ±1, ±100
   - UUIDs → check if they appear in other responses or JS files
   - Hashed IDs → check if leaked in public endpoints, metadata, or GraphQL introspection

3. **Create two separate accounts (same privilege level)**
   - User A: resource owner
   - User B: attacker account
   - Log all IDs belonging to User A while authenticated as User A
   - **Plant a canary in each:** `cbh accounts seed <A> --slot A --field <private field>`
     (and `--slot B` for B) mints `cbh-c-<account>-<hex>`; put it in a field only that
     account sees (bio, address line 2, a note) and `--verify <url>` reads it back. Then
     `cbh sweep … --axes principal-swap` reports **CANARY-CROSSED** when A's canary is in
     B's answer, and an owner-scoped endpoint that returns B its own row stays clean.
     The IDOR gate (`class_proof`) wants the same thing in the PoC: the victim's canary
     (or a value only the victim has) in the attacker arm's answer.

4. **Replay User A's resource IDs as User B**
   - Replace session cookie/token with User B's credentials
   - Send identical requests referencing User A's object IDs
   - Test ALL HTTP verbs: GET, POST, PUT, PATCH, DELETE on each endpoint
   - **Replay BOTH directions — B→A *and* A→B.** Asymmetric authorization is
     common: tenant scoping that validates only one role direction, B2B flows
     where the customer side is checked but the vendor side is not, or
     per-plan gates that differ between account tiers. A one-directional pass
     is a half-closed matrix — the reverse direction often holds the finding
     the first one hid.

5. **Test cross-tenant/cross-org scenarios**
   - Create accounts in separate organizations/businesses
   - Test if Org B's session can reference Org A's IDs
   - Pay special attention to admin/management endpoints

6. **Test GraphQL specifically**
   - Run introspection: `{ __schema { queryType { fields { name } } } }`
   - For every query/mutation taking an `id` argument, substitute another user's ID
   - Test both queries (read) and mutations (write/delete)

7. **Test write/destructive operations, not just reads**
   - Can User B DELETE User A's resources?
   - Can User B MODIFY User A's content?
   - Can User B ADD themselves to User A's account?

8. **Chain IDORs together**
   - Use one IDOR's leaked data (org IDs, user IDs) to fuel the next
   - IDOR → leaked ID → second IDOR → privilege escalation

9. **Test state-changing edge cases**
   - Expired tokens/invites that can still be accepted
   - Race conditions on resource IDs
   - Indirect references: `?sort=id` or `?filter[user_id]=`

10. **Document the exact differential**
    - Confirm User B has NO legitimate access to User A's resource
    - Screenshot/log the 200 OK vs expected 403/404
    - **Record how an attacker obtains the victim's identifier** (Owned-Account
      Trap, `triage-validation`): sequential/predictable range, or the exact
      endpoint / JS bundle / error / redirect it leaks from. Owning account A
      is a test harness, not a delivery source — the mechanic (B reaches A's
      object given its ID) and the delivery (an outsider can learn that ID)
      are two separate preconditions, and a report needs both. High-entropy
      UUID with all leak sources exhausted = the finding dies at triage; one
      untested leak source = park it (`<finding>.park.md`), don't report it.

---

## Payloads, detection patterns and chains

`references/payloads-and-chains.md` — the identifier/encoding payload table, the detection patterns, and the senior chain compositions (IDOR to ATO, to mass assignment, to a tenant crossing). Read it before writing the first request shape.

## Common Root Causes

1. **Missing ownership check in ORM queries**
   ```javascript
   // VULNERABLE: fetches any record
   const invoice = await Invoice.findById(req.params.id);
   
   // SECURE: scopes to authenticated user
   const invoice = await Invoice.findOne({ _id: req.params.id, userId: req.user.id });
   ```

2. **Authorization at the route level, not object level**
   - Developer checks "is user logged in?" but not "does this user own this object?"
   - Middleware confirms authentication; individual handlers skip ownership validation

3. **Trusting client-supplied IDs in request bodies**
   - Mobile apps or SPAs send `org_id` in POST body; server uses it directly without verifying caller belongs to that org

4. **GraphQL resolvers without field-level authorization**
   - Query resolvers fetch by ID from database without checking if the requesting user has permission
   - Especially common when resolvers are auto-generated from schema

5. **Inconsistent authorization across HTTP verbs**
   - GET endpoint is protected; POST/DELETE on same resource path is not
   - Common in APIs built incrementally by different developers

6. **Indirect references exposed via related objects**
   - Object A (accessible) contains a reference to Object B (should be private)
   - Developer only protects direct access to B, not indirect references through A

7. **Race conditions and state-based IDORs**
   - Authorization checked at creation time, not at access time
   - Invites/tokens remain valid after the granting permission is revoked

8. **Multi-tenant isolation failures**
   - Developers implement per-user access control but forget cross-org boundaries
   - `user_id` check present; `org_id` / `tenant_id` check absent

---

## Bypass Techniques

**Defense: UUIDs instead of sequential integers**
- Bypass: UUIDs often leak in other API responses, notification emails, webhooks, GraphQL queries, or JS source
- Technique: Harvest UUIDs from accessible endpoints, then replay against restricted ones

**Defense: Indirect/hashed object references**
- Bypass: Decode the hash (often base64 or simple obfuscation), or find the original ID in another response
- Technique: `echo "dXNlcl8xMjM0NQ==" | base64 -d` → `user_12345`

**Defense: Short-lived tokens per resource**
- Bypass: Tokens sometimes reusable across users if server only validates token format, not binding
- Technique: Use your own token to access another user's resource ID

**Defense: Rate limiting on enumeration**
- Bypass: Slow enumeration (1 req/5s), use distributed IPs, or exploit non-enumeration IDORs (you already know the target's ID from another leak)

**Defense: Checking `user_id` in WHERE clause**
- Bypass: Check if the same endpoint exists at a different API version (`/v1/` vs `/v2/`) — authorization logic is often version-specific
- Technique: Check JS bundles for older API version calls

**Defense: CORS restrictions**
- Bypass: IDOR doesn't require cross-origin exploitation — you're testing API endpoints directly with your own session

**Defense: "Opaque" references via server-side sessions**
- Bypass: Look for any endpoint that *returns* the internal ID, then use it elsewhere; APIs often expose IDs in `Location` headers, error messages, or metadata

**Defense: Parameter filtering/WAF on common patterns**
- Bypass: Try nested JSON `{"data": {"id": "VICTIM_ID"}}`, HTTP parameter pollution `?id=own_id&id=victim_id`, or parameter name variations `user_id`, `userId`, `uid`, `account`

---

## A refusal is a response — read its body

HackerOne #3862641 ($15 000, disclosed 2026-12) is one request: a report endpoint
answered `422 You do not have the appropriate access to this resource` **and
serialized the private report in the same body**. The authorization check ran, the
answer was "no", and the handler still rendered the object it had already loaded —
error-first serialization composing the model into the envelope.

So a 4xx is never logged as "blocked" on its byte count alone. On every refusal:

- **Read the body.** A denial carrying `title`, `owner`, `created_at`, `amount`,
  `members` — content keys, not envelope keys (`error`, `code`, `message`,
  `detail`) — is the finding, and the status line is cosmetic.
- **Compare it against the family.** The same route's refusals are normally one
  constant. A refusal that departs from that constant loaded something the others
  did not. `cbh denial-scan` does this over every refusal already in the corpus —
  zero new requests — and ranks what carries an object, a PII key the family does
  not always carry, or a body that departs from its family's size.
- **Fire the two arms that name it.** The same request as the second identity, and
  the same request with an invented id. If the real id's denial is fatter than the
  invented id's, the denial is reading the object. That is the IDOR oracle, on a
  4xx.
- **A richer error is itself the comparison axis.** Verbose on one id, terse on
  another, is an existence oracle at minimum — see `hunt-differential`.

## A 404 Does Not Close The Lead

A direct read answering `404` is routinely written up as "no access" and the lead is closed. It
is not evidence of absence: the same object can be fully readable through a **nested reference**,
because the server resolves that reference itself and copies the result into an object you own.

**The shape.** A create/update call takes a field naming another object — `reply`, `parent`,
`parent_id`, `in_reply_to`, `source_id`, `copy_from`, `template_id`, `duplicate_of`, `import_from`.
The handler looks that object up to populate the new one, and the lookup is scoped by the
reference's own key instead of by the caller's tenant. You never touch a route belonging to the
victim, so route-level authorization never fires.

**Worked example — CVE-2026-126338 (Gitea, High, fixed 28.4.0).** `createCodeComment` queried
comments by `ReviewID`, `Line`, `TreePath` and `Type` and by **nothing else** — no `IssueID`, no
`RepoID` — then copied the first match's `Patch` and `CommitSHA` into the attacker's own comment.
The web form field is `reply`; the leaked JSON fields are `diff_hunk` and `commit_id`. A direct API
read of that same review answers the attacker `404`.

**The oracle, on an id you already hold.** Three states, and the middle one is the useful one:

| response | meaning |
|---|---|
| `200` with foreign content in your object | hit |
| `500` | the referenced object exists but your path/line/key does not match inside it |
| `404` | no such reference id |

A `500` is therefore a positive existence signal, not an error — the same inversion as
`404-can-carry-zero-information`.

**DO NOT ENUMERATE THE REFERENCE ID.** Two requests per guess, and in the worked example the ids
are one instance-wide auto-increment sequence that does not reveal which tenant an id belongs to,
so a sweep cannot be aimed at a chosen victim and is pure ban bait. This vector is for an id you
**already have** from your own surface: an export, a share URL, a denial body, a notification, a
JS bundle, a sibling tenant you own.

**Where to look first.** Any field whose name implies the server will fetch something; any
create call whose response contains data you did not send; a `diff`, `excerpt`, `preview`,
`snippet` or `quote` field on a child object.

**Forensic marker, if you have DB access on your own instance:** a child row whose parent id
belongs to a different parent scope. That is the detection rule an operator can run.

**SKIP** — `hunt-graphql` when the nested reference is a global id or a `node()` argument;
`hunt-business-logic` when the copied value is a price or a quantity rather than someone else's
content.

---

## Parameters The Server Put There Itself

A parameter you did not send is trusted more than one you did, because the code that reads it
back assumes it wrote it. Census every parameter that appears **only** in a `Location` header —
never in your request — and re-send it on the route the redirect pointed at.

**Worked example — CVE-2026-123009 (Gitea, High 7.7, fixed 28.4.0).** The submit-to-fork flow
redirects a user who can read but not write into their own fork's editor, and the server's own
redirect carries `?from_base_branch=<branch>` (`services/context/repo.go:241-244`). The handler
reads it as `ctx.FormString("from_base_branch")` (`routers/web/repo/editor.go:136`) — no binding,
no validator. A non-empty value sets `commitToNewBranch`, which skips the protected-branch guard
and leaves only `CanMaintainerWriteToBranch`, and that resolves against **the fork the request
targets** — attacker-owned — so it short-circuits true. The value then drives a base→fork push.
The attacker never touches a route on the base repository.

**The asymmetry to look for in source.** In the same codebase `new_branch_name` carries
`binding:"GitRefName;MaxSize(100)"`, while `from_base_branch` is not a form-struct field at all,
so it never enters binding. A parameter that exists only in a redirect is exactly the parameter
nobody wrote a validator for.

**A 400 is not a failure.** In the disclosed case the push runs *before* the stale-commit check,
so a request rejected with `400` has already created and populated the branch. Never read a 4xx
as "the mutation did not happen" — go and read the object.

**How to census it.** From the response corpus, not by sending more: diff each `Location` value
against the query you sent and list the parameters that are new. Then, for each, re-send it on
the redirect target while your grant on the *source* object is absent or revoked. The paid
question is not "is it reflected" but "who was it checked against".

**Declare it** `**Class:** redirect-param` so the funnel ranks it as the authorization failure it
is rather than at the open-redirect band.

**SKIP** — `hunt-open-redirect` when the parameter controls where the browser goes rather than
which object the server reads; `hunt-cspt` when the value lands in a same-origin fetch path.

---

## Where the check lives vs where the object is used

Two shapes that a per-route IDOR sweep misses, because the id itself is legitimately yours:

- **Object-type confusion.** An id of one TYPE you own on a sibling type's route: a view id on the
  table route, a folder id on the file route, a draft id on the published route, a comment id on the
  post route (Budibase GHSA-p5gp-4j5q-985c). The authorization lookup resolves the id as type A;
  the handler then acts on it as type B, whose own check never ran.
- **List vs export.** The list route applies the data-scope (department, tenant, owner) and the
  status filter (deleted, draft, unsubscribed, disabled); the export / download / archive / print /
  report / iCal route builds its own query without one of them (ELADMIN `/api/users/download`,
  Listmonk). Send the SAME filter to both and compare row COUNT and ids — never the contents of a
  foreign row.

## Gate 0 Validation

Before writing the report, answer all three:

1. **What can the attacker DO right now?**
   Be specific: "Attacker with a valid account can send a GET request to `/api/v1/invoices/{victim_invoice_id}` and receive the victim's full billing document including name, address, and payment amount — without any relationship to that account."

2. **What does the victim LOSE?**
   Map to CIA triad: confidentiality (data exposed), integrity (data modified), or availability (data deleted). "Victim loses confidentiality of private financial records" or "Victim's content is deleted by a third party" — vague answers fail.

3. **Can it be reproduced in 10 minutes from scratch?**
   - Two fresh accounts created ✓
   - Exact HTTP request documented with victim's ID ✓
   - 200 OK response showing victim's data (or confirmed state change) ✓
   - No reliance on pre-existing state or timing ✓
   
   If you can't demo it reproducibly, do not file the report.

---

## Real Impact Examples

**Scenario 1: Financial Data Exposure + Cross-Account Billing Fraud (Uber-style)**
An attacker discovers two related IDORs: one allows reading any organization's voucher policy configuration (exposing org IDs, employee email lists, and payment methods), and a second allows modifying voucher policies using those leaked IDs. Chained together, this enables the attacker to redirect charges to an arbitrary business account, expose employee PII across organizations, and take over invitation links — all without any elevated privileges beyond a basic user account. Impact: financial fraud + mass PII exposure across the B2B platform.

**Scenario 2: Private Repository Read via IDOR on Migration Endpoint (GitHub-style)**
A migration feature allows users to upload files to a migration job. The `migration_id` parameter is not validated against the authenticated user's ownership. An attacker creates their own migration, observes the ID format, and substitutes another user's private migration ID — gaining read access to source code files from private repositories they have no access to. Impact: complete confidentiality bypass for private intellectual property.

**Scenario 3: Account Takeover Chain via Message IDOR (Reddit-style)**
An attacker accesses another user's private message threads by substituting their `thread_id` in a messaging API endpoint. The response includes message content, metadata, and — critically — session or verification tokens sent via internal messages. The attacker leverages the token found in the messages to perform account recovery steps, escalating a read-only IDOR into full account takeover. Impact: complete account compromise of targeted users at scale.

---

## Related Skills & Chains

- **`hunt-auth-bypass`** — Object-level authorization failure plus route-level auth absence is the canonical IDOR-amplifier. Chain primitive: missing `req.user.id` scoping in ORM query + missing middleware on legacy `/v1/` route = unauthenticated cross-tenant data read via direct ID substitution → bulk PII dump without any session at all.
- **`hunt-ato`** — Profile-edit IDOR is the most direct path from "read someone's data" to "own their account." Chain primitive: `PATCH /api/users/{victim_uid}` accepts attacker's session + victim UID → set `email=attacker@evil.com` → trigger password reset → reset link arrives at attacker → full ATO without ever knowing victim credentials.
- **`hunt-graphql`** — GraphQL resolvers without field-level authorization are IDOR-by-default; introspection hands you the schema. Chain primitive: `__schema` introspection → enumerate every mutation accepting `id:` argument → substitute victim IDs across `updateUser`, `deleteOrg`, `transferBilling` mutations → mass IDOR fan-out from one introspection query.
- **`security-arsenal`** — Pull the IDOR Bypass Tables section for HTTP-parameter-pollution payloads (`?id=own&id=victim`), nested-JSON wrappers (`{"data":{"id":"VICTIM"}}`), and parameter-name variations (`uid`/`userId`/`user_id`/`account`) when the first direct substitution returns 403.
- **`triage-validation`** — Run the Pre-Severity Gate before claiming Critical on an IDOR that returns 200 but doesn't actually leak data (empty array, redacted fields, "access denied" in body with 200 status). The 200-but-no-data IDOR is the #1 N/A driver on H1/Bugcrowd.