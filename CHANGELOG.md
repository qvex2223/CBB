# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning is loosely [SemVer](https://semver.org/) at the bundle level.

## [Unreleased]

### Added
- **Eleven request-economy methods, as eight `cbh` commands.** `cbh passive-authz`
  (`engine/passive_authz.py`) reads authorization oracles out of history already
  captured — canary crossings, anonymous writes, existence oracles, a RETEST list —
  at 0 requests; `cbh policy` (`engine/policy.py`) writes the per-feature
  authorization policy a sweep is graded against; `cbh rarity`
  (`engine/response_rank.py`) ranks many similar responses, corpus files included,
  rarest-first and share-normalised across unequal groups; `cbh coverage`
  (`engine/coverage.py`) prints the request dimensions never moved, and records a
  pass with no findings and no attribution as `unattributed` rather than saturation;
  `cbh variants` (`engine/variants.py`) queues a CONFIRMED bug's siblings as leads;
  `cbh features` (`engine/feature_signal.py`) turns the programme's own changelog
  into a priority; `cbh reflect-map` (`engine/reflection_context.py`) maps where an
  input lands and what survives before any payload; `cbh param-discover`
  (`engine/param_discovery.py`) finds hidden parameters, headers and JSON keys in
  bisected batches; `cbh js-recon` (`engine/js_recon.py`) walks webpack/vite/Next
  lazy chunks. Documented in `AGENTS.md`, `docs/orchestrator.md`, `bb-methodology`
  (PART 2.5), `api-recon`, `web2-recon`, `hunt-idor`, `hunt-dom` and
  `hunt-differential`. Tests: `tests/test_newmethods_fixes_2026_12_15.py` plus the
  per-module suites.
- **`cbh dedup <finding.md>` (`engine/dedup.py`) — same-run duplicate check.**
  The external half of Gate 2 (Hacktivity/GitHub/changelog) already existed;
  this is the self-dedup half: compares a finding against its engagement
  siblings + `submissions.txt` on normalized endpoints (version segments
  collapsed, one-segment prefix families matched), class keywords and CWE.
  Exit 1 = LIKELY_DUPLICATE (same endpoint family + same class), 2 =
  POSSIBLE_DUPLICATE (overlap real, identity unresolved), 0 = clean.
  Uncertainty never resolves to a clean NOT_DUPLICATE. Wired into `/validate`
  Gate 2 and documented in `docs/cbh-cli.md`. Tests: `tests/test_dedup.py`.
- **PARK — the third triage verdict** (`triage-validation`, `/triage`,
  `/validate`, `/pickup`): primitive proven + exactly ONE named prerequisite
  unresolved + conditional Medium+ → `<finding>.park.md` with acquisition
  plan and stop condition, instead of a KILL that loses a near-finding or a
  report that ships N/A. `/pickup` lists park files first — a parked
  primitive with a fresh lead is the cheapest Medium+ in the session.
- **The owned-account trap** (`triage-validation`, `/triage`, `/validate`,
  `hunt-idor`, `report-writing`): cross-account findings have TWO
  preconditions — authz broken (proven by the A→B replay) and identifier
  delivery (an attacker who owns only their own account can learn the
  victim's ID: enumerable, or leaked in an attacker-reachable place). Owning
  both test accounts proves only the first. The report template now carries
  a "victim ID delivery" line in its Setup block so the assumption is stated
  in every cross-account report.
- **API versioning bypass** (`hunt-auth-bypass` § Function-Level Access
  Control): replay every version-marked shape across `/v1..vN`, unversioned,
  header/query and `vnd.*.vN` variants — including write verbs — even when
  recon only ever showed one version; older versions keep weaker authz and
  extra fields.
- **Disruptive-tail ordering** (`/hunt` step 4.5): cross-account and
  reversible checks first; logout/revocation/reset/race/OTP-counter tests
  LAST; two identities → A stays the clean control, B takes the abuse; a
  concrete stop-signal list (429, Retry-After, captcha step-up, unexpected
  401, lockout email) marks the class partial instead of waiting out a
  cooldown.
- **Browser-backed retry for challenged shapes** (`/hunt` step 3,
  `hunt-dispatch`): 403/WAF/captcha/login-HTML on an API shape is challenge
  evidence, not a dead endpoint — one retry through the authenticated browser
  context, both responses saved, else PARTIAL. The 401/403 line in the
  greybox cred preflight now says explicitly it judges the CREDS, not shapes.
- **Provenance line** (`/report`, `report-writing`): every report file ends
  with `Found by: <technique/session> · <date> · model: <provider/model>` —
  on multi-model engagements the only thing that says which hunting context
  to reopen when triage asks weeks later.

### Changed
- **The XSS class oracle needs the oracle's nonce, executed, on the target origin**
  (`engine/class_proof.py`). It used to pass on any file whose suffix or name looked like a
  browser artifact — a 6-byte `.png` stub, an empty `console.json` — so `javascript:` typed
  into the address bar, an operator's `console.log`/`evaluate`, and a dialog on about:blank
  or a sandbox domain all read as execution. Now `class_proof.py --xss-nonce <finding.md>`
  mints `cbhx-<hex>` beside the finding (with the target origin), and the gate passes only
  on a dialog event carrying it on that origin, or a call home carrying it (oob-responder
  hit, HAR entry) whose Origin/Referer is that origin. Screenshots are report material, not
  the oracle. Existing XSS findings need one re-run with the nonce. Tests:
  `tests/test_class_proof_xss.py`.
- **Rate-limit carve-out** (`triage-validation`, `/triage`, `/validate`):
  a missing/bypassable rate limit stays a hardening miss (kill) UNLESS
  unthrottled guessing itself extracts value — low-entropy gift-card/promo
  code spaces, password/OTP true-false oracles — in which case the missing
  throttle IS the finding and stands alone, no chain needed. Bar: a real hit
  or enumeration-rate × code-space math. Cross-links the `bugcrowd-reporting`
  "password-disclosure oracle" worked example.
- **`hunt-idor` methodology steps 4 and 10**: replay BOTH directions (B→A and
  A→B — asymmetric tenant/role checks hide the finding from one direction),
  and document identifier delivery in the differential.
- **Same-run deduplication standard** (`/report`, `report-writing`,
  `/validate` Gate 2): duplicates are decided by vulnerability identity —
  same root cause + same fix = one report even across endpoints; different
  backend control/tenant boundary/fix = two reports even on one endpoint;
  regression = reopen, not duplicate; material unique facts fold into the
  canonical (they may raise its severity).
- Methodology imports adapted from
  [mdpsec/bug-bounty-hunting-prompts](https://github.com/mdpsec/bug-bounty-hunting-prompts)
  (MIT) — the triage-bucket/coverage/dedup discipline; our enforcement layer
  (`scope.py`, `pacing.py`, `vectors.py`) keeps doing what their prose
  promises.

### Fixed
- **sweep's principal-swap axis was judged inverted** (`engine/sweep.py`). It shared the
  identity-headers rule ("a changed body is the lead"), so B reading A's object
  byte-for-byte came back clean and an owner-scoped endpoint returning B its own row came
  back as the lead. Now: A's canary in B's answer is `CANARY-CROSSED`, the same non-trivial
  answer is `PRINCIPAL-SAME-ANSWER`, a different body or a denial is clean. identity-headers
  is unchanged. Canaries come from the new `cbh accounts seed <name> [--slot A|B]
  [--put URL --field F] [--verify URL]` (`cbh-c-<account>-<hex>`, kept on the account's
  identity.json row; the write is gated by `allow_write_probes`) and reach sweep through
  `--canary-a/--canary-b` or env `CBH_CANARY_A/B`. class_proof's idor oracle now needs the
  victim's data or canary in another identity's answer; two identities that both merely
  asked (owner 200 beside attacker 403) no longer pass. Tests:
  `tests/test_sweep_principal_swap.py`, `tests/test_accounts_canary.py`,
  `tests/test_class_proof_idor.py`.
- `hunt-auth-bypass/SKILL.md` contained a literal NUL byte (a control-char
  example written raw instead of escaped) — grep/Read treated the file as
  binary. Replaced with the escaped `\x00` spelling.
- `scripts/refresh-cve-index.py` **KEV vendor scope descoped to match the web edition fork.**
  `IN_SCOPE_VENDORS` still carried Cisco/Citrix/F5/Fortinet/Palo Alto/Pulse Secure/Ivanti/
  SonicWall/VMware from the pre-fork upstream bundle — vendors with **no corresponding
  `hunt-*` skill** since the "web edition fork" change above removed `enterprise-vpn-attack`
  and `vmware-vcenter-attack`. Every weekly refresh was reporting ~70 unactionable
  infra-appliance gaps. Also added `VENDOR_PRODUCT_FILTER` for conglomerate vendors
  (Microsoft, Oracle, Adobe) so a vendor-name match no longer pulls in unrelated
  Windows/Office/Defender/Acrobat CVEs alongside the actual web-app products
  (SharePoint/Exchange, WebLogic/E-Business Suite, ColdFusion). 180-day gap count:
  73 → 22, now all web-app-relevant. Regenerated `docs/cve-coverage.md`.
- `hunt-dispatch`: fingerprint step now runs a version-specific CVE check inline the
  moment a banner returns an exact product version, instead of only on-demand via
  `/intel` — most in-scope KEV entries for this stack are exact-version n-days
  (SharePoint deserialization, WordPress core SQLi, ColdFusion path traversal), so a
  version match is higher-signal than waiting for the generic `hunt-*` set.

### Changed — web edition fork
- **Scoped the bundle down to web application pentest only.** Removed 17 non-web skills
  (enterprise identity: `m365-entra-attack`, `okta-attack`; cloud/infra: `cloud-iam-deep`,
  `hunt-cloud-misconfig`, `hunt-k8s`, `hunt-cicd`, `enterprise-vpn-attack`,
  `vmware-vcenter-attack`; Web3: `web3-audit`, `meme-coin-audit`; mobile: `apk-redteam-pipeline`;
  red-team: `redteam-mindset`, `redteam-report-template`, `mid-engagement-ir-detection`,
  `supply-chain-attack-recon`; OSINT: `offensive-osint`, `osint-methodology`) and the
  `/web3-audit` command. **71 → 54 skills, 15 → 14 commands.**
- `hunt-dispatch` rewritten as a WAPT-only loader; `/hunt` collapsed to a single web track
  (removed the Red Team branch). Regenerated `cbh/data/skill_index.json` and `docs/skills.md`.
  Updated all docs, plugin manifests, and tags to the web scope.

### Added
- **Claude Code plugin marketplace** — `.claude-plugin/marketplace.json` + `.claude-plugin/plugin.json`
  make the bundle installable natively: `/plugin marketplace add elementalsouls/Claude-BugHunter`
  then `/plugin install bughunter@elementalsouls`. Skills load namespaced under
  `bughunter:` and update on version bump. The `scripts/install.sh` copy method stays as a
  fallback. This is the convention used by Anthropic's own marketplaces and Trail of Bits.
- **Multi-harness install** — the 71 Agent Skills now run on **OpenCode, OpenAI Codex CLI, and
  Hermes Agent**, not just Claude Code. `scripts/install.sh` gains `--agents` (→ `~/.agents/skills/`,
  read by Codex + OpenCode), `--hermes` (→ `~/.hermes/skills/`), `--all`, and `--burp-mcp` (translates
  the existing Burp MCP into each harness's config via `scripts/setup_harness_mcp.py`; OpenCode JSON +
  Codex TOML + Hermes YAML written). Verified end-to-end on OpenCode, Codex, and Hermes
  (skills load + live Burp MCP connects). Slash commands, the plugin marketplace, and `hunt-dispatch`
  remain Claude-Code-only. New guide: `docs/multi-harness.md`.

### Fixed
- `hunt-ntlm-info`: quoted the `description` — it contained an unquoted `` `WWW-Authenticate: NTLM` ``
  (`: ` makes strict YAML parsers read a nested mapping). Claude/OpenCode/Hermes tolerated it; **Codex
  rejected it**. Surfaced by real multi-harness testing.

### Changed
- `install.sh --agents` **auto-truncates** descriptions > 1024 chars to ≤1024 in the `~/.agents/skills`
  (Codex) copy only — Codex hard-rejects longer ones; `~/.claude`/`~/.hermes` keep full descriptions.
  Affects the 3 aggregator router skills.
- `scripts/lint_skills.py` hardened: adds a YAML-safety check (catches unquoted-value-with-`: `, the
  `hunt-ntlm-info` bug class) and notes Codex's 1024 limit in the over-length message.

## [2.1] - 2026-06-05

### Added
- **20 new `hunt-*` skills** (community v3 expansion, #7 — thanks @muhsiindeniiz):
  `hunt-lfi`, `hunt-nosqli`, `hunt-deserialization`, `hunt-cors`, `hunt-host-header`,
  `hunt-open-redirect`, `hunt-brute-force`, `hunt-session`, `hunt-ldap`, `hunt-nextjs`,
  `hunt-nodejs`, `hunt-dom`, `hunt-websocket`, `hunt-grpc`, `hunt-laravel`,
  `hunt-springboot`, `hunt-k8s`, `hunt-cicd`, `hunt-source-leak`, `hunt-tls-network`.
  **51 → 71 skills**, 28 → 48 hunt modules.
- **CI skill-linter** (`scripts/lint_skills.py` + `.github/workflows/skill-lint.yml`) —
  validates every `SKILL.md` (frontmatter, `name`, description/body length per
  `CONTRIBUTING.md`) and scans for leaked secrets + client/engagement identifiers via a
  SHA-256 denylist (plaintext names never enter the repo).
- **Community infrastructure** — issue templates (bug / new-skill proposal / false-positive),
  PR template, `CODEOWNERS`, `FUNDING.yml`, `CHANGELOG.md`.
- **Docs site** — GitHub Pages site under `docs/` (just-the-docs + search), an
  auto-generated searchable [skill catalog](docs/skills.md) (`scripts/gen_skill_catalog.py`),
  and a README Quickstart.
- **Sponsor** — Atlas Cloud (theme-adaptive logo in README + `FUNDING.yml`).
- `hunt-auth-bypass`: new **Function-Level Access Control (Broken Authorization)** section.
  `hunt-subdomain`: Azure App Service takeover fingerprint.

### Fixed (security — closes #13)
- **Path traversal** in `cbh recon` and **arbitrary file write** via `cbh report --out` —
  both now enforce real path containment (ancestry check, not a bypassable prefix match).
- **Shell injection** in the `hunt.sh` engagement scaffold (an unquoted heredoc expanded
  `$target`) — neutralized via quoted heredocs + `printf`.
- **Q5 gate logic** — a finding labeled "duplicate" no longer wrongly passes the novelty gate.
- **TLS** — loud warning when `--proxy` disables certificate verification.

### Changed
- Skill descriptions scoped so dedicated skills own dispatch (`hunt-cors`, `hunt-k8s`,
  `hunt-cicd`) — descriptions only, bodies untouched (#12).
- Metrics synced across README, banner, and catalog to 71 skills / 48 hunt modules. The
  disclosed-report count is held at the curated **681** (not inflated by the new skills'
  uncited `report_count` values).
- `.gitignore` excludes the maintainer-only plaintext denylist override
  (`scripts/.identifier-denylist.local`).

## [2.0] - 2026-05-25

### Added
- Report-curation pass: 574 → **681 disclosed-report patterns** across 24 vulnerability classes.
- 5 previously-missing attack surfaces covered; 0 zero-report skills remaining.
- 29 A-to-B chain examples and `ENGAGEMENTS.md` scaffolding.
- Enterprise platform attack matrices (M365/Entra, Okta, SharePoint, vCenter, SSL-VPN, APK, supply-chain).

### Changed
- Top-3 trigger-match concentration rebalanced (81.2% → 68.4%) for better skill routing.

## [1.x]

- Initial public release: 51 skills + 15 slash commands, vendored foundation from
  `shuvonsec/claude-bug-bounty`, Burp MCP integration, recon pipeline.

[Unreleased]: https://github.com/elementalsouls/Claude-BugHunter/compare/v2.1...HEAD
[2.1]: https://github.com/elementalsouls/Claude-BugHunter/compare/v2.0...v2.1
[2.0]: https://github.com/elementalsouls/Claude-BugHunter/releases/tag/v2.0
