# Working state

This file is the memory between agent sessions. Any agent, in any tool, reads it at the start of
a session and updates it after every build item and before it stops. Keep it short and current:
replace old content, do not append a diary. History lives in git, `docs/DECISIONS.md` and the
stage reports.

Last updated: 2026-12-21, Claude Opus 5.5 in Claude Code (VS Code extension).

## Where the work is

| Field | Value |
|---|---|
| Stage | 3 — product sign-in, products and roles, event catalogue and export |
| Brief | `docs/prompts/stage-3-prompt.md` |
| Phase | 2 (build) |
| Branch | `stage-3` |
| Last commit | The commit that adds this file: "docs: working state (docs/STATE.md) and AGENTS.md". Before it: `d0d8c78` docs: standing rules for every session (CLAUDE.md) and the roadmap |
| Pushed? | No. `stage-3` has never been pushed; it is pushed after the commits listed under "Next step" |
| Tests on last commit | `npm test` exit 0 (7 unit suites, no-outside-calls check on 55 files, type check). `npm run test:db` exit 0: 19 files, 226 of 226 tests, 5 SQL tests passed, catalogue check: 55 chain/action pairs, all in the catalogue |

## Phase 2 items

| # | Item | State |
|---|---|---|
| 1 | Migrations | Done, `c8bfe4a` |
| 2 | Operator commands and keys | Done, `777f8c7` |
| 3 | Token storage adapter | Done, `a19aec6` |
| 4 | Provider wiring behind the trusted-proxy setting | Done, `296c628` |
| 5 | Sign-in pages | Done, `bfe02fd`; fixed for real browsers in `59bb20a` (decision 108) |
| 6 | Entitlement, roles and claims | Done, `14da0f8` |
| 7 | Tenant API for roles | Done, `80df513` |
| 8 | Refresh and logout | Done, `dd4fb35`, fix `dbcfa13` |
| 9 | Event catalogue | Done, `38a26e8` |
| 10 | Audit read API and export | Done, `1eb2d9a` |
| 11 | Demo product | Done, `405e216` |
| 12 | Integration guide | Done, `ea71839` |

Acceptance tests passing: 36 of 36, none missing. Tests 2 and 24 are in `apps/api/tests/stage3.demo.test.ts`; the rest in `apps/api/tests/stage3.acceptance.test.ts` (tests 25-27 and 32-36 in `81aa2bc`, with the M-3 checks in test 32).

## Next step

Phase 2 is done. In order, each commit after both suites pass in full:

1. CLAUDE.md rule 7: the owner's one-line wording (structural check in `rls_isolation.sql` plus
   cross-organisation data checks in a SQL test file), committed on its own.
2. `readIdToken` in `apps/api/tests/stage3.browser.ts` switched to `jose`, pinned as an exact
   devDependency; a new test shows a token with a tampered signature is refused by the helper;
   CLAUDE.md rule 3 gains "This applies to tests and test helpers too."
3. `docs/STAGE-3-REPORT.md`, including which build items were not written test-first.
4. Push `stage-3`, read the whole CI log.
5. Phase 3: one independent reviewer agent with a fresh context, given only the repository and
   the instruction in the brief (`docs/prompts/stage-3-prompt.md`, "Phase 3: one independent
   review"). Fix Critical and High with a test each; record the rest with a proposal.

## Uncommitted work

None. `docs/prompts/` is the owner's brief folder and is never committed.

## Waiting for the owner

None.

## Approvals in force

Given by the owner for Stage 3. They end when Stage 3 merges unless the owner says otherwise.

**Standing permissions**

1. An existing test may gain new entries in a list that enumerates files, routes, events or
   tables, provided nothing is removed and no assertion is loosened. Name each such change in
   the report.
2. Where an existing test writes a made-up audit action name only to have a row, it may be
   replaced with a real catalogue name, provided the assertions are unchanged. Name each such
   change in the report. Never exempt a file from the catalogue check.
3. Any other change to an existing test needs the owner's approval first.

**Conditions attached to earlier approvals (must stay true)**

- M-3 option A: the Stage 3 acceptance file checks that every Stage 3 route answers with success
  at least once, and the log, audit-metadata and email scan covers every Stage 3 route. Either
  check fails if a new route is added and missed.
- D-1: with `NODE_ENV=test` the service refuses to start unless the issuer's host is `localhost`
  or `127.0.0.1`. Staging and production require `https`.
- D-2: discovery advertises `response_modes_supported: ["query"]`, and requests with
  `response_mode=form_post` or `fragment` are refused.
- `offline_access` consent is granted automatically for first-party applications with no page
  shown, proven in the demo-product test.
- A-5: the existing `oidc_clients` table stays unused; no Stage 3 route relies on the
  `oidc:manage` permission.

**One-off approvals already used** (recorded so they are not asked again)

- `r3-2d` line 302 changed to `[3, 3]`.
- Stage 2 test 28 expects the five SQL test files.
- `stage1.followup.test.ts`: M-2 route lists and `urlOf` replacement; M-3 option A.
- `db.integration.test.ts`: three action names replaced with catalogue names.
- `stage3.operator.test.ts` line 421: `test.prune.probe` replaced with `auth.logout`.
- `stage3.pages.test.ts` line 159 and `stage3.wiring.test.ts` line 142: the pages'
  `Referrer-Policy` is expected to be `same-origin` (was `no-referrer`; decision 108).
- `stage3.browser.ts`: a form post sends the `Origin` a browser sends, `null` after a page with
  `Referrer-Policy: no-referrer` (decision 108).
- `stage3.browser.ts`: `readIdToken` checks ID tokens with `jose`, pinned as an exact
  devDependency (approved 2026-12-21; to be done as the next step).
- Phase 1 decisions D-1 and D-2, and the M-3 option A, are listed under the conditions above.

## Known open items for this stage

- G-1 to G-5, and running servers learning of a key rotation only at restart: contract section 16.
- G-5 is also explained to product developers in `docs/integration/connect-a-product.md`.
- The library keeps the sign-out form token in its session record (`state.secret`) while the
  question is open: decision 109.
- The audit export's hash has no key, so a file rewritten from a line onwards, or cut short at
  its end, checks as intact: decision 105 (signed exports are on the roadmap for stage 6).
- Mutations that survived: M10 in item 9 (an attribution guard that cannot be reached) and N1 in
  item 10 (`user:read` and `audit:read` are held by the same roles): decisions 104 and 105.
- The guide's Python example was run once locally, not in CI (decision 107). The real-browser
  check (headless Chrome) was run locally only, Chrome only (decision 108).
- Test runner: one `DROP DATABASE ... WITH (FORCE)` permission error seen once (autovacuum); a
  rerun passed.
