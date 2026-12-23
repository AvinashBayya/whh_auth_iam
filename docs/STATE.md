# Working state

This file is the memory between agent sessions. Any agent, in any tool, reads it at the start of
a session and updates it after every build item and before it stops. Keep it short and current:
replace old content, do not append a diary. History lives in git, `docs/DECISIONS.md` and the
stage reports.

Last updated: 2026-12-22, Claude Opus 5.5 in Claude Code (VS Code extension).

## Where the work is

| Field | Value |
|---|---|
| Stage | 4a — passkeys, several second factors, Stage 3 fixes, free CI checks |
| Brief | `docs/stage-4a-prompt.md` (the owner's file; untracked, never committed, like `docs/prompts/`) |
| Phase | 0 (baseline, Stage 3 fixes, CI checks). Report to the owner before Phase 1 |
| Branch | `stage-4a`, from `main` at `f0ff5c3` |
| Last commit | The commit that adds this version: "docs: STATE after CI 51268146648" (STATE.md only). Before it: `39fb4f1` (the audit), `047d6b3` (lint: service code, core and demo clean under strict type-checked rules), `035ce9c` (coverage gate, gitleaks findings recorded, ESLint and knip set up) |
| Pushed? | `39fb4f1` (and `047d6b3` under it) pushed; CI 51268146648 green, log read in full: gitleaks 82 commits, no leaks; OSV nothing High or Critical, the same three moderate dev-only advisories; step "Code rules" (ESLint) clean; coverage in CI lines 97.2% (8,923 of 9,180), branches 87.87% (2,203 of 2,507); 232 of 232 under each owner; Stage 1 and 2 scripts 23 and 28; `npm audit` four moderate. One runner warning to act on later: the pinned `actions/setup-node` (v4) targets Node 20 and is forced to Node 24; move the pin to a release that targets Node 24. The commit that adds this row changes STATE.md only; its own CI run is not read |
| Tests on last commit | Documents only since `047d6b3`. Run 23 December on that commit's code: `npm test` exit 0 (seven unit files, no-outside-calls check, type check); `npm run test:db:coverage` 232 of 232 in 21 files, 5 SQL files, catalogue 55 pairs, lines 96.85% (8,891 of 9,180), branches 87.84% (2,196 of 2,500), exit 0; superuser owner 232 of 232. ESLint clean on service, core, demo and scripts |

## Phase 0 baseline (21-22 December 2026)

- Local, on `stage-4a` at `f0ff5c3`: `npm ci` 0 vulnerabilities; `npm test` exit 0; `npm run test:db`
  227 of 227 in 19 files, 5 SQL tests, catalogue check clean (55 pairs); the same with a superuser
  owner 227 of 227.
- CI run 50983052594 on `main` (`f0ff5c3`), read in full: every step passed (227 of 227 under each
  owner; Stage 1 and 2 files alone 23 and 28; 0 vulnerabilities). New in that log: two Node
  deprecation warnings (`punycode`, `url.parse`) printed inside the `actions/setup-node` step, not
  by our code.

## Phase 0 items

| # | Item | State |
|---|---|---|
| 1 | Baseline | Done (above) |
| 2 | Roadmap: Stage 3 done, trial alongside Stage 4a | Done, `5bea6d6` |
| 3 | F1 (High): a new sign-in ends the session it replaces; a confirmed sign-out ends the session behind it | Waiting for the owner (below) |
| 3 | F2 (Medium): product limits count only authenticated requests; IPv6 /64 per-address | Designed; waiting for the owner (below) |
| 3 | F3 (Low): refresh and userinfo apply the organisation's MFA policy | Built and tested; waiting for the owner (below). The work itself was lost with the scratchpad; its build commands are recovered outside the repository (see Uncommitted work) |
| 3 | F4 (Low): refreshed `amr`/`acr` reflect the factors still held | Done, `0fc949e` (decision 115, migration 014) |
| 3 | F5 (Low): hosted/production refuses a superuser, table-owning or BYPASSRLS runtime role | Done, `a555a7b` (decision 114) |
| 4 | CI checks: gitleaks and OSV-Scanner | In CI (decision 116), green in CI 50998940197: no leaks; OSV nothing High or Critical. OSV's deprecated `--output` flag replaced by `--output-file` in this commit |
| 4 | CI checks: c8 | In CI (decision 117): baseline lines 96.73%, branches 87.64%; fails below 96.7% / 87.6%. CI 50998940197 measured 97.08% / 87.71% |
| 4 | CI checks: ESLint (strict type-checked), knip | Set up in `035ce9c`. ESLint: service code, `packages/core`, demo and scripts clean in this commit (377 fixed, 19 per-line disables with reasons; decision 118) and checked in CI from this commit (step "Code rules"); 1,151 findings left, all in test files, waiting for the owner; they join the CI step when fixed. knip: left `revokeSession` (unused until F1) and six exports in two test helpers (test files); a CI step once those are settled |
| 4 | CI checks: Semgrep CE, Playwright (Chromium, Firefox) | Waiting for the owner (rule licence; browser download on this machine) |
| 5 | `docs/STAGE-4A-AUDIT.md` | Done, `39fb4f1` |

## Next step

Phase 0's own work is done as far as it can go without the owner: the report before Phase 1
restates the questions below. F1, F2, F3, the test-file lint fixes, Semgrep and Playwright wait
for the owner's answers. Do not start Phase 1 before the owner answers the report. The audit
(`docs/STAGE-4A-AUDIT.md`) adds B-1 to B-9 for the contract; B-9 (the coverage gate's margin)
has a proposal that needs the owner's word too.

## Uncommitted work

None in the tree. `docs/prompts/` and `docs/stage-4a-prompt.md` are the owner's and are never
committed. The F3 work, built and tested but waiting for the owner, was kept in the session
scratchpad, which was emptied on 23 December (Docker Desktop had stopped too). The commands that built it
(its test, its migration, its records) were recovered from the session transcript into
`D:\iam-service-stage0\stage4a-parked\f3-recovery\` (outside the repository; `INDEX.txt` lists them in
order). They were written on top of `a555a7b`, before F4, so the rebuild after approval starts
again from the test, and its migration becomes `015_mfa_policy_for_products.sql`.

## Waiting for the owner

- **F1.** Ending the replaced session at the new sign-in (brief, F1(a)) also ends the sign-in
  library's own session for that browser, so the authorization in progress can no longer finish:
  a throwaway test showed "Sign-in error" (400) for the same person (`prompt=login`) and for a
  different person. Proposed: after such a sign-in, the pages make the same authorization request
  again (as Stage 3 already does after enrollment), without `login` in `prompt`, since the person
  has just signed in. The "Someone else is signed in. Sign them out?" question then no longer
  appears on that path, so `stage3.acceptance.test.ts` line 1243 ("another person signing in …
  the first is signed out after a question") must change, which needs the owner's approval; and
  the reviewer's F1b proof becomes an acceptance test without the question.
- **F3.** The fix (a session is usable for products only while the routes would treat it as full)
  is built and its test passes, but two existing test fixtures make organisations with no
  `tenant_policies` row. The service treats a missing row as "a second factor is required"
  (as `withAuth()` does; every real organisation gets a row at signup or bootstrap, default
  `mfa_required = TRUE`), and the fixtures' users have none, so their grants are no longer live:
  `db/tests/stage3_tables.sql` (K2 fails; it also fails Stage 2 test 28 and Stage 3 test 36, which
  run the SQL files) and `apps/api/tests/stage3.adapter.test.ts` (4 tests). Proposed: one
  `tenant_policies` row with `mfa_required = false` per fixture organisation (two in the SQL file,
  one in the adapter test), and one new K8 case in the SQL file, "second factor required, none
  held". Checked on throwaway copies: both then pass with F3, and the new K8 case fails without it.
- **F2.** Three existing tests assert what F2 removes, so they must change: `stage3.wiring.test.ts`
  "2.10: authorization limits per address and per client" (any address counts toward a product's
  authorization limit) and "2.10: token limits …" (wrong secrets count toward the product's token
  limit; a public product named in the body has its own count), and acceptance test 35 (the
  product's sixth authorization is refused). Also the setting `RL_OIDC_AUTHORIZE_PER_CLIENT_PER_MIN`
  goes, and with it one name in `packages/core/tests/config-stage3.test.ts`. Open design point:
  what the product's failure bucket does when full (proposal: counted only, never refusing,
  because refusing before the secret is checked would block the real product again).
- **Item 4.** (1) May existing test files be edited for ESLint's findings (1,151 findings, mechanical,
  no assertion changed), and may node:test's `test()` be named a known-safe call for
  `no-floating-promises` (the option typescript-eslint documents for it) instead of 232 `void`s?
  This also covers removing `export` from six unused test-helper exports (knip). (2) Are Semgrep's registry packs for TypeScript and Node "open rule sets"?
  Their licence (Semgrep Rules License v1.0) allows scanning our own code but is not open source.
  (3) May Playwright download Chromium and Firefox on this machine (about 300 MB, under
  `%LOCALAPPDATA%\ms-playwright`, rule 14)? Otherwise the browser tests run in CI only.

## Approvals in force

Renewed by the Stage 4a brief (rule 5) for this stage only:

1. An existing test may gain new entries in a list that enumerates files, routes, events or
   tables, provided nothing is removed and no assertion is loosened. Name each such change in
   the report.
2. A test's database read may name the organisation explicitly instead of relying on row level
   security, provided every assertion stays the same or becomes stricter. Name each such change
   in the report.
3. Any other change to an existing test needs the owner's approval first.

Used so far (name each in the Phase 0 report): permission 1 in `stage1.followup.test.ts` test L-9,
one entry in its list of direct pool queries (`db/runtime-role.ts: query`) and one name in its
README list (`runtimeRoleProblems()`), for F5.

What Stage 3 settled stays, with its tests: D-1 and D-2, automatic `offline_access` consent for
first-party applications, the unused `oidc_clients` table (A-5), and the M-3 route checks.

## Kept outside the repository

- F3's recovered build commands: `D:\iam-service-stage0\stage4a-parked\f3-recovery\` (see above).
- The Stage 3 reviewer's proofs: `D:\iam-service-stage0\stage3-review-proofs\review.proofs.test.ts`.
  Written against `b47062b`. To run: copy into `apps/api/tests/`, then
  `TEST_DB=iam_test_rev node scripts/db-test.mjs --only=review.proofs.test.ts`. Each passing test is
  a weakness that still exists.

## Known open items carried from Stage 3

- G-1 to G-5, and running servers learning of a key rotation only at restart: contract section 16.
- G-6 to G-10 (review F1 to F5): being fixed in Stage 4a Phase 0.
- A production install must never run the service or the operator commands as a database
  superuser (decision 113); F5 adds the service's own refusal.
- The library keeps the sign-out form token in its session record while the question is open
  (decision 109).
- The audit export's hash has no key (decision 105; signed exports in stage 6).
- Mutations that survived: M10 (item 9) and N1 (item 10), decisions 104 and 105.
- The guide's Python example and the headless-Chrome check were run locally only (decisions 107, 108).
- Test runner: one `DROP DATABASE ... WITH (FORCE)` permission error seen once; a rerun passed.
