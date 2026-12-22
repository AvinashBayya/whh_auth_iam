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
| Last commit | The commit that adds this version: "ci: coverage gate; gitleaks findings recorded; ESLint and knip set up". Before it: `fedb0cb` (gitleaks, OSV-Scanner) |
| Pushed? | `fedb0cb` pushed (CI 50997104483: test job green; gitleaks found five test passwords, now recorded). This commit: not yet |
| Tests on last commit | `npm test` exit 0 (unit, config, egress check, tsc); `npm run test:db:coverage` 232 of 232 in 21 files, 5 SQL tests, catalogue 55 pairs, coverage lines 96.73% (8835/9133), branches 87.64% (2192/2501), at or above the gate; superuser run 232 of 232 |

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
| 3 | F3 (Low): refresh and userinfo apply the organisation's MFA policy | Built and tested; waiting for the owner (below). Kept outside the tree meanwhile |
| 3 | F4 (Low): refreshed `amr`/`acr` reflect the factors still held | Done, `0fc949e` (decision 115, migration 014) |
| 3 | F5 (Low): hosted/production refuses a superuser, table-owning or BYPASSRLS runtime role | Done, `a555a7b` (decision 114) |
| 4 | CI checks: gitleaks and OSV-Scanner | In CI (decision 116). gitleaks' five findings (test passwords) recorded in `.gitleaksignore`; OSV's first result to read |
| 4 | CI checks: c8 | In CI from this commit (decision 117): baseline lines 96.73%, branches 87.64%; fails below 96.7% / 87.6% |
| 4 | CI checks: ESLint (strict type-checked), knip | Set up in this commit (`eslint.config.mjs`, `knip.json`, `npm run lint`), not yet in CI. knip: 44 unused exports in service code fixed; left: `revokeSession` (unused until F1) and six exports in two test helpers. ESLint: 1,528 findings (347 service code, 1,151 tests, 30 demo), being fixed in service code; test files wait for the owner |
| 4 | CI checks: Semgrep CE, Playwright (Chromium, Firefox) | Waiting for the owner (rule licence; browser download on this machine) |
| 5 | `docs/STAGE-4A-AUDIT.md` | Not started |

## Next step

Phase 0 item 3 (F2, while F1 and F3 wait), then 4 and 5, each test-first and in its own
commit. Then report to the owner before Phase 1.

## Uncommitted work

None in the tree. `docs/prompts/` and `docs/stage-4a-prompt.md` are the owner's and are never
committed. The F3 work, built and tested but waiting for the owner, is kept outside the tree in the
session scratchpad (`f3/`: the migration, its test, a patch of its records); its migration becomes
`015_mfa_policy_for_products.sql`.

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
- **Item 4.** (1) May existing test files be edited for ESLint's findings (about 900 lines, mechanical,
  no assertion changed)? (2) Are Semgrep's registry packs for TypeScript and Node "open rule sets"?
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
