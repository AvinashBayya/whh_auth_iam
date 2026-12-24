# Working state

This file is the memory between agent sessions. Any agent, in any tool, reads it at the start of
a session and updates it after every build item and before it stops. Keep it short and current:
replace old content, do not append a diary. History lives in git, `docs/DECISIONS.md` and the
stage reports.

Last updated: 2026-12-24, Claude Opus 5.6 in Claude Code (VS Code extension).

## Where the work is

| Field | Value |
|---|---|
| Stage | 4a — passkeys, several second factors, Stage 3 fixes, free CI checks |
| Brief | `docs/stage-4a-prompt.md` (the owner's file; untracked, never committed, like `docs/prompts/`) |
| Phase | 3 (one independent review), started on 24 December 2026 with the owner's answers to the Phase 2 report (approvals 23 to 25). First two changes from those answers: P-5 and the test runner's retry ("After Phase 2" below). Phase 2 (build) is finished: nine items, "Phase 2 items" below. Phase 1: the contract, `0873abc`. Phase 0: built and answered (approval 14) |
| Branch | `stage-4a`, from `main` at `f0ff5c3` |
| Last commit | The commit that adds this version: P-5 and the test runner's retry ("After Phase 2" below). Before it: `4af659b` (this file only), `7eda6e9` (item 9), `8a08b7b`, `c31466d`, `20cc338`, `6c88271`, `b5451d2`, `e79819f`, `f62682c`, `7d67c2b` (items 8 to 1) |
| Pushed? | With this commit |
| Tests on last commit | Run on 24 December on its content (a copy of it; only this file differs): `npm test` exit 0 (no-outside-calls 65 files, 9 runtime dependencies); `npm run test:db:coverage`, both suites, 310/310 pass, lines 97.52%, branches 90.04% (gate 96.23 / 86.64), 6 SQL tests pass, catalogue 62 pairs; the superuser run 250/250; `npm run test:browser` with a superuser owner 60/60; `npx eslint .` and `npx knip` clean |

## Phase 0 baseline (21-22 December 2026)

- Local, on `stage-4a` at `f0ff5c3`: `npm ci` 0 vulnerabilities; `npm test` exit 0; `npm run test:db`
  227 of 227 in 19 files, 5 SQL tests, catalogue check clean (55 pairs); the same with a superuser
  owner 227 of 227.
- CI run 50983052594 on `main` (`f0ff5c3`), read in full: every step passed (227 of 227 under each
  owner; Stage 1 and 2 files alone 23 and 28; 0 vulnerabilities). New in that log: two Node
  deprecation warnings (`punycode`, `url.parse`) printed inside the `actions/setup-node` step, not
  by our code.

## CI on this branch (latest read in full)

Phase 2, items 4 to 9, results read on 24 December (not every line). All three jobs passed on each;
`npm audit` the same four moderate, gitleaks no leaks, OSV nothing High or Critical, Semgrep 74 rules
and 0 findings.

| Item | Commit | CI | Tests in all its runs | Lines / branches |
|---|---|---|---|---|
| 4 | `b5451d2` | 51562180113 | 609, none failed | 97.53% / 89.05% |
| 5 | `6c88271` | 51573557049, second attempt; the first failed in the test runner (last section) | 623, none failed | 97.58% / 89.27% |
| 6 | `20cc338` | 51574906141 | 635, none failed | 97.67% / 89.64% |
| 7 | `c31466d` | 51577615238 | 661, none failed | 97.71% / 90.06% |
| 8 | `8a08b7b` | 51577660063 | 665, none failed | 97.78% / 90.07% |
| 9 | `7eda6e9` | 51578877190 | 665, none failed | 97.78% / 90.07% |

CI 51557337054 on `e79819f` (item 3), read in full on 24 December: every step of the three jobs
passed. `test`: `npx eslint .` and `npx knip` clean; 264 of 264 with coverage (lines 97.51%, branches
88.78%); 247 of 247 as a superuser; Stage 1 and 2 files alone 23 and 28; the real browsers 17 of 17;
catalogue 57 pairs; `npm audit` the same four moderate. `secrets-and-known-holes`: gitleaks 102
commits, no leaks; OSV nothing High or Critical (three below High). `security-mistakes`: Semgrep 74
rules on 66 files, 0 findings. Warnings: only the known ones below.

CI 51528464527 on `0873abc` (the contract), read in full on 24 December: every step of the three
jobs passed. `test`: `npm test`; `npx eslint .` and `npx knip` clean; 240 of 240 under each owner;
Stage 1 and 2 files alone 23 and 28; the real browsers 2 of 2; coverage 97.3% lines, 88.5%
branches; `npm audit` the same four moderate. `secrets-and-known-holes`: gitleaks 98 commits, no
leaks; OSV nothing High or Critical. `security-mistakes`: Semgrep 74 rules on 63 files, 0 findings.
Warnings: only the known ones below (glob deprecated at `npm ci`; `NODE_TLS_REJECT_UNAUTHORIZED`).

CI 51521598516 on `5c413b5`, read in full on 24 December: every step of the three jobs passed.
`test`: `npm test`; `npx eslint .` and `npx knip` clean; 240 of 240 under each owner; Stage 1 and 2
files alone 23 and 28; the real browsers 2 of 2; coverage 97.3% lines, 88.5% branches; `npm audit`
four moderate. `secrets-and-known-holes`: gitleaks 95 commits, no leaks; OSV nothing High or Critical.
`security-mistakes`: Semgrep 74 rules on 63 files, 0 findings. Warnings: the two known ones below.

CI 51520868466 on `fd32652` (Playwright), read in full on 24 December. `test` passed: `npm test`;
`npx eslint .` and `npx knip` clean; 240 of 240 under each owner; Stage 1 and 2 files alone 23 and
28; the real browsers 2 of 2 (Chromium 161, Firefox 162; `--with-deps` installed 39 system packages
and upgraded 3); coverage 97.3% lines, 88.49% branches; `npm audit` four moderate.
`security-mistakes` passed: Semgrep 74 rules on 63 files, 0 findings (40 files left out by its default
ignore list, the tests among them). `secrets-and-known-holes` failed in gitleaks only: one finding,
the browser test's made-up password (`demo-product.test.ts:34`, the same value as
`stage3.demo.test.ts`), now recorded in `.gitleaksignore` by fingerprint, as the five before it
(`5c413b5`); 94 commits scanned. OSV: nothing High or Critical (three below High, as before).
Warnings, all known: `npm ci` says glob 13.0.7 is deprecated; Node's `NODE_TLS_REJECT_UNAUTHORIZED`
warning, set on purpose by a Stage 2 test (Stage 3 report). The four moderate advisories are in
development tools only (c8 11 → test-exclude → glob 13.0.7 and minimatch 10.2.6:
GHSA-qxr8-q827-836c, GHSA-g3hv-75wg-m249, GHSA-c859-jr93-m5j4), below the High gate; `npm audit fix
--force` would move c8 back to 10.1.3. For the owner, in the Phase 0 report. Earlier: CI 51518885845
(`8ed91b4`) every step passed, read in full; 51515139313 (`d2df4ee`) failed only in Semgrep's first
run, three findings (decision 124).

## Phase 0 items

| # | Item | State |
|---|---|---|
| 1 | Baseline | Done (above) |
| 2 | Roadmap: Stage 3 done, trial alongside Stage 4a | Done, `5bea6d6` |
| 3 | F1 (High): a new sign-in ends the session it replaces; a confirmed sign-out ends the session behind it | Done, `8191466` (decision 121, migration 016; approval 4 used for `stage3.acceptance.test.ts`) |
| 3 | F2 (Medium): product limits count only authenticated requests; IPv6 /64 per-address | Done, `7eb66f6` (decision 122; approval 5 used, see below) |
| 3 | F3 (Low): refresh and userinfo apply the organisation's MFA policy | Done, `984a10e` (decision 120, migration 015) |
| 3 | F4 (Low): refreshed `amr`/`acr` reflect the factors still held | Done, `0fc949e` (decision 115, migration 014) |
| 3 | F5 (Low): hosted/production refuses a superuser, table-owning or BYPASSRLS runtime role | Done, `a555a7b` (decision 114) |
| 4 | CI checks: gitleaks and OSV-Scanner | In CI (decision 116), green in CI 50998940197: no leaks; OSV nothing High or Critical. OSV's deprecated `--output` flag replaced by `--output-file` in `047d6b3` |
| 4 | CI checks: c8 | In CI (decision 117): baseline lines 96.73%, branches 87.64%. Gate from this commit (owner, B-9; decision 119): fails below 96.23% / 86.64%. CI 51268146648 measured 97.2% / 87.87% |
| 4 | CI checks: ESLint (strict type-checked), knip | Done, in CI over all code (decision 123). Service code, `packages/core`, demo and scripts clean in `047d6b3` and checked in CI (step "Code rules"; decision 118). Test files (approval 7), in separate commits with both suites before and after, no assertion value or text changed: (A) `3d126b9`, the node:test exception (`test()`, `describe()` and their hooks only, test files only) and ESLint's own fixes, 1,214 findings to 559; (B) `5c38943`, the rest by hand, 559 to 0 (`npx eslint .` clean over all code): `x!` becomes `must(x)` (helpers.ts: fails with an assertion error where `!` failed with a TypeError), answers typed with `.json<T>()` and named answer types in helpers.ts, `String()` around numbers in messages, unused names removed, and five per-line exceptions, each with its reason (three `no-unnecessary-condition` where another callback changes a variable, one `unbound-method`, one `no-confusing-void-expression`); every scripted change checked by script, the rest read line by line; (C) `75c4515`: the six exports no other file uses (`STRONG_PW` in `helpers.ts`, `PAGE_ROUTES`, `TENANT_ROUTES`, `AUDIT_ROUTES` in `stage3-routes.ts`, `CHALLENGE` and `backTo()` in `stage3.browser.ts`) are module-local, each still used in its own file, so `npx knip` is clean. CI (`3bbefbc`, decision 123): step "Code rules" runs `npx eslint .` and a new step runs `npx knip`, over all code, tests included; any finding fails. Audit B-8 closed |
| 4 | CI checks: Semgrep CE | In CI from `d2df4ee`, job `security-mistakes` (decision 124, approval 8). First run (CI 51515139313, read in full): no account or token needed; 74 rules, 63 files; three findings. This commit: AES-GCM decryption fixes its tag length at 16 bytes (`open()` opened a sealed empty value cut to 4 or 8 bytes; test `packages/core/tests/gcm-tag-length.test.ts` first, seen failing); the CORS finding is a false positive, recorded on the line with `nosemgrep` and its reason, and `apps/api/tests/stage4a.tools.test.ts` shows close but unequal origins get no CORS header (it failed when the check was broken once). CI 51518885845 on `8ed91b4`: 0 findings |
| 4 | CI checks: Playwright (Chromium, Firefox) | This commit (decision 125, approval 9): Playwright 1.66.1, exact development dependency; Chromium 161 and Firefox 162 in `%LOCALAPPDATA%\ms-playwright` (1.4 GB; how to remove them in decision 125); `npm run test:browser` runs `apps/api/tests/browser/demo-product.test.ts`, the demo product's sign-in and sign-out in each browser, shown to catch a sign-out that ends no service session and an inline script on the pages; a CI step installs both browsers and runs it |
| 5 | `docs/STAGE-4A-AUDIT.md` | Done, `39fb4f1` |

## Next step

The one reviewer (approval 23), on the commit with P-5 and the retry. Then: Critical and High findings
fixed with a test each, the rest recorded with a proposal; the reviewer's proof files moved outside
the repository; `docs/STAGE-4A-REPORT.md`; a pull request to `main`, which the owner merges. Before the
pull request the final commit's CI log is read in full. Before every commit: `npm test`,
`npm run test:db:coverage`, the superuser run, `npm run test:browser`, `npx eslint .` and `npx knip`.

## Phase 2 items

In the brief's order (contract `docs/api/stage-4a-contract.md`), each test first.

| # | Item | State |
|---|---|---|
| 1 | Migration `017_passkeys.sql`, `db/tests/stage4a_tables.sql`, prune | Done, `7d67c2b`. SQL tests seen failing first; four breaks of the migration each caught. Lists that gained an entry (permission 1): the prune table list in `stage3.operator.test.ts`, the SQL files in `stage2.acceptance.test.ts` test 28, the created tables in `stage3.acceptance.test.ts` test 36 |
| 2 | `user_has_second_factor()` and its six call sites (section 2.3), sessions and recovery codes (2.4, 2.8) | Done, `f62682c`. Seven tests in `stage4a.passkeys.test.ts`, written first and seen failing, except the enrollment page's (written after the code; its page is new). 16 breaks of the code each caught. Existing test changed: `stage2.acceptance.test.ts` test 3 (approval 18). Stage 2 contract section 15 points to the changes. That a product grant of a passkey session still refreshes after the app is removed (B-2) is tested in the browser with item 4 |
| 3 | `@simplewebauthn/server` 14.2.1 (decision 134), registration on the JSON API and the enrollment page (sections 2.2, 2.6, 2.9, 3, 6.1); the `WEBAUTHN_*` settings removed (approval 10) | Done, this commit. 15 tests in `browser/passkeys.test.ts` with Chromium's own virtual authenticator, 13 written first and seen failing on the committed code, for the missing routes; two written after the code (the enrollment page's forms; an authenticator that names no model). 33 breaks of the code: 30 caught. One (an AAGUID of zeros kept) led to the test on it. Two are caught only by tests that come with item 4: a session that ends between the account's lock and its replacement, and a first passkey added during a sign-in with `prompt=login`. Firefox cannot run them (decision 133); the coverage run now includes the browser suite, and CI runs it under both owners. Lists that gained entries (permission 1): `stage1.followup.test.ts` `PUBLIC`, `ENROLL_ONLY_ALLOWED`, and the routes its tour leaves to another file (`stage4a-routes.ts`), which `browser/passkeys.test.ts` checks the same way. For the report: a self attestation is refused (contract section 15, P-4) |
| 4 | A passkey as the second factor and at step-up | Done, `b5451d2`. 13 tests, written first and seen failing, and two that close item 3's two gaps, written after the code. 43 breaks of the code: 42 caught. The other (a dead challenge counted toward the window lock) got past an assertion that read only one of the two counts; the assertion is tightened, and shown to catch it, in item 5's commit. The app is still offered as before; `flows/step-up.ts` is moved out of `routes/mfa-auth.ts` |
| 5 | Password-less sign-in | Done, `6c88271`. Tests written first and seen failing. Existing test changed: `stage3.acceptance.test.ts` line 672 (approval 22). 27 breaks: 25 caught; the other two (a disabled user's check, the time of the last sign-in) each led to a tighter test, shown to catch it |
| 6 | Password removal; invitation completed with a passkey | Done, `20cc338`. Written, tests first; its own tests pass (decision 135). 30 breaks, all caught. |
| 7 | Management pages | Done, `c31466d`. Written, tests first (JSON routes, account pages, step-up page, test 26); its own tests pass. Acceptance test 4 (an app and three passkeys side by side) was missing and is written after the code, shown to catch a break. 45 breaks: 42 caught; two (a colleague's passkey, an app replacement only started) each led to a new check, written after the code and shown to catch it; one changes nothing that can be seen (the step-up page gives every other refusal again by itself). |
| 8 | Emails and events | Done, `8a08b7b`. Written, test first: five stage 2 emails reworded where they were true only of an account with an app and no passkey (contract 2.12), the owner-recovery runbook and command name both kinds; each old wording is caught by the test. The message of `step_up_required` no longer asks for a one-time code. The new emails and events came with their items; the contract's events, the catalogue and `docs/events.md` agree. |
| 9 | Integration guide | Done, `7eda6e9`. Written (contract section 10). |

## After Phase 2

| Change | State |
|---|---|
| P-5: removing a blocked password lifts the block (approval 24, decision 136, contract sections 2.4, 2.7, 5.1) | Done, this commit. Two tests written first and seen failing: today's code let a session with a fresh code remove a blocked password. Then 18 breaks: 14 caught. Of the other four, two showed that a passkey *sign-in* counted as the confirmation, which is looser than the owner's condition; now only step-up counts, with a third test, written together with that change. One went with code that was not needed, one (what is left when the last factor goes) is in the third test. All 17 breaks of the final code are caught. Told to the owner in the next report: a passkey is now checked at step-up while the password is blocked (stage 2 checked nothing then), and adding a second factor needs that check too |
| The test runner's retry (approval 25, decision 137) | Done, this commit. Shown against the real error, both ways |

## Uncommitted work

`docs/STAGE-4A-REPORT.md`, a draft with gaps for the review and the last CI run. `docs/prompts/` and
`docs/stage-4a-prompt.md` are the owner's and are never committed. Nothing is kept only in a temporary folder (the owner's working rule):
F3 is committed (`984a10e`, decision 120); the commands it was rebuilt with (below, "Kept outside
the repository") are no longer needed. F1 is `8191466`, F2 `7eb66f6`.

## Waiting for the owner

Nothing. The next report comes with the pull request.

## Approvals in force

Renewed by the Stage 4a brief (rule 5) for this stage only:

1. An existing test may gain new entries in a list that enumerates files, routes, events or
   tables, provided nothing is removed and no assertion is loosened. Name each such change in
   the report.
2. A test's database read may name the organisation explicitly instead of relying on row level
   security, provided every assertion stays the same or becomes stricter. Name each such change
   in the report.
3. Any other change to an existing test needs the owner's approval first.

The owner's answers to the Phase 0 report (23 December 2026):

4. **F1.** `stage3.acceptance.test.ts` line 1243 may change. Conditions: the repeated
   authorization request keeps every other parameter unchanged, happens at most once (no loop),
   and the ID token's `auth_time` is the new sign-in's. The F1b test must still prove that the
   earlier person's session and grants end.
5. **F2.** The two "2.10" tests in `stage3.wiring.test.ts`, acceptance test 35 and
   `config-stage3.test.ts` may change, and `RL_OIDC_AUTHORIZE_PER_CLIENT_PER_MIN` is removed. If
   that setting is still present at startup, a warning naming it is logged. The report shows the
   old and new limits.
6. **F3.** One `tenant_policies` row with `mfa_required = false` in each of the three fixtures
   (two in `db/tests/stage3_tables.sql`, one in `stage3.adapter.test.ts`), and the new SQL case.
7. **Lint in test files.** Existing test files may be edited for ESLint's findings with no
   assertion value or text changed, in separate commits, both suites run before and after. The
   six unused test-helper exports are un-exported. The `no-floating-promises` exception covers
   only node:test's `test()`, `describe()` and their hooks, nothing else. Then ESLint and knip
   become CI steps over all code including tests (closes B-8).
8. **Semgrep.** The registry packs under the Semgrep Rules License are acceptable for scanning this
   code in CI. No rule is copied into the repository; no account or token is used.
9. **Playwright.** A pinned development dependency; it downloads Chromium and Firefox to
   `%LOCALAPPDATA%\ms-playwright` on this machine. That location and how to remove it are recorded
   in `docs/DECISIONS.md`.
10. **Audit, for Phase 2.** B-1: `oidc_service_session_usable()` uses `user_has_second_factor()`
    like the other four places. B-2: removing a factor downgrades only sessions whose recorded
    method was that factor; a test proves that removing the app leaves a passkey session
    untouched. B-3: recovery codes are created with the first second factor of any kind and kept
    when factors are added or replaced; they are removed only when the last factor is removed, or
    by an administrator's reset. B-4, B-5, B-6: fixed in Phase 2 as the brief says; the unused
    `WEBAUTHN_*` settings are removed, so the relying party comes only from the issuer setting
    (this covers the change to `packages/core/tests/config.test.ts` lines 94 to 100). B-7: verified
    at install; metadata fetching is off; any outbound call fails the no-outside-calls check.
11. **B-9.** The coverage gate is the recorded baseline minus 0.5 percentage points for lines and
    1.0 for branches, recorded in `docs/DECISIONS.md`. A drop below that still fails CI.
12. **CI.** `actions/setup-node` moves to a release that targets Node 24, pinned by commit hash.
13. **Working rule.** Unfinished work is never kept only in a temporary folder. Park it as a
    commit on a local branch.

The owner's answers to the Phase 0 report of 24 December 2026 (the same day):

14. **Phase 1 may start.**
15. **Development-only advisories.** The four moderate advisories in c8's dependencies (c8 →
    test-exclude → glob 13.0.7 and minimatch 10.2.6: GHSA-qxr8-q827-836c, GHSA-g3hv-75wg-m249,
    GHSA-c859-jr93-m5j4) stay recorded. Recheck them at the start of each stage, and upgrade c8 when
    a release without them exists. Rechecked on 24 December 2026: c8 12.0.0 is the latest; its
    test-exclude 8.0.0 still requires glob ^13.0.6 and minimatch ^10.2.2, so no fixed release yet.
    Next recheck: at the start of Stage 4b.
16. **`D:\iam-service-stage0\stage4a-parked\` deleted** (F3's recovery commands; F3 is `984a10e`).
    Done on 24 December 2026.

The owner's answers to the Phase 1 report (24 December 2026):

17. **Phase 2 may start.** Every test written first. Report when Phase 2 is done.
18. **Stage 2 acceptance test 3** (`stage2.acceptance.test.ts` lines 244 to 245 and 252) may change:
    replacing the app returns no new recovery codes, and an old code still signs in once.
    Acceptance test 15 must still prove that regenerating recovery codes cancels every old code.
19. **P-1.** Failed password-less passkey sign-ins count toward the temporary lock only, never
    toward the ten-failure block. Failures after a correct password count as wrong second factors.
20. **P-2.** A passkey disabled for its use count ends the sessions made with it and their product
    grants, as removing it would. Audit and email as specified.
21. **Firefox.** If Playwright's virtual authenticator does not work in Firefox, do not stop: the
    passkey browser tests run in Chromium only, every other browser test in both; recorded in
    `docs/DECISIONS.md`.

The owner's answer during Phase 2 (24 December 2026):

22. **`stage3.acceptance.test.ts` line 672** (acceptance test 13): the flag `g` on both replacements
    of `generic()`, and nothing else in that file. The sign-in page has a second form, so the form
    token and the sign-in's id are there twice (contract section 6.1). Every assertion stays; the
    test still fails when the two pages differ by one space. Used in item 5's commit.

The owner's answers to the Phase 2 report (24 December 2026):

23. **Phase 3 may start**, with one reviewer and the brief's instruction.
24. **P-5.** Removing the password lifts the block only when the removal was confirmed by fresh
    step-up with a passkey (not a recovery code). Clear the block's counts, end every session made
    with the removed password, audit it, and email the user. Test first; also test that a stolen
    session without the passkey cannot do it.
25. **Test runner.** Retry deleting the temporary database at most 3 times with a short wait; if it
    still fails, fail the run with a clear message. No test changes.

Before the pull request: read the final commit's CI log in full.

Used so far (name each in the Phase 0 report): permission 1 in `stage1.followup.test.ts` test L-9,
one entry in its list of direct pool queries (`db/runtime-role.ts: query`) and one name in its
README list (`runtimeRoleProblems()`), for F5; and for F1, one more entry in the same list
(`db/oidc-records.ts: query SELECT tenant_id, user_id, session_id FROM oidc_session_owner($1)`)
and one more name (`oidcSessionOwner()`).
Approval 5 used for F2: `stage3.wiring.test.ts`, both "2.10" tests (titles say what they check
now; the authorization test expects the further addresses to go on, the token test counts five
authenticated requests before the product's 429 and no longer the wrong secrets); acceptance test
35 (the sixth authorization from a fresh address goes on; the token and failure parts unchanged)
and `ROOMY_OIDC` in the same file, which no longer sets the removed setting; `config-stage3.test.ts`
(the default and bounds of the removed setting go; it is named in a warning). Approval 4 used for F1: in `stage3.acceptance.test.ts`,
"another person signing in on the pages…" (formerly line 1243) no longer expects the question:
it checks that the first person's session ends (`replaced`) and that the one repeated request
needs no page; every other assertion stays. The question page's no-script check moved to the new
F1 sign-out test in `stage4a.review.test.ts`, where the question still appears.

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
- **For the internal trial** (the owner, 24 December 2026): passkeys are tested only on Chromium's
  virtual device. Before any customer uses them, test a real Android phone, an iPhone, Windows Hello
  and a security key; and see on them whether a self attestation is refused (P-4). Also in the open
  list of `docs/DECISIONS.md`.
- `stage2.smtp.test.ts` "smtp 3" starts the real server and gives it 30 seconds to refuse (usually 2).
  It ran out of time once, in item 7's first coverage run on the owner's machine with several runs
  at once; the whole coverage run was made again and passed.
