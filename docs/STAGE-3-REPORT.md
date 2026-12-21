# Stage 3 report: product sign-in (OpenID Connect), products and roles, events and export

Date: 21 December 2026. Branch `stage-3`, from `main` at `174720d`. Run locally on Windows 11,
Node 24.18.0, PostgreSQL 16.16 (`postgres:16` in Docker, port 5433). CI runs Node 22 and
PostgreSQL 16 on Ubuntu.

This report was written at the end of Phase 2 (the build). The Phase 3 review, the CI runs and
the pull request were added as they happened. Pull request:
https://github.com/AvinashBayya/whh_auth_iam/pull/3 (to `main`; not merged by the agent).

## Result

Stage 3 is built and implements `docs/api/stage-3-contract.md`, with the corrections recorded in
decisions 72 to 113. It is not merged.

| Check | Result |
|---|---|
| `npm test`: unit tests (7 suites, including the export format) | Pass |
| `npm test`: no-outside-calls check | Pass (55 source files, 8 runtime dependencies) |
| `npm test`: type check (including `examples/`) | Pass |
| `npm run test:db`: migrations `001` to `013` | Applied |
| `npm run test:db`: the five SQL tests (`audit_tamper`, `operator_only`, `platform_audit_tamper`, `rls_isolation`, `stage3_tables`) | Pass |
| `npm run test:db`: catalogue check over the whole run | Pass (55 chain/action pairs, all in the catalogue) |
| `db.integration.test.ts` (stage 0) | 13 of 13 pass |
| `stage1.acceptance.test.ts`, `stage1.argon2.test.ts`, `stage1.audit.test.ts`, `stage1.followup.test.ts` | 23, 2, 4 and 10 pass |
| `stage2.acceptance`, `.decisions`, `.overlap`, `.review`, `.review2`, `.review3`, `.smtp` | 28, 18, 5, 6, 11, 8 and 5 pass |
| `stage3.acceptance.test.ts` | 41 of 41 pass |
| `stage3.adapter.test.ts`, `stage3.demo.test.ts`, `stage3.operator.test.ts` | 10, 4 and 14 pass |
| `stage3.pages.test.ts`, `stage3.phase0.test.ts`, `stage3.wiring.test.ts` | 10, 5 and 10 pass |
| All files together | 227 of 227 pass, 19 files |
| `npm run test:db` with a superuser owner (as CI's step "Same suite with a superuser owner") | 227 of 227 pass, 19 files, five SQL tests, catalogue clean |
| Real browser (headless Chrome, locally, not in CI) | Sign-in through the demo product and sign-out through the service's confirmation complete |
| Phase 3 independent review | No Critical or High finding; 2 Medium, 3 Low, 2 informational, recorded (G-6 to G-10) |
| CI on GitHub | Run 50802567853 on `cbab9a1`: every step passed, the superuser-owner step included. The earlier run 50778974211 on `b47062b` failed in that step only (decisions 111, 113). See "CI" |

Every number above is from runs made on 21 December 2026, on the commit that adds this line,
which has all the code and tests. Nothing is reported as passing that was not run.

Read first:

1. **Real browsers could not sign in, and now can** (decision 108). The pages sent
   `Referrer-Policy: no-referrer`. Under it a browser sends `Origin: null` with a form post, and
   every page post must carry the service's origin. The tests' browser always sent the right
   `Origin`, so no test saw it; headless Chrome did. The header is now `same-origin`, and the
   tests' browser sends what a browser sends.
2. **The sign-out confirmation checks `Origin`** (decision 109). It posts to the library, which
   checked only its own form token.
3. **The library keeps the sign-out form token in its session record** while the question is
   open (decision 109). Recorded, not changed (rule 13).
4. **No build item was written test-first** in the sense of CLAUDE.md rule 8. See "Build items
   not written test-first".
5. Existing tests were changed. Every change is listed under "Existing tests that were
   changed", with the approval or standing permission that covers it.

## What was built

| Item | Commit | What |
|---|---|---|
| Phase 0 audit and its fixes | `f47a91a`, `674400e`, `c8d7491`, `1180d7b`, `ccd5d0a`, `77b2c94` | `docs/STAGE-3-AUDIT.md`; R4-1, R4-2, R4-3, M-5 fixed with tests; a test for users without a password |
| Phase 1 contract | `88294e9` | `docs/api/stage-3-contract.md`, before any code; the owner's decisions D-1, D-2 and `offline_access` |
| 1. Migrations | `c8bfe4a` | `009` to `012` (applications, signing keys, `oidc_records`, the operator chain), sealing for a purpose, SQL tests; `013` (`oidc_source_owner()`) came with item 9 |
| 2. Operator commands and keys | `777f8c7` | `iam app …`, `iam keys init/rotate/list`, `iam prune`, each audited |
| 3. Token storage adapter | `a19aec6` | `oidc-provider` 9.16.1; records hashed, owned by their grant and service session |
| 4. Provider wiring | `296c628` | Only the listed features on; behind `TRUSTED_PROXIES`; rate limits; 503 without a key |
| 5. Sign-in pages | `bfe02fd` | Sign-in, second factor, enrollment with a QR code (`uqr` 0.1.3), no JavaScript; fixed for real browsers in `59bb20a` |
| 6. Entitlement, roles and claims | `14da0f8` | `access_denied` without entitlement or role; `roles` of the requesting application only |
| 7. Tenant API for roles | `80df513` | `GET /applications`, `GET /users/{id}/applications`, `PUT …/roles` with step-up |
| 8. Refresh and logout | `dd4fb35`, `dbcfa13` | Rotation, reuse revokes the grant, idle expiry moves; RP-initiated logout ends the service session |
| 9. Event catalogue | `38a26e8` | `AUDIT_CATALOGUE`, `docs/events.md`, every protocol outcome audited, whole-run catalogue check |
| 10. Audit read API and export | `1eb2d9a` | `GET /audit/events`; `iam audit export` and `iam audit verify` |
| 11. Demo product | `405e216` | `examples/demo-product/`, `openid-client` 6.9.1 with signature checks on |
| 12. Integration guide | `ea71839` | `docs/integration/connect-a-product.md`, Node and Python examples run once against the service |
| Fix: real browsers | `59bb20a` | `Referrer-Policy: same-origin` on the pages (decision 108) |
| The rest of the acceptance tests | `81aa2bc` | Tests 25 to 27 and 32 to 36, the owner's M-3 checks, the `Origin` check on the sign-out confirmation (decision 109) |
| Standing rules and state | `d0d8c78`, `f12433e`, `a1509b2` | `CLAUDE.md`, `docs/ROADMAP.md`, `docs/STATE.md`, `AGENTS.md`; rule 7 reworded by the owner |
| Test helper on `jose` | `2a61537` | `readIdToken` checks ID tokens with `jose` 6.3.1 (exact devDependency); CLAUDE.md rule 3 covers tests (decision 110) |

## Acceptance tests

All 36 of the brief's tests exist and pass. Tests 2 and 24 are in `stage3.demo.test.ts`: they
need the service on a real port, which is its issuer, because the demo product's library talks
to it over HTTP. The others are in `stage3.acceptance.test.ts`, numbered as in the brief. That
file also holds the build-item parts of some tests (marked "(build item n)"), the record that
feeds test 32, and a test of the tests' ID token reader.

Test 32 runs last before 28 and holds the owner's two M-3 checks over the file's own run: every
route in `stage3-routes.ts` is served and answers with success at least once, and the log its
scan reads has each of them. Either fails if a route is added and missed (shown by a mutation:
a listed route that is not served fails it). Its scan covers the request log, every
organisation's audit rows, the operator chain, the emails that deliver no link, and every row of
`oidc_records`.

## Build items not written test-first

CLAUDE.md rule 8 ("write the test first and see it fail") was added on 21 December 2026, after
the build. Measured against it:

- **Not written test-first: build items 1 to 12, and acceptance tests 25 to 27 and 32 to 36.**
  In each, the code came first or together with its tests; the tests were then run against the
  finished code. The `Origin` check on the sign-out confirmation (decision 109) was also written
  before test 25.
- **Checked afterwards by breaking the code on purpose** (each mutation applied, run, restored
  and compared):
  - item 9: nine mutations caught; one survived, an attribution guard that cannot be reached
    (decision 104);
  - item 10: nine caught; one equivalent, because `user:read` and `audit:read` are held by the
    same roles (decision 105);
  - item 11: five caught (decision 106);
  - tests 25, 26, 32 and 34: five caught (decision 109).
- **No such check is recorded for items 1 to 8**, nor for tests 27, 33, 35 and 36.
- **Written test-first:**
  - The fix for real browsers (`59bb20a`): with the realistic test browser and the old header,
    22 of the acceptance file's 31 tests failed; with the new header all passed.
  - The `jose` reader (`2a61537`): the new test was written first; it failed with the reader
    broken on purpose.

## Problems found during the build, and fixed

| What | Decision | How it was found |
|---|---|---|
| Real browsers could not sign in (`Origin: null` under `no-referrer`) | 108 | Headless Chrome against the service, while preparing test 25 |
| The sign-out confirmation had no `Origin` check | 109 | Test 25 |
| Another person signing in in the same browser was signed out together with the first | 103 | Building item 9 |
| Every token refusal was audited as `pkce_failed` (the library's description is the same for all) | 104 | Item 9's tests; now read from the library's `grant.error` detail |
| The contract promised `at_hash` in the ID token; the library adds it only to tokens from the authorization endpoint, which is off | 106 | Test 2 (contract corrected) |

## Existing tests that were changed

Each change was approved by the owner first, or is covered by a standing permission (recorded
in `docs/STATE.md`, "Approvals in force").

| File | Change | Covered by |
|---|---|---|
| `stage2.acceptance.test.ts`, test 28 | Expects the five SQL test files (three added in stage 3) | Owner's approval |
| `stage1.followup.test.ts` | M-2 route lists and `urlOf` replacement; M-3 option A (stage 3 routes checked by the stage 3 file); `"GET /audit/events"` in the full-session list | Owner's approval; list addition |
| `stage1.followup.test.ts`, L-9 lists | The pre-context helpers `rateLimitReached`, `oidcGrantOwner`, `oidcSourceOwner` and their README names | Standing permission 1 (list additions) |
| `db.integration.test.ts` | Three made-up action names replaced with `session.revoked`, `auth.login.failure`, `auth.logout` | Owner's approval |
| `stage3.operator.test.ts` line 421 | `test.prune.probe` replaced with `auth.logout` | Owner's approval |
| `stage3-routes.ts` | `AUDIT_ROUTES` added to `STAGE3_ROUTES` | Standing permission 1 |
| `stage3.acceptance.test.ts`, test 28 | `audit.export` in the names that must be written | Standing permission 1 |
| `stage3.pages.test.ts` line 159, `stage3.wiring.test.ts` line 142 | The pages' `Referrer-Policy` expected `same-origin` | Owner's approval (decision 108) |
| `stage3.browser.ts` | A form post sends the `Origin` a browser sends | Owner's approval (decision 108) |
| `stage3.browser.ts` | `readIdToken` on `jose` | Owner's approval (decision 110) |
| `stage3.operator.test.ts`, the role test | Its counts of `user_application_roles` and `application_entitlements` name the organisation (`tenant_id = $n`), so they hold under a superuser owner too | Owner's approval (decisions 111, 113) |
| `stage3.operator.test.ts`, the chain test | `audit_verify_chain()` is called through the runtime role (`withTenant`), as earlier stages' tests call it | Owner's approval (decisions 111, 113) |
| `stage3.operator.test.ts`, `orgEvents()` | Reads the organisation's events with `tenant_id = $1`. It is used by every command test to find the event a command wrote | Owner's approval (decision 113) |
| `stage3.operator.test.ts`, the prune test | Its two `audit_events` counts and its four remaining-row counts (`password_reset_tokens`, `email_verification_tokens`, `invitations`, `mfa_pending_enrollments`) name the organisation | Owner's approval (decision 113) |

## Dependencies added

| Package | Version | Kind | Licence | Why |
|---|---|---|---|---|
| `oidc-provider` | 9.16.1 | runtime | MIT | The protocol (rule 13); on the no-outside-calls allowlist; decision 91 |
| `uqr` | 0.1.3 | runtime | MIT | QR code of the authenticator secret, made on the server; allowlisted; decision 98 |
| `openid-client` | 6.9.1 | development | MIT | The demo product; decision 106 |
| `jose` | 6.3.1 | development | MIT | The tests' ID token reader; decision 110 |

## Decisions made

Decisions 72 to 113 in `docs/DECISIONS.md` are this stage's: 72 to 77 from the phase 0 audit, 78 to 89 from the contract and the owner's decisions on it, 90 to 110 from the build, 111 to 113 from CI and phase 3. The contract was corrected where
the build showed it wrong: no `at_hash` (106), `Referrer-Policy: same-origin` (108), the
`Origin` check on the sign-out confirmation and the library's sign-out form token (109).

## Open items: recorded, not fixed

- **G-1:** a request sent directly with another `Host` header gets addresses on that host.
- **G-2:** anyone who can cause a lock can stop a user's new product sign-ins for its length.
- **G-3:** userinfo and logout have no rate limit of their own.
- **G-4:** a `form_post` refusal is delivered by a page whose script the service's policy blocks.
- **G-5:** `prompt=none` answers `login_required` until the browser has signed in to some product.
  The integration guide explains this to product developers.
- **Key rotation:** running servers learn of a rotation only when restarted.

G-1 to G-5 and the key rotation item are in contract section 16, each with a proposal.

- **Export hash** (decision 105): the hash has no key, so a file rewritten from a line onwards,
  or cut short at its end, checks as intact. Signed exports are on the roadmap for stage 6.
- **Sign-out form token** (decision 109): the library keeps it in its session record while the
  question is open.
- **Superuser installs** (decision 113): a production install must never run the service or the
  operator commands as a database superuser. Today only some role names are refused, and the
  operator commands' owner role is not checked. Proposal for stage 6: the install creates both
  roles without `SUPERUSER` and `BYPASSRLS`, and in production both refuse to start on such a
  role.

## Not done, not verified, and departures from the brief

- **Real-browser check:** run locally with headless Chrome only. It is not in CI, and no other
  browser was tried.
- **Guide's Python example:** run once locally (pyoidc 1.7.0, Python 3.9); not in CI, which has
  no Python. The OpenID Foundation's certified list names pyoidc at 0.9.4.
- **OpenID conformance suite:** not run (open item for stage 6).
- **Test runner flake:** once, `DROP DATABASE … WITH (FORCE)` failed with a permission error
  (autovacuum); a rerun passed.
- **Test-first:** see "Build items not written test-first".

## Phase 3: independent review

One reviewer, with a fresh context and its own git worktree at `b47062b`, was given only the
repository and the brief's instruction. It read the code, ran both suites (its first
`npm run test:db` hit the recorded `DROP DATABASE … WITH (FORCE)` flake, its second passed, 227
of 227), and wrote five proofs that run against the real app and database. I re-ran them on
`27d5cc9`: all five pass, so each weakness is real as described.

**No Critical or High finding.** As the brief says, nothing below is fixed; each is recorded in
contract section 16 with a proposal (decision 112).

| # | Severity | Finding | Where | Proposal |
|---|---|---|---|---|
| F1 (G-6) | Medium | A sign-in that replaces the browser's service session (after `prompt=login`, `max_age`, or another person signing in) leaves the old session alive; signing out ends only the session in the cookie, so a product grant made through the old one keeps refreshing until its absolute expiry, each refresh moving its idle expiry | `routes/oidc.ts:155-166`, `oidc/service-session.ts:80-99`, `flows/login.ts:287-323` | End the old session when the pages replace it for the same person (or move its grants); let a confirmed sign-out also end the session linked to the library session it signs out |
| F2 (G-7) | Medium | The per-client rate limits count requests before the client is authenticated; a malformed Basic secret gets `400`, never counted as a failed client authentication; a few addresses can stop a product's sign-ins and refreshes | `routes/oidc.ts:184-211`, `tokenClientId()` lines 77-95 | Count the per-client token bucket only after authentication; key the authorization bucket by client and address |
| F3 (G-8) | Low | The token table's liveness check ignores the effective `enroll_only` scope (organisation policy, required enrollment), so refresh and userinfo keep working after the policy changes | `db/migrations/011_oidc_records.sql:64-86` | Apply the routes' effective-scope rule there; Medium once a policy setting ships |
| F4 (G-9) | Low | After `DELETE /me/mfa`, a refreshed ID token for a `require_mfa` application still says `acr` `urn:whh:acr:mfa` | `routes/mfa.ts:78-98`, `oidc/account.ts:172-179` | Refuse such a refresh, or end the session's grants when the last second factor goes |
| F5 (G-10) | Low | In production the server accepts the owner-role database URL in its settings, so the privilege split holds against requests but not against a compromised server process | `packages/core/src/config.ts:263, 435`, `.env.example:19` | The server never reads it, and refuses it in production |

Informational: each refresh moves the service session's idle expiry (contract 2.4, as designed),
which is also what makes F1 last; the per-address limits treat every IPv6 address separately,
which makes F2 cheaper.

What the reviewer tried that held: codes and refresh tokens are single-use and a reuse revokes
the grant; no token for another user, organisation or application; no code from an incomplete,
`enroll_only`, locked or blocked sign-in; `prompt=login`, `max_age` and `acr_values` enforced;
redirect addresses matched exactly; every page post needs its interaction cookie, the `Origin`
and the form token (the sign-out confirmation the `Origin` and the library's token); no script on
the pages; no secret in logs or audit metadata; the runtime role cannot change applications or
keys; the role rules and step-up hold. It did not test in a real browser.

The proofs are in the reviewer's worktree, not committed:
`.claude/worktrees/agent-a89d9058a98caa6ee/apps/api/tests/review.proofs.test.ts`.

**The reviewer did not see any commit after `b47062b`.** It reviewed the code as it was at
`b47062b`. These later commits were not seen by the reviewer:

- `27d5cc9`: `iam app role remove` counts each organisation's assignments by `tenant_id`
  (decision 111).
- `07cab03`: the review's findings recorded (documents only).
- The commit after it: the approved changes to `stage3.operator.test.ts`, and the check below
  (decision 113).

### Owner-role code and row level security (the owner's request)

A superuser, or a role with `BYPASSRLS`, is not limited by row level security even where it is
forced. CI's step "Same suite with a superuser owner" found one operator command that relied on
it (decision 111). At the owner's request, every operator command and every SECURITY DEFINER
function was checked for the same pattern (decision 113):

- **Operator commands.** `iam app`, `iam keys`, `iam prune` and `iam audit export` connect as
  the owner role. `bootstrap`, `recover-owner` and `unlock-user` use the runtime role through
  `withTenant()`. Only `countAssignments()` gave a wrong result under a superuser, and it is fixed
  in `27d5cc9`. Every other owner-role statement on an organisation table names the
  organisation, or reaches every organisation on purpose.
- **`iam prune`** deletes from four organisation tables once per organisation and relies on row
  level security for that. Under a superuser the first pass deletes everything due and the later
  passes nothing, so the rows deleted and the counts recorded are the same. A throwaway test,
  with rows due in three organisations, gave the same result under both owner roles. Not changed:
  no test can fail on it.
- **SECURITY DEFINER functions (14).** Each reads or changes rows by a unique hash or id, or
  names the organisation; none relies on row level security to keep to one organisation. They
  run as their owner, so CI's superuser step runs every test of them as a superuser.
- **Test.** The role test in `stage3.operator.test.ts` runs under a superuser owner in CI. With
  `countAssignments()` broken back to relying on row level security, it fails under the
  superuser owner (4 where 2 were removed) and passes under the non-superuser owner. The file
  was restored.
- **The test file's own reads.** With the owner's approval, every read in
  `stage3.operator.test.ts` that relied on row level security now names the organisation. That
  is the role test's counts, `orgEvents()`, and the prune test's counts; the chain check calls
  `audit_verify_chain()` through the runtime role. Under the non-superuser owner each read
  returns what it did before; under a superuser, only that organisation's rows, as the test
  meant. The file passes 14 of 14 under both owner roles.
- **Production:** a production install must never run the service or the operator commands as a
  database superuser (the owner's decision, for stage 6; decision 113 has the proposal).

## CI

**Run 50802567853 on `cbab9a1`** (pushed 21 December 2026; Node 22.24.0, `postgres:16`, Ubuntu
26.04). Read in full. **Every step passed:**

- Unit tests (7 suites), the no-outside-calls check (55 files, 8 runtime dependencies), and the
  type check.
- All 19 files with the non-superuser owner: 227 of 227, the five SQL tests, catalogue check
  clean (55 pairs).
- The Stage 1 and Stage 2 acceptance files on their own: 23 and 28 pass.
- "Same suite with a superuser owner": 227 of 227, the five SQL tests, catalogue check clean.
- The migration by an owner that did not create the runtime role: warns and applies `001` to
  `013`.
- `npm ci` and `npm audit`: 0 vulnerabilities.

The only warning in the test steps is `NODE_TLS_REJECT_UNAUTHORIZED`, set on purpose by a Stage 2
test to prove that a bad certificate is still refused. The database's own log has no FATAL or
PANIC line. Its errors are the ones the tests cause on purpose:

- deadlocks that a test raises itself;
- a malformed id, and a division by zero injected into the owner-recovery runbook tests;
- the runtime role refused on `platform_audit_events`, `signing_keys` and `applications`;
- the Stage 1 "slug already taken" signup;
- the migration warning above.

**Run 50803396884, the pull request's run**, on `d74f963`: GitHub's merge of `cbab9a1` into
`main` at `174720d`. Read in full; every step passed, with the same results as above (227 of
227 under each owner role) and the same deliberate database errors. The CI of the commit that
adds this paragraph is shown on the pull request.

**Earlier: run 50778974211 on `b47062b`.** Read in full. Every step passed except "Same suite
with a superuser owner", which failed on two tests of `stage3.operator.test.ts`:

- `iam app role remove` counted removed assignments by relying on row level security, which a
  superuser owner bypasses (metadata said 4 where 2 were removed). Fixed in `27d5cc9`
  (decision 111).
- The same test's own counts, and a call of `audit_verify_chain()` made as the owner, relied on
  row level security too. They were changed with the owner's approval in `cbab9a1`
  (decision 113).

The other steps: unit tests, the no-outside-calls check and the type check; all 19 files with the
non-superuser owner (227 of 227) and the five SQL tests; the Stage 1 and Stage 2 acceptance files
on their own. The database errors in the container log are the ones the tests cause on purpose;
the `NODE_TLS_REJECT_UNAUTHORIZED` warning comes from a Stage 2 test that sets it to prove a bad
certificate is still refused.

## What was run

On 21 December 2026, before each commit from `59bb20a` onwards: `npm test` (exit 0) and
`npm run test:db` (exit 0; 226 tests before `2a61537`, 227 from it, 0 failures, 5 SQL tests
passed, catalogue check clean). Before the commit with the operator test's changes, also
`npm run test:db` with a superuser owner, as CI runs it (exit 0, 227 of 227). That file alone
was also run under both owner roles before and after the changes, and with `countAssignments()`
broken on purpose (see "Phase 3"). Headless Chrome against the service through the demo product,
before and after the fix for real browsers, and on the final code.

CI on GitHub: see "CI".
