# Stage 2 report: second factor, recovery and password reset

Date: 16 December 2026. Branch `stage-2`, from `main` at `dccce5d`. Run locally on Windows 11,
Node 24.18.0, PostgreSQL 16 (`postgres:16` in Docker, port 5433). CI runs Node 22 and
PostgreSQL 16 on Ubuntu.

## Result

Stage 2 is built and implements `docs/api/stage-2-contract.md`. It is not merged. The pull
request from `stage-2` to `main` is open for the owner to review.

| Check | Result |
|---|---|
| `npm test`: unit tests (`packages/core/tests`) | Pass |
| `npm test`: no-outside-calls check | Pass (31 source files, 6 runtime dependencies) |
| `npm test`: type check | Pass |
| `npm run test:db`: migrations `001`, `002`, `003` | Applied |
| `npm run test:db`: `db/tests/audit_tamper.sql`, `db/tests/rls_isolation.sql` | Pass |
| `npm run test:db`: `db.integration.test.ts` (Stage 0) | 13 of 13 pass |
| `npm run test:db`: `stage1.acceptance.test.ts` | 23 of 23 pass |
| `npm run test:db`: `stage1.audit.test.ts` | 4 of 4 pass |
| `npm run test:db`: `stage2.acceptance.test.ts` | 28 of 28 pass |
| `npm run test:db`: `stage2.review.test.ts` (fixes after the security review) | 6 of 6 pass |
| `npm audit --audit-level=high` | 0 vulnerabilities |
| CI on GitHub (run 49735381880, commit `d88ff65`) | Pass, every step |

Every number above is from a run made in the session that wrote this report, on the code as
committed. Nothing is reported as passing that was not run.

Three things the owner should read first:

1. The independent review found no way to log in without the second factor and no way across
   an organisation boundary. It found ten other issues, none rated Critical or High. Four were
   fixed. Six are design questions left open with a proposal each (see "Independent security
   review"). Finding 2, guessing one-time codes slowly, is the one to decide first.
2. The fixes made after the review have not themselves been independently reviewed.
3. The work was not committed item by item as the brief asked (see "Departures").

## What was built

**Enrollment** (`apps/api/src/routes/mfa.ts`, `apps/api/src/security/mfa.ts`)

- `GET /me/mfa`, `POST /me/mfa/totp/start`, `POST /me/mfa/totp/confirm`, `DELETE /me/mfa`,
  `POST /me/mfa/recovery-codes/regenerate`.
- The one-time-code secret is 20 random bytes, sealed with `packages/core/src/secret-box.ts`
  under the active key version. The authenticated data binds tenant id, user id and purpose.
  Decryption uses the key version stored on the row.
- A secret that is not confirmed yet lives in its own table, `mfa_pending_enrollments`
  (migration `003_stage2_mfa.sql`), under its own purpose. Login reads only `mfa_enrollments`.
- Confirming returns 10 recovery codes once, stores only their keyed hashes, rotates the
  session to `full` and revokes the user's other sessions.

**Login with a second factor** (`apps/api/src/routes/auth.ts`, `routes/mfa-auth.ts`,
`apps/api/src/db/sessions.ts`)

- `POST /t/{slug}/auth/login` answers `{"status":"mfa_required"}` with an `mfa` cookie for an
  enrolled user, and creates no session.
- `POST /t/{slug}/auth/mfa/verify` takes a one-time code or a recovery code. The challenge lasts
  5 minutes, allows 5 attempts and works once. It is found only through
  `auth_challenge_lookup()`.
- Replay is prevented by one guarded `UPDATE` on `last_used_step`. A code is accepted at most
  once across login, step-up and enrollment.
- Every second-factor failure at login has one answer (`401 mfa_verification_failed`).
- Second-factor failures count toward the same account lockout as password failures.

**Step-up** (`routes/mfa-auth.ts`, `apps/api/src/http/guards.ts`)

- `POST /auth/step-up`. Sensitive actions require a second-factor check within the last
  5 minutes (`requireFreshStepUp`).

**Passwords** (`apps/api/src/routes/password.ts`)

- `POST /t/{slug}/auth/password/forgot`, `POST /t/{slug}/auth/password/reset`,
  `POST /me/password`.
- The reset token lasts 30 minutes and works once. A reset revokes every session of the user and
  does not touch the second factor. A change revokes the user's other sessions and rotates the
  current one.

**Administrator reset and lost access** (`apps/api/src/routes/users.ts`,
`apps/api/src/cli/recover-owner.ts`, `apps/api/src/cli/iam.ts`)

- `POST /users/{id}/mfa/reset`, with the role rules and fresh step-up.
- `iam recover-owner`, which runs only when `DEPLOYMENT_MODE` is `local`.
- Hosted mode: nothing was built, as the brief says. `docs/runbooks/owner-recovery.md` is the
  manual procedure. Its SQL is executed by acceptance test 24, so it cannot silently go stale.

**Notification emails** (`apps/api/src/email/mailer.ts`)

- The five notifications in the brief: MFA enrolled, MFA reset by an administrator, recovery
  code used, password changed, password reset. A sixth, MFA removed, belongs to `DELETE /me/mfa`.
  None carries a secret, a code or a link that grants access. Each is sent after the transaction
  commits, and a failure to send does not fail the request.
- The forgot-password email carries the reset link, as it must. It is the only Stage 2 email
  that does.

**Plumbing changed along the way**

- Session scope is deny-by-default: a route accepts an `enroll_only` session only if it says so
  (`apps/api/src/http/guards.ts`). A session with no second-factor check is refused once its
  user has a confirmed enrollment.
- An injectable clock (`apps/api/src/security/clock.ts`). No test sleeps.
- `Cache-Control: no-store` on every response.
- `buildApp()` accepts a log destination, so the log scan in test 27 reads real request logs.
- `scripts/sql-tests.mjs` (the SQL tests as a function, so test 28 can run them), a
  `test:acceptance:stage2` script, and a CI step for it.

**Schema**

- `002_login_attempt_guard.sql` (from the Stage 1 audit): attempt counters on `users`.
- `003_stage2_mfa.sql`: `mfa_pending_enrollments`, with `tenant_id`, a composite foreign key,
  forced row level security and the standard policy. It is in the coverage check in
  `db/tests/rls_isolation.sql`.
- `001_init.sql` was not edited.

**No new runtime dependency.** The enrollment response carries the `otpauth://` address; drawing
the QR code is left to the web client.

## Acceptance tests

All 28 are in `apps/api/tests/stage2.acceptance.test.ts` and run through HTTP against a real
PostgreSQL as the runtime role `iam_app`. Time is injected; no test sleeps.

| # | Test | Result |
|---|---|---|
| 1 | Start then confirm enrolls, returns 10 recovery codes once, rotates the session to `full`; the old token stops working | Pass |
| 2 | A wrong code does not confirm; a pending secret cannot pass login verification | Pass |
| 3 | Replacing an enrollment needs fresh step-up; the old secret works until the new one is confirmed, then stops | Pass |
| 4 | The stored secret is not plaintext, and does not decrypt under another user's or tenant's identifiers | Pass |
| 5 | A row written under an older key version still decrypts after the active version changes | Pass |
| 6 | Password plus a valid code gives a `full` session; the password alone gives none | Pass |
| 7 | The same code is refused the second time; of 16 concurrent submissions exactly one succeeds | Pass |
| 8 | Codes from the previous and the next step are accepted once each; two steps away is refused | Pass |
| 9 | Five wrong attempts kill the challenge; a correct code afterwards is refused | Pass |
| 10 | An expired challenge is refused; a challenge works once only | Pass |
| 11 | Wrong code, replayed code, expired challenge and exhausted challenge return an identical answer | Pass |
| 12 | A challenge from organisation A cannot be completed against organisation B's path | Pass |
| 13 | Second-factor failures count toward the account lockout and hit the rate limits (`429` with `Retry-After`) | Pass |
| 14 | A recovery code logs in once; the second use fails, including under concurrency | Pass |
| 15 | Regenerating invalidates every old code, and needs fresh step-up | Pass |
| 16 | Using a recovery code sends the notification email | Pass |
| 17 | A sensitive action is refused without fresh step-up, allowed after it, refused again when the window passes | Pass |
| 18 | Forgot-password gives the same answer for existing and unknown emails | Pass |
| 19 | A reset token works once, expires after 30 minutes, and revokes every session of the user | Pass |
| 20 | After a password reset, login still requires the second factor | Pass |
| 21 | Changing the password revokes the user's other sessions and rotates the current one | Pass |
| 22 | Role rules: an admin cannot reset an admin or an owner; nobody can reset themselves; a member cannot reset anyone | Pass |
| 23 | After a reset the target's sessions are dead and their next login is `enroll_only` | Pass |
| 24 | `iam recover-owner` works in `local` mode and refuses to run in `hosted` mode | Pass |
| 25 | A user of organisation A acting on an object of organisation B gets `404`, and B's data is unchanged | Pass |
| 26 | Every endpoint writes its audit events, failures included, and `audit_verify_chain()` returns NULL | Pass |
| 27 | A scan of all test-run logs and all audit metadata finds no code, secret, recovery code, token, password or cookie value | Pass |
| 28 | `db/tests/rls_isolation.sql` and `db/tests/audit_tamper.sql` still pass, with the new table covered | Pass |

What some of these do, where the title does not say:

- **7** also checks that a code used to confirm an enrollment, a code used for step-up and a
  code used for login cannot be reused at either of the other two.
- **24** runs the function in both modes, then the real command as a child process in both
  modes, redeems the printed link, and then runs the SQL block from the hosted runbook as the
  runtime role and verifies the audit chain.
- **26** drives one organisation through every endpoint and checks 38 combinations of action,
  outcome and reason, then verifies the chain of every tenant in the database.
- **27** turns the request log on at trace level, checks one "request completed" line per
  request sent, and searches the logs, every audit row and every notification email for every
  password, secret, code, recovery code, token and cookie value the test run produced, and for
  the keys.

The Stage 1 acceptance tests (23) and the Stage 0 integration tests (13) were not changed and
pass. No existing test was weakened, skipped or deleted.

## Stage 1 audit summary

Full text: `docs/STAGE-1-AUDIT.md`.

Stage 1 is materially built and matches its contract. No Critical finding. Two High findings,
both reproduced against a real database before being fixed, each with a regression test in
`apps/api/tests/stage1.audit.test.ts`.

| # | Finding | Outcome |
|---|---|---|
| H-1 | `POST /invitations` took a second pooled connection inside its transaction. Thirty concurrent requests hung the whole service. | Fixed in `c3056ae`, with a test |
| H-2 | The account lockout did not hold under concurrent guesses: 40 concurrent wrong passwords were all verified, where 5 are allowed. | Fixed in `334d038`, with tests |
| M-1 | A successful login did not reset the failure window. | Fixed with H-2, with a test |
| M-2 | The `enroll_only` restriction was opt-in per route. | Fixed in Stage 2: deny by default |
| M-3 | Stage 1 acceptance test 23 (log scan) cannot fail, because logging is off in tests. | Covered by Stage 2 test 27, which scans real logs. The Stage 1 test is unchanged |
| M-4 | Stage 1 test 9 does not count Argon2id verifications. | Open |
| M-5 | No reverse-proxy setting; behind a proxy every client shares one per-address bucket. | Open. Decide before hosted deployment |
| L-1 to L-12 | Twelve Low findings. | L-5 (`Cache-Control: no-store`) fixed in Stage 2. The rest are open and listed in the audit |

## Independent security review

**How it was run.** After the Stage 2 tests passed, a separate reviewer agent was started with a
fresh context. It was given the repository and the brief's instruction, word for word, and
nothing else. It read the code at commit `e37f330`, ran its own checks in a throwaway database,
and changed nothing in the repository.

**Its verdict.** No direct way to get a session on an enrolled account without a valid code. No
path across an organisation boundary. No secret in logs or audit metadata. Ten findings: four
Medium, five Low, one informational. It reproduced findings 1 to 7 against a real PostgreSQL;
8 to 10 are from reading the code.

**What was done.** The brief requires a fix for Critical and High findings. There were none.
Findings 1, 5, 6 and 7 were fixed anyway: each was a defect in how the code met the contract (two
requests overlapping in a harmful order), not a choice. The other six change something the brief
fixed, so they are left for the owner, each with a proposal.

| # | Severity | Finding | Outcome |
|---|---|---|---|
| 1 | Medium | A login still in flight with the old password got a session after a password reset had finished. If a rehash was pending, it also wrote the old password back, so the new password failed and the old one worked. Session rotation had the same weakness: a session ended by a logout while its own request ran came back as a new session. | **Fixed** in `c8df069`. Tests `review 1a`, `1b`, `1c` |
| 2 | Medium | One-time codes can be guessed without end below the lock threshold: four wrong codes per 15-minute window never lock the account. For someone who already knows the password this is about a 0.1% chance per day, roughly one in three per year, and nothing tells the user. | **Open.** Proposal below |
| 3 | Medium | Inviting an administrator needs no step-up. A hijacked owner or admin session whose step-up has lapsed cannot reset anyone's MFA, but can invite a new admin who then can. | **Open.** Proposal below |
| 4 | Medium | A first enrollment needs only the session, not the password, and then counts as a fresh second-factor check. In an organisation that does not require MFA, a stolen cookie on an account with no second factor can enroll its own and pass every step-up check. | **Open.** Proposal below |
| 5 | Low | A code from the old secret, matched just before a replacement was confirmed, still completed the login, because a replacement keeps the row id that the replay statement checks. | **Fixed** in `eb32c54`. Test `review 5` |
| 6 | Low | A `start` that overlapped the first confirmation left a pending secret that had needed no step-up. Confirming it later replaced the real one. | **Fixed** in `7f55219`. Test `review 6` |
| 7 | Low | Forgot-password requests at the same moment left several reset links valid, and each could be used. | **Fixed** in `247f412`. Test `review 7` |
| 8 | Low | After an administrator reset or `iam recover-owner`, whoever logs in first with the password sets up the new authenticator. `recover-owner` also leaves the old password valid while its link is outstanding. | **Open.** The first part is the brief's design. Proposal below for the second |
| 9 | Low | SMTP does not insist on TLS. On ports 587 or 25 someone on the network path could strip it and read reset links and the SMTP password. | **Open.** Proposal below |
| 10 | Info | Recovery-code hashes are not bound to the organisation or the user, unlike the sealed secret. Someone who can write database rows could copy one to another user. | **Not changed.** `packages/core` is fixed by the brief, and someone who can write rows can do worse |

**How the fixes were checked.**

- Each test in `apps/api/tests/stage2.review.test.ts` was written first and run against the
  unfixed code. All six failed, each showing the finding (a `200` where a refusal was due; three
  live reset links where one was due). After the fixes all six pass.
- The tests do not depend on timing. Each holds one request at one database statement, runs the
  other request to the end, then lets the first one go.
- The second half of `review 7` (using one link ends the others) was checked on its own by
  removing that one statement: the test failed, and the statement was put back.
- The reviewer's own reproduction script was run again after the fixes. Findings 1, 5, 6 and 7
  no longer reproduce. Findings 2, 3 and 4 still do, as expected. That script relies on timing
  for the fixed findings, so it is weaker evidence than the tests. It is not kept in the
  repository.
- **The fixes have not been independently reviewed.** They touch login, MFA verify, step-up and
  password reset. The four commits are small and are the part of this pull request most worth a
  second pair of eyes.

**Proposals for the open findings.**

- **Finding 2 (decide first).** Add a limit on consecutive second-factor failures that does not
  restart with the window: for example, lock on every fifth wrong code since the last completed
  login, with the same doubling lock, and email the user when a lock follows a correct password.
  NIST SP 800-63B asks for no more than 100 consecutive failed attempts per account; today there
  is no such ceiling. Cost: it changes the Stage 1 lockout rule for codes, and someone who knows
  a user's password could keep that user locked out.
- **Finding 3.** Require fresh step-up on `POST /invitations` when the invited role is `admin`,
  or on every invitation. It can only apply to an inviter who has a second factor.
- **Finding 4.** Make `POST /me/mfa/totp/start` take the current password when the user has no
  confirmed enrollment, counted toward the lockout like any password check. Cost: it changes an
  endpoint the brief fixed, and the web client asks for the password again just after login.
- **Finding 8.** Have `iam recover-owner` clear the owner's password in the same transaction,
  so that only the printed link can be used. One statement, and one assertion in acceptance
  test 24, which today checks that the password is left alone (decision 29).
- **Finding 9.** Set `requireTLS` on the SMTP transport unless the port is 465. Decide together
  with the production email provider whether a local installation needs a way to opt out for a
  relay without TLS.
- **Finding 10.** No action proposed for now.

## Decisions made

All are recorded in `docs/DECISIONS.md` with their reasons (numbers 19 to 43).

| # | Decision |
|---|---|
| 19 | The account lockout is "reserve, verify, then success or failure", in one guarded `UPDATE`. Every factor uses it. |
| 20 | No handler takes a second pooled connection while its transaction is open. |
| 21 | A route is `full`-only unless it opts in. A session with no second-factor check is refused once its user is enrolled. |
| 22 | Unconfirmed secrets live in their own table, `mfa_pending_enrollments`. |
| 23 | The third field of the secret-box authenticated data carries the purpose. `secret-box.ts` is unchanged. |
| 24 | `DELETE /me/mfa` exists, needs fresh step-up, and is refused while the policy requires MFA. **This is an addition to the brief. The owner may veto it.** |
| 25 | Confirming an enrollment revokes the user's other sessions. |
| 26 | A recovery-code login counts as a fresh second-factor check. Recovery codes are not accepted for step-up. |
| 27 | A pending enrollment must be confirmed within 15 minutes. |
| 28 | After an administrator reset, the next session follows the policy. |
| 29 | `iam recover-owner` prints a password reset link, does not change the password, and needs `--email` when there is more than one active owner. |
| 30 | The per-account forgot-password limit is silent (`202`, no email). |
| 31 | `STEP_UP_SECONDS` defaults to 300 (it was 900). |
| 32 | Every second-factor failure at login has one answer. A stored secret that fails to decrypt is a `500`. |
| 33 | A correct password for an account with MFA gives its attempt reservation back but does not clear counted failures. |
| 34 | Security decisions read the injected clock. Session expiry, rate-limit windows and the live-row test inside `auth_challenge_lookup()` stay on the database clock. |
| 35 | No new runtime dependency. The QR code is left to the web client. |
| 36 | Hosted-mode owner recovery is a written procedure whose SQL is run by test 24. |
| 37 | `buildApp()` accepts a log destination. |
| 38 | A transaction that changes a user's sign-in state locks the user's row first. The end of a login goes on only if the password that was checked is still the account's password (review finding 1). |
| 39 | Rotating a session creates the new one only if it revoked a session that was still live (review finding 1). |
| 40 | The replay statement also requires the secret to be the one the code was matched against (review finding 5). |
| 41 | `start` checks for a confirmed enrollment again after writing the pending row (review finding 6). |
| 42 | One reset link is live per user; using one deletes the others (review finding 7). |
| 43 | The design questions raised by the review (findings 2, 3, 4, 8, 9, 10) are not changed in Stage 2. The owner decides. |

## Not done, not verified, and departures from the brief

**Departures from how the brief said to work**

- **Commits were not made after each item during the build.** The brief says "commit after each,
  with its tests". The code for all Phase 2 items was written first, then the acceptance tests,
  and the work was then cut into six commits. Each commit's tree was rebuilt and checked (type
  check, and the tests that belong to it) before it was committed, so each commit is green on its
  own. But the history does not show the order in which the work was really done.
- **There is no separate "emails" commit.** The mailer is in the plumbing commit (`131d363`) and
  each notification is asserted in the tests of the feature that sends it.
- **`DELETE /me/mfa` is not in the brief** (decision 24), and nor is its "MFA removed" email.

**Not verified**

- **The fixes made after the review** have had no independent review (see above).
- **Sending through a real SMTP server.** Tests use an in-memory mailer. Test 27 checks that the
  real console mailer prints nothing outside `development`.
- **Timing of forgot-password.** The answer is identical for known and unknown addresses (test
  18). The time it takes was not measured.
- **Number of Argon2id verifications on login failure paths** (audit M-4). Still by code reading
  only.
- **Load.** The concurrency tests use 6 to 40 requests. Nothing larger was run.

**Limits of what was built**

- **The six open review findings** (2, 3, 4, 8, 9, 10).
- **The first enrollment is protected by the password alone.** A new user, or a user whose MFA
  an administrator has just reset, logs in with a password and receives an `enroll_only` session
  that can only enroll. Whoever holds the password at that moment sets the second factor. This
  follows from the enroll-at-first-login design, and the "MFA enrolled" email is the only signal.
- **Two overlapping requests of the same user can, rarely, block each other.** A request made
  with a session may first refresh that session's idle time (at most once a minute) and then
  wait for the user's row, while a reset or a change that holds the user's row waits to revoke
  that session. PostgreSQL ends one of the two after a second; that request answers `500` and
  nothing is changed. This was not reproduced or tested.
- **Attempts on a dead challenge are in the application log, not the audit log.**
  `auth_challenge_lookup()` returns live rows only, so an attempt on an exhausted or expired
  challenge has no tenant to audit under.
- **Rate-limit windows and session expiry use the database clock**, not the injected one
  (decision 34). Tests for them do not sleep; they set the counters or timestamps directly.
- **Password hashing runs inside the reset transaction**, holding one pooled connection and the
  user's row lock for the length of one Argon2id hash.
- **No `trustProxy` setting** (audit M-5). Behind a reverse proxy every client shares the
  per-address limits.

**Open decisions for the owner** (also in `docs/DECISIONS.md`, "Still open")

- The proposals for review findings 2, 3, 4, 8 and 9.
- Hosted-mode owner recovery: which second channel proves the request is the owner's, and how
  long to wait after notifying them.
- Whether a user may remove their own MFA when the policy does not require it.
- The real client address behind a reverse proxy.

## What was run

On the final code, in this session:

| Command | Output |
|---|---|
| `npm test` | Exit 0. "ALL TESTS PASS", "CONFIG TESTS PASS", "NO-OUTSIDE-CALLS CHECK PASSED (31 source files, 6 runtime dependency)", type check clean |
| `npm run test:db` | Exit 0. Migrations `001`, `002`, `003` applied. "ALL AUDIT TAMPER TESTS PASSED", "ALL RLS ISOLATION TESTS PASSED". 13 of 13, 23 of 23, 4 of 4, 28 of 28, 6 of 6 |
| `npm audit --audit-level=high` | "found 0 vulnerabilities" |
| `node scripts/db-test.mjs --only=stage2.review.test.ts`, before the fixes | 0 of 6 pass |
| The same, after the fixes | 6 of 6 pass |

Earlier in the session, before the review fixes: the same two suites passed at each of the six
Phase 2 commits (the tests that existed at that commit), and at each of the four fix commits the
type check and the review tests that existed at that commit passed.

CI on GitHub (`.github/workflows/ci.yml`), run 49735381880 on commit `d88ff65`: success. That
commit has all the code and tests; the only change after it is this paragraph and the CI row in
the table above. The whole log was read:

| CI step | Output |
|---|---|
| Unit tests, no-outside-calls check, type check | "ALL TESTS PASS", "CONFIG TESTS PASS", "NO-OUTSIDE-CALLS CHECK PASSED (31 source files, 6 runtime dependency)" |
| `npm run test:db`, non-superuser owner | Migrations `001` to `003` applied; both SQL test files passed; 13 of 13, 23 of 23, 4 of 4, 28 of 28, 6 of 6 |
| Stage 1 acceptance tests, standalone | 23 of 23 |
| Stage 2 acceptance tests, standalone | 28 of 28 |
| `npm run test:db`, superuser owner | Both SQL test files passed; 13 of 13, 23 of 23, 4 of 4, 28 of 28, 6 of 6 |
| Migration by an owner that did not create the runtime role | Warned, and applied `001` to `003` |
| Dependency audit | "found 0 vulnerabilities" |

One annotation: GitHub warns that `actions/setup-node@v4` targets Node 20, which it has
deprecated. Nothing fails because of it today.

An earlier run, 49728706568 on commit `e37f330` (before the review fixes), also succeeded.
