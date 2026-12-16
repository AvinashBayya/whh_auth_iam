# Stage 2 report: second factor, recovery and password reset

Date: 16 December 2026, updated the same day after the owner's decisions on the review. Branch
`stage-2`, from `main` at `dccce5d`. Run locally on Windows 11,
Node 24.18.0, PostgreSQL 16 (`postgres:16` in Docker, port 5433). CI runs Node 22 and
PostgreSQL 16 on Ubuntu.

## Result

Stage 2 is built and implements `docs/api/stage-2-contract.md`. It is not merged. The pull
request from `stage-2` to `main` is open for the owner to review.

| Check | Result |
|---|---|
| `npm test`: unit tests (`packages/core/tests`) | Pass |
| `npm test`: no-outside-calls check | Pass (32 source files, 6 runtime dependencies) |
| `npm test`: type check | Pass |
| `npm run test:db`: migrations `001` to `007` | Applied |
| `npm run test:db`: `db/tests/audit_tamper.sql`, `db/tests/rls_isolation.sql` | Pass |
| `db.integration.test.ts` (Stage 0) | 13 of 13 pass |
| `stage1.acceptance.test.ts` | 23 of 23 pass |
| `stage1.argon2.test.ts` (audit M-4) | 2 of 2 pass |
| `stage1.audit.test.ts` | 4 of 4 pass |
| `stage1.followup.test.ts` (audit follow-up) | 10 of 10 pass |
| `stage2.acceptance.test.ts` | 28 of 28 pass |
| `stage2.decisions.test.ts` (the owner's decisions) | 18 of 18 pass |
| `stage2.overlap.test.ts` (lock order, deadlock) | 5 of 5 pass |
| `stage2.review.test.ts` (fixes after the first review) | 6 of 6 pass |
| `stage2.review2.test.ts` (decisions on the second review) | 11 of 11 pass |
| `stage2.smtp.test.ts` | 5 of 5 pass |
| `npm audit --audit-level=high` | 0 vulnerabilities |
| CI on GitHub | See "What was run" |

Every number above is from a run made in the session that wrote this report, on commit `d52eac1`,
which has all the code and tests. Nothing is reported as passing that was not run.

Four things the owner should read first:

1. Every decision on the first review and on the second review is carried out. See "After the
   owner's decisions" and "After the decisions on the second review".
2. A third independent review, limited to the commits after `67aa42b`, found no Critical or High
   issue. It found five smaller ones, recorded and not fixed. The first is in the hosted
   runbook written in this round: the recovery token travels to the database inside the
   statement text and can reach the server's log.
3. Existing tests were changed where a decision reversed what they asserted. Every one is listed
   under "Existing tests that were changed".
4. The work was not committed item by item during the first build (see "Departures").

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
| M-2 | The `enroll_only` restriction was opt-in per route. | Fixed in Stage 2: deny by default. Test `M-2` |
| M-3 | Stage 1 acceptance test 23 (log scan) cannot fail, because logging is off in tests. | Tests `M-3 (local mode)` and `M-3`: logger on, every route, every audit row |
| M-4 | Stage 1 test 9 does not count Argon2id verifications. | Test `M-4` counts them directly, an inactive organisation included |
| M-5 | No reverse-proxy setting; behind a proxy every client shares one per-address bucket. | Open. Decide before hosted deployment |
| L-1, L-9 | Contract and README behind the code. | Brought in line |
| L-2, L-3, L-4, L-5 | Missing tests. | Tests of the same names. L-2 also found that invitation expiry ignored the injected clock; fixed |
| L-7, L-12 | Swallowed audit failure; `500` on accepting an invitation for an existing user. | Fixed, each with a test |
| L-6, L-8, L-10, L-11 | | Open, no code, in `docs/DECISIONS.md` |

The follow-up table with every test name is at the end of `docs/STAGE-1-AUDIT.md`.

## First independent security review (commit `e37f330`)

The table below is the record of the first review as it stood. Its "Open" entries were then
decided by the owner; what was done is in the next section.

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

## After the owner's decisions

Each test was written first and run against the code as it was. The line under "Failed first"
is from that run.

| Decision | Commit | Tests | Failed first on the old code |
|---|---|---|---|
| Overlapping requests: one lock order; a deadlock is retried once, then `503` | `20ed2a1` | `overlap 1` to `5` | 0 of 5. "the overlapping request was answered 500"; `500 !== 200`; `1 !== 2` runs |
| Finding 2: ten second-factor failures in a row | `ec2aa8f` | `finding 2a` to `2d` | 0 of 4. `96 !== 10` guesses compared across challenges; `200 !== 401` for a right code after ten wrong ones; `20 !== 10` in a burst of thirty |
| Finding 4: first enrollment needs a recent password check | `bb4a757` | `finding 4a` to `4d` | `200 !== 403` |
| Finding 3: inviting an administrator needs fresh step-up | `948333b` | `finding 3a` to `3c` | 3a and 3b: `201 !== 403`. 3c passed (see below) |
| Finding 8: `iam recover-owner` makes the old password unusable | `0a6cdd1` | `finding 8a`, `8b` | 8a: `200 !== 401`, the old password logged in. 8b: scope `full` where `enroll_only` was due |
| Finding 9: SMTP over verified TLS | `a3b307f` | `smtp 1` to `5`, and additions to `packages/core/tests/config.test.ts` | 0 of 5. The service started with a plain relay in hosted mode; a message was sent in clear |
| `DELETE /me/mfa`: kept | `43e81bb` | `remove mfa 1` to `5` | Passed from the start (see below) |
| Stage 1 audit L-7, L-12, L-2 | `d893785` | `L-7`, `L-12`, `L-2` | No `audit.write_failed` line where 8 were due; `500 !== 409`; `200 !== 400` |
| Finding 10 | none | | No action, decision 50 |

**Tests that could not fail first.** The behaviour was already there, so each was checked the
other way round: one line of the code was broken, the test was seen to fail, and the line was
put back.

| Test | What was broken | Result |
|---|---|---|
| `remove mfa 1` to `5` | Each of the five conditions in turn | The matching test failed each time (the step-up removal also failed test 4) |
| `M-2` | The deny-by-default check in `guards.ts` | `M-2` failed |
| `L-5` | The header removed; then removed for preflight answers only | Every test failed; then `L-5` failed on `OPTIONS /me` |
| `L-3` | The `session.revoked` audit write | `L-3` failed |
| `M-4` | The dummy verification for an inactive organisation | "0 Argon2id verifications, expected exactly 1" |
| `M-3` | A password written to the log; a token written to audit metadata | "password in the request log"; "token in the audit log" |
| `finding 3c`, `L-9`, `L-4` | Nothing: the first two read the source for a statement that must not appear; login never reads the cookie | Not checked by breaking code |

**How each decision was read**, where the wording left a choice:

- **Finding 2.** The count is a column on the same row, written only by `lockout.ts`. Replayed
  codes count. Wrong passwords do not, so nobody can force a stranger to reset theirs. While the
  password is treated as compromised it is refused at the password step too, and an
  administrator's MFA reset does not lift it. An installation with no working email can release
  only an owner (open item).
- **Finding 3.** An inviter with a second factor needs fresh step-up. An inviter with none
  exists only where the policy does not require MFA; that inviter needs a password check on the
  session within 10 minutes. The stricter reading, step-up always, would stop such organisations
  inviting administrators and needs Stage 1 test 6 and Stage 2 test 26 changed. `owner` cannot be
  invited, and no endpoint changes a role, so the second half of the decision has nothing to
  guard today; `finding 3c` fails when that changes.
- **Finding 4.** The check is at `start`. A session created by the MFA step has no password
  time, so it must send the password to enroll again after removing its factor.
- **Finding 8.** The account must enroll after recovery even where the policy does not require
  MFA. The hosted runbook was not changed (open item).
- **Finding 9.** With `SMTP_ALLOW_PLAINTEXT=true` the upgrade to TLS becomes optional; the
  certificate is still verified whenever TLS is used. Port 465 is asserted on the transport
  options only, not against a live server.

### Existing tests that were changed

Rule 10 says to stop and report before changing a test. These were changed because an owner's
decision made the old assertion wrong, or to make a test stricter. None was weakened or removed.

| Test | Change | Why |
|---|---|---|
| `review 5`, `review 6` (`stage2.review.test.ts`) | The statement at which each holds a request moved | The fixed lock order changed which statement runs first. What they assert is unchanged |
| Stage 2 acceptance test 24 | "the password is not changed by the command" became "the password hash is NULL" | The owner's decision on finding 8 reverses decision 29 |
| `finding 4a`, `4d` (new in this pull request) | Asserted audit action `mfa.totp.start` became `auth.password.confirm` | Finding 3 moved the password check into one shared function |
| `stage2.helpers.ts`, `makeApp()` | Every response of every test using it must carry `Cache-Control: no-store`; each answer is recorded | Audit L-5. Stricter for every Stage 2 test |
| Stage 2 acceptance test 24, runbook part | The block takes a token; "the password is not touched" became "the password hash is NULL"; the old password is refused, and the runbook's link is redeemed | Decision on R2-1 and the hosted runbook |
| Stage 2 acceptance test 25 | The events B's own request writes now include `auth.password.exposed` | Decision on R2-2: a wrong code after a correct password is reported |
| `finding 2a` | After a reset the count is 7, not 0 | Decision on R2-2: a reset leaves 3 attempts |
| `finding 2c` | A wrong step-up code used to be the tenth failure; now it is not, and the tenth wrong login code is | Decision on R2-3 |

## Second independent security review (commit `67aa42b`)

**How it was run.** A new reviewer agent with a fresh context was given the repository path, the
same instruction word for word, and "pay particular attention to every commit after `e37f330`".
It read the source, the migrations and the runbook, ran its own proofs in a throwaway database,
and changed nothing in the repository (`git status` was clean afterwards).

**Its verdict.** No Critical or High finding. No way to a full session without the second factor,
no reuse of a one-time or recovery code, no path across an organisation boundary, step-up
required where the contract says. Four new findings, the first three reproduced. None was fixed at
the time: the decision was to fix Critical and High and record the rest. The owner then decided
all four; see the next section.

| # | Severity | Finding | Proposal |
|---|---|---|---|
| R2-1 | Medium | After `iam recover-owner`, "forgot password" still works for that owner. It deletes the operator's link and emails a new one. So the owner's mailbox alone is enough to take the account, the window does not close after 30 minutes, and anyone who knows the address can cancel the operator's link. The contract's "only way back in" was wrong and has been corrected. | Answer `202` and send nothing while the account is in recovery; or give recovery links their own kind that "forgot password" neither deletes nor issues |
| R2-2 | Medium/Low | The limit of ten is per interval, not for ever. (a) Each completed sign-in or step-up by the real user sets it back, so someone who knows the password gets up to 9 guesses between two of the user's own logins, and the user is told nothing before the tenth. (b) A reset by email clears it, so someone who has the mailbox and the password can reset and guess again, about 15 guesses an hour; each reset emails the user and ends their sessions. | Do not clear the count on a password reset; email the user at the first wrong code after a correct password |
| R2-3 | Low | Step-up failures count toward the ten, and step-up needs only a session. A stolen session, without the password, can therefore force the user to reset their password. The email then says "someone entered the correct password", which is not true in that case. | Count step-up failures apart: end the session instead |
| R2-4 | Low | The handler for unexpected errors logs the error's message. Decision 53 keeps database messages out of the log for audit failures; this handler does not. An SMTP refusal of an invitation or verification email lands here and can quote the recipient's address. No path was found that puts a token, code or password there. | Log the kind of error and its class only, as decision 53 does |

It also noted, correctly, that decision 41 describes a second check in `start` that the row lock
of decision 52 has since replaced. Decision 56 records that.

## After the decisions on the second review

Commit `0cc32f4`. The tests are in `apps/api/tests/stage2.review2.test.ts`. They were written
first and all ten failed on the code as it was.

| Decision | Tests | Failed first with |
|---|---|---|
| R2-1: in owner recovery, forgot-password sends nothing and leaves the link alone | `r2-1a`, `r2-1b` | "no reset email is sent while the account is in recovery": one was sent |
| Hosted runbook makes the old password unusable | `r2-1c`, acceptance test 24 | The old password logged in (`200`, scope `enroll_only`) |
| R2-2 (a): email at the first wrong code, at most one in 24 hours | `r2-2a` | `0 !== 1` emails |
| R2-2 (b): a reset leaves 3 attempts; only a second-factor sign-in clears the count | `r2-2b` | `0 !== 4`: a step-up cleared the count |
| R2-3: step-up failures do not count toward the ten; the fifth revokes the session | `r2-3a`, `r2-3b` | `4 !== 0` counted; the session was still alive after five |
| R2-4: the error handler logs class and kind only | `r2-4` | The log line carried the message |
| `iam unlock-user` | `unlock 1`, `unlock 2` | The command did not exist |

How each was read, where the wording left a choice:

- **"In owner recovery"** lasts from the recovery until the owner has confirmed a second factor,
  not only until the link is used. A reset link emailed between those two moments would still
  let a mailbox thief log in and enroll first. `iam unlock-user` refuses such an account too.
- **The hosted runbook** now has to issue the link itself, because "forgot password" no longer
  works for that account. The operator makes a token, the block stores its hash, and the
  operator hands the link to the owner through the verified channel. The runbook used to say
  "never handle a reset link on their behalf"; that sentence is gone.
- **R2-2 (a).** Any wrong second factor at login counts as "after a correct password", because a
  challenge exists only after one. The 24 hours run on the service's clock.
- **R2-2 (b).** An account that was blocked is set to 7 failures. An account that was not
  blocked keeps its count through a reset. A password change no longer clears the count either.
- **R2-3.** The session's count is never set back, so a right code in between gives no new
  allowance. Step-up failures still count toward the 15-minute lock (see R3-4 below). A step-up
  on an account whose password is treated as compromised is still refused.
- **R2-4.** No message means no stack trace either. An unexpected `500` is harder to diagnose
  from the log alone.
- **`iam unlock-user`** works for any active user, blocked or not. It changes nothing until the
  link is used.

## Third independent security review (commits after `67aa42b`)

**How it was run.** A new reviewer agent with a fresh context was given the repository path, the
same instruction word for word, and "limit the review to the commits after `67aa42b`". It read
the code, the migration and the runbook. It did not run the tests or the service, and it changed
nothing in the repository.

**Its verdict.** No Critical or High finding. No way in that range to log in without the second
factor, reuse a code, cross an organisation boundary or bypass step-up. Five findings, recorded
and not fixed:

| # | Severity | Finding | Proposal |
|---|---|---|---|
| R3-1 | Medium | The hosted runbook passes the raw recovery token to PostgreSQL inside the statement text. On a run that fails, the server logs the failing statement with the token in it; where every statement is logged, it is logged on a successful run too. Whoever reads the database log then has 30 minutes to take the owner's account. | Hash the token on the operator's machine and pass only the hash |
| R3-2 | Medium/Low | Someone with the mailbox and the password still gets 3 guesses per reset, about 9 an hour at the default limit, without end, and the warnings go to the mailbox they hold. Someone with the password alone gets up to 10 guesses between two of the user's own sign-ins. | Restore no attempts on a reset, or fewer each time; alert an administrator |
| R3-3 | Low | The 24-hour slot of the "someone has your password" email is used up before the email is sent. A failed send, or the user's own mistyped code, silences it for a day. | Mark the slot only after a successful send |
| R3-4 | Low | Wrong step-up codes still count toward the per-window lock, so a stolen session can lock its owner out for 15 minutes or more. | Follows from decision 60; decide whether they should |
| R3-5 | Outside the range | A wrong code at `POST /me/mfa/totp/confirm` counts on neither the session nor the account, only against the per-account rate limit. | Count it on the session, as step-up now does |

One thing was done for R3-1, in the runbook's wording only: psql now stops at the first error,
and the operator is told to make a new token after any failed run. The token still travels in
the statement text.

## A CI failure on a documents-only commit, and what it showed

CI run 49780112217 on commit `d7480c3` failed. That commit changed only this report. The
failure was acceptance test 7, in the first of the two full runs of that job: `17 !== 18`
events with reason `replayed_code`. The same code had passed in CI one commit earlier and in
every local run.

The cause was in the code, not in CI. Test 7 sends one right code on 16 challenges at the same
moment. One wins; the other 15 are refused as replays. Since finding 2, each refused replay
counted toward the ten. When ten of them had been counted before the last request reserved its
attempt, the account was marked "password compromised" in the middle of the burst, and that
last request was refused for that reason instead. It depended on timing, so it showed rarely.
Outside the test it means a client that sends one right code many times could block its own
user.

Fix, commit `d52eac1`, decision 64: a code that was right when compared but could not be
used counts toward the 15-minute lock only. Test `replay` was written first and failed on the
old code (`401 !== 200`: after ten replays the password was refused). It is deterministic. The
third reviewer did not see this change; it was made after that review.

## Decisions made

All are recorded in `docs/DECISIONS.md` with their reasons (numbers 19 to 64). 44 to 56 were
added after the owner's first decisions and 57 to 64 after the second; 43 is replaced by 44.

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
- **`DELETE /me/mfa` is not in the brief** (decision 24), and nor is its "MFA removed" email. The
  owner has since decided to keep it (decision 51).
- **Rule 10 and changed tests.** See "Existing tests that were changed".
- **One full local run was interrupted.** The laptop was on battery and went into standby for
  seven minutes during a run on commit `948333b`; `overlap 1` was reported as timed out after
  424 seconds. The Windows event log shows the standby. The file was run three more times on that
  commit (5 of 5 each) and every later full run passed. Power settings were not changed.

**Not verified**

- **The five findings of the third review** are not fixed.
- **The last fix (decision 64) has had no independent review.** It was made after the third
  review, in answer to the CI failure described above.
- **The hosted runbook was not run in psql.** The tests execute its SQL block with the values
  filled in by the test; the `\set` lines, the `openssl` command and `\echo` were not run.
- **Sending through a real mail provider.** `smtp 1` to `5` use a local SMTP stub with a
  certificate made for the test. Port 465 was not exercised against a live server.
- **Timing.** Forgot-password and login answer identically for known and unknown addresses. The
  time they take was not measured (audit L-8).
- **Load.** The concurrency tests use 6 to 40 requests. Nothing larger was run.

**Limits of what was built**

- **The enrollment after an administrator's MFA reset is protected by the password alone.**
  Whoever logs in first sets the second factor. Owner recovery no longer has this gap, in the
  command or in the hosted runbook.
- **Attempts on a dead challenge are in the application log, not the audit log.**
  `auth_challenge_lookup()` returns live rows only, so an attempt on an exhausted or expired
  challenge has no tenant to audit under.
- **Rate-limit windows and session expiry use the database clock**, not the injected one
  (decision 34). Tests for them do not sleep; they set the counters or timestamps directly.
- **Password hashing runs inside the reset transaction**, holding one pooled connection and the
  user's row lock for the length of one Argon2id hash.
- **No `trustProxy` setting** (audit M-5). Behind a reverse proxy every client shares the
  per-address limits.

**Open decisions for the owner** (all in `docs/DECISIONS.md`, "Still open")

- Third review findings R3-1 to R3-5.
- Stage 1 audit M-5, L-6, L-8, L-10, L-11.
- Hosted-mode owner recovery: the second channel and the waiting period.

## What was run

On commit `d52eac1`, in this session:

| Command | Output |
|---|---|
| `npm test` | Exit 0. "ALL TESTS PASS", "CONFIG TESTS PASS", "NO-OUTSIDE-CALLS CHECK PASSED (32 source files, 6 runtime dependency)", type check clean |
| `node scripts/db-test.mjs` (what `npm run test:db` runs) | Exit 0. Migrations `001` to `007` applied. Both SQL test files passed. 13, 23, 2, 4, 10, 28, 18, 5, 6, 11 and 5 pass; 0 fail, 0 cancelled |
| `node scripts/db-test.mjs --only=stage2.acceptance.test.ts`, three more times | 28 of 28 each time |
| `node scripts/db-test.mjs --only=stage2.review2.test.ts`, before the second review's changes | 0 of 10 pass |
| Test `replay`, before its fix | Failed: `401 !== 200` |

Before the four existing tests were updated for the second review's decisions, the suite showed
exactly those four failing (acceptance 24 and 25, `finding 2a`, `finding 2c`) and nothing else.

CI on GitHub (`.github/workflows/ci.yml`), in order:

| Run | Commit | Result |
|---|---|---|
| 49774564520 | `2da9512` (before the second review's decisions) | Success |
| 49779673541 | `3ba8a48` (the second review's decisions) | Success |
| 49780112217 | `d7480c3` (a change to this report only) | **Failed**: acceptance test 7, see above |
| 49781203676 | `d52eac1` (the fix; all code and tests) | Success, every step. Whole log read (1,449 lines): migrations `001` to `007`; the same counts as above, under both database owners; 0 fail, 0 cancelled, 0 skipped; `npm audit` found 0 vulnerabilities; only the known warnings |

The commit that adds this table changes only this file, so its own CI result cannot be written
here. It is stated on the pull request.
