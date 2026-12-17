# Stage 1 audit

Date: 11 December 2026. Audited commit: `dccce5d` (`main`, Stage 1 merged). Run on Windows 11,
Node 24.18.0, PostgreSQL 16 (`postgres:16` in Docker, port 5433).

Stage 1 was built by another tool and had not been reviewed. This audit ran its tests, checked it
against `docs/api/stage-1-contract.md`, and read every source file under `apps/api/src`.

## Verdict

Stage 1 is materially built and matches its contract. No Critical finding. Two High findings were
found, both reproduced against a real database before being fixed, and each fix has a regression
test. Stage 2 can build on it.

## What was run

| Command | Result |
|---|---|
| `npm ci` | 79 packages, 0 vulnerabilities |
| `npm test` (unit tests, no-outside-calls check, type check) | Pass. 22 source files, 6 runtime dependencies |
| `npm run test:db`: migration `001` | Applied |
| `npm run test:db`: `db/tests/audit_tamper.sql`, `db/tests/rls_isolation.sql` | Pass |
| `npm run test:db`: `db.integration.test.ts` | 13 of 13 pass |
| `npm run test:db`: `stage1.acceptance.test.ts` (the Stage 1 acceptance tests) | 23 of 23 pass |

After the fixes below, the same commands pass again, with migration `002` applied and 4 new
regression tests in `apps/api/tests/stage1.audit.test.ts`.

## Review questions

| Question | Answer |
|---|---|
| Is any query run outside `withTenant()` / `withAuth()`? | No route does. Six helper queries use the pool directly, all by design and none on a tenant table: `findTenantBySlug`, `hasAnyTenant`, `isDbReady`, `rateLimitHit`, the `auth_session_lookup()` call and the tenant status check in `withAuth`. See L-9. |
| Is the tenant ever taken from a body, query or header? | No. It comes from the session row or the `/t/{slug}` path. Bodies are strict objects, so a `tenant_id` field is refused with `400`. |
| Does login run one Argon2id verification on every failure path, with identical responses? | Yes, by reading the code: unknown organisation, inactive organisation, unknown user, inactive user, locked account and wrong password each run exactly one verification and throw the same `401 invalid_credentials`. The test for it is weak (M-4). |
| Is a new session token created at login, and is the pre-login cookie ignored? | Yes. 32 random bytes every time; the request's cookie is never read by the login route. |
| Are cookie attributes, CSRF and Origin checks as specified? | Yes. `HttpOnly; Secure; SameSite=Lax; Path=/`, no `Domain`. `Origin` is required on every state-changing route. The CSRF token is an HMAC of the session id, compared in constant time. |
| Do failure audit events and rate-limit hits survive a rollback? | Yes. Failure events go through `recordAudit()` or `auditOnFailure` after the transaction ends. Rate-limit hits are counted on their own connection. But see H-1 for how the invitation route did it. |
| Does anything log a password, token or cookie? | No. The only request-scoped log line is the unknown-organisation login failure, which carries a reason and nothing else. The console mailer prints links only in `development`. The test that is meant to prove this is weak (M-3). |
| Was `001_init.sql` edited? | No. Its only commit is `fd2d500` (Stage 0). |

## Acceptance tests in contract section 8

"Real" means the test exercises the behaviour through HTTP against PostgreSQL and would fail if
the behaviour broke. All 23 pass.

| # | Test | Verdict |
|---|---|---|
| 1 | Signup, verify, login | Real |
| 2 | Tokens work once | Real, both token types |
| 3 | Expired token | Weak: only the verification token is expired; the invitation token is not (L-2) |
| 4 | Taken and reserved slugs | Real |
| 5 | Local mode: no signup, one bootstrap | Real. Calls `runBootstrap()` directly, not the command line |
| 6 | Invite existing member; re-invite replaces token | Real |
| 7 | User quota | Real |
| 8 | Member and `enroll_only` cannot invite | Real |
| 9 | Login failures are indistinguishable, one Argon2id each | Weak: status, body and headers are compared properly, but "one Argon2id verification" is only "took at least 3 ms", which a database round trip also satisfies. An inactive organisation is not among the cases (M-4) |
| 10 | Five failures lock the account | Real for sequential attempts. It did not hold under concurrency (H-2) |
| 11 | Per-IP limit, `429` with `Retry-After` | Real |
| 12 | New session token at login | Real but minimal: asserts the new cookie differs from the one presented (L-4) |
| 13 | `mfa_required` decides the scope | Real |
| 14 | Logout revokes server-side | Real |
| 15 | Idle and absolute expiry | Real |
| 16 | Revoke own session; `404` for another's | Real |
| 17 | Cookie attributes | Real |
| 18 | Origin and CSRF | Real. A request with no `Origin` header at all is not tried; the code refuses it |
| 19 | Cross-tenant access is `404` | Real for the three endpoints that take an object id |
| 20 | Tenant id in body, query or header is ignored | Real |
| 21 | Audit events and chain | Weak: checks that nine event names appear somewhere. `session.revoked` is never asserted (L-3) |
| 22 | Failure events survive | Real (also covered in `db.integration.test.ts`) |
| 23 | Log scan | Weak: the request logger is switched off when `NODE_ENV=test`, and the capture stream in the test is never attached to anything, so the scan only ever sees an empty buffer. It cannot fail. Audit metadata is not scanned (M-3) |

## Findings

### Critical

None.

### High

**H-1. `POST /invitations` could stop the whole service (fixed in `c3056ae`).**
The handler counted its rate-limit hit on a second pooled connection while still holding its
request transaction. With as many concurrent requests as the pool has connections (10 by
default), every request held one connection and waited for another, and none could finish. The
pool has no timeout, so the service never recovered. Reproduced: 30 concurrent invitations hung
for 20 seconds and `/readyz` stopped answering. Any organisation with a `full` session can do
this, and after Stage 2 any self-service signup can get one.
Fix: `runWithAuth()` takes the rate limit as an option and counts it after the guards pass and
before the handler's transaction opens. The pool now has a 10-second connection timeout, and
`tenant-db.ts` gains rule 5: never take a second connection while a transaction is open.
Test: `H-1: more concurrent POST /invitations than pool connections all complete`.

**H-2. The account lockout did not hold under concurrent guesses (fixed in `334d038`).**
Login read `locked_until`, verified the password, and only then counted the failure. Concurrent
requests all read "not locked" before any of them was counted. Reproduced: 40 concurrent wrong
passwords for one account were verified 40 times, where the contract allows 5. The per-IP limit
bounds one address, not an attacker with several. Stage 2 says MFA failures count toward this
same lockout, so the weakness would have carried over to one-time codes.
Fix: every attempt is reserved before anything is verified, in one guarded `UPDATE` on the
user's row that checks the lock and counts the attempt together (migration
`002_login_attempt_guard.sql`, `apps/api/src/security/lockout.ts`). Lock checks use an injected
clock.
Tests: a burst of 40 is verified exactly 5 times and produces exactly one lockout; repeat
lockouts double (15 then 30 minutes) and end when the injected clock passes them.

### Medium

| # | Finding | Status |
|---|---|---|
| M-1 | A successful login did not reset the per-account failure window, against contract 2.9. Four failures, a success, then one failure locked the account. Reproduced. | Fixed with H-2, with a test |
| M-2 | The `enroll_only` restriction is opt-in: a route is limited only if it passes `fullScope: true`. All Stage 1 routes do, but a new route that forgets it is open to a session that has not set up MFA. | To be inverted in Stage 2 (deny by default), because Stage 2 adds many routes |
| M-3 | Acceptance test 23 (log scan) cannot fail: logging is off in tests and nothing is captured. | Stage 2 acceptance test 27 runs the Stage 1 flows too, with the logger on at `debug` and audit metadata scanned |
| M-4 | Acceptance test 9 does not count Argon2id verifications. The property holds by code reading only. | Open |
| M-5 | No reverse-proxy setting. `req.ip` is the socket peer, so behind a proxy every client shares one per-IP bucket (20 logins a minute for everyone), and switching on `trustProxy` carelessly would let clients choose their own address. | Open. Decide before hosted deployment |

### Low

| # | Finding |
|---|---|
| L-1 | The code answers `413 payload_too_large`, `415 unsupported_media_type` and `500 internal_error`; the contract's error table lists none of them. The contract header still says "not yet built". |
| L-2 | Invitation token expiry has no test (see test 3). |
| L-3 | `session.revoked` is written but never asserted (see test 21). |
| L-4 | Test 12 does not try an attacker-chosen cookie value. The code never reads the cookie at login, so the property holds. |
| L-5 | No `Cache-Control: no-store` on API responses. `GET /me` returns the CSRF token. Stage 2 adds the header to every response, because it returns secrets that are shown once. |
| L-6 | A signup that is never verified keeps its slug for ever, and there is no way to resend the email. |
| L-7 | Failure audit writes on the login path end in `.catch(() => {})`. If the audit insert fails, nothing records that it failed. |
| L-8 | The wrong-password path does more database work than the unknown-user path (count the failure, maybe lock). The difference is a few milliseconds next to an Argon2id verification, but it is measurable in principle. |
| L-9 | README rule 1 says every database access goes through `withTenant()`. The six pre-context helpers listed above cannot. The rule should name them as the exception. |
| L-10 | Login failures for unknown users write audit rows, so an anonymous caller can grow an organisation's audit log at the per-IP rate. |
| L-11 | No `Strict-Transport-Security` header. Usually set at the proxy; record the decision. |
| L-12 | Accepting an invitation for an email that became a user in the meantime fails on the unique index and answers `500`. |

## Follow-up, 16 December 2026 (in the stage 2 pull request)

Tests are in `apps/api/tests/stage1.followup.test.ts` unless said otherwise; the full names are
in `docs/api/stage-1-contract.md`, section 8.

| # | Outcome | Test |
|---|---|---|
| M-2 | Confirmed: a route refuses an `enroll_only` session unless it opts in | `M-2` |
| M-3 | Confirmed: the scan runs with the logger on, covers the stage 1 flows including local mode, and reads every audit row | `M-3 (local mode)`, `M-3` |
| M-4 | Tested: Argon2id verifications are counted directly, for every kind of failed login, an inactive organisation included | `M-4`, in `stage1.argon2.test.ts` |
| M-5 | Open, no code. `docs/DECISIONS.md` | |
| L-1 | Contract brought in line: `413`, `415`, `500` and `503` are in its error table, and its header says "built" | |
| L-2 | Tested. The accept route compared against the wall clock; invitation expiry now reads the injected clock | `L-2` |
| L-3 | Tested | `L-3` |
| L-4 | Tested | `L-4` |
| L-5 | Confirmed, on every route and every kind of answer | `L-5` |
| L-6 | Open, no code. `docs/DECISIONS.md` | |
| L-7 | Fixed: logged at error level, with nothing secret | `L-7` |
| L-8 | Open, no code. `docs/DECISIONS.md` | |
| L-9 | README rule 1 names the helpers that run before an organisation is known | `L-9` |
| L-10 | Open, no code. `docs/DECISIONS.md` | |
| L-11 | Open, no code. `docs/DECISIONS.md` | |
| L-12 | Fixed: `409 already_member` | `L-12` |

## What changed because of this audit

- `apps/api/src/http/guards.ts`: `runWithAuth()` gains a `rateLimit` option (H-1).
- `apps/api/src/routes/invitations.ts`: uses it (H-1).
- `apps/api/src/db/tenant-db.ts`: pool connection timeout, rule 5 (H-1).
- `db/migrations/002_login_attempt_guard.sql`: `users.auth_attempts`, `users.auth_attempts_window_start` (H-2).
- `apps/api/src/security/lockout.ts`, `apps/api/src/security/clock.ts`: new (H-2).
- `apps/api/src/routes/auth.ts`: login reserves the attempt before verifying (H-2, M-1). The
  per-account `rate_limits` bucket `login:acct:…` is no longer used.
- `apps/api/tests/stage1.audit.test.ts`, `apps/api/tests/helpers.ts`: new.

No existing test was changed.
