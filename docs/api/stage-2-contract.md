# Stage 2 contract: second factor, recovery and password reset

Status: built. This document describes the code on the `stage-2` branch. If the code has to
depart from it, change this document first, in the same pull request.

Stage 2 is done when a person can set up an authenticator app, log in with a password and a
one-time code, recover with a recovery code, reset a forgotten password, and an administrator can
reset a colleague's second factor, with every acceptance test in section 9 passing in CI.

The conventions in section 2 of `docs/api/stage-1-contract.md` still apply. This document only
says what is added or changed.

## 1. Scope

In stage 2:

- TOTP enrollment, replacement and removal
- Login with a second factor: one-time code or recovery code
- Step-up (confirming the second factor again before a sensitive action)
- Recovery codes: issue, use, regenerate
- Forgotten password, password reset, password change
- An administrator resetting another user's second factor
- Owner recovery from the command line (local mode) and a written procedure (hosted mode)
- Notification emails

Not in stage 2: passkeys, changing a user's role or status, policy editing, audit viewing, product
sign-in (OIDC).

## 2. Conventions added in stage 2

### 2.1 Parameters

| Item | Value | Where |
|---|---|---|
| One-time codes | TOTP, SHA-1, 6 digits, 30-second period, 20 random bytes of secret | fixed |
| Verification window | one step either side of the server's current step | fixed |
| Recovery codes | 10 per batch, 80 bits each, shown as `XXXX-XXXX-XXXX-XXXX` | fixed |
| MFA challenge | lives 5 minutes, at most 5 attempts, single use | `MFA_CHALLENGE_TTL_SECONDS`, `MFA_CHALLENGE_MAX_ATTEMPTS` |
| Step-up freshness | 5 minutes | `STEP_UP_SECONDS` (default 300) |
| Pending enrollment | 15 minutes to confirm after `start` | fixed |
| Password reset token | 30 minutes, single use | fixed |

### 2.2 Time

Every time-based decision in this stage reads an injected clock (`BuildAppOptions.clock`): the
TOTP step, challenge and token expiry, pending enrollment expiry, step-up freshness and account
locks. Tests move the clock; none sleeps.

Three things stay on the database clock: session idle and absolute expiry (as in stage 1),
rate-limit windows, and the live-row test inside `auth_challenge_lookup()`. A challenge is
therefore dead as soon as either clock says so.

### 2.3 Stored secrets

- A TOTP secret is stored only as AES-256-GCM ciphertext made by `packages/core/src/secret-box.ts`
  with the active key version. The additional authenticated data is
  `tenant id | user id | purpose`, where purpose is `mfa-totp` for a confirmed secret and
  `mfa-totp-pending` for one that is not confirmed yet. A ciphertext copied to another user,
  another organisation, or from the pending table to the confirmed table does not decrypt.
- Decryption selects the key by the row's `key_version`, so rows written before a key change keep
  working.
- A stored secret that does not decrypt (wrong key, or a row that was moved or altered) is not a
  failed code. The request ends with `500 internal_error` and an error in the application log.
- A recovery code is stored only as `HMAC-SHA256(RECOVERY_PEPPER, normalised code)`.
- Challenge and reset tokens follow stage 1 section 2.8: 32 random bytes, base64url, only the
  SHA-256 is stored.

### 2.4 Replay

A time step is accepted at most once per enrollment. After a submitted code matches a step, the
server runs one guarded statement:

```sql
UPDATE mfa_enrollments SET last_used_step = $step
 WHERE id = $3 AND tenant_id = $1 AND user_id = $2 AND confirmed_at IS NOT NULL
   AND secret_nonce = $nonce
   AND (last_used_step IS NULL OR last_used_step < $step)
RETURNING id
```

`$3` and `$nonce` are the id and the nonce of the row the code was matched against. Zero rows
means the step, or a later one, was already used, or the secret has been replaced since the code
was matched: the attempt fails and nothing further is compared. This applies to login, step-up
and the step used to confirm an enrollment.

### 2.5 Session scope and second-factor state (replaces stage 1 section 2.5)

| Scope | When | Allowed |
|---|---|---|
| `full` | The user has no confirmed enrollment and the policy does not require one; or the second factor was verified for this session | Everything the role allows |
| `enroll_only` | The policy requires MFA and the user has no confirmed enrollment | `GET /me`, `POST /auth/logout`, `GET /me/mfa`, `POST /me/mfa/totp/start`, `POST /me/mfa/totp/confirm`. Everything else is `403 mfa_enrollment_required` |

Rules checked on every authenticated request, from the database, not from what was true at login:

- A route is `full`-only unless it is on the `enroll_only` list above. The restriction is the
  default, not an option a route has to remember.
- A session is treated as `enroll_only` if it was created as one, or if the policy now requires
  MFA and the user has no confirmed enrollment.
- A session of either scope whose `mfa_verified_at` is empty, belonging to a user who now has a
  confirmed enrollment, is refused with `401 unauthenticated`. It was created before the second
  factor existed (or by a password login that raced with the enrollment) and must not outlive it.

`GET /me` reports the scope after these rules.

### 2.6 Step-up

A sensitive action needs `sessions.mfa_verified_at` within the last `STEP_UP_SECONDS`. Otherwise
it is refused with `403 step_up_required` and the client calls `POST /auth/step-up`.
`mfa_verified_at` is set by a successful second-factor login (code or recovery code), by
confirming an enrollment, and by step-up.

Sensitive actions: starting a replacement enrollment, removing MFA, regenerating recovery codes,
changing the password when the user has MFA, and resetting another user's MFA.

### 2.7 MFA challenge cookie

| Item | Value |
|---|---|
| Name | `MFA_COOKIE_NAME` from config: `__Host-mfa` in staging and production, `mfa` in development |
| Value | 32 random bytes, base64url |
| Attributes | `HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=<challenge lifetime>` and no `Domain` |
| Stored server-side | SHA-256 of the value only, in `mfa_challenges.token_hash` |

A challenge is found with `auth_challenge_lookup(token_hash)` and in no other way.

### 2.8 Lockout and rate limits (adds to stage 1 section 2.9)

Every sign-in attempt, with any factor, is reserved before anything is verified, in one statement
that both checks the lock and counts the attempt (`apps/api/src/security/lockout.ts`). A refused
reservation gets the endpoint's generic failure and nothing is compared.

- Password failures, one-time code failures, recovery code failures, step-up failures and
  wrong-current-password failures all count toward the same per-account lockout.
- A correct password that still needs a second factor gives its reservation back but does not
  clear failures. Only a completed login clears them. Otherwise someone who knows the password
  could reset the count between code guesses.
- A password reset clears the lock and the count.

| Bucket | Limit | Config | Over the limit |
|---|---|---|---|
| MFA verify, per IP | 20 per minute | `RL_MFA_PER_IP_PER_MIN` | `429` |
| MFA attempts, per account (verify, step-up, confirm) | 10 per login window | `RL_MFA_PER_ACCOUNT`, `RL_LOGIN_WINDOW_SECONDS` | `429` |
| Forgot password, per IP | 10 per hour | `RL_RESET_PER_IP_PER_HOUR` | `429` |
| Forgot password, per account | 3 per hour | `RL_RESET_PER_EMAIL_PER_HOUR` | `202` as usual, no email sent |
| Password reset redemption, per IP | 20 per minute | same as login per IP | `429` |

Counters are written outside the request transaction. No handler takes a second database
connection while its transaction is open.

### 2.9 Errors added

| HTTP | code | Meaning |
|---|---|---|
| 401 | `mfa_verification_failed` | The second factor was not accepted, for any reason |
| 403 | `step_up_required` | The action needs a fresh second-factor check |
| 403 | `mfa_required_by_policy` | The organisation requires MFA, so it cannot be removed |
| 409 | `mfa_not_enrolled` | The action needs a confirmed enrollment and there is none |
| 409 | `enrollment_not_pending` | There is no pending enrollment to confirm, or it expired |

Also used but missing from the stage 1 table: `413 payload_too_large`,
`415 unsupported_media_type`, `500 internal_error`.

### 2.10 Responses that carry a secret

`POST /me/mfa/totp/start`, `POST /me/mfa/totp/confirm` and
`POST /me/mfa/recovery-codes/regenerate` return a secret exactly once. It is never stored in
readable form, never logged and never placed in audit metadata. Every API response carries
`Cache-Control: no-store`.

### 2.11 Notification emails

Sent after the transaction commits. They contain no secrets and no codes. A failure to send is
logged and does not fail the request.

| Email | When |
|---|---|
| MFA enrolled | An enrollment or replacement is confirmed |
| MFA removed | The user removes their own MFA |
| MFA reset by an administrator | `POST /users/{id}/mfa/reset` |
| Recovery code used | A login used a recovery code; says how many remain |
| Password changed | `POST /me/password` |
| Password reset | `POST /t/{slug}/auth/password/reset` |

The password reset link is `{WEB_ORIGIN}/t/{slug}/reset#token=…`.

### 2.12 Requests that overlap

Two requests for the same user can run at the same moment. These rules decide the outcome.

- **Order of locks.** A transaction that changes a user's sign-in state takes the lock on the
  user's row first: the end of the password step, MFA verify, step-up, forgot password, password
  reset, administrator reset and owner recovery. Such requests for one user take turns.
- **A login overtaken by a password change.** The password is checked with no lock held. The
  transaction that then creates the session or the challenge first locks the user's row and goes
  on only if the stored hash is still the one that was checked and the user is still active.
  Otherwise nothing is created and the answer is `401 invalid_credentials`. A changed password is
  counted and audited as a wrong password (`bad_password`); a user who is no longer active is
  audited as `not_active`. The rehash of a password is written only inside that transaction.
- **A session ended while its own request runs.** Rotation (confirming an enrollment, changing the
  password) creates the new session only if it revoked a session that was still live. If a
  logout, a reset or an administrator ended the session first, the request answers
  `401 unauthenticated` and changes nothing.
- **A code matched against a secret that is then replaced** consumes nothing (section 2.4).
- **A start that overlaps the first confirmation.** `POST /me/mfa/totp/start` checks for a
  confirmed enrollment again after it has written the pending row. If one has appeared, the
  request is a replacement and needs fresh step-up; without it nothing is kept.
- **Reset links.** Requests for a link for one account take turns, so one link is live per user.
  Using a link deletes every other unused link of that user.

## 3. Enrollment

### GET /me/mfa

Authenticated. Any scope.

Response `200`:

```json
{
  "mfa_required": true,
  "totp": { "enrolled": true, "confirmed_at": "2026-12-11T09:30:00Z", "pending": false },
  "recovery_codes_remaining": 10
}
```

`pending` is true while an unconfirmed, unexpired secret exists. The secret is never returned.

Errors: `401 unauthenticated`.

### POST /me/mfa/totp/start

Authenticated. Any scope. No body.

Creates a pending secret. Starting again replaces the pending secret. If the user already has a
confirmed enrollment this starts a replacement and needs fresh step-up; the confirmed secret
stays valid until the replacement is confirmed. The check is made again after the pending row is
written (section 2.12).

Response `200`:

```json
{
  "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
  "otpauth_uri": "otpauth://totp/Acme%20Auditors:owner%40acme.example?secret=…&issuer=Acme%20Auditors&algorithm=SHA1&digits=6&period=30",
  "expires_at": "2026-12-11T09:45:00Z"
}
```

Effects: one row in `mfa_pending_enrollments` for the user (replaced if present).

Errors: `401 unauthenticated`, `403 csrf_failed`, `403 step_up_required`.

Audit: `mfa.totp.start` (success, `metadata.replacement`); `auth.step_up.required` (failure).

### POST /me/mfa/totp/confirm

Authenticated. Any scope.

Request:

```json
{ "code": "123456" }
```

Response `200`, with `Set-Cookie` for the new session:

```json
{
  "status": "enrolled",
  "recovery_codes": ["ABCD-EFGH-IJKL-MNOP", "…"],
  "session": { "scope": "full", "idle_expires_at": "…", "absolute_expires_at": "…" }
}
```

Effects, in one transaction: the pending secret becomes the user's confirmed enrollment (replacing
any previous one) and the pending row is deleted; the matched step is recorded as used; all the
user's recovery codes are deleted and 10 new ones are created; the current session is revoked
(reason `rotated`) and a new one is created with a new token, scope `full`, `mfa_verified_at` now
and `auth_methods` `{pwd,otp}`; the user's other sessions are revoked (reason `mfa_enrolled`).
The new session keeps the old one's `auth_time` and absolute expiry. The client reads the new
CSRF token from `GET /me`. If the current session was ended while the request was running,
nothing is changed and the answer is `401 unauthenticated` (section 2.12).

A pending secret can never be used to log in or to step up. Only this endpoint reads it.

Errors: `400 invalid_request`, `401 unauthenticated`, `401 mfa_verification_failed` (wrong code),
`403 csrf_failed`, `409 enrollment_not_pending`, `429 rate_limited`.

Audit: `mfa.totp.confirm` (success, `metadata.replacement`, `metadata.key_version`);
`mfa.totp.confirm` (failure, `metadata.reason` `bad_code` or `not_pending`).

### DELETE /me/mfa

Authenticated. Scope `full`. Fresh step-up.

Removes the caller's enrollment, pending enrollment and recovery codes. Refused with
`403 mfa_required_by_policy` while the organisation's policy requires MFA.

Response `204`. Effects, in one transaction: enrollment, pending enrollment and recovery codes
deleted; the user's other sessions revoked (reason `mfa_removed`); the current session's
`mfa_verified_at` cleared and `auth_methods` set to `{pwd}`.

Errors: `401 unauthenticated`, `403 csrf_failed`, `403 step_up_required`,
`403 mfa_required_by_policy`, `409 mfa_not_enrolled`.

Audit: `mfa.totp.remove` (success); `mfa.totp.remove` (failure, `metadata.reason` `policy`);
`auth.step_up.required` (failure).

## 4. Login with a second factor

### POST /t/{slug}/auth/login (changed)

Request and failure behaviour are as in stage 1. After a correct password:

- No confirmed enrollment: as stage 1. A session is created; its scope follows section 2.5.
- A confirmed enrollment: **no session is created**. The server creates an MFA challenge, sets the
  challenge cookie (section 2.7) and answers `200`:

```json
{ "status": "mfa_required" }
```

In that case the failure count is not cleared and `last_login_at` is not set.

In both cases the session or the challenge is created only if the password that was checked is
still the account's password and the user is still active (section 2.12).

Audit: `auth.mfa.challenge` (success) when a challenge is issued. Otherwise as stage 1.

### POST /t/{slug}/auth/mfa/verify

Request, exactly one of the two fields:

```json
{ "code": "123456" }
```

```json
{ "recovery_code": "ABCD-EFGH-IJKL-MNOP" }
```

Response `200`, with `Set-Cookie` for the session and an expired `Set-Cookie` for the challenge:

```json
{
  "status": "authenticated",
  "session": { "scope": "full", "idle_expires_at": "…", "absolute_expires_at": "…" },
  "recovery_codes_remaining": 9
}
```

`recovery_codes_remaining` appears only when a recovery code was used.

Order of work:

1. `Origin` check. Rate-limit check per IP.
2. Find the challenge with `auth_challenge_lookup()` from the cookie. It must be a `login`
   challenge.
3. Resolve the slug. The organisation must be active and must be the challenge's organisation.
4. Rate-limit check per account.
5. Count the attempt on the challenge, in its own committed statement, guarded by "not consumed,
   not expired, attempts below the maximum". Zero rows: fail.
6. Reserve a sign-in attempt for the account (section 2.8). Refused: fail.
7. Verify, in one transaction. A code is matched against the confirmed secret; then the
   challenge is consumed (guarded by `consumed_at IS NULL`, so a challenge works once); then the
   code passes the replay statement (section 2.4). For a recovery code the challenge is consumed
   first and the code is then used up with one
   `UPDATE recovery_codes SET used_at = … WHERE … AND used_at IS NULL RETURNING id`.
8. Success, in that same transaction: a new `full` session is created with `mfa_verified_at` now
   and `auth_methods` `{pwd,otp}` or `{pwd,recovery}`, the failure count is cleared and
   `last_login_at` is set. Any failure in step 7 rolls the whole transaction back.
9. Failure: count it toward the lockout, write the failure event, answer
   `401 mfa_verification_failed`.

Every failure from step 2 onwards has the same status, body and headers: no cookie, unknown
challenge, wrong organisation, expired challenge, exhausted challenge, used challenge, wrong code,
replayed code, wrong or used recovery code, locked account. The challenge cookie is not touched on
failure. An expired or exhausted challenge cannot be revived: the person logs in with their
password again.

A recovery-code login sets `mfa_verified_at` like a code login, so the person can replace a lost
authenticator in the next `STEP_UP_SECONDS`. Recovery codes are not accepted by
`POST /auth/step-up`.

Errors: `400 invalid_request`, `401 mfa_verification_failed`, `403 csrf_failed`,
`429 rate_limited`.

Audit: `auth.login.success` (`metadata.method` `otp` or `recovery`); `mfa.recovery_code.used`
(success, `metadata.remaining`); `auth.mfa.verify` (failure, `metadata.reason` one of `bad_code`,
`replayed_code`, `bad_recovery_code`, `challenge_dead`, `locked`, `not_active`, `wrong_tenant`);
`auth.lockout`. A request with no cookie or an unknown challenge cannot be attributed to an
organisation and is written to the application log only. That includes a challenge that has used
all its attempts or that the database clock has expired: `auth_challenge_lookup()` returns live
rows only, so a further attempt on a dead challenge looks the same as an unknown one.

## 5. Step-up and recovery codes

### POST /auth/step-up

Authenticated. Scope `full`.

Request:

```json
{ "code": "123456" }
```

Response `200`:

```json
{ "status": "verified", "mfa_verified_at": "2026-12-11T09:30:00Z" }
```

Effects: the current session's `mfa_verified_at` is set to now. The code passes the replay
statement. Recovery codes are not accepted: the body has no such field.

Errors: `400 invalid_request`, `401 unauthenticated`, `401 mfa_verification_failed`,
`403 csrf_failed`, `409 mfa_not_enrolled`, `429 rate_limited`.

Audit: `auth.step_up` (success); `auth.step_up` (failure, `metadata.reason` `bad_code`,
`replayed_code` or `locked`); `auth.lockout`.

### POST /me/mfa/recovery-codes/regenerate

Authenticated. Scope `full`. Fresh step-up. No body.

Response `200`:

```json
{ "recovery_codes": ["ABCD-EFGH-IJKL-MNOP", "…"] }
```

Effects, in one transaction: every recovery code of the user is deleted, used or not, and 10 new
ones are created.

Errors: `401 unauthenticated`, `403 csrf_failed`, `403 step_up_required`, `409 mfa_not_enrolled`.

Audit: `mfa.recovery_codes.regenerate` (success); `auth.step_up.required` (failure).

## 6. Passwords

### POST /t/{slug}/auth/password/forgot

Request:

```json
{ "email": "owner@acme.example" }
```

Response `202`, always, with the same body and headers:

```json
{ "status": "reset_requested" }
```

Order of work: `Origin` check; rate-limit check per IP; resolve the slug; count the request
against the account bucket (keyed by a hash of the email, so it is counted whether or not the
account exists); look the user up, locking the row so that requests for one account take turns.
For an active user under the account limit: delete their unused reset tokens, create a new one,
and hand the email to the mailer **without waiting for it**.
For anyone else: nothing is created. Both paths run one tenant transaction and write one audit
event (the success inside the transaction, the refusal just after it), so they do comparable
work.

Errors: `400 invalid_request`, `403 csrf_failed`, `429 rate_limited` (per IP only).

Audit: `auth.password.forgot` (success); `auth.password.forgot` (failure, `metadata.reason`
`unknown_user`, `not_active` or `rate_limited`). An unknown organisation is written to the
application log only.

### POST /t/{slug}/auth/password/reset

Request:

```json
{ "token": "…", "password": "…" }
```

Response `200`:

```json
{ "status": "password_reset" }
```

Effects, in one transaction: the user's row is locked, then the token's; the token is marked
used and every other unused reset token of the user is deleted; the password hash is replaced;
**every** session of the user is revoked (reason `password_reset`); the user's open MFA
challenges are consumed; the lock and failure count are cleared. No session is created. Then the
user is emailed.

It never removes, weakens or bypasses MFA: no enrollment, recovery code or policy is touched, and
the next login still needs the second factor.

A weak password is refused without consuming the token.

Errors: `400 invalid_request`, `400 invalid_token`, `400 weak_password`, `403 csrf_failed`,
`429 rate_limited`.

Audit: `auth.password.reset` (success, `metadata.sessions_revoked`); `auth.password.reset`
(failure, `metadata.reason` `used`, `expired` or `not_active`) when the token belonged to this
organisation.

### POST /me/password

Authenticated. Scope `full`. Fresh step-up when the user has a confirmed enrollment.

Request:

```json
{ "current_password": "…", "new_password": "…" }
```

Response `200`, with `Set-Cookie` for the new session:

```json
{ "status": "password_changed", "session": { "scope": "full", "idle_expires_at": "…", "absolute_expires_at": "…" } }
```

Effects, in one transaction: the password hash is replaced (only if it is still the hash that was
verified); the user's other sessions are revoked (reason `password_changed`); the current session
is rotated (new token, old one revoked) keeping its scope, `mfa_verified_at`, `auth_methods`,
`auth_time` and absolute expiry; unused reset tokens and open MFA challenges of the user are
removed. Then the user is emailed. If the current session was ended while the request was
running, nothing is changed and the answer is `401 unauthenticated` (section 2.12).

A wrong current password counts toward the account lockout.

Errors: `400 invalid_request`, `400 weak_password`, `401 unauthenticated`,
`401 invalid_credentials` (wrong current password, or the account is locked),
`403 csrf_failed`, `403 step_up_required`.

Audit: `auth.password.change` (success); `auth.password.change` (failure, `metadata.reason`
`bad_password` or `locked`); `auth.step_up.required` (failure); `auth.lockout`.

## 7. Administrator reset and lost access

### POST /users/{id}/mfa/reset

Authenticated. Scope `full`. Permission `mfa:reset:any` (owner, admin). Fresh step-up. No body.

Order of checks: permission, step-up, then the target. A target that does not exist or belongs
to another organisation is `404 not_found`. Resetting yourself is `403 forbidden`. An admin may
reset a member or an auditor; only an owner may reset an admin or another owner; anything else is
`403 forbidden`.

Response `204`. Effects, in one transaction: the target's enrollment, pending enrollment and
recovery codes are deleted; all the target's sessions are revoked (reason `mfa_reset`); the
target's open MFA challenges are consumed. Then the target is emailed.

The target's next login creates a session by the rule in section 2.5: `enroll_only` when the
policy requires MFA, which is the default.

Errors: `401 unauthenticated`, `403 csrf_failed`, `403 forbidden`, `403 step_up_required`,
`404 not_found`.

Audit: `mfa.reset` (success; actor is the administrator, resource is the target user,
`metadata.target_role`, `metadata.sessions_revoked`); `mfa.reset` (failure, `metadata.reason`
`self` or `role`, `metadata.target_role`); `auth.step_up.required` (failure).

### A user's own MFA

A user cannot remove their own MFA while the organisation's policy requires it
(`DELETE /me/mfa`, section 3). They can replace it, which never leaves the account without a
second factor.

### Sole owner locked out, local mode

```
iam recover-owner --slug acme [--email owner@acme.example]
```

- Runs on the server, with the database environment variables set.
- Refuses to run unless `DEPLOYMENT_MODE` is `local`.
- Acts on the organisation's active owner. With more than one active owner, `--email` is required.
- In one transaction: deletes the owner's enrollment, pending enrollment and recovery codes;
  revokes all the owner's sessions (reason `owner_recovery`); consumes their open MFA challenges;
  deletes any unused reset token and creates a new one. It does not change the password.
- Prints a one-time setup link in the `/t/{slug}/reset#token=…` form, valid 30 minutes. The owner
  sets a new password with it, logs in, and gets an `enroll_only` session to set up MFA again.
- Writes `owner.recover` to the audit log (`metadata.via` `cli`, `metadata.sessions_revoked`; no
  actor, the resource is the owner).

### Sole owner locked out, hosted mode

Nothing is built. The manual procedure is `docs/runbooks/owner-recovery.md`. It does the same
work by hand, as the runtime role, and writes `owner.recover` with `metadata.via` `runbook`. Its
SQL is executed by acceptance test 24.

## 8. Schema

Migration `002_login_attempt_guard.sql` (stage 1 audit): `users.auth_attempts`,
`users.auth_attempts_window_start`.

Migration `003_stage2_mfa.sql`: table `mfa_pending_enrollments` (one row per user: ciphertext,
nonce, key version, expiry), with `tenant_id`, a composite foreign key to `users`, forced row
level security and the standard policy. It is in the coverage check of
`db/tests/rls_isolation.sql`.

`mfa_enrollments` holds confirmed enrollments only. `recovery_codes`, `mfa_challenges` and
`password_reset_tokens` are used as created in `001_init.sql`.

## 9. Acceptance tests

All run in CI against a real PostgreSQL. No mocks for the database. Time is injected.

Enrollment

1. Start then confirm with a valid code enrolls, returns 10 recovery codes once, and rotates the
   session to `full`; the old session token stops working.
2. A wrong code does not confirm. A pending secret cannot pass login verification.
3. Replacing an enrollment needs fresh step-up; the old secret works until the new one is
   confirmed, and stops working after.
4. The stored secret is not plaintext, and decrypting it with another user's or tenant's
   identifiers fails.
5. Decryption works for a row written under an older key version after the active version changes.

Login

6. Password plus valid code gives a `full` session. Password alone gives none.
7. The same code used twice is refused the second time, including 16 concurrent submissions
   (exactly one succeeds).
8. Codes from the previous and next step are accepted once each; two steps away is refused.
9. Five wrong attempts kill the challenge; a correct code afterwards is refused.
10. An expired challenge is refused. A challenge works once only.
11. Wrong code, replayed code, expired challenge and exhausted challenge return identical
    status and body.
12. A challenge from organisation A cannot be completed against organisation B's path.
13. MFA failures count toward account lockout and hit the rate limits (`429` with `Retry-After`).

Recovery codes

14. A recovery code logs in once; the second use fails, including under concurrency.
15. Regenerating invalidates every old code. It needs fresh step-up.
16. Using a recovery code sends the notification email.

Step-up

17. A sensitive action without fresh step-up is refused; after step-up it works; after the
    freshness window passes it is refused again (using the injected clock).

Passwords

18. Forgot-password gives the same answer for existing and unknown emails.
19. A reset token works once, expires after 30 minutes, and revokes every session of the user.
20. After a password reset, login still requires the second factor.
21. Changing the password revokes the user's other sessions and rotates the current one.

Admin reset and recovery

22. Role rules hold: admin cannot reset an admin or owner; nobody can reset themselves; a member
    cannot reset anyone.
23. After a reset the target's sessions are dead and their next login is `enroll_only`.
24. `iam recover-owner` works in `local` mode and refuses to run in `hosted` mode.

Isolation, audit and hygiene

25. For every new authenticated endpoint, a user of organisation A acting on an object of
    organisation B gets `404` and B's data is unchanged.
26. Every endpoint writes its audit events, failures included, and `audit_verify_chain()` returns
    NULL afterwards.
27. A scan of all test-run logs and all audit metadata finds no code, secret, recovery code,
    token, password or cookie value.
28. `db/tests/rls_isolation.sql` and `db/tests/audit_tamper.sql` still pass, with any new table
    covered.

## 10. Choices made while writing this contract

Each is also recorded in `docs/DECISIONS.md`.

- **`DELETE /me/mfa` exists.** The design says a user cannot remove their own MFA while the policy
  requires it, which implies they can when it does not. The endpoint needs fresh step-up.
- **Confirming an enrollment revokes the user's other sessions.** The design only says the current
  session is rotated. Without this, a password-only session opened before enrollment would stay
  usable after the account gained a second factor.
- **A recovery-code login counts as a fresh second-factor check.** Otherwise a person who lost
  their authenticator could log in but never replace it without an administrator.
- **A pending enrollment expires after 15 minutes.**
- **After an admin reset the next session follows the policy.** It is `enroll_only` under the
  default policy; if the organisation has switched the MFA requirement off, it is `full`.
- **`iam recover-owner` prints a password reset link** as its one-time setup link, and takes
  `--email` when the organisation has more than one owner.
- **The per-account forgot-password limit is silent** (`202`, no email), so it cannot be used to
  learn whether an address has an account.
- **A session with no second-factor check is refused once its user is enrolled**, whatever its
  scope (section 2.5).
- **A stored secret that does not decrypt is a `500`**, not a failed code (section 2.3).

## 11. Changed after the independent review

The review of the built code (`docs/STAGE-2-REPORT.md`) found requests that could overlap in a
harmful order. The rules that now decide those cases are in section 2.12, and the replay
statement in section 2.4 gained the nonce condition. The endpoints they affect (login, start,
confirm, forgot, reset, change password) point to section 2.12. Nothing else changed.
