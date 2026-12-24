# Stage 2 contract: second factor, recovery and password reset

Status: built. This document describes the code on the `stage-2` branch. If the code has to
depart from it, change this document first, in the same pull request. Stage 4a adds a second kind of
second factor; section 15 lists what that changed here.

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
| Second-factor failures in a row | 10, then the password is treated as compromised (section 2.8) | fixed |
| Password check on a session | counts as fresh for 10 minutes (section 2.6) | fixed |
| Attempts left after a password reset of a blocked account | 3 (section 2.8) | fixed |
| "Someone has your password" email | at most one per account per 24 hours (section 2.8) | fixed |
| Wrong step-up codes on one session | 5, then the session is revoked (section 5) | fixed |

### 2.2 Time

Every time-based decision in this stage reads an injected clock (`BuildAppOptions.clock`): the
TOTP step, challenge and token expiry, pending enrollment expiry, step-up freshness, the freshness
of a password check, invitation expiry and account locks. Tests move the clock; none sleeps.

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

Since stage 4a, "a confirmed enrollment" in this section means any second factor, a passkey included
(stage 4a contract section 2.3).

| Scope | When | Allowed |
|---|---|---|
| `full` | The user has no confirmed enrollment and the policy does not require one; or the second factor was verified for this session | Everything the role allows |
| `enroll_only` | The user has no confirmed enrollment, and either the policy requires MFA or this account must enroll after an owner recovery (section 7) | `GET /me`, `POST /auth/logout`, `GET /me/mfa`, `POST /me/mfa/totp/start`, `POST /me/mfa/totp/confirm`. Everything else is `403 mfa_enrollment_required` |

Rules checked on every authenticated request, from the database, not from what was true at login:

- A route is `full`-only unless it is on the `enroll_only` list above. The restriction is the
  default, not an option a route has to remember.
- A session is treated as `enroll_only` if it was created as one, or if the user has no confirmed
  enrollment and one is now required, by the policy or of this account
  (`users.mfa_enrollment_required_at`).
- A session of either scope whose `mfa_verified_at` is empty, belonging to a user who now has a
  confirmed enrollment, is refused with `401 unauthenticated`. It was created before the second
  factor existed (or by a password login that raced with the enrollment) and must not outlive it.

`GET /me` reports the scope after these rules.

### 2.6 Checks before a sensitive action

**Fresh step-up.** A sensitive action needs `sessions.mfa_verified_at` within the last
`STEP_UP_SECONDS`. Otherwise it is refused with `403 step_up_required` and the client calls
`POST /auth/step-up`. `mfa_verified_at` is set by a successful second-factor login (code or
recovery code), by confirming an enrollment, and by step-up.

Sensitive actions: starting a replacement enrollment, removing MFA, regenerating recovery codes,
changing the password when the user has MFA, resetting another user's MFA, and inviting an
administrator (an invitation whose role is `admin`; `owner` cannot be invited).

No endpoint changes a user's role. One that does must require fresh step-up when the new role is
`admin` or `owner`. Test `finding 3c` fails as soon as any statement writes `users.role`.

**A fresh password check.** An account with no confirmed second factor has nothing to step up
with. Where such an account may still do one of these things, the password stands in: it must have
been verified on this session within the last 10 minutes (`sessions.password_verified_at`). That
applies to:

- starting a first enrollment (`POST /me/mfa/totp/start`);
- inviting an administrator, when the inviter has no confirmed second factor. That is possible
  only in an organisation whose policy does not require MFA.

Otherwise the answer is `403 password_required`, and the client sends the same request again with
`current_password` in the body. An account that has a second factor can never use the password in
place of step-up.

`password_verified_at` is set by a password login that creates a session, by `POST /me/password`
and by a correct `current_password`. A session created by `POST /t/{slug}/auth/mfa/verify` has
none. Rotating a session keeps it.

A `current_password` is a sign-in factor and is treated as one, whoever sends it: the attempt is
reserved before anything is compared (section 2.8); a wrong one answers `401 invalid_credentials`
and counts toward the account lockout; a right one puts the time on this session. For an account
with no second factor a right one also clears the failure counts, as a completed login does.

Audit: `auth.step_up.required` (failure, `metadata.action`); `auth.password.required` (failure,
`metadata.action`); `auth.password.confirm` (success, `metadata.action`); `auth.password.confirm`
(failure, `metadata.action`, `metadata.reason` `bad_password`, `locked` or
`password_reset_required`); `auth.lockout`.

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

Two limits are kept, on the user's row and by the same statements:

1. **Per window** (stage 1). `RL_LOGIN_FAILS_PER_ACCOUNT` failures of any factor within
   `RL_LOGIN_WINDOW_SECONDS` lock the account for 15 minutes, doubling up to 24 hours.
2. **Per password.** 10 wrong second factors at login in a row (`users.second_factor_failures`),
   across every window and every challenge. The number is fixed.

Rules:

- Password failures, one-time code failures at login, recovery code failures and
  wrong-current-password failures all count toward the per-window lockout. Step-up codes do
  not, wrong or replayed (section 5).
- Only a **wrong** second factor **at login** (`POST /t/{slug}/auth/mfa/verify`) counts toward
  the second limit, because only there did a correct password come first. A code that was right
  when it was compared but could not be used (replayed, or overtaken by another request) is
  refused and counts toward the per-window lockout only: it is not a guess, and one right code
  sent many times must not block the account. Wrong passwords do not, so nobody can force a stranger to reset their password. Wrong
  step-up codes do not either: a session cookie is enough to try one, so they say nothing about
  the password. They count on the session and nowhere else (section 5).
- **Only a completed second-factor sign-in sets the second count back to zero.** Not a correct
  password, not a successful step-up, not a password change. However many challenges someone who
  knows the password opens, they get at most 10 guesses at the code between two sign-ins of the
  real user.
- A second-factor attempt is reserved, compared and, if wrong, counted in one committed
  transaction under the user's row lock. Codes sent at the same moment are compared one after
  another, and the eleventh wrong one is never compared.
- **The first wrong code tells the user.** A wrong second factor at login means someone entered
  the correct password. The user is sent the "someone has your password" email and
  `auth.password.exposed` is written (failure, `metadata.reason` `wrong_code_after_password`),
  at most once per account per 24 hours. **The email is sent after the response has gone out**,
  with a 10-second timeout, so the answer never waits for the mail server. The 24 hours
  (`users.password_known_notice_at`) start only when a send has succeeded. If it fails or times
  out, the next wrong code tries again. While one send is under way no other is started
  (`users.password_known_notice_claimed_at`, for at most 5 minutes).
- **The tenth failure in a row means the password is compromised.** It sets
  `users.password_reset_required_at`. From then on, for that account: the password is refused at
  login (`401 invalid_credentials`, no challenge), no second factor is compared at verify or
  step-up (`401 mfa_verification_failed`), and the current password is refused wherever it is
  asked for. The audit reason is `password_reset_required` each time. The request that made the
  tenth failure writes `auth.password.reset_required` (failure, `metadata.reason`
  `second_factor_failures`, `metadata.failures` 10, `metadata.block` the number of the block,
  `metadata.unlock_required`) and the user is sent the "password reset required" email. **The
  organisation's other active people who may unlock this account (the role rules of section 7)
  are emailed too, at every block.** From the third block on, if nobody in the organisation may
  unlock the account (for example its only owner), the user is sent the "operator unlock
  required" email instead (stage 3 phase 0, R4-2).
- Only a completed password reset by link (`POST /t/{slug}/auth/password/reset`) lifts the
  block, and it does not hand back ten attempts. Blocks are counted from one completed
  second-factor sign-in to the next (`users.second_factor_blocks`):
  - the reset after the **first** block leaves **3** attempts (the count is set to 7);
  - the reset after the **second** block leaves **1** (the count is set to 9);
  - **from the third block on, a link the user asked for by email does not lift the block.**
    Forgot-password answers `202` as always, sends nothing and leaves any existing link alone.
    A link that was emailed before the block is refused as `400 invalid_token`; the password
    is not changed and the link is not used up. Only a link issued by an owner or admin of the
    organisation (`POST /users/{id}/unlock`, section 7) or by the operator (`iam unlock-user`,
    `iam recover-owner`, the hosted runbook) lifts it. That reset leaves 1 attempt.
  `password_reset_tokens.issued_by` records which kind a link is: `email`, `admin` or `operator`.
- **Only a completed second-factor sign-in sets the count of blocks back to zero.**
- A reset of an account that is not blocked leaves its count as it is. An administrator's MFA
  reset does not lift the block. Sessions that are already open are not ended by a block, but
  they cannot step up.
- Where email does not work, an operator issues the link: `iam unlock-user` (section 7).

| Bucket | Limit | Config | Over the limit |
|---|---|---|---|
| MFA verify, per IP | 20 per minute | `RL_MFA_PER_IP_PER_MIN` | `429` |
| MFA attempts, per account (verify and confirm; not step-up) | 10 per login window | `RL_MFA_PER_ACCOUNT`, `RL_LOGIN_WINDOW_SECONDS` | `429` |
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
| 403 | `password_required` | The action needs the password to have been verified on this session in the last 10 minutes; send it again as `current_password` (section 2.6) |
| 409 | `enrollment_not_pending` | There is no pending enrollment to confirm, or it expired |
| 409 | `cannot_unlock` | The account is not blocked, is not active, or is in owner recovery (section 7) |
| 503 | `service_unavailable` | The request lost a deadlock twice. Nothing was changed; `Retry-After: 1` (section 2.12) |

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
| Password reset required | The tenth wrong second factor at login in a row (section 2.8). It carries the address of the login page and no token. From the third block on it says instead that the account has to be unlocked: by an owner, or also by an admin if the user is a member or an auditor |
| Operator unlock required | In place of "password reset required" from the third block on, when nobody in the organisation may unlock the account (section 2.8). It says the operator of the service has to unlock it. No token |
| Account blocked | To every other active person who may unlock the blocked account (section 7: owners for any account, admins also for members and auditors), at every block (section 2.8). It names the blocked account's email address, says the reader is allowed to unlock it, and says whether someone now has to. No token |
| Someone has your password | The first wrong second factor at login after a correct password; at most once per account per 24 hours (section 2.8). The address of the login page, no token. Sent after the response; the 24 hours start when it has been sent |
| Password reset link (unlock) | `POST /users/{id}/unlock`: the same email as for forgot-password, with a one-time link |

The password reset link is `{WEB_ORIGIN}/t/{slug}/reset#token=…`.

**Transport.** With `EMAIL_PROVIDER=smtp`, email is sent over TLS with a verified certificate,
TLS 1.2 or later. Port 465 is TLS from the first byte. On any other port the connection must be
upgraded with STARTTLS before anything else is sent; if the server does not offer it, nothing is
sent, neither the SMTP password nor the message. Certificate verification is set explicitly and
cannot be switched off by `NODE_TLS_REJECT_UNAUTHORIZED`.

`SMTP_ALLOW_PLAINTEXT=true` lifts the "must upgrade" rule and nothing else, for a local mail relay
that has no TLS. It is accepted only when `DEPLOYMENT_MODE` is `local`, and a warning is logged at
startup (`event: "config.warning"`). In hosted mode the service refuses to start with it.

### 2.12 Requests that overlap

Two requests for the same user can run at the same moment. These rules decide the outcome.

- **One lock order.** Every transaction takes its row locks in this order: the organisation's
  policy row; an invitation row; one user row (`FOR NO KEY UPDATE`); rows that belong to that
  user; session rows; the organisation row; the audit chain head, always last. A transaction
  that changes a user's sign-in state takes that user's row lock first: the end of the password
  step, MFA verify, step-up, enrollment, removal, forgot password, password reset, password
  change, administrator reset and owner recovery. Such requests for one user take turns. A
  handler acting on the caller's own account then checks that its session is still live.
- **Deadlock.** Transactions that follow the order cannot deadlock each other. If PostgreSQL ends
  one as a deadlock victim anyway, it is rolled back and run once more. If that fails the same
  way the answer is `503 service_unavailable` with `Retry-After: 1`, and nothing was changed.
  Never `500`.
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

Authenticated. Any scope. The body is optional:

```json
{ "current_password": "…" }
```

Creates a pending secret. Starting again replaces the pending secret.

- The user already has a second factor of any kind: this needs fresh step-up. When it is a confirmed
  enrollment, this starts a replacement, and the confirmed secret stays valid until the replacement
  is confirmed.
- The user has no second factor (a first enrollment): the password must have been verified on this session
  within the last 10 minutes. Otherwise `403 password_required`, and the client sends the request
  again with `current_password` (section 2.6). A session cookie alone cannot give an account a
  second factor.

Which of the two applies is read under the user's row lock.

Response `200`:

```json
{
  "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
  "otpauth_uri": "otpauth://totp/Acme%20Auditors:owner%40acme.example?secret=…&issuer=Acme%20Auditors&algorithm=SHA1&digits=6&period=30",
  "expires_at": "2026-12-11T09:45:00Z"
}
```

Effects: one row in `mfa_pending_enrollments` for the user (replaced if present).

Errors: `400 invalid_request`, `401 unauthenticated`, `401 invalid_credentials` (wrong
`current_password`, or the account is locked), `403 csrf_failed`, `403 step_up_required`,
`403 password_required`.

Audit: `mfa.totp.start` (success, `metadata.replacement`); `auth.step_up.required` (failure);
`auth.password.required` (failure); `auth.password.confirm` (section 2.6).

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

`recovery_codes` is there only when this is the user's first second factor. Otherwise the codes the
user has are kept (stage 4a contract section 2.8).

Effects, in one transaction: the pending secret becomes the user's confirmed enrollment (replacing
any previous one) and the pending row is deleted; the matched step is recorded as used; for
a first second factor, 10 recovery codes are created; the current session is revoked
(reason `rotated`) and a new one is created with a new token, scope `full`, `mfa_verified_at` now
and `otp` added to the old session's `auth_methods`; the user's other sessions are revoked (reason `mfa_enrolled`).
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

Removes the caller's enrollment and pending enrollment. When that was the caller's last second
factor, it is refused with `403 mfa_required_by_policy` while the organisation's policy requires MFA,
and otherwise the recovery codes go with it. When a passkey is left, stage 4a contract section 2.4
says which sessions end instead of the effects below, and the recovery codes are kept.

The endpoint is kept on five conditions, each with its own test in
`apps/api/tests/stage2.decisions.test.ts` (`remove mfa 1` to `remove mfa 5`): it needs fresh
step-up, it is refused while the organisation requires MFA, it revokes the user's other sessions,
it emails the user, and it is audited. If one of them can no longer be met, the endpoint goes.

Response `204`. Effects for the last factor, in one transaction: enrollment, pending enrollment and
recovery codes deleted; the user's other sessions revoked (reason `mfa_removed`); the current session's
`mfa_verified_at` cleared and `auth_methods` set to `{pwd}`, or that session revoked too when it was
not signed in with the password. Then the user is sent the "MFA
removed" email.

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

In that case neither failure count is cleared and `last_login_at` is not set.

A session created here records the time of the password check (`password_verified_at`,
section 2.6). Its scope is `enroll_only` if the policy requires MFA or the account must enroll
after an owner recovery.

Two more cases answer `401 invalid_credentials` like every other failure, after one Argon2id
verification: an account whose password is being treated as compromised (section 2.8, audit
reason `password_reset_required`), and an account whose password was cleared by
`iam recover-owner` (section 7).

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
6. The attempt on the account, in one committed transaction under the user's row lock
   (section 2.8): reserve it (refused: fail, nothing is compared); compare what was submitted
   with the confirmed secret or the unused recovery codes, reading only; if it is wrong, count
   the failure there and then.
7. If it was right, use it, in a second transaction that locks the user's row first. A code is
   matched against the confirmed secret again; then the challenge is consumed (guarded by
   `consumed_at IS NULL`, so a challenge works once); then the code passes the replay statement
   (section 2.4). For a recovery code the challenge is consumed first and the code is then used
   up with one `UPDATE recovery_codes SET used_at = … WHERE … AND used_at IS NULL RETURNING id`.
8. Success, in that same transaction: a new `full` session is created with `mfa_verified_at` now
   and `auth_methods` `{pwd,otp}` or `{pwd,recovery}`, both failure counts are cleared (the only
   place where the second one is) and
   `last_login_at` is set. Any failure in step 7 rolls the whole transaction back and is counted
   afterwards.
9. Failure: write the failure event, and `auth.lockout`, `auth.password.exposed` or
   `auth.password.reset_required` if this failure caused one, and answer
   `401 mfa_verification_failed`.

Every failure from step 2 onwards has the same status, body and headers: no cookie, unknown
challenge, wrong organisation, expired challenge, exhausted challenge, used challenge, wrong code,
replayed code, wrong or used recovery code, locked account, an account whose password is being
treated as compromised. The challenge cookie is not touched on
failure. An expired or exhausted challenge cannot be revived: the person logs in with their
password again.

A recovery-code login sets `mfa_verified_at` like a code login, so the person can replace a lost
authenticator in the next `STEP_UP_SECONDS`. Recovery codes are not accepted by
`POST /auth/step-up`.

Errors: `400 invalid_request`, `401 mfa_verification_failed`, `403 csrf_failed`,
`429 rate_limited`.

Audit: `auth.login.success` (`metadata.method` `otp` or `recovery`); `mfa.recovery_code.used`
(success, `metadata.remaining`); `auth.mfa.verify` (failure, `metadata.reason` one of `bad_code`,
`replayed_code`, `bad_recovery_code`, `challenge_dead`, `locked`, `not_active`, `wrong_tenant`,
`password_reset_required`); `auth.lockout`; `auth.password.exposed`;
`auth.password.reset_required`. A request with no cookie or an unknown challenge cannot be attributed to an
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
statement. Recovery codes are not accepted: the body has no such field. The per-window lock is
cleared; the count of wrong second factors at login is not (section 2.8).

**A step-up code counts nowhere on the account.** A wrong one counts on the session
(`sessions.step_up_failures`) and that is its only limit: it does not count toward the
per-window lockout or toward the ten, and step-up is not in the per-account rate-limit bucket,
so a session cannot lock its owner out or use up the attempts their sign-in needs. A replayed
code is refused and counted nowhere. While the account is locked or its password is blocked, no
step-up code is compared. **The fifth wrong code on a session revokes
that session** (reason `step_up_failures`); the answer is still `401 mfa_verification_failed`
and the next request is `401 unauthenticated`. The count is never set back, so a right code in
between gives a stolen session no new allowance. The user's other sessions are not touched.

Errors: `400 invalid_request`, `401 unauthenticated`, `401 mfa_verification_failed`,
`403 csrf_failed`, `409 mfa_not_enrolled`.

Audit: `auth.step_up` (success); `auth.step_up` (failure, `metadata.reason` `bad_code`,
`replayed_code`, `locked` or `password_reset_required`); `session.revoked`
(success, `metadata.reason` `step_up_failures`, `metadata.failures` 5).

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
For an active user under the account limit who is not in owner recovery: delete their unused
reset tokens, create a new one, and hand the email to the mailer **without waiting for it**.
For anyone else: nothing is created. Both paths run one tenant transaction and write one audit
event (the success inside the transaction, the refusal just after it), so they do comparable
work.

Errors: `400 invalid_request`, `403 csrf_failed`, `429 rate_limited` (per IP only).

An account in owner recovery (section 7) gets the usual `202` and nothing else: no email, and
its existing link is neither deleted nor replaced. The same holds for an account whose password
has been blocked for the third time or more (section 2.8).

Audit: `auth.password.forgot` (success); `auth.password.forgot` (failure, `metadata.reason`
`unknown_user`, `not_active`, `rate_limited`, `owner_recovery` or `unlock_required`). An unknown organisation is written to the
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
challenges are consumed; the per-window lock and `password_reset_required_at` are cleared, and an
account that was blocked is left 3 second-factor attempts after its first block and 1 after any
later one (section 2.8). No session is created. Then the user is emailed.

After a third block, a link the user asked for by email is refused (`400 invalid_token`) before
anything is changed; it is not used up.

It never removes, weakens or bypasses MFA: no enrollment, recovery code or policy is touched, and
the next login still needs the second factor.

A weak password is refused without consuming the token.

Errors: `400 invalid_request`, `400 invalid_token`, `400 weak_password`, `403 csrf_failed`,
`429 rate_limited`.

Audit: `auth.password.reset` (success, `metadata.sessions_revoked`); `auth.password.reset`
(failure, `metadata.reason` `used`, `expired`, `not_active` or `unlock_required`) when the token
belonged to this organisation.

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
`bad_password`, `locked` or `password_reset_required`); `auth.step_up.required` (failure);
`auth.lockout`.

## 7. Invitations, administrator reset and lost access

### POST /invitations (changed)

As stage 1, with two additions.

- The body may carry `current_password` (section 2.6).
- Inviting an administrator (`"role": "admin"`) is a sensitive action. An inviter who has a
  confirmed second factor needs fresh step-up: `403 step_up_required`. An inviter who has none
  needs a fresh password check on this session: `403 password_required`. The check comes before
  anything is read or written. Inviting a member or an auditor is unchanged.

An invitation's expiry is judged by the injected clock. Accepting an invitation for an address
that already has an account answers `409 already_member` (stage 1 contract).

Errors added: `401 invalid_credentials` (wrong `current_password`), `403 step_up_required`,
`403 password_required`.

Audit added: `auth.step_up.required`, `auth.password.required`, `auth.password.confirm`, each
with `metadata.action` `user.invited`.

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

### POST /users/{id}/unlock

Authenticated. Scope `full`. Permission `user:unlock` (owner, admin). Fresh step-up. No body.

For a colleague whose password is blocked (section 2.8). After a third block this, or the
operator, is the only way back in.

Order of checks: permission, step-up, then the target. A target that does not exist or belongs
to another organisation is `404 not_found`. Unlocking yourself is `403 forbidden`. The role
rules are those of the MFA reset: an admin may unlock a member or an auditor; only an owner may
unlock an admin or another owner; anything else is `403 forbidden`. A target that is not
blocked, is not active or is in owner recovery is `409 cannot_unlock`.

Rate limits (stage 3 phase 0, R4-3), applied after every check above, so a refused request
uses up nothing: one person may unlock 20 times in 24 hours, and one account may be unlocked 3
times in 24 hours, whoever asks. Over either limit: `429 rate_limited` with `Retry-After`;
nothing is stored and nothing is sent.

A blocked sole owner therefore cannot be unlocked from inside the organisation: that is
`iam recover-owner` or the hosted runbook.

Response `204`. Effects, in one transaction: the target's unused reset links are deleted and a
new one is stored (30 minutes, single use, `issued_by` `admin`). Nothing else changes: not the
password, not the second factor, not the sessions, not the block. Then the link is emailed to
the target. Using it is a password reset (section 6), which lifts the block and never touches
the second factor.

Errors: `401 unauthenticated`, `403 csrf_failed`, `403 forbidden`, `403 step_up_required`,
`404 not_found`, `409 cannot_unlock`, `429 rate_limited`.

Audit: a rate-limited request writes `user.unlock` (failure, `metadata.reason` `rate_limited`,
`metadata.limit` `actor` or `target`). `user.unlock` (success; actor is the administrator, resource is the target user,
`metadata.via` `admin`, `metadata.target_role`, `metadata.block`); `user.unlock` (failure,
`metadata.reason` `self` or `role`, `metadata.target_role`); `auth.step_up.required` (failure).
The token is in neither.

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
  deletes any unused reset token and creates a new one.
- In that same transaction it makes the old password unusable (`password_hash` is set to NULL,
  which matches no password) and marks the account as having to enroll
  (`users.mfa_enrollment_required_at`). A login already under way with the old password is
  refused when it reads the row again.
- Prints a one-time link in the `/t/{slug}/reset#token=…` form, valid 30 minutes, single use.
  The owner sets a new password with it, logs in, and gets an `enroll_only` session to set up
  MFA again, whether or not the organisation's policy requires MFA. Confirming the enrollment
  clears the mark.
- **The account is in owner recovery from the command until that confirmation.** In that time
  the old password opens nothing and `POST /t/{slug}/auth/password/forgot` answers `202`, sends
  nothing and leaves the link alone. The printed link is the only way in, and only running the
  command again issues another. `iam unlock-user` refuses such an account.
- Writes `owner.recover` to the audit log (`metadata.via` `cli`, `metadata.sessions_revoked`,
  `metadata.password_cleared`; no actor, the resource is the owner).

### Sole owner locked out, hosted mode

No command is built. The manual procedure is `docs/runbooks/owner-recovery.md`. It does by hand,
as the runtime role, what the command does: it removes the second factor, ends the sessions,
makes the old password unusable, marks the account as having to enroll, and stores the hash of a
one-time token (30 minutes) that the operator made. **The token and its hash are made in a shell
on the operator's machine; the database is given only the hash.** The token is not a psql
variable and is in no statement. The account is then in owner recovery, with the same rules as
above. It writes `owner.recover` with `metadata.via` `runbook`. Its SQL is executed by acceptance
test 24 and by tests `r2-1c` and `r3-1`.

### A user who cannot receive a reset link, local mode

```
iam unlock-user --slug acme --email user@acme.example
```

- Refuses to run unless `DEPLOYMENT_MODE` is `local`.
- Acts on one active user of the organisation. An account in owner recovery is refused.
- Stores and prints a one-time password reset link, valid 30 minutes, single use, replacing any
  other unused link of that user. It changes nothing else: not the password, not the second
  factor, not the sessions, not the block.
- Using the link is a password reset (section 6): it never touches the second factor. It lifts
  a block, a third block included, with 3 attempts left after a first block and 1 after any
  later one.
- Writes `user.unlock` to the audit log (`metadata.via` `cli`; no actor, the resource is the
  user). The token is not in it.

## 8. Schema

Migration `002_login_attempt_guard.sql` (stage 1 audit): `users.auth_attempts`,
`users.auth_attempts_window_start`.

Migration `003_stage2_mfa.sql`: table `mfa_pending_enrollments` (one row per user: ciphertext,
nonce, key version, expiry), with `tenant_id`, a composite foreign key to `users`, forced row
level security and the standard policy. It is in the coverage check of
`db/tests/rls_isolation.sql`.

Migration `004_second_factor_lockout.sql`: `users.second_factor_failures`,
`users.password_reset_required_at` (section 2.8).

Migration `005_session_password_time.sql`: `sessions.password_verified_at` (section 2.6).

Migration `006_owner_recovery_enrollment.sql`: `users.mfa_enrollment_required_at` (section 7).

Migration `007_second_review.sql`: `users.password_known_notice_at`, `sessions.step_up_failures`.

Migration `008_third_review.sql`: `users.second_factor_blocks`,
`users.password_known_notice_claimed_at`, `password_reset_tokens.issued_by` (section 2.8).

No applied migration was edited.

`mfa_enrollments` holds confirmed enrollments only. `recovery_codes`, `mfa_challenges` and
`password_reset_tokens` are used as created in `001_init.sql`.

## 9. Acceptance tests

All run in CI against a real PostgreSQL. No mocks for the database. Time is injected.

Enrollment

1. Start then confirm with a valid code enrolls, returns 10 recovery codes once, and rotates the
   session to `full`; the old session token stops working.
2. A wrong code does not confirm. A pending secret cannot pass login verification.
3. Replacing an enrollment needs fresh step-up; the old secret works until the new one is
   confirmed, and stops working after. The recovery codes are kept (since stage 4a).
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

Added after the owner's decisions on the review (section 12). The names are test names.

- `apps/api/tests/stage2.decisions.test.ts`: `finding 2a` to `2d` (ten guesses however many
  challenges), `finding 3a` to `3c` (inviting an administrator), `finding 4a` to `4d` (first
  enrollment), `finding 8a` and `8b` (owner recovery), `remove mfa 1` to `5`.
- `apps/api/tests/stage2.overlap.test.ts`: `overlap 1` to `5` (lock order, deadlock retry, `503`).
- `apps/api/tests/stage2.smtp.test.ts`: `smtp 1` to `5` (TLS, certificate, refusal to start).
- `apps/api/tests/stage2.review2.test.ts` (section 13): `r2-1a` to `r2-1c`, `r2-2a`, `r2-2b`,
  `r2-3a`, `r2-3b`, `r2-4`, `unlock 1`, `unlock 2`, `replay`.
- `apps/api/tests/stage2.review3.test.ts` (section 14): `r3-1`, `r3-2a` to `r3-2e`, `r3-3`, `r3-4`.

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

## 12. Changed after the owner's decisions on the review

The owner decided each open review finding. What changed in this document:

| Decision | Where |
|---|---|
| Finding 2: ten second-factor failures in a row, then the password is compromised | 2.8, 4, 5, 6 |
| Finding 3: inviting an administrator needs fresh step-up | 2.6, 7 |
| Finding 4: a first enrollment needs a password check on that session in the last 10 minutes | 2.6, 3 |
| Finding 8: `iam recover-owner` makes the old password unusable and forces enrollment | 2.5, 7 |
| Finding 9: SMTP over TLS with a verified certificate | 2.11 |
| Finding 10: no action | `docs/DECISIONS.md` |
| `DELETE /me/mfa` is kept, on five tested conditions | 3 |
| One lock order; a deadlock is retried once, then `503` | 2.12 |

## 13. Changed after the owner's decisions on the second review

| Decision | Where |
|---|---|
| R2-1: an account in owner recovery gets nothing from forgot-password; the hosted runbook follows the command | 6, 7 |
| R2-2: an email at the first wrong code; a reset leaves 3 attempts; only a second-factor sign-in clears the count | 2.8, 2.11, 4, 6 |
| R2-3: step-up failures count on the session, which is revoked at the fifth | 2.8, 5 |
| R2-4: the unexpected-error handler logs the class of the error only | stage 1 contract, 2.2 |
| `iam unlock-user` | 7 |

## 14. Changed after the owner's decisions on the third review

| Decision | Where |
|---|---|
| R3-1: the hosted runbook gives the database only the hash of the token | 7 |
| R3-2: 3 attempts after the first block, 1 after the second; from the third, email no longer lifts it; owners and admins are emailed at every block; `POST /users/{id}/unlock` | 2.8, 2.9, 2.11, 6, 7, 8 |
| R3-3: the warning email is sent after the response; the 24 hours start when it has been sent | 2.8, 2.11 |
| R3-4: a step-up code counts nowhere on the account and is not in the per-account bucket | 2.8, 5 |
| R3-5: no action (`docs/DECISIONS.md`, decision 70) | - |

## 15. Changed by stage 4a

| Change (`docs/api/stage-4a-contract.md`) | Where |
|---|---|
| B-1: a second factor of any kind is what counts, not the app alone | 2.3 there; 2.5, 3, 5, 6 here |
| B-2: removing one of several factors ends only the sessions that used it | 2.4 there; 3 here |
| B-3: recovery codes are kept when a factor is added or replaced, and go with the last factor | 2.8 there; 3 here |
| An administrator's reset and the owner recovery remove every kind of factor | 7 there; 7 here |
| A passkey is a third way to complete a sign-in, and a second way to step up | 4 there; 4, 5 here |
| A user with a passkey can remove their password; it ends what a change ends | 5.1 there; 6 here |
| While the password is blocked a passkey is still checked at step-up (codes are not), and only that confirms adding a second factor or removing the password; the removal lifts the block | 2.7, 5.1 there; 2.8, 3, 5 here |
