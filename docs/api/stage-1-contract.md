# Stage 1 contract: accounts and login

Status: built, and in step with the code. Change this document in the same pull request as any
change to the behaviour it describes. Stage 2 adds to it in `docs/api/stage-2-contract.md`.

Stage 1 is done when a person can sign up an organisation, verify their email, invite a colleague,
log in, see their sessions and log out, with every acceptance test in section 8 passing in CI.

## 1. Scope

In stage 1:

- Organisation signup and email verification (hosted mode)
- First-organisation bootstrap from the command line (local mode)
- Invitations: create, list, cancel, accept
- Password login, lockout and rate limits
- Sessions: create, list, revoke, expire, logout
- Audit events for all of the above
- Health endpoints

Not in stage 1 (later stages): MFA enrollment and verification, recovery codes, password reset and
change, changing a user's role or status, policy editing, audit viewing, product sign-in (OIDC).

## 2. Conventions

### 2.1 Transport and format

- JSON over HTTPS. Requests with a body send `Content-Type: application/json`; anything else is `415`.
- Request bodies over 16 KB are refused with `413`.
- Unknown fields in a request body are refused with `400 invalid_request`.
- Identifiers are UUIDs. Times are RFC 3339 in UTC, for example `2026-12-10T09:30:00Z`.
- No endpoint changes state on `GET`.
- Every response carries `Cache-Control: no-store`: success, error, `404` for an unknown route and
  the answer to a CORS preflight alike.

### 2.2 Errors

Every error has this shape and no stack trace:

```json
{ "error": { "code": "invalid_request", "message": "Human-readable sentence.", "fields": { "email": "must be an email address" } } }
```

`fields` appears only with `invalid_request`. Codes used in stage 1 (stage 2 adds its own, listed
in its contract):

| HTTP | code | Meaning |
|---|---|---|
| 400 | `invalid_request` | Body failed validation |
| 400 | `invalid_token` | Emailed token is unknown, expired or already used (one answer for all three) |
| 400 | `weak_password` | Password refused; `message` says why |
| 401 | `invalid_credentials` | Login failed, for any reason |
| 401 | `unauthenticated` | No valid session |
| 403 | `forbidden` | Signed in but not allowed |
| 403 | `mfa_enrollment_required` | Session is `enroll_only`; set up MFA first |
| 403 | `csrf_failed` | CSRF token or Origin check failed |
| 403 | `quota_exceeded` | Organisation is at its user limit |
| 404 | `not_found` | Unknown object, or an object in another organisation |
| 409 | `slug_taken` | Organisation address already in use |
| 409 | `already_member` | That email already has an account in this organisation |
| 413 | `payload_too_large` | Request body is over 16 KB |
| 415 | `unsupported_media_type` | A request with a body did not send `Content-Type: application/json` |
| 429 | `rate_limited` | Too many attempts; `Retry-After` header gives seconds |
| 500 | `internal_error` | Something failed that should not have. The message is fixed and says nothing about the cause. The server log has the class of the error and, for a database error, its error class; never the error's message |
| 503 | `service_unavailable` | The request could not be completed right now and nothing was changed; `Retry-After` header gives seconds (stage 2 contract, 2.12) |

Rules that hold everywhere:

- An object that belongs to another organisation is `404`, never `403`.
- Login never reveals whether the organisation, the email or the password was the wrong part.

### 2.3 Organisation context

- Endpoints used before login carry the organisation's address in the path: `/t/{slug}/…`.
  An unknown slug gets the endpoint's normal failure (`invalid_credentials`, `invalid_token`), not a
  distinct error.
- Endpoints used after login take the organisation from the session row only. A tenant id or slug
  in a body, query string or header is never used for an authorisation decision.
- Every handler runs inside `withTenant()` from `apps/api/src/db/tenant-db.ts`.

### 2.4 Session cookie

| Item | Value |
|---|---|
| Name | `SESSION_COOKIE_NAME` from config: `__Host-sid` in staging and production, `sid` in development |
| Value | 32 random bytes, base64url |
| Attributes | `HttpOnly; Secure; SameSite=Lax; Path=/` and no `Domain` |
| Stored server-side | SHA-256 of the value only, in `sessions.token_hash` |
| Idle expiry | `tenant_policies.session_idle_seconds`, default 1 hour, sliding |
| Absolute expiry | `tenant_policies.session_absolute_seconds`, default 24 hours, fixed at login |

On each authenticated request the server moves `idle_expires_at` forward to
`least(now + idle, absolute_expires_at)` and sets `last_seen_at`. To limit writes it does this at
most once a minute per session.

A session is found with `auth_session_lookup(token_hash)` and in no other way.

### 2.5 Session scope

| Scope | When | Allowed |
|---|---|---|
| `full` | MFA not required by the organisation's policy (stage 1), or MFA verified (stage 2) | Everything the role allows |
| `enroll_only` | Policy requires MFA and the user has no confirmed enrollment | `GET /me`, `POST /auth/logout`, and the stage 2 enrollment endpoints. Everything else is `403 mfa_enrollment_required` |

A route refuses an `enroll_only` session unless the route itself opts in. The restriction is the
default, so a new route that says nothing is closed to a session that has not set up MFA.

`tenant_policies.mfa_required` defaults to `true`. So in stage 1 a new organisation's owner gets an
`enroll_only` session and cannot invite anyone until stage 2 ships MFA enrollment. That is the
intended final behaviour and no bypass switch is built. Stage 1 tests that need a `full` session
set `mfa_required = false` on the test organisation directly in the database.

### 2.6 CSRF

- Every state-changing request (`POST`, `PATCH`, `DELETE`) must carry an `Origin` header that is in
  `CORS_ALLOWED_ORIGINS` or equals `APP_ORIGIN`. Otherwise `403 csrf_failed`.
- Authenticated state-changing requests must also send `X-CSRF-Token`. The token is
  `base64url(HMAC-SHA256(CSRF_SECRET, session id))`, returned by `GET /me`, and compared in constant
  time.

### 2.7 Passwords

- Length 15 to 128 characters. No composition rules, no forced rotation.
- Refused if on the blocklist (`PASSWORD_BLOCKLIST_PATH`), or if it contains the email's local part
  or the organisation's slug or name. The `weak_password` message says which rule failed.
- Hashed with Argon2id using `ARGON2_M`, `ARGON2_T`, `ARGON2_P`; the PHC string is stored. On a
  successful login with outdated parameters the hash is recomputed.
- Never logged, never returned, never placed in audit metadata.

### 2.8 Emailed tokens

- 32 random bytes, base64url, sent once in a link. Only the SHA-256 is stored.
- Single use. Redeeming marks the row used in the same transaction as the change it authorises.
- Verification tokens last 24 hours. Invitation tokens last 7 days.
- The link format is `{WEB_ORIGIN}/t/{slug}/verify#token=…` and `{WEB_ORIGIN}/t/{slug}/accept#token=…`.
  The token is in the fragment so it does not reach server logs or `Referer` headers.

### 2.9 Rate limits

Each check calls `rateLimitHit()` before any lookup. Bucket keys contain SHA-256 hashes, never raw
emails or IP addresses. Over the limit is `429 rate_limited`.

| Bucket | Limit | Config |
|---|---|---|
| Login, per IP | 20 per minute | `RL_LOGIN_PER_IP_PER_MIN` |
| Login failures, per account | 5 per 15 minutes, then locked | `RL_LOGIN_FAILS_PER_ACCOUNT`, `RL_LOGIN_WINDOW_SECONDS` |
| Signup, per IP | 5 per hour | `RL_SIGNUP_PER_IP_PER_HOUR` |
| Token redemption (verify, accept), per IP | 20 per minute | same as login per IP |
| Invitations, per organisation | 20 per hour | `RL_INVITES_PER_TENANT_PER_HOUR` |

Account lockout: the fifth failure inside the window sets `users.locked_until` to 15 minutes ahead.
Each repeat lockout doubles the time, up to 24 hours. A locked account answers
`401 invalid_credentials`, exactly like a wrong password. A successful login resets the counters.

### 2.10 Audit

- A success event is written with `auditInTx()` as the last statement before the commit.
- A failure event is written through `withTenant(…, { auditOnFailure })` or `recordAudit()`, after
  the request transaction has ended, so it survives the rollback.
- If a failure event cannot be written, the request is answered as it would have been and the loss
  is logged at error level: `event: "audit.write_failed"`, the action, the kind of error and the
  database's error class. Never the error's message (it can quote the row), never request data.
- `metadata` never contains passwords, tokens, cookies or full email addresses of unknown accounts.
- Events for a login attempt against an unknown organisation cannot be attributed to a tenant and
  are written to the application log only.

### 2.11 Deployment modes

| | `hosted` | `local` |
|---|---|---|
| `POST /signup`, `POST /t/{slug}/signup/verify` | Available | `404 not_found` |
| First organisation | Created by signup | Created by `iam bootstrap` (section 7) |
| Outbound network | Email provider only | None unless the client configures their own mail server |

## 3. Signup (hosted mode)

### POST /signup

Creates an organisation and its owner, and emails a verification link.

Request:

```json
{ "org_name": "Acme Auditors", "slug": "acme", "email": "owner@acme.example" }
```

| Field | Rule |
|---|---|
| `org_name` | 2 to 100 characters |
| `slug` | 3 to 63 characters, lowercase letters, digits and hyphens, not starting or ending with a hyphen; not on the reserved list (`www`, `api`, `admin`, `t`, `login`, `signup`, `static`, `assets`) |
| `email` | Valid address, at most 254 characters |

Response `202`:

```json
{ "status": "verification_sent" }
```

Effects, in one transaction: `tenants` row (`pending`), `tenant_policies` row, `users` row (owner,
`invited`, no password), `email_verification_tokens` row. Then the email is sent.

Errors: `400 invalid_request`, `409 slug_taken`, `429 rate_limited`.

Audit: `tenant.created` (success).

### POST /t/{slug}/signup/verify

Redeems the verification token and sets the owner's password.

Request:

```json
{ "token": "…", "password": "…" }
```

Response `200`:

```json
{ "status": "verified" }
```

Effects, in one transaction: token marked used; user gets `password_hash`, `email_verified_at`,
status `active`; tenant status `active`. No session is created; the owner logs in next.

Errors: `400 invalid_request`, `400 invalid_token`, `400 weak_password`, `429 rate_limited`.

Audit: `user.activated` (success); `signup.verify` (failure) when the token belonged to this tenant
but was expired or used.

## 4. Login and sessions

### POST /t/{slug}/auth/login

Request:

```json
{ "email": "owner@acme.example", "password": "…" }
```

Response `200`, with `Set-Cookie`:

```json
{
  "status": "authenticated",
  "session": { "scope": "enroll_only", "idle_expires_at": "2026-12-10T10:30:00Z", "absolute_expires_at": "2026-12-11T09:30:00Z" }
}
```

Stage 2 adds a second possible answer, `{ "status": "mfa_required" }`, for users with a confirmed
enrollment. Clients must treat any `status` other than `authenticated` as "not signed in yet".

Order of work:

1. Rate-limit check per IP.
2. Resolve the slug. Unknown, `pending`, `suspended` or `deleted` organisation: run a dummy
   Argon2id verification, answer `401 invalid_credentials`.
3. Load the user by email inside the tenant. Unknown, `invited` or `disabled` user, or
   `locked_until` in the future: run a dummy Argon2id verification, answer `401 invalid_credentials`.
4. Verify the password. Wrong: count the failure, lock if due, answer `401 invalid_credentials`.
5. Correct: reset counters, set `last_login_at`, create a new session with a new random token.
   `scope` follows section 2.5. `auth_methods` is `{pwd}`. Any session cookie sent with the request
   is ignored, never reused.

Errors: `400 invalid_request`, `401 invalid_credentials`, `429 rate_limited`.

Audit: `auth.login.success`; `auth.login.failure` with `metadata.reason` one of `unknown_user`,
`bad_password`, `locked`, `not_active`; `auth.lockout` when a lock is applied.

### POST /auth/logout

Authenticated. Any scope.

Response `204`. Effects: the session's `revoked_at` is set with reason `logout`; the cookie is
cleared with an expired `Set-Cookie`. The old cookie value must fail on its next use.

Audit: `auth.logout`.

### GET /me

Authenticated. Any scope.

Response `200`:

```json
{
  "user": { "id": "…", "email": "owner@acme.example", "role": "owner", "status": "active" },
  "tenant": { "id": "…", "slug": "acme", "name": "Acme Auditors" },
  "session": {
    "id": "…", "scope": "enroll_only", "auth_time": "2026-12-10T09:30:00Z",
    "idle_expires_at": "2026-12-10T10:30:00Z", "absolute_expires_at": "2026-12-11T09:30:00Z",
    "mfa_verified_at": null
  },
  "csrf_token": "…"
}
```

Errors: `401 unauthenticated`.

### GET /me/sessions

Authenticated. Scope `full`.

Response `200`: the caller's own live sessions, newest first.

```json
{ "sessions": [ { "id": "…", "current": true, "created_at": "…", "last_seen_at": "…", "ip": "203.0.113.7", "user_agent": "…" } ] }
```

### DELETE /me/sessions/{id}

Authenticated. Scope `full`.

Response `204`. Revokes one of the caller's own sessions with reason `user_revoked`. A session id
that is not the caller's own is `404 not_found`, including another user's session in the same
organisation.

Audit: `session.revoked`.

## 5. Invitations and users

### POST /invitations

Authenticated. Scope `full`. Permission `user:invite` (owner, admin).

Request:

```json
{ "email": "colleague@acme.example", "role": "member" }
```

`role` is `admin`, `member` or `auditor`. `owner` cannot be invited.

Response `201`:

```json
{ "invitation": { "id": "…", "email": "colleague@acme.example", "role": "member", "expires_at": "2026-12-17T09:30:00Z" } }
```

Rules:

- If the email already has a user in this organisation: `409 already_member`.
- If a pending invitation exists for the email, it is replaced: new token, new expiry, same answer.
- Active users plus pending invitations may not exceed `TENANT_QUOTA_USERS`: `403 quota_exceeded`.

Errors: `400 invalid_request`, `403 forbidden`, `403 mfa_enrollment_required`, `403 quota_exceeded`,
`409 already_member`, `429 rate_limited`.

Audit: `user.invited`, with `metadata.role`.

### GET /invitations

Authenticated. Scope `full`. Permission `user:invite`.

Response `200`: pending, unexpired invitations. Tokens are never returned.

```json
{ "invitations": [ { "id": "…", "email": "…", "role": "member", "expires_at": "…", "created_at": "…" } ] }
```

### DELETE /invitations/{id}

Authenticated. Scope `full`. Permission `user:invite`.

Response `204`. Unknown id, or one in another organisation: `404 not_found`.

Audit: `user.invitation.cancelled`.

### POST /t/{slug}/invitations/accept

Request:

```json
{ "token": "…", "password": "…" }
```

Response `200`:

```json
{ "status": "accepted" }
```

Effects, in one transaction: invitation `accepted_at` set; `users` row created with the invited
email and role, the password hash, `email_verified_at` and status `active`. No session is created.

An invitation is valid for 7 days. Its expiry is judged by the service's clock, when it is
created, listed, counted against the quota and accepted.

Since stage 4a a passkey can take the password's place (`docs/api/stage-4a-contract.md` section
5.3); with a password the route is unchanged.

If the invited address already has an account in the organisation (it became a user after the
invitation was sent): `409 already_member`. The existing account is not changed, the password in
the request is not stored, and the invitation stays as it was.

Errors: `400 invalid_request`, `400 invalid_token`, `400 weak_password`, `409 already_member`,
`429 rate_limited`.

Audit: `user.activated`; on `already_member`, `user.activated` with outcome `failure` and
`{ "reason": "already_member" }` against the invitation.

### GET /users

Authenticated. Scope `full`. Permission `user:read` (owner, admin, auditor).

Query: `limit` (1 to 100, default 50), `after` (a user id, for the next page).

Response `200`, ordered by `created_at` then `id`:

```json
{ "users": [ { "id": "…", "email": "…", "role": "member", "status": "active", "last_login_at": "…", "created_at": "…" } ], "next_after": null }
```

## 6. Health

| Endpoint | Answer |
|---|---|
| `GET /healthz` | `200 { "status": "ok" }` whenever the process is up |
| `GET /readyz` | `200 { "status": "ready" }` when a database query succeeds, otherwise `503 { "status": "unavailable" }` |

Neither reveals versions, hostnames or error details.

## 7. Local mode bootstrap

```
iam bootstrap --org-name "Acme Auditors" --slug acme --email owner@acme.example
```

- Runs on the server, with the database environment variables set.
- Refuses to run if any organisation already exists.
- Creates the organisation (`active`), its policy and the owner (`invited`), then prints a one-time
  setup link in the `/t/{slug}/verify#token=…` form. In local mode the verify endpoint is replaced by
  `POST /t/{slug}/setup/verify`, with the same request, response and rules as section 3.
- Writes `tenant.created` to the audit log.

## 8. Acceptance tests

All run in CI against a real PostgreSQL. No mocks for the database.

Signup and invitations

1. Signup, verify, then login succeeds end to end.
2. A verification or invitation token works once; a second use is `invalid_token`.
3. An expired token is `invalid_token`.
4. A taken slug is `409 slug_taken`; a reserved slug is `400`.
5. In local mode `POST /signup` is `404`, and `iam bootstrap` refuses a second organisation.
6. Inviting an existing member is `409`; re-inviting a pending email replaces the token and the old
   token stops working.
7. The user quota is enforced across active users plus pending invitations.
8. A member cannot invite (`403 forbidden`); an `enroll_only` session cannot invite
   (`403 mfa_enrollment_required`).

Login

9. Unknown organisation, unknown email, wrong password, locked account and disabled account all
   return the same status, body and headers, and each runs one Argon2id verification.
10. Five failures lock the account; the correct password then fails until the lock ends.
11. The per-IP limit answers `429` with `Retry-After`.
12. A login creates a new session token; a cookie presented before login is never reused.
13. Policy `mfa_required = true` with no enrollment gives scope `enroll_only`; `false` gives `full`.

Sessions

14. Logout revokes server-side: the old cookie gets `401 unauthenticated`.
15. Idle expiry and absolute expiry each end the session; activity extends idle but never absolute.
16. A user can revoke their own session and gets `404` for anyone else's.
17. Cookie attributes are asserted: `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, no `Domain`.
18. A state-changing request without a valid `Origin` or `X-CSRF-Token` is `403 csrf_failed`.

Isolation

19. For every authenticated endpoint: a user of organisation A acting on an object of organisation
    B gets `404`, and B's data is unchanged.
20. A tenant id or slug placed in a body, query string or header does not change which
    organisation is acted on.

Audit and logs

21. Every endpoint writes the audit events listed for it, and `audit_verify_chain()` returns NULL
    afterwards.
22. A failed request still leaves its failure event.
23. A scan of the test run's logs finds no password, token or cookie value.

Follow-up to `docs/STAGE-1-AUDIT.md`. Each line is the name of a test in
`apps/api/tests/stage1.followup.test.ts`, except M-4, which is in `stage1.argon2.test.ts`.

- M-2: `M-2: every route refuses an enroll_only session unless it has opted in`
- M-3: `M-3 (local mode): bootstrap, setup and first login run with the logger on` and
  `M-3: with the logger on, every endpoint succeeds at least once, and no secret is in the log, in any audit row or in a notification email`
- M-4: `M-4: every kind of failed login runs exactly one Argon2id verification and gets the identical answer, an inactive organisation included`
- L-2: `L-2: an invitation link works until it expires and not after`
- L-3: `L-3: revoking one of your sessions writes session.revoked`
- L-4: `L-4: a session cookie chosen by an attacker gains nothing when the victim logs in`
- L-5: `L-5: every response carries Cache-Control: no-store, on every route and for every kind of answer`
- L-7: `L-7: when the audit record of a failed login cannot be written, that is logged as an error with nothing secret in it`
- L-12: `L-12: accepting an invitation for an email that is already a user answers 409, not 500`

## 9. Open items for the builder

Record each choice in `docs/DECISIONS.md` when it is made.

- **HTTP framework and validation library.** The research pack suggests Fastify with Zod. Confirm
  current maintenance and licence when installing.
- **Argon2id library.** Must be a maintained native binding. Confirm it installs offline for local
  mode.
- **Password blocklist file.** Choose the list and ship it in the repository so local mode needs no
  download.
- **Mail in local mode.** SMTP to the client's own server, or no email at all with the setup link
  shown to the admin. Both must work.

Each new runtime dependency must be added to the allowlist in `scripts/check-no-egress.mjs`, with
the reason.
