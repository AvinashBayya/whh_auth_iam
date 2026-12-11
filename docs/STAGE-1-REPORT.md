# Stage 1 report: accounts and login

Date: 11 December 2026. Tested on PostgreSQL 16 (`postgres:16-alpine`) and Node `v24.18.0` (CI targets Node 22 + PostgreSQL 16).

## Result

Stage 1 ("accounts and login") is complete on branch `stage-1` and implements `docs/api/stage-1-contract.md` (sections 2–8).

| Check | Result |
|---|---|
| Unit tests (`packages/core/tests/primitives.test.ts`, `config.test.ts`) | Pass |
| No-outside-calls check (`scripts/check-no-egress.mjs`) | Pass (22 source files, 6 allowlisted runtime dependencies) |
| TypeScript type check (`tsc --noEmit`, strict, `apps/**/*.ts` + `packages/**/*.ts`) | Pass |
| SQL isolation tests (`db/tests/rls_isolation.sql`, 11 groups) | Pass |
| SQL audit tamper tests (`db/tests/audit_tamper.sql`) | Pass |
| DB integration tests (`apps/api/tests/db.integration.test.ts`, 13 tests as `iam_app`) | Pass (13/13) |
| Stage 1 acceptance tests (`apps/api/tests/stage1.acceptance.test.ts`, all 23 contract items + edge cases) | Pass (23/23) |
| Dependency audit (`npm audit --audit-level=high`) | Pass (0 vulnerabilities) |

## What was built

- **`packages/core` converted to strict TypeScript:** `base32.ts`, `totp.ts`, `secret-box.ts`, `recovery-codes.ts`, `config.ts`, and their tests (`primitives.test.ts`, `config.test.ts`) are now strict TypeScript included in `tsconfig.json`.
- **HTTP server & transport (`apps/api/src/`):**
  - `app.ts` / `server.ts`: Fastify 5 with `fastify-type-provider-zod` (Zod 4), 16 KB body limit (`413`), strict JSON-only media type (`415` with `text/plain` parser removed), security headers (`X-Content-Type-Options`, `Referrer-Policy`, `Content-Security-Policy`), CORS allow-list, and redacted request logging.
  - `http/errors.ts`: Uniform `{ error: { code, message, fields? } }` responses with no stack traces.
  - `http/cookies.ts` & `http/guards.ts`: `HttpOnly; Secure; SameSite=Lax; Path=/` session cookies (no `Domain`), `Origin` validation on state-changing requests, constant-time `X-CSRF-Token` verification (`HMAC-SHA256(CSRF_SECRET, session_id)`), `enroll_only` vs `full` session scope gating, and static RBAC enforcement (`can()`).
- **Database helpers (`apps/api/src/db/`):**
  - `auth-context.ts`: `withAuth()` continues to resolve sessions exclusively via `auth_session_lookup()` and refreshes `last_seen_at` / sliding `idle_expires_at` (capped at `absolute_expires_at`) at most once every 60 seconds.
  - `tenant-db.ts`: Added global `/t/{slug}` lookup (`findTenantBySlug`), `hasAnyTenant`, and `isDbReady` while keeping all tenant-owned operations inside `withTenant()` / `withAuth()`.
- **Passwords & email:**
  - `security/passwords.ts`: `@node-rs/argon2` Argon2id hashing/verification, automatic rehash on parameter drift, startup dummy hash for uniform login timing, and policy validation (15–128 chars, no email local-part / org slug / org name, and committed NCSC 100k SecLists blocklist filtered to ≥ 15 characters at `apps/api/data/password-blocklist.txt` with 331 entries).
  - `email/mailer.ts`: `nodemailer` SMTP transport (`EMAIL_PROVIDER=smtp`) and console link printer (`EMAIL_PROVIDER=console` in `development` only).
- **Endpoints & CLI:**
  - Signup & verification: `POST /signup`, `POST /t/:slug/signup/verify` (`hosted` mode), `POST /t/:slug/setup/verify` (`local` mode).
  - Auth & sessions: `POST /t/:slug/auth/login` (progressive account lockout + IP rate limiting + uniform `invalid_credentials`), `POST /auth/logout`, `GET /me`, `GET /me/sessions`, `DELETE /me/sessions/:id`.
  - Invitations & users: `POST /invitations` (quota enforcement + replacement of pending invites), `GET /invitations`, `DELETE /invitations/:id`, `POST /t/:slug/invitations/accept`, `GET /users` (keyset pagination).
  - Health & CLI: `GET /healthz`, `GET /readyz`, and `apps/api/src/cli/bootstrap.ts` (`iam bootstrap`).

## Decisions recorded

Recorded in `docs/DECISIONS.md` (#14–#18):
- Package/product name set to `whh-auth-iam`.
- Pinned versions: `fastify@5.12.8`, `zod@4.6.7`, `fastify-type-provider-zod@7.0.0`, `@node-rs/argon2@2.2.2`, `nodemailer@10.6.6` (dev `@types/nodemailer@8.0.2`).
- Committed filtered NCSC 100k blocklist (≥ 15 chars) at `apps/api/data/password-blocklist.txt`.
- Added all 5 new runtime dependencies to `ALLOWED_DEPENDENCIES` in `scripts/check-no-egress.mjs`.

## Not done / not verified

- **Live external SMTP server delivery:** `nodemailer` SMTP transport is compiled and type-checked, while automated acceptance tests exercise an in-memory mailer and `EMAIL_PROVIDER=console` (with link output restricted to `NODE_ENV=development` so test logs never contain tokens).
- **Stage 2+ features:** TOTP enrollment/verification endpoints, recovery code redemption, password reset/change, admin MFA reset, and OIDC remain for Stage 2 and later.
