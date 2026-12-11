> **Reference only.** This is the original research pack (3 Dec 2026). It is kept for its control
> specifications, threat model and sources. Where it disagrees with `docs/DECISIONS.md`, the
> migration in `db/migrations/` or a contract in `docs/api/`, those win. Known differences: file
> paths (the repo was reorganised), the audit-chain design, row level security on sessions, and the
> build order.

# IAM + MFA Platform — Research Pack & Build Specification

Version 1.0 · written 3 Dec 2026 · audience: the coding agent(s) who will build this, and the human owner.

## 0. How to use this pack

Read this file first, then build in the order of section 14. The pack contains:

| Path | What it is | Verification status |
|---|---|---|
| `docs/` (this file) | Decisions, flows, controls, acceptance criteria | Research; sources in section 17 |
| `code/src/*.mjs`, `code/tests/run.mjs` | TOTP (RFC 6238), Base32, TOTP-seed encryption, recovery codes | **Tested.** `cd code && node tests/run.mjs` → `ALL TESTS PASS` (Node 20). Covers all RFC 4226 and RFC 6238 vectors for SHA-1/256/512. |
| `db/migrations/001_init.sql` | Schema, RLS, audit chain, grants | **UNTESTED** — no PostgreSQL was available to the researcher |
| `db/tests/rls_isolation.sql` | Cross-tenant isolation assertions | **UNTESTED** — first job is to make it pass |
| `code/reference/*.ts` | Tenant transaction helper, auth pipeline, role→permission map | **UNTESTED reference** — pattern, not production code |

Status tags used below: **[SOURCED]** from a cited document · **[DECISION]** a design choice made by the researcher (change it if you have a reason, and record why) · **[OPEN]** needs a human decision · **[UNVERIFIED]** not confirmed.

Rules for the build agent: do not implement OIDC, WebAuthn, or password hashing primitives yourself — use the vetted libraries in section 10. Never log secrets (section 8.9). If this spec contradicts a source you can verify is newer, follow the source and record the change.

## 1. Product definition

A small multi-tenant identity service for the owner's organisation to offer to its customers (small enterprises) as an add-on: organisations get user management, mandatory MFA (TOTP first, passkeys later), recovery, role-based access, audit logs, and OIDC sign-in for their applications. A custom authenticator PWA is the client-side TOTP generator. A free tier exists but must be a real multi-user product, not a single-user toy.

**In scope for v1:** tenants, tenant-scoped users, invitations, email+password login, TOTP enrollment/verification, recovery codes, password reset, sessions, static RBAC (owner/admin/member/auditor), append-only audit log, admin console, tenant MFA policy, OIDC provider (authorization code + PKCE) for tenant apps, authenticator PWA, per-tenant limits.

**Out of scope for v1:** SAML, SCIM, directory sync, custom roles/ABAC, social login, passkeys (designed-for, built in phase 2), device management, billing, cloud IAM management, password manager features.

## 2. Free-tier shape [DECISION]

Per tenant: up to 10 users, 2 OIDC applications, 30-day audit retention, TOTP + recovery codes, community support. Quotas are enforced server-side in the tenant policy layer. Abuse controls: email verification before tenant activation, signup rate limits (8.2), no tenant can invite until the owner has enrolled MFA.

## 3. Decision log

| # | Decision | Rationale | Alternatives / status |
|---|---|---|---|
| D1 | **Build a narrow service on vetted libraries; do not hand-write protocols.** | IAM has high blast radius. | **[OPEN] owner must confirm build vs integrate** (below). |
| D2 | **TypeScript/Node.js (22 LTS) for backend and frontend.** | `oidc-provider` is OpenID-certified for Basic/Implicit/Hybrid/Config/Form Post/Back-Channel Logout profiles [SOURCED]; `@simplewebauthn/server` needs Node LTS 22+ [SOURCED]. One language for the team/agents. | Go (`go-webauthn`, `pquerna/otp` exist [SOURCED]) works if OIDC is delegated; I did not verify a certified Go OIDC provider library. |
| D3 | **Shared DB + shared schema + tenant-scoped users + RLS as second layer.** | Cheapest; removes the cross-tenant membership lookup that broke my earlier middleware. | Global identities with memberships (better for consultants in many tenants, harder isolation/admin reset). Dedicated DB per tenant later for premium. |
| D4 | v1 factors: password (Argon2id) + TOTP. Passkeys phase 2. | Passkeys are phishing-resistant; TOTP is not. | — |
| D5 | Server-side opaque sessions, cookie `__Host-` prefix. | Revocable; no JWT sessions. | — |
| D6 | TOTP seeds encrypted AES-256-GCM, per-tenant key via HKDF from a master key, AAD-bound, `key_version` column. | No KMS at ₹0; code is tested (`secret-box.mjs`). | Cloud KMS/HSM when budget allows. |
| D7 | Rate limiting in Postgres (`rate_limits`) at launch. | Avoids a Redis dependency and its free-tier command caps. | Upstash Redis free tier = 500K commands/month [SOURCED]. |
| D8 | Static roles in code; custom roles deferred. | Avoid over-engineering. | `roles/permissions` tables in v2. |
| D9 | OIDC via `oidc-provider`; authorization code + PKCE only. | PKCE is required for all auth-code clients in OAuth 2.1 [SOURCED]; follow RFC 9700 BCP [SOURCED]. | Per-tenant issuer vs single issuer + tenant claim: **[OPEN] spike in M5.** |
| D10 | Target OWASP ASVS 5.0 Level 2 as the acceptance checklist (chapters V6 Authentication, V7 Session Management, others as relevant) [SOURCED]. | A concrete, testable bar. | — |
| D11 | Free tiers are for dev/staging/pilot; production IAM runs on an always-on host (section 11). | Scale-to-zero and spin-down hurt login latency and availability. | — |

**D1 detail — build vs integrate [OPEN].** Mature open-source options exist: Zitadel (Go; organizations/multi-tenancy built in; AGPL-3.0 since v3; cloud free tier 100 DAU), Keycloak (Java; Apache-2.0; mature SAML/LDAP), authentik (MIT core, Python; SMB SSO), Ory Kratos+Hydra (headless, bring your own UI) [SOURCED: sections 17 links]. Honest assessment: integrating one of these gets OIDC/SAML, sessions, password handling and MFA with years of hardening; building gets you full control and a differentiated product but you own every vulnerability. A defensible middle path is to **build the authenticator app and tenant-facing admin/audit experience yourself and delegate OIDC/SAML to Zitadel or Keycloak.** If the owner insists on the full custom build (the premise of this pack), proceed as written. Check AGPL implications with a lawyer before offering a modified Zitadel as a service.

## 4. Corrections to earlier chat guidance

1. **Tenant middleware bug.** The earlier middleware read `user_roles` before any tenant context existed; with `FORCE ROW LEVEL SECURITY` it would return zero rows. Fixed by tenant-scoped users and a two-step pipeline (6.2).
2. **Schema.** Earlier answers gave two inconsistent schemas and used `CITEXT` without `CREATE EXTENSION`. `001_init.sql` is the single source; it adds composite foreign keys `(tenant_id, user_id)` so a child row cannot reference another tenant's user.
3. **Session lifetimes.** I earlier suggested 7-day idle / 30-day absolute. NIST SP 800-63B-4 says reauthentication overall timeout SHOULD be ≤24 h at AAL2 and inactivity SHOULD be ≤1 h; at AAL3, 12 h overall and 15 min inactivity [SOURCED]. Defaults below follow AAL2.
4. **Hosting.** I earlier suggested Cloudflare for hosting. Workers Free allows 10 ms CPU per request [SOURCED]; Argon2id hashing cannot fit. Use a container/VM host for the API. Static PWA on Cloudflare Pages/GitHub Pages is still fine.
5. **Language lean.** Earlier I leaned Go. Because of the certified `oidc-provider` library, this pack recommends TypeScript (D2).
6. **Earlier TOTP engine was never executed.** It is now tested, and SHA-256/SHA-512 RFC vectors were added (they were missing). The server-side version in `code/src/totp.mjs` supersedes it.

## 5. Threat model (STRIDE-lite) [DECISION]

Assets: password hashes; TOTP seeds; recovery codes; sessions; tenant data; audit log; master encryption key and recovery-code pepper.

| Threat | Example | Primary controls |
|---|---|---|
| Cross-tenant data access | IDOR, missing `tenant_id` filter | Tenant from session row only; RLS FORCE; composite FKs; negative tests (13) |
| Credential stuffing / brute force | Password spraying | Rate limits + lockout (8.2); breached-password blocklist; MFA |
| OTP phishing / relay | Proxy site captures code | Passkeys phase 2; short windows; replay block; user education |
| TOTP seed theft | DB dump | AES-256-GCM, per-tenant key, master key outside DB |
| Session theft | XSS, cookie leak | HttpOnly/Secure/`__Host-`, CSP, server-side revocation, rotation |
| MFA reset abuse | Social-engineered admin reset | Step-up, notification, audit, owner-reset rules (7.8) |
| Account recovery bypass | Email-only reset disabling MFA | Reset never disables MFA (7.7) |
| Audit tampering | Admin deletes trail | Append-only grants + triggers + hash chain + external anchor |
| Enumeration | Different errors for known/unknown email | Uniform responses, dummy hash on unknown user |
| Supply chain | Malicious dependency | Lockfile, `npm audit`/SCA in CI, minimal deps |
| Insider / operator | Staff reading seeds | Key separation, access logging, no prod DB access by default |

## 6. Data model and tenant isolation

### 6.1 Tables
See `db/migrations/001_init.sql`. Global (no RLS): `tenants`, `rate_limits`, `sessions`, `mfa_challenges`. Tenant-scoped with FORCE RLS: `tenant_policies`, `users`, `mfa_enrollments`, `recovery_codes`, `webauthn_credentials`, `invitations`, `password_reset_tokens`, `oidc_clients`, `audit_events` (select/insert policies only).

Why `sessions` and `mfa_challenges` are outside RLS: they are found by the hash of a 256-bit random secret before a tenant context exists; the tenant id is then read from that trusted row. Never expose their ids as lookup keys to clients.

### 6.2 Request pipeline
1. Public endpoints carry the tenant slug in the path (`/t/{slug}/…`). Resolve slug → `tenants.id` (no RLS), reject suspended/deleted tenants.
2. Authenticated endpoints: hash cookie token → `sessions` row → `tenant_id`. Open `withTenant(tenant_id)` (transaction + `set_config('app.tenant_id', $1, true)`), load user, require `status='active'`, run the handler in that same transaction. See `code/reference/auth-middleware.ts`.
3. Never take the tenant from a body, query string, or token claim for authorization decisions.

### 6.3 RLS rules [SOURCED + DECISION]
- Use transaction-local `set_config(..., true)`. Behind a transaction-mode pooler, session-level settings leak between clients [SOURCED]. Pass the tenant id as a bound parameter.
- Missing setting → `NULLIF(...,'')::uuid` is NULL → zero rows (fail closed).
- `ENABLE` + `FORCE` RLS on every tenant table; `WITH CHECK` on writes. PostgreSQL policies restrict returned rows and rows affected by writes [SOURCED].
- RLS is the second layer. Every query still filters `tenant_id` explicitly in application code.
- Cross-tenant object lookups return 404, not 403.

### 6.4 Database roles
- Migration/owner role: runs DDL, never used by the app.
- `iam_app`: `NOSUPERUSER NOBYPASSRLS`; grants in the migration; `audit_events` is INSERT+SELECT only.
- CI must assert `iam_app` is not superuser and not `BYPASSRLS` (test 7 in `rls_isolation.sql`).
- **Verify during M0:** that `INSERT` into an identity column does not need an extra sequence grant for `iam_app`.

## 7. Flows

### 7.1 Tenant signup
Email + org name + slug → create tenant, `tenant_policies` (MFA required), owner user (`invited`) in one transaction → send verification email → owner sets password (8.1) → **owner must enroll TOTP before any invitation can be sent** → tenant becomes `active`.

### 7.2 Invitation
Admin/owner invites email+role (never `owner`) → 256-bit random token, store SHA-256 hash, expiry 7 days **[DECISION]**, single use → invitee sets password and enrolls MFA at first login.

### 7.3 Login
1. `POST /t/{slug}/auth/login` {email, password}. Apply rate limits before any lookup. Unknown user → still run a dummy Argon2id verification; return the same generic error and timing class.
2. Wrong password → increment counters (8.2), generic error.
3. Correct password and MFA required (tenant policy, or user is enrolled) → create `mfa_challenges` row (TTL 5 min, max 5 attempts) → return `{status:"mfa_required"}` + a challenge cookie. **No session yet.**
4. `POST /t/{slug}/auth/mfa/verify` {code | recovery code}. Verify (7.5). On success: consume the challenge, create a **new** session (new token, never reuse any pre-login id), set `mfa_verified_at`, `auth_methods={pwd,otp}`.
5. If user has no confirmed MFA but policy requires it → issue a limited "enrollment-only" session scope; only the enrollment endpoints work until confirmed.

### 7.4 TOTP enrollment
Fresh session required (step-up ≤15 min). Generate 20-byte (160-bit) random seed with the CSPRNG; encrypt with `secret-box` (`confirmed_at` NULL); return `otpauth://totp/{Issuer}:{email}?secret=…&issuer={Issuer}&algorithm=SHA1&digits=6&period=30` once (QR + manual key). Enrollment becomes active only after the user submits a valid code; then generate recovery codes (7.6) and show them once. Never return the seed again.

### 7.5 TOTP verification
`findMatchingStep` (±1 step) over the decrypted seed → then the atomic `UPDATE … WHERE last_used_step IS NULL OR last_used_step < $step RETURNING id`. Zero rows = replay/race → reject. NIST: a time-based OTP is accepted only once during its validity [SOURCED]. Two parallel requests with the same code must yield exactly one success (test it).

### 7.6 Recovery codes
10 codes, 80 bits each, shown once, stored as HMAC-SHA256 with a server-side pepper [DECISION]; single use; regenerating invalidates the old batch; using one triggers an email notice and an audit event. NIST lists saved recovery codes as one recovery method and recommends keeping at least two means of authentication [SOURCED].

### 7.7 Password reset
Time-limited single-use token (30 min [DECISION]), hashed at rest, sent to verified email. Completing a reset **does not disable MFA**, revokes all sessions, notifies the user. If the user also lost MFA, they use a recovery code or 7.8.

### 7.8 MFA reset by an admin
Requires: admin/owner role, fresh step-up, target ≠ self, target notified by email, reason recorded, audit event. Effect: delete the target's enrollment and recovery codes, revoke sessions, force re-enrollment at next login. Owners can only be reset by another owner; if there is a single owner, the break-glass path is a documented out-of-band support process **[OPEN]**. Prevent demoting/disabling the last owner.

### 7.9 Logout / revocation
Server marks session revoked (and its rotation family); cookie deletion alone is not enough [SOURCED: OWASP Session Management]. Password change, MFA change, role change, user disable → revoke that user's sessions.

### 7.10 Step-up
Sensitive actions (see 8.5) require `mfa_verified_at` within 15 minutes **[DECISION]**; otherwise respond 401 `step_up_required` and run a `purpose='step_up'` challenge.

### 7.11 OIDC (M5)
Authorization code + PKCE only; no implicit, no password grant. Redirect URIs exact-match. The authorization endpoint requires an authenticated tenant session and satisfied MFA policy; ID token carries `acr`/`amr` and `auth_time`. Follow RFC 9700. Spike: per-tenant issuer (`/t/{slug}`) vs single issuer; confirm client lookup works without a tenant context (clients are RLS-scoped) — likely resolve the tenant from the issuer path first.

## 8. Security control specifications

### 8.1 Passwords
- Hash: **Argon2id**, minimum m=19 MiB (19456 KiB), t=2, p=1; equivalent OWASP options: m=46 MiB t=1 p=1, m=12 MiB t=3 p=1, m=9 MiB t=4, m=7 MiB t=5 [SOURCED]. Make parameters env-configurable, store the PHC string, rehash on login when parameters change. Benchmark on the real host; pick the strongest setting your latency budget allows **[DECISION]**.
- Policy [SOURCED, NIST SP 800-63B-4]: minimum 15 chars when the password is the only factor (8 when part of MFA); allow ≥64; no composition rules; no periodic rotation; every new password checked in full against a blocklist of breached/common/context-specific values (service name, username) with a stated reason on rejection. **[DECISION]** enforce min 15 everywhere for simplicity. Blocklist source: a downloaded list or a k-anonymity range API **[OPEN: choose]**.
- Never log or return passwords. No security questions.

### 8.2 Rate limiting and lockout [DECISION — defaults, tune with data]
OWASP recommends lockout/rate limiting against brute force [SOURCED]; specific numbers are the researcher's defaults.

| Control | Default |
|---|---|
| Failed logins per account | 5 in 15 min → 15 min lock (progressive: ×2 each repeat, cap 24 h) |
| Login attempts per IP | 20 / minute |
| MFA challenge | 5 attempts then challenge invalidated |
| Password reset requests | 3 / hour / email, 10 / hour / IP |
| Signup | 5 / hour / IP |
| Invitation sends | 20 / hour / tenant |
| Lockout must not become a DoS | Lock only the login path, notify the user, allow admin unlock |

Bucket keys use hashes, not raw emails. Return identical responses whether or not the account exists.

### 8.3 TOTP parameters
SHA-1 default (maximum authenticator compatibility), 6 digits, 30 s, 160-bit seed, window ±1 step. SHA-256/512 and 8 digits supported by the engine. NIST requires ≥112 bits of security strength for OTP secrets [SOURCED]. Record observed drift per user; do not widen the window globally.

### 8.4 Seed encryption and keys
`seal/open` in `code/src/secret-box.mjs`. Master keys (32 bytes) live in the host's secret store keyed by version (`MASTER_KEY_V1`, `V2`…), never in the DB or repo. Rotation: introduce V2 for new writes, background job re-seals V1 rows, retire V1 once none remain; OWASP: rotate on suspected compromise and at the end of the cryptoperiod; to retire a KEK, re-wrap before destroying the old one [SOURCED]. Back up master keys separately from DB backups; losing the master key = losing every seed.

### 8.5 Sessions and cookies
| Item | Value |
|---|---|
| Token | 32 random bytes, base64url; store SHA-256 only |
| Cookie | `__Host-sid`; `HttpOnly; Secure; SameSite=Lax; Path=/` (Strict for admin console if flows allow) |
| Idle timeout | 1 h (tenant-configurable 5 min–24 h) [NIST AAL2: SHOULD ≤1 h — SOURCED] |
| Absolute timeout | 24 h default (tenant-configurable) [NIST AAL2: SHOULD ≤24 h — SOURCED] |
| Rotation | Login, MFA success, password/MFA/role change; old session revoked |
| Step-up freshness | 15 min for: password/email change, MFA enroll/remove, recovery-code regeneration, role changes, MFA reset, OIDC client management, tenant export/delete |
| "Remember me" | Not in v1 (would exceed AAL2 recommendations) |

CSRF: `SameSite` + a synchronizer or double-submit token on every state-changing request + Origin check; no state change on GET. Browser cookies are suitable as short-term session secrets and must be HTTPS-only and inaccessible to JavaScript [SOURCED: NIST/MDN].

### 8.6 Authorization (RBAC)
Static map in `code/reference/auth-middleware.ts` (owner/admin/member/auditor). Deny by default. Members may act only on their own enrollment, sessions and recovery codes (explicit object-ownership checks). Auditors are read-only. Owner-only: tenant deletion, owner role changes, billing/plan. Every handler runs inside `withTenant`.

### 8.7 Transport and headers
HTTPS everywhere (HSTS). CSP `default-src 'self'; frame-ancestors 'none'` with no inline script; `X-Content-Type-Options: nosniff`; `Referrer-Policy: strict-origin-when-cross-origin`; CORS allow-list per environment, never `*` with credentials.

### 8.8 Input handling
Validate with a schema library at every boundary; parameterised SQL only; email normalised and length-limited; render user-controlled strings as text only; reject oversized bodies; uniform error shape with no stack traces.

### 8.9 Logging and audit
Log: authentication successes/failures, authorization failures, session events, input-validation failures, admin actions, MFA/recovery events, system errors [SOURCED: OWASP]. Never log: passwords, session ids/tokens, TOTP seeds, OTP codes, recovery codes, QR URIs, keys, tokens, or sensitive personal data that is not legally required [SOURCED].

Event catalog (`audit_events.action`): `tenant.created`, `user.invited`, `user.activated`, `user.disabled`, `role.changed`, `auth.login.success|failure`, `auth.logout`, `auth.lockout`, `mfa.challenge.issued`, `mfa.verify.success|failure`, `mfa.enrolled`, `mfa.removed`, `mfa.reset.by_admin`, `recovery.generated|used`, `password.changed|reset`, `session.revoked`, `policy.changed`, `oidc.client.created|deleted`, `export.requested`, `tenant.deleted`.

Tamper evidence: app role has INSERT/SELECT only; triggers reject UPDATE/DELETE/TRUNCATE; per-tenant hash chain; **additionally** copy the latest chain head to an external append-only store daily to detect full-chain rewrites [SOURCED pattern]. Sequence gaps can occur on rollback — verify by walking `prev_hash` links, not by contiguity. Build a `verify-audit-chain` job. Retention per plan; export for tenants.

## 9. API surface (v1)

Public (tenant slug in path): `POST /t/:slug/auth/login`, `POST /t/:slug/auth/mfa/verify`, `POST /t/:slug/auth/logout`, `POST /t/:slug/auth/password/forgot`, `POST /t/:slug/auth/password/reset`, `POST /t/:slug/invitations/accept`. Global: `POST /signup`, `POST /signup/verify-email`.
Authenticated: `GET /me`, `POST /me/mfa/totp/begin`, `POST /me/mfa/totp/confirm`, `DELETE /me/mfa/totp`, `POST /me/recovery-codes/regenerate`, `GET /me/sessions`, `DELETE /me/sessions/:id`, `POST /me/password`.
Admin: `GET/POST /users`, `PATCH /users/:id` (role, status), `POST /users/:id/mfa/reset`, `POST /users/:id/sessions/revoke`, `GET/PATCH /policy`, `GET /audit` (filter, paginate, export), `GET/POST/DELETE /oidc/clients`.
OIDC (M5): discovery, authorize, token, userinfo, JWKS, end-session. Conventions: JSON errors `{error:{code,message}}`, generic auth errors, 404 for cross-tenant objects, idempotency keys on invite/signup.

## 10. Stack, libraries, repo layout

| Concern | Choice | Notes |
|---|---|---|
| Runtime / language | Node.js 22 LTS, TypeScript (strict) | |
| HTTP | Fastify or Hono (pick one) | |
| DB | PostgreSQL 16+ ; `pg` + a typed query layer (Kysely/Drizzle) | no ORM auto-magic around RLS |
| Password hashing | `argon2` (Node binding) or `@node-rs/argon2` | verify maintenance status on install |
| TOTP | own `code/src/totp.mjs` (tested) or `otplib` | prefer the tested module; add `otplib` only if you want a second implementation to cross-check |
| WebAuthn (phase 2) | `@simplewebauthn/server` | |
| OIDC | `oidc-provider` | do not hand-roll |
| Validation | Zod/Valibot | |
| Email | provider SDK or SMTP | section 11 |
| Frontend | React + TS + Vite PWA, Dexie/IndexedDB for the authenticator's local vault | earlier chat design still applies to the *personal* vault |
| Tests | Vitest, Playwright, a real Postgres in CI (container) | no mocks for RLS tests |

Repo: `apps/api`, `apps/web` (admin console), `apps/authenticator` (PWA), `packages/otp` (move `code/src`), `db/migrations`, `docs`.

Environment variables (secrets in host secret store): `DATABASE_URL` (iam_app), `MIGRATION_DATABASE_URL`, `MASTER_KEY_V1…`, `ACTIVE_KEY_VERSION`, `RECOVERY_PEPPER`, `SESSION_COOKIE_NAME`, `APP_ORIGIN`, `ARGON2_M`, `ARGON2_T`, `ARGON2_P`, `EMAIL_*`, `AUDIT_ANCHOR_*`.

## 11. Hosting and cost (checked 3 Dec 2026; free tiers change often — re-verify before committing)

| Service | Free-tier facts [SOURCED] | Fit |
|---|---|---|
| Cloudflare Workers/Pages Functions | 100,000 requests/day, **10 ms CPU per request** | Static PWA yes; Argon2id API no |
| Neon Postgres | 100 projects; 1 GB storage/project (20 GB total); 100 CU-hours/project/month; scale-to-zero after 5 min; compute suspended when CU-hours or 5 GB egress exhausted | Dev/staging; cold starts affect login |
| Supabase | 500 MB DB, 2 active projects, paused after 1 week inactivity | Dev only |
| Render free | 750 instance-hours/month, 512 MB, spins down after 15 min idle, ~1 min wake; labelled not for production; free Postgres expires after 30 days | Dev only |
| Koyeb free | 1 web service, 512 MB / 0.1 vCPU, scales to zero after 1 h; card pre-authorisation required | Weak |
| Fly.io | No free tier for new orgs (trial only) | No |
| Oracle Always Free (Arm A1) | 1,500 OCPU-hours and 9,000 GB-hours per month (≈2 OCPU / ≈12 GB if run continuously — my arithmetic) | Best ₹0 always-on candidate; verify capacity and account terms |
| Upstash Redis | 250 MB, 500K commands/month | Not needed (D7) |
| Brevo email | 300 emails/day (9,000/month) | OK for pilot; **[UNVERIFIED]** deliverability/terms |

**Recommendation [DECISION]:** develop and run CI on free tiers; for any customer-facing production use an always-on small VM/container with managed or self-managed Postgres and tested backups. An IAM outage locks customers out of their own systems, so "₹0" should end at the pilot stage. Backups: encrypted nightly dumps off-host, **restore drills each release**, master keys backed up separately **[DECISION]**.

## 12. Compliance and legal (not legal advice)

- India's DPDP Rules, 2025 were notified 13 Nov 2025 with an 18-month phased timeline; data-fiduciary obligations (security safeguards, breach notification, data-principal rights) are in the final phase [SOURCED: PIB]. One commentary dates commencement of those obligations to 13 May 2027 [SOURCED, secondary].
- Breach: notify affected individuals and the Data Protection Board without delay; detailed report within 72 hours [SOURCED]. Maintain an incident-response runbook and audit trail.
- Penalties cited up to ₹250 crore for failing reasonable security safeguards [SOURCED, secondary source — confirm in the Act].
- **[OPEN – needs counsel]:** whether the platform is a data fiduciary or a processor for its tenants; data-processing agreement template; data-residency expectations; retention/deletion/export workflow; privacy notice; consent flows; minors; cross-border transfers.
- Build for: data export per tenant, tenant deletion with a defined retention of audit data, minimal personal data (email, name, IP/user-agent in audit), documented subprocessors (hosting, email).

## 13. Testing and acceptance

Definition of done for every milestone: tests green in CI against a real PostgreSQL; no secrets in logs (automated grep of test logs); dependency audit clean or risk-accepted in writing.

**Unit:** `code/tests/run.mjs` (exists); password policy; rate-limit math; session expiry math.

**Isolation (must exist before any feature work):** run `db/tests/rls_isolation.sql`; API-level tests for every tenant endpoint: A→B read/update/delete/list = 404; forged tenant in body/query/header ignored; member reading another member = 403; admin of A on B = 404; missing context = no rows; `iam_app` has no BYPASSRLS; migration test that every table with a `tenant_id` column (except documented exceptions: `sessions`, `mfa_challenges`, `audit_events` policies) has RLS enabled and forced.

**Auth/MFA:** wrong password and unknown user indistinguishable (response and timing class); MFA challenge cannot be used as a session or for other purposes; challenge attempts cap; concurrent identical OTP → exactly one success; replayed OTP rejected; drift ±1 accepted, ±2 rejected; unconfirmed enrollment cannot log in; recovery code single-use; password reset leaves MFA enabled and revokes sessions; admin reset needs step-up and notifies target; last-owner protection.

**Sessions:** fixation (pre-login id never reused); rotation on privilege change; logout revokes server-side and the old cookie fails; idle and absolute expiry; revoked family cannot refresh; CSRF rejected without token; cookie attributes asserted.

**Audit:** insert works; UPDATE/DELETE/TRUNCATE fail; chain verifier detects an injected modification (test with a superuser edit).

**Crypto/keys:** seed round-trip; wrong tenant/user/enrollment AAD fails; key-rotation job re-seals and old key can be retired; master-key loss drill documented.

**Security:** ASVS 5.0 L2 checklist walkthrough for V6/V7 and relevant others; OWASP ZAP baseline scan against staging; secret scanning; SAST; an independent penetration test before onboarding the first paying/external tenant **[DECISION]**.

**Ops:** backup + restore drill; incident tabletop (breach notification path); uptime/latency alerts on login.

## 14. Roadmap with acceptance criteria

| M | Deliverable | Done when |
|---|---|---|
| M0 | Repo, CI with Postgres container, migration applied, `rls_isolation.sql` passes, `code/tests` pass, key/secret handling skeleton | CI green; section 6.4 "verify" items resolved |
| M1 | Tenant signup, users, invitations, password login, Argon2id, rate limits, sessions, audit log, email | Login/logout/session tests (13) green |
| M2 | TOTP enrollment/verification, recovery codes, MFA policy, step-up, password reset, admin MFA reset | All 13 Auth/MFA tests green |
| M3 | Admin console (users, roles, policy, sessions, audit view/export) | RBAC matrix tests green |
| M4 | Authenticator PWA: org enrollment via `otpauth` QR/URI, personal local vault (earlier design), encrypted export | Works offline; tested on 2 browsers + 1 phone |
| M5 | OIDC provider with PKCE; sample client app; MFA claims | Conformance suite run; spike decisions recorded |
| M6 | Hardening: ASVS L2 review, ZAP, pen test, backup drill, runbooks, DPDP checklist | Findings fixed or accepted in writing |
| M7 | Pilot with 1–3 friendly tenants on production-grade hosting | Monitoring live; support/break-glass process tested |
| Phase 2 | Passkeys/WebAuthn, custom roles, SAML/SCIM if demanded, per-tenant dedicated DB option | — |

## 15. Risk register and open questions for the owner

1. **[OPEN] Build vs integrate (D1).** Biggest strategic risk.
2. **[OPEN]** Single-owner break-glass recovery process.
3. **[OPEN]** Blocklist source for passwords.
4. **[OPEN]** Per-tenant OIDC issuer vs single issuer (spike in M5).
5. **[OPEN]** Legal role (fiduciary vs processor), DPA template, data residency.
6. **[OPEN]** Email provider and sending domain (SPF/DKIM/DMARC) — deliverability is critical for invites/resets.
7. **[OPEN]** Support model for locked-out users at the free tier.
8. Risk: tenant-scoped users mean a person in two tenants has two accounts. Accepted for v1; revisit if customers need cross-tenant identity.
9. Risk: free-tier hosting limits change or vanish; keep infra portable (containers, plain Postgres).
10. Risk: TOTP remains phishable; ship passkeys early in phase 2 and offer tenants a "require passkey" policy.
11. Risk: browser-based authenticator vaults are weaker than OS-keystore-backed apps; communicate this clearly and consider native apps later.

## 16. Research confidence and what was NOT verified

- **Tested here:** TOTP/HOTP vs RFC vectors (SHA-1/256/512, 6/8 digits), Base32, drift/replay logic, AES-GCM seed encryption (tamper, wrong AAD, key rotation), recovery codes — all in Node 20.
- **Not tested here:** all SQL (no PostgreSQL), all TypeScript, the full HTTP flows, OIDC, WebAuthn.
- **Not verified:** current versions/maintenance of npm libraries; Neon's pooler behaviour with `set_config` (the general pooler guidance is sourced, Neon-specific behaviour is not); Brevo deliverability; Oracle free-tier capacity availability; a certified Go OIDC library; exact legal characterisation under DPDP; several figures come from secondary (non-official) articles and are marked as such.
- Sources are mostly standards bodies (NIST, IETF, PostgreSQL, OWASP, MDN) and vendor docs. This is research for engineering, not a security audit or legal opinion.

## 17. Sources

- OWASP Password Storage Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- NIST SP 800-63B-4 passwords — https://pages.nist.gov/800-63-4/sp800-63b/passwords/ · AAL/timeouts — https://pages.nist.gov/800-63-4/sp800-63b/aal/ · final publication — https://csrc.nist.gov/pubs/sp/800/63/4/final
- OWASP Authentication, Session Management, Logging, Cryptographic Storage, Key Management, Multifactor Authentication cheat sheets — https://cheatsheetseries.owasp.org/
- OWASP ASVS 5.0 (taxonomy) — https://cornucopia.owasp.org/taxonomy/asvs-5.0
- RFC 6238 — https://datatracker.ietf.org/doc/rfc6238/ · RFC 4226 — https://datatracker.ietf.org/doc/rfc4226/ · RFC 9700 — https://www.rfc-editor.org/rfc/rfc9700.html · OAuth 2.1 draft — https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1 · https://oauth.net/2.1/
- PostgreSQL Row Security Policies — https://www.postgresql.org/docs/current/ddl-rowsecurity.html · CREATE POLICY — https://www.postgresql.org/docs/current/sql-createpolicy.html
- RLS with poolers: https://now-next.nl/en/insights/pgbouncer-row-level-security-tenant-context/ · https://nabhpatodi.com/blog/your-tenant-context-outlives-the-request/
- Append-only/hash-chained audit logs: https://spike-r.com/threshold/specs/append-only-audit-log · https://t34ch.tech/articles/append-only-audit-logs/
- Libraries: https://github.com/panva/node-oidc-provider · https://simplewebauthn.dev/docs/packages/server · https://github.com/go-webauthn/webauthn · https://pkg.go.dev/github.com/pquerna/otp
- Open-source IAM comparisons: https://www.casdoor.com/blog/best-open-source-iam · https://frameworkgeek.com/en/tech/best-self-hosted-identity-providers/ · https://www.casdoor.com/blog/zitadel-pricing · https://www.casdoor.com/blog/zitadel-vs-authentik
- Hosting: https://developers.cloudflare.com/workers/platform/limits/ · https://neon.com/faqs/free-plan-limits-and-quotas · https://neon.com/pricing · https://supabase.com/pricing · https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm · https://snapdeploy.dev/state-of-free-hosting · https://upstash.com/docs/redis/overall/billing · https://telnyx.com/resources/best-transactional-email-api
- DPDP: https://www.pib.gov.in/PressReleasePage.aspx?PRID=2202898 · https://www.pib.gov.in/PressReleseDetailm.aspx?PRID=2190014 · https://www.digitalindia.gov.in/wp-content/uploads/2025/01/Explanatory-Note-DPDP-Rules-2025.pdf · https://www.dsci.in/files/content/knowledge-centre/2025/Insight-Brief-on-DPDP-Rules.pdf
