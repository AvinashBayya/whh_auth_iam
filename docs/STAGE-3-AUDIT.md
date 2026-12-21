# Stage 3 audit (phase 0)

Date: 17 December 2026. Audited: branch `stage-3`, from `main` at `174720d` (Stage 2 merged),
with the phase 0 fixes on top. Run on Windows 11, Node 24.18.0, PostgreSQL 16 (`postgres:16` in
Docker, port 5433).

The question this audit answers: can the product sign-in protocol (Stage 3) be built on Stage 1
and Stage 2 as they are?

## Verdict

Yes. No Critical or High finding. Nothing had to be fixed under this heading. Five Medium and
five Low items are recorded below with a proposal each; most are things Stage 3 has to do in a
particular way, not defects in what exists.

## What was run

| Command | Result |
|---|---|
| `npm ci` (baseline, `174720d`) | 0 vulnerabilities |
| `npm test` (baseline) | Exit 0: unit tests, config tests, no-outside-calls check (32 source files, 6 runtime dependencies), type check |
| `npm run test:db` (baseline) | Exit 0: migrations 001 to 008 applied; 133 pass, 0 fail, 0 skipped |
| `npm test` and `npm run test:db` after R4-1, R4-3 and M-5 | Exit 0 both; the same 133 plus the new tests, 0 fail |
| `stage3.phase0.test.ts`, test `audit:` (a user with no password) | Pass at first run: no change to the code was needed |

## 1. Can one user hold several second factors of different kinds?

**The tables allow it. The code does not know it yet. One small migration is needed for
passkeys. Nothing was built.**

What exists (`db/migrations/001_init.sql`, `003_stage2_mfa.sql`):

| Table | What it holds | Limit |
|---|---|---|
| `mfa_enrollments` | Authenticator-app secrets | `CHECK (type = 'totp')` and `UNIQUE (tenant_id, user_id, type)`: one app per user |
| `mfa_pending_enrollments` | A secret not yet confirmed | The same two constraints |
| `webauthn_credentials` | Passkeys. Created in Stage 1, never used | Any number per user; row-level security is on and forced |
| `recovery_codes` | Recovery codes | Per user, not tied to a kind of factor |
| `sessions.auth_methods` | How the session was made, for example `{pwd,otp}` | Free text array: a new kind needs no change |
| `users.second_factor_failures`, `second_factor_blocks` | The lockout counts | Per user, not per factor: correct for several factors |

So a user can already have one authenticator app and any number of passkeys side by side, in
two tables. Three things are missing for passkeys:

1. **Nowhere to keep a passkey challenge.** `mfa_challenges` has no column for the random
   challenge the server must issue and later compare.
2. **`webauthn_credentials` lacks what a current passkey library returns and needs back:** the
   backup-eligible and backup-state flags, the authenticator model identifier (AAGUID), and
   whether user verification was done at registration. `credential_id` is unique across all
   organisations; it should be unique within one, or a second organisation can learn that a
   credential exists elsewhere from the refused insert.
3. **The code asks "does this user have a second factor?" in four places, and each looks at
   `mfa_enrollments` only:** `db/auth-context.ts` (every request), `http/guards.ts`
   (password confirmation), `routes/auth.ts` (login) and `routes/mfa.ts` (status).
   `deleteSecondFactor()` in `security/mfa.ts` does not delete passkeys. A user with only a
   passkey would be treated as having no second factor, and an administrator's reset would
   leave the passkey in place.

The migration that would close it (described only):

- `ALTER TABLE webauthn_credentials`: add `backup_eligible BOOLEAN NOT NULL`,
  `backup_state BOOLEAN NOT NULL`, `aaguid UUID`, `user_verified BOOLEAN NOT NULL`; replace
  `UNIQUE (credential_id)` with `UNIQUE (tenant_id, credential_id)`.
- `ALTER TABLE mfa_challenges`: add `webauthn_challenge BYTEA` (NULL for a code challenge), and
  the same for registration on `mfa_pending_enrollments` or in a small table of its own.
- A database function `user_has_second_factor(tenant, user)` that looks at both tables, and
  the four places above and `deleteSecondFactor()` changed to use it. This is code, not
  schema, and is the larger part of the work.

`mfa_enrollments` needs no change: it stays the table for authenticator apps.

## 2. Where does Stage 1 or Stage 2 assume a user has a password?

`users.password_hash` is nullable, and `iam recover-owner` already sets it to NULL. **No code
path fails for such a user.** Every place that compares a password treats "no password" as
"wrong password": it does the same hashing work on a dummy value and gives the generic
`401 invalid_credentials`, counting nothing against the account. This is now pinned by the
test `audit:` in `apps/api/tests/stage3.phase0.test.ts`.

| Place | What happens with no password | Assumption that remains |
|---|---|---|
| `routes/auth.ts`, login | `401 invalid_credentials`, audited as `not_active` | Password login is the **only** way to get a session |
| `http/guards.ts`, `confirmCurrentPassword()` | `401 invalid_credentials`, nothing counted | An account **without** a second factor proves itself for sensitive actions by password only. With neither, it can do none of them |
| `routes/password.ts`, `POST /me/password` | `401 invalid_credentials` | A first password cannot be set here; only by the emailed link |
| `routes/mfa.ts`, `POST /me/mfa/totp/start` | `401 invalid_credentials` when the password is asked for again | Enrolling a first authenticator app can require the password |
| `routes/password.ts`, forgot and reset | Works: the link sets a password | **Anyone who controls the mailbox can give a password-less account a password.** For a passkey-only user that is a way around the passkey |
| `routes/signup.ts`, `routes/invitations.ts` | Not applicable | Every user is **created** with a password: the request bodies require one |
| `security/lockout.ts` and the block emails | Not reached without a password | The cure for a block is "set a new password" |
| `sessions.password_verified_at`, the "someone has your password" email | Not reached | Wording and names speak of passwords |

For Stage 3 (rule 20): the sign-in pages call the existing login function, so a user with no
password gets the same generic refusal there. Stage 3 adds nothing that needs a password.
The row about the emailed link is the one to decide before passkey-only accounts exist.

## 3. What Stage 3 would build on unsafely

Ranked. None is Critical or High.

### Medium

**A-1. The sign-in library trusts forwarded headers from everyone or from no one.** As far as I
know, `oidc-provider` runs on Koa, whose proxy switch is all or nothing: when on, it believes
`X-Forwarded-Proto` and `X-Forwarded-Host` from any peer. That would undo `TRUSTED_PROXIES`.
*Not verified in this session: the library is not installed yet.* Proposal: leave the library's
switch off; hand it the scheme and host that Fastify has already decided, and take the issuer
from `APP_ORIGIN`, never from a request. Check at install, with a test that sends forged
headers from an untrusted peer to the discovery endpoint.

**A-2. Secrets can only be sealed for an authenticator app.** `packages/core/src/secret-box.ts`
binds each ciphertext to `tenant | user | enrollment`. Signing keys and application secrets
need the same protection with their own binding. Reusing the function with made-up user
identifiers would let one kind of ciphertext be opened as another. Proposal: a second sealing
function with a purpose label in the binding (for example `signing-key | tenant | key id`),
same algorithm, same master keys.

**A-3. Request addresses are logged in full, including the query string.** Today no secret
travels in a query string. Stage 3 adds addresses that carry an email address (`login_hint`)
and a token (`id_token_hint` at logout). Proposal: log the path without the query string.

**A-4. Nothing deletes expired rows.** Sessions, sign-in challenges, used links and
rate-limit buckets stay for ever. Stage 3 adds codes and tokens, which are created far more
often. Proposal: an operator command `iam prune`, and the token table designed with an
expiry index from the start.

**A-5. The existing `oidc_clients` table may not fit the library.** It stores
`client_secret_hash`. As far as I know the library compares the secret itself and offers no
place for a hash check; rule 13 forbids wrapping it. *Not verified.* Also, `oidc:manage` is
already granted to owner and admin, while the brief gives applications to operator commands.
Proposal: settle both in the contract (phase 1); if the secret must be readable, seal it
(A-2) in a new migration.

### Low

**A-6. The session guard wants a header that a plain form cannot send.** State-changing
requests need `Origin` plus `X-CSRF-Token`. Sign-in pages (rule 19) must post with script, or
the same token must be accepted from a form field. The response policy
`default-src 'self'` already forbids inline script and style, which the pages must respect.
Proposal: decide in the contract.

**A-7. Only JSON bodies are parsed.** The token endpoint receives form-encoded bodies. The
library must be given the raw request for its own routes, with the 16 KB limit kept.

**A-8. Time.** Tests move an injectable clock; session expiry uses the database's clock; the
library uses the system clock. Proposal: check at install whether the library's clock can be
injected. If not, token-lifetime tests set stored expiry times directly, as the rate-limit
tests do; no sleeps.

**A-9. A blocked password does not end live sessions** (Stage 2 design: the second factor
held). *Corrected after the owner's answers:* I first wrote that tokens issued from such a session
would stay valid too. The brief says a blocked user ends single sign-on and makes the next
refresh fail, so in Stage 3 a blocked password ends product sign-in and every grant, while the
service session itself stays as Stage 2 left it (`docs/api/stage-3-contract.md` section 2.4).

**A-10. A not-yet-enrolled admin still receives block emails** (second half of R4-2). They may
unlock by role but cannot until they have a second factor. Left as the brief words it
("allowed to unlock … and active"); no rule added (rule 17).

### Things Stage 3 must reuse, not rebuild

Not findings; listed so the contract can point at them.

- Who is signed in: only `runWithAuth()` / `withAuth()`. They refuse, on every request, a
  suspended organisation, a user who is not active, an `enroll_only` session, and a session
  made before the user had a second factor. The authorization endpoint must ask them, and
  never read the cookie itself.
- Ending tokens with sessions: every revocation goes through `revokeUserSessions()`,
  `rotateSession()` or the one statement in `routes/mfa-auth.ts` (step-up failures). Those are
  the places where grants must end too.
- `sessions.auth_time`, `mfa_verified_at` and `auth_methods` already hold what the
  `auth_time`, `acr` and `amr` claims need.
- The session cookie is `SameSite=Lax`, so it is sent when a product redirects the browser to
  the authorization endpoint.

## Phase 0 fixes

| Item | State | Test (written first, seen failing) | Commit |
|---|---|---|---|
| R4-1 warning email lost when the client disconnects | Fixed | `r4-1`: 0 emails, expected 1 | `f47a91a`, decision 72 |
| R4-3 no rate limit on unlock | Fixed: 3 per account, 20 per person, per 24 hours | `r4-3`: no limit existed | `c8d7491`, decision 73 |
| M-5 trusted proxies | Fixed: `TRUSTED_PROXIES` | `trusted-proxies.test.ts`; `m-5`: forwarded values ignored from a proxy | `1180d7b`, decision 74 |
| R4-2 block emails to people who cannot unlock | Fixed. The existing test `r3-2d` changed from `[3, 4]` to `[3, 3]` with the owner's approval (rule 16) | `r4-2`: an admin was told about a blocked admin | The R4-2 commit, decision 75 |
