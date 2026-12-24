# Stage 4a audit (Phase 0)

Date: 22 and 23 December 2026. Audited: branch `stage-4a`, from `main` at `f0ff5c3` (Stage 3 merged),
with the Phase 0 work on top. Run on Windows 11, Node 24.18.0, PostgreSQL 16 (`postgres:16` in
Docker, port 5433); CI on Ubuntu with Node 22.

The questions this audit answers: what did the baseline show, what was fixed, what did each new
CI tool find, and can Stage 4a (passkeys, several second factors, sign-in with a passkey alone)
be built on what exists?

## Verdict

*Since this was written, on 23 and 24 December 2026:* F1, F2 and F3 are fixed (`8191466`, `7eb66f6`,
`984a10e`; decisions 121, 122 and 120), and B-1 to B-7 are settled in Phase 2 as the owner answered
(approval 10 in `docs/STATE.md`). `docs/STAGE-4A-REPORT.md` has the outcome of each. The text below is
as it was.

- **One High item is open: F1** from the Stage 3 review. The fix is designed, but it changes an
  existing acceptance test, so it waits for the owner (CLAUDE.md rule 9, brief rule 5). Until it
  lands, a new sign-in on the pages does not end the session it replaces, and a confirmed
  sign-out does not end every session behind it. Passkey sign-in creates sessions on the same
  pages, so F1 must be fixed before Phase 2's sign-in items.
- **The new tools found nothing Critical or High:** no committed secret, no known hole rated High
  or Critical, and nothing in the service code that the strict code rules showed to be wrong.
  Their findings were types that said less than the code already checked, and one statement that
  did nothing.
- **Three Medium and six Low items** for Stage 4a are recorded in section 4, each with a
  proposal. None is fixed here: each is part of what Phase 2 builds, and the contract (Phase 1)
  should say how.

## 1. Baseline

| Command | Result |
|---|---|
| `npm ci` on `stage-4a` at `f0ff5c3` | 0 vulnerabilities |
| `npm test` | Exit 0: unit and configuration tests, no-outside-calls check, type check |
| `npm run test:db` | 227 of 227 in 19 files; 5 SQL test files; catalogue check clean (55 pairs) |
| The same with a superuser owner | 227 of 227 |
| CI run 50983052594 on `main` (`f0ff5c3`), read in full | Every step passed: 227 of 227 under each owner; the Stage 1 and 2 acceptance scripts 23 and 28; 0 vulnerabilities. Two Node deprecation warnings (`punycode`, `url.parse`) printed inside the `actions/setup-node` step, not by this code |

## 2. The Stage 3 review's findings (F1 to F5)

| Finding | Severity | State | Test (written first, seen failing) | Commit, decision |
|---|---|---|---|---|
| F1: a new sign-in does not end the session it replaces; a confirmed sign-out does not end every session behind it | High | **Open, waiting for the owner.** Ending the replaced session also ends the sign-in library's own session for that browser, so the authorization in progress cannot finish: a throwaway test gave "Sign-in error" (400) for the same person (`prompt=login`) and for a different person. Proposed: after such a sign-in the pages repeat the authorization request without `login` in `prompt`. The "Someone else is signed in. Sign them out?" question then no longer appears on that path, so `stage3.acceptance.test.ts` line 1243 must change | Not written yet | None yet |
| F2: a product's limits can be used to block its users | Medium | **Open, waiting for the owner.** Designed: unauthenticated requests count per address only (IPv6 by /64); product limits count only requests that authenticated as the product; failures count per address and in a separate failure bucket. Three existing tests assert what F2 removes (`stage3.wiring.test.ts` "2.10" twice, acceptance test 35), and one setting goes | Not written yet | None yet |
| F3: refresh and userinfo ignore the organisation's MFA policy | Low | **Built and tested, waiting for the owner.** Two test fixtures create organisations without a `tenant_policies` row, which the service reads as "a second factor is required"; they need one row each with `mfa_required = false`, and one new SQL case | Written and seen failing. The files were kept in the session scratchpad, which was emptied on 23 December; the commands that built them are recovered outside the repository (STATE.md), and the rebuild starts again from the test | Migration to become `015_mfa_policy_for_products.sql` |
| F4: a refreshed ID token still claims a removed second factor | Low | **Fixed** | `stage4a.review.test.ts`: the refresh after `DELETE /me/mfa` was answered 200; now `invalid_grant` | `0fc949e`, decision 115, migration 014 |
| F5: the service starts as a database role that can get round row level security | Low | **Fixed** | `stage4a.fixes.test.ts`: the server started as a table owner in hosted mode and in production; now it refuses, and starts as `iam_app` | `a555a7b`, decision 114 |

## 3. What each new CI tool found

Every tool is pinned to an exact version. The one GitHub Action used, `actions/setup-node`, is
pinned by commit. Decisions 116 to 118 hold the details.

| Tool | What it found | What was done |
|---|---|---|
| **gitleaks** 8.30.1, every commit of every branch | Five findings in the first run: passwords of made-up test users in three test files (`stage3.acceptance.test.ts` three, `stage3.demo.test.ts` one, `stage1.followup.test.ts` one), used only on the suite's throwaway databases | Each recorded in `.gitleaksignore` by fingerprint, with the reason, so any new finding still fails. CI prints findings by place only; gitleaks' own output names each commit's author and address. CI run 50998940197: 80 commits, no leaks. One more with the browser test (CI 51520868466: its made-up password), recorded the same way |
| **OSV-Scanner** 2.8.0, `package-lock.json` | Nothing High or Critical. Three moderate advisories, all in c8's file matching (`glob` GHSA-qxr8-q827-836c, CVSS 6.3; `minimatch` GHSA-c859-jr93-m5j4, 5.4, and GHSA-g3hv-75wg-m249, 6.9): development only, matching patterns this repository writes | Recorded (decision 117). No release of c8 or `test-exclude` avoids them. `npm audit` lists the same as four moderate items; CI's audit fails at High |
| **c8** 12.0.0 over the database suite | Baseline on `0fc949e` with unused exports removed: lines 96.73% (8,836 of 9,134), branches 87.64% (2,192 of 2,501), functions 91.56%. CI measured more: lines 97.08%, branches 87.71% | Gate in CI at lines 96.7%, branches 87.6% (decision 117). It caught this stage's own lint work twice. Four checks added for things that cannot happen took branches to 87.50%; they went back to assertions with the reason written beside them. Error paths split over two lines took lines to 96.69%; they are on one line again. The gate was not moved (decision 118). Two runs of the same code differ by about the gate's margin: B-9 |
| **ESLint** 10.17.0 with **typescript-eslint** 8.77.0, strict type-checked | 1,528 findings: 347 in service code, 30 in the demo product, 1,151 in tests, none in the scripts. Most common: non-null assertions (411), assertions that change nothing (268), `node:test`'s `test()` promise not awaited (232), member access on `any` (205). Nothing showed a defect in what the service does. One finding was real dead code: a bare `{ mayResetMfa };` statement that the knip change in `035ce9c` had left in `routes/users.ts` | Service code, `packages/core`, demo and scripts fixed: 377 findings, no rule turned off, 19 per-line disables each with its reason (decision 118). CI checks those files from `047d6b3` (step "Code rules"). Tests (the owner's approval 7, decision 123): node:test's `test()`, `describe()` and hooks may float, in test files only; the rest fixed with no assertion value or text changed, five per-line exceptions with reasons. CI now runs `npx eslint .` over all code, tests included (step "Code rules") |
| **knip** 6.57.0 | 41 unused exports, 10 unused exported types, one duplicate export, in service code and test helpers | 44 exports made module-local; the duplicate (`clearMfaCookieHeader`, another name for the session cookie's clearing function) merged into `clearCookieHeader()`. `revokeSession()` is used since F1; the six test-helper exports are module-local (`75c4515`). A CI step over all code, tests included (decision 123) |
| **Semgrep** CE 1.190.0, registry packs `p/typescript` and `p/nodejs` (owner's approval 8; no account, no token, metrics off) | Three findings in the first run (CI 51515139313): AES-GCM decryption without a fixed tag length, twice in `secret-box.ts`; the CORS header naming the request's origin in `app.ts` | The tag length is fixed at 16 bytes: `open()` accepted a stored value shorter than 16 bytes with a shorter tag (a sealed empty value cut to 4 or 8 bytes opened; no stored value is empty). Test first. The CORS finding is a false positive (the origin must equal a configured one), recorded on the line with its reason and now covered by a test. Decision 124 |
| **Playwright** 1.66.1 with Chromium 161 and Firefox 162 (owner's approval 9) | The demo product's sign-in and sign-out pass in both browsers. Firefox asks for `/favicon.ico` by itself and the pages' policy refuses it, as intended | `npm run test:browser` and a CI step (decision 125). The test caught a sign-out that ended no service session and an inline script on the pages, each put in once. Phase 2's passkey tests use Chromium's virtual authenticator |

## 4. What Stage 4a would build on unsafely

Ranked. Apart from F1 (section 2), none is Critical or High: nothing below is wrong today. Each
becomes wrong the moment a second kind of factor exists, unless Phase 2 handles it.

### Medium

**B-1. A fifth place asks "does this user have a second factor?", in SQL.** The Stage 3 audit
listed four places, and the brief names those four and `deleteSecondFactor()`. Stage 3 then added
a fifth: `oidc_service_session_usable()` in `db/migrations/011_oidc_records.sql`, which decides
whether a service session may sign the person in to a product. It looks at `mfa_enrollments`
only (`s.mfa_verified_at IS NOT NULL OR NOT EXISTS (… mfa_enrollments …)`). With passkeys, a
session that the routes refuse would still be good for product tokens. The parked F3 fix
replaces the same function and keeps the same test. The four places today are
`db/auth-context.ts` (every request), `flows/login.ts` (sign-in; it was `routes/auth.ts`),
`http/guards.ts` (password confirmation) and `routes/mfa.ts` (status).
*Proposal:* the new migration's `user_has_second_factor()` is used in this function too, and
acceptance test 5 ("treated as enrolled everywhere") includes product sign-in, refresh and
userinfo.

**B-2. A session records that a second factor was checked, not which one.** `sessions` holds
`mfa_verified_at` (one time) and `auth_methods` (free text, for example `{pwd,otp}`). Several
places assume the only factor is the authenticator app:

- `DELETE /me/mfa` (`routes/mfa.ts`) ends the user's other sessions and sets the current one to
  `mfa_verified_at = NULL, auth_methods = {pwd}`;
- `methodsOf()` (`oidc/service-session.ts`) turns only `otp` and `recovery` into `amr` and `acr`;
- step-up adds `otp` to `auth_methods` (`routes/mfa-auth.ts`);
- F4's rule (migration 014) ends a grant whose `acr` claims a second factor once its session has
  no `mfa_verified_at`.

With a passkey and an app side by side, removing the app would downgrade a session made with the
passkey and end its products' grants, though the factor used is still held. A password-less
passkey sign-in that did not set `mfa_verified_at` would make grants that are never live.
*Proposal:* the session records the factor used (kind, and the credential for a passkey). Removal
downgrades and ends only what was made with the removed factor. A passkey sign-in sets
`mfa_verified_at`. The contract lists every `amr` value. Decision 115 already notes this for
Phase 2.

**B-3. Recovery codes belong to the authenticator app today.** Confirming an app replaces the
user's recovery codes (`flows/enroll.ts`, `replaceRecoveryCodes()`), and `deleteSecondFactor()`
removes the app and the recovery codes together, for self-removal, an administrator's reset and
the owner recovery. The design keeps the codes when a second factor is added, and creates them
only with the first. *Proposal:* recovery codes are created when the user has no second factor of
any kind yet; removing one factor while another remains leaves the codes; an administrator's
reset and the owner recovery still remove everything.

### Low

**B-4. `webauthn_credentials.credential_id` is unique across all organisations**
(`001_init.sql`). As the Stage 3 audit said, a refused insert would tell a second organisation
that a credential exists elsewhere. The planned migration replaces it with
`UNIQUE (tenant_id, credential_id)`; acceptance test 10 covers it.

**B-5. Two sources for the relying party.** `WEBAUTHN_RP_ID`, `WEBAUTHN_RP_NAME` and
`WEBAUTHN_ORIGIN` exist in the configuration and are checked (`packages/core/tests/config.test.ts`
lines 94 to 100), but nothing uses them. The design fixes the relying party id to the issuer's
host and the origin to the issuer's origin. *Proposal:* take both from `APP_ORIGIN`, and either
remove the two settings or refuse to start when they differ. Either way `config.test.ts` changes,
which needs the owner's approval. `WEBAUTHN_RP_NAME` can stay as the display name.

**B-6. One security policy for every page.** All sign-in pages send the same
`Content-Security-Policy` (`PAGE_HEADERS` in `oidc/pages.ts`: `default-src 'none'`, no script).
Brief rule 3 allows `script-src 'self'` on the passkey pages only. Changing the shared constant
would allow script everywhere. *Proposal:* a second, separate set of headers for passkey pages;
acceptance test 23 checks both.

**B-7. The WebAuthn library may be able to fetch.** `@simplewebauthn/server` is believed to include
a metadata service that downloads FIDO metadata from the internet when it is started. *Not
verified: the library is not installed yet.* Rule 5 allows no outbound call. *Proposal:* check at install,
never start that service (attestation is `none`), and say so in the no-outside-calls allowlist
entry.

**B-8. The strict code rules do not cover tests yet, and knip is not in CI.** Until the existing
test files are fixed (waiting for the owner), Stage 4a's new tests and test helpers cannot be held
to the rules in CI either. *Proposal:* fix the test files as asked in STATE.md, then add the test
files and knip to CI before Phase 2.
*Closed* (the owner's approval 7, decision 123): the test files pass the rules (`3d126b9`, `5c38943`),
the six test-helper exports are module-local (`75c4515`), and CI runs ESLint and knip over all code,
tests included.

**B-9. The coverage gate's margin is about the size of the measurement's own variation.** Two
local runs of the same code measured lines 96.69% and 96.71%, branches 87.62% and 87.67%
(even the number of branches differs, 2,497 and 2,499). Some paths are reached only when two
requests happen to race, for example a recovery code used up by a concurrent request in
`flows/mfa-login.ts`. The gate (96.7%, 87.6%) is the local baseline rounded down, so a local run
can fail it by chance, and a real drop of two or three lines can pass. CI measures more (97.08%,
87.71%), so CI has more room, but the same variation. *Proposal:* tests that reach those race
paths on purpose, as `stage2.overlap.test.ts` does for deadlocks, so the numbers stop
depending on timing; then the gate is raised to the new baseline. Phase 2's new paths get the
same treatment from the start.

### Things Stage 4a must reuse, not rebuild

Not findings; listed so the contract can point at them.

- Second-factor sign-in, counting and blocking: `secondFactorLogin()` (`flows/mfa-login.ts`) and
  the lockout functions in `security/lockout.ts` (`attemptStepUp()` for step-up). A failed passkey
  assertion must go through them as a wrong code does.
- Who is signed in: only `withAuth()` / `runWithAuth()`; for products, `productSession()` and
  `methodsOf()`.
- Ending sessions: `revokeUserSessions()`, `rotateSession()`, `endServiceSession()`; with F1,
  the replaced session's end.
- Fresh step-up: `requireFreshStepUp()`; the first-enrollment password rule:
  `confirmCurrentPassword()`.
- Pages: `renderPage()`, `errorPage()`, `escapeHtml()`, the form token of each interaction.
- Emails after the answer, without a mail failure changing it: `notify()` (`email/mailer.ts`).
