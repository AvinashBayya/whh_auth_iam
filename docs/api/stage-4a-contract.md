# Stage 4a contract: passkeys, several second factors, password-less accounts

Status: written before the code (Stage 4a, Phase 1), and changed on 24 December 2026 by the
owner's answers to the Phase 1 report (P-1 and P-2 in section 15, sections 2.4, 2.7, 11 and 12;
decision 131), also before the code. If the code has to depart from it, change this document
first, in the same pull request. Items marked **verified at install** depend on how
`@simplewebauthn/server` behaves and are confirmed, with a test, when it is installed. Items marked
**verified at build** depend on what the browsers can do and are confirmed when the test is
written. If either differs, this document is changed in that commit and the change is reported.

Stage 4a is done when one user can hold an authenticator app and up to ten passkeys side by side,
sign in with a password and any of them, sign in to a product with a passkey alone, remove their
password, accept an invitation with a passkey and manage their passkeys on pages, with every
acceptance test in section 11 passing in CI, in Chromium and in Firefox.

The conventions of the stage 1, 2 and 3 contracts still apply. This document only says what is
added or changed. The fixes of the Stage 3 review (F1 to F5) were built in Phase 0 and are
written into the Stage 3 contract (sections 2.4, 2.10, 4, 5.3 and 16); they are not repeated here.
Where this contract changes an earlier one, the earlier one gets a pointer to this one in the
commit that builds the change.

## 1. Scope

In Stage 4a:

- Passkeys (WebAuthn) as a second factor beside the authenticator app: registration, sign-in,
  step-up, rename, removal
- Sign-in to a product with a passkey alone, on the organisation's sign-in page (password-less)
- Accounts with no password; an invitation completed with a passkey
- One answer to "does this user have a second factor?": `user_has_second_factor()`
- Pages for passkeys, and the one script file they load
- The emails and audit events of all of it

Not in Stage 4a (section 15): password-less sign-in on the JSON API, mobile sign-in and user
import (Stage 4b), attestation checks for organisations that want certified authenticators,
passkey autofill, account pages for the authenticator app.

## 2. Conventions added in Stage 4a

### 2.1 The relying party

- **Relying party id:** the host of `APP_ORIGIN`, the issuer (stage 3 section 2.1), without its
  port. **Expected origin:** `APP_ORIGIN` exactly. Nothing else names either (audit B-5): the
  settings `WEBAUTHN_RP_ID`, `WEBAUTHN_RP_NAME` and `WEBAUTHN_ORIGIN` are removed (section 2.13).
- One relying party for every organisation. A person with accounts in two organisations has a
  passkey for each; the browser may offer both; only the one of the page's organisation can work
  (section 6.2).
- **Changing `APP_ORIGIN` later makes every registered passkey unusable.** A passkey belongs to
  one relying party id and is checked against one origin. Its users then sign in with another
  factor or a recovery code and register again. Recorded in decision 126.
- Browsers refuse an IP address as a relying party id, and allow `http` only on `localhost`. The
  tests run the service at `http://localhost:{port}`. A test issuer at `127.0.0.1` (decision 88)
  cannot use passkeys.
- The name shown when a passkey is made (`rp.name`) is the organisation's name, as the
  authenticator app's `issuer` is (stage 2 section 3).

### 2.2 The library

`@simplewebauthn/server` 14.2.1 (MIT; the packages it brings are MIT, BSD-3-Clause, Apache-2.0 or
0BSD): version pinned exactly, in the allowlist of `scripts/check-no-egress.mjs` with the reason,
recorded in `docs/DECISIONS.md` (decision 134). Brief rule 1: every registration and authentication response is verified by
the library; no attestation, assertion, CBOR or COSE data is parsed or checked by the service's
own code.

Options, made by the library's own functions with these values:

| | Registration | Sign-in and step-up |
|---|---|---|
| Challenge | 32 random bytes from `node:crypto`, stored (section 2.6) | the same |
| Relying party | id and name as section 2.1 | id as section 2.1 |
| User | `id`: the 16 bytes of the user's id; `name`: the email address; `displayName`: the email address and the organisation's name | — |
| Algorithms | ES256 (-7) and RS256 (-257) | — |
| Resident (discoverable) credential | required | — |
| User verification | required | required |
| Attestation | `none` | — |
| Credentials named | `excludeCredentials`: every passkey of the user, disabled ones included | `allowCredentials`: second factor and step-up, the user's passkeys that are not disabled; password-less, none (the browser lists its discoverable ones) |
| Timeout | 300 000 ms | 300 000 ms |

Verification:

- The expected challenge is the stored one, the expected origin and relying party id are those of
  section 2.1, and user verification is required. A registration also names the two algorithms.
- **Attestation (audit B-7).** Only the attestation format `none` is accepted. A registration
  response in any other format is refused before the library verifies it; the format is read
  with the library's own decoder. The reason: to verify an attestation certificate chain the
  library can download revocation lists from addresses written in the certificate, which is an
  outbound call (CLAUDE.md rule 5) to an address the sender chose. The library's metadata
  service is never started. **Verified at install** (14.2.1): the library can make a network call
  in two places only. `isCertRevoked()` is reached only from the check of a certificate chain,
  which only the formats with an attestation certificate use; the metadata services fetch only
  after `initialize()`, which nothing calls. With these two measures neither is reached. The
  library has no setting that keeps verification from fetching.
  **A known limit:** the WebAuthn standard lets an authenticator answer a request for `none` with
  a self attestation (format `packed`, no certificate). Browsers normally replace it with `none`;
  where one does not, the passkey is refused with reason `attestation` (section 15).
- **Sign count.** The library is given a stored count of 0, so it never refuses on the count
  itself. The service applies the design's rule (section 2.7) to the count that the library
  returns after it has verified the signature. The reason: the library compares the count before
  it checks the signature (**verified at install**, 14.2.1), so a refusal by the library could come from a forged response, and anyone who knew a credential's id
  could get it disabled. The service's rule is applied either way.
- A credential is found by the response's `rawId`, decoded from base64url with Node's `Buffer`,
  within one organisation only.
- Stored from a registration, as the library returns it: credential id, public key, sign count,
  transports (from the response), backup-eligible and backup-state flags, AAGUID (NULL when the
  authenticator gives all zeros), the user-verified flag. Updated at each use: sign count,
  backup state, last-used time.

### 2.3 Second factors

- Two kinds: the authenticator app (`mfa_enrollments`, at most one per user, stage 2) and passkeys
  (`webauthn_credentials`, at most 10 per user). Recovery codes are not a kind: they are the way
  back in for a user who has one.
- **`user_has_second_factor(tenant, user)`** (section 9) is true when the user has a confirmed app
  or at least one passkey, a disabled one included (section 2.7). Every place that asks the
  question calls it, and no code asks it another way:
  1. `withAuth()` (`db/auth-context.ts`), on every request;
  2. the password step of sign-in (`flows/login.ts`): a challenge or a session;
  3. `confirmCurrentPassword()` (`http/guards.ts`);
  4. the enrollment and recovery-code routes (`routes/mfa.ts`, `flows/enroll.ts`): a first factor
     or not;
  5. `deleteSecondFactor()` (`security/mfa.ts`): whether the recovery codes go (section 2.8);
  6. `oidc_service_session_usable()` (audit B-1), which decides whether a service session may
     sign in to products, refresh and call userinfo.
- Wherever a second factor is accepted, every kind the user holds is accepted: at the sign-in
  challenge the app, a passkey or a recovery code; at step-up the app or a passkey (recovery codes
  stay refused at step-up, stage 2 section 5).
- **Adding.** A user's first second factor of any kind follows the stage 2 rule for a first
  enrollment: the password must have been checked on this session within the last 10 minutes,
  otherwise `403 password_required` and the client sends `current_password`. This holds in a
  `full` and in an `enroll_only` session. A user who already has a second factor needs fresh
  step-up, as for replacing the app (stage 2 section 3). Which of the two applies is read under
  the user's row lock.
- **Removing** any factor needs fresh step-up. Removing the last one is refused while the
  organisation's policy requires MFA (`403 mfa_required_by_policy`). An account with no password
  keeps at least one passkey that is not disabled (`409 passkey_required`): a disabled one signs
  nobody in (decision 135). An administrator's MFA reset and the owner
  recovery remove every kind (section 7).

### 2.4 What a session records (audit B-2)

- `sessions.auth_methods` lists every method used on the session, at sign-in and at step-up:
  `pwd`, `otp` (the app), `recovery`, and now `passkey`. A password and a passkey record
  `{pwd,passkey}`; a passkey alone records `{passkey}`. Step-up adds the method it used (stage 2
  adds `otp`; now also `passkey`).
- `sessions.passkey_ids` (new) lists the passkeys used on the session, at sign-in and at step-up.
- `sessions.passkey_step_up_at` (new, migration 018) is when the session was last confirmed by
  step-up with a passkey (section 4.4). Neither a sign-in nor registering a passkey sets it, a new
  or rotated session starts without it, and it goes when `mfa_verified_at` does. It matters only
  while the password is blocked (section 5.1).
- A passkey sign-in sets `mfa_verified_at`, as a code does. A rotated session keeps both lists,
  as stage 2's rotation keeps `auth_methods`.
- **Removing a factor.** A session *used* the app when `otp` is in its `auth_methods`, and a
  passkey when that passkey's id is in its `passkey_ids`.
  - When the user still has a second factor afterwards, every session of the user that used the
    removed factor is ended (`revoked_reason` `mfa_removed`), the current one included, and no
    other session is touched. Their product grants end with them (stage 3 section 2.4). So
    removing the app leaves a session signed in with a passkey untouched, and removing a passkey
    leaves a session signed in with the app or another passkey untouched.
  - When it was the last factor (the recovery codes go with it, section 2.8), stage 2's rule
    holds: every other session of the user is ended (`mfa_removed`), and the current session
    loses its second-factor check (`mfa_verified_at` NULL, `auth_methods` `{pwd}`, `passkey_ids`
    empty). A current session that was not signed in with the password (no `pwd`) is ended
    instead.
  - The answer to the request is the same in every case. When the current session was ended, its
    next request is `401 unauthenticated`, and the page says so (section 6.3).
- **Disabling a passkey for its sign count** (section 2.7) ends every session of the user that used
  it, with their product grants, exactly as removing it does when another factor remains
  (`revoked_reason` `passkey_disabled`). This is the owner's decision on P-2. At step-up that can
  be the current session: the answer is the same refusal, and its next request is
  `401 unauthenticated`.
- Migration 014's rule (F4) is unchanged: a product record made with a second factor is live only
  while its service session has `mfa_verified_at`. With the rule above, a refresh after the factor
  used at sign-in was removed fails, and a refresh after another factor was removed goes on.

### 2.5 Claims

`amr` is made from the session's `auth_methods`, always in this order: `pwd` if `pwd`; `otp` if
`otp`; `hwk` and `user` if `passkey`; `mfa` if any of `otp`, `recovery` or `passkey`. `acr` is
`urn:whh:acr:mfa` when `amr` has `mfa`, otherwise `urn:whh:acr:pwd`.

| `auth_methods` | `amr` | `acr` |
|---|---|---|
| `{pwd}` | `["pwd"]` | `urn:whh:acr:pwd` |
| `{pwd,otp}` | `["pwd","otp","mfa"]` | `urn:whh:acr:mfa` |
| `{pwd,recovery}` | `["pwd","mfa"]` | `urn:whh:acr:mfa` |
| `{pwd,passkey}` | `["pwd","hwk","user","mfa"]` | `urn:whh:acr:mfa` |
| `{passkey}` | `["hwk","user","mfa"]` | `urn:whh:acr:mfa` |
| after a step-up, for example `{pwd,recovery,passkey}` | `["pwd","hwk","user","mfa"]` | `urn:whh:acr:mfa` |

The first three rows are stage 3's, unchanged. A passkey sign-in with user verification counts as
two factors (the brief), so it satisfies `require_mfa`, `acr_values=urn:whh:acr:mfa` and the
organisation's MFA policy.

### 2.6 WebAuthn challenges

One table, `webauthn_challenges` (section 9), for every WebAuthn exchange. Each challenge:

- is 32 random bytes from `node:crypto`, made by the service;
- lives 5 minutes, set and judged by the service's clock (injected in tests);
- is tied to something the browser already proves:

| Purpose | Made by | Tied to |
|---|---|---|
| `register` | registration options (sections 3, 6.1, 6.3) | the session, and its user |
| `step_up` | step-up options (sections 4.3, 6.4) | the session, and its user |
| `second_factor` | the second factor's options (section 4.1) and page (section 6.1) | the login challenge named by the challenge cookie (stage 2 section 2.7), and its user |
| `passwordless` | the passkey sign-in page (section 6.2) | the interaction (`interaction:{uid}`, hashed) and the organisation the person typed |
| `invitation` | invitation options (section 5.3) | the invitation, and the id the new account will have |

- is used for **one verification at most, success or not.** It is marked used before the
  response is verified, in a statement that is committed whatever the outcome, guarded by "not
  used, not expired"; zero rows is a refusal. A refused response cannot be tried again with it;
  the browser asks for a new one.
- A new challenge for the same purpose and the same session, login challenge, interaction or
  invitation marks the earlier ones used.
- Its value leaves the service only inside the options. It is never logged or audited.

### 2.7 Lockout, blocks and the sign count

- **As the second factor after a password.** A passkey assertion goes through
  `secondFactorLogin()` and `attemptSecondFactor()` exactly as a code does (stage 2 section 4):
  the attempt is counted on the login challenge, reserved on the account under the row lock and
  verified there, and a refused one counts as a wrong second factor: toward the per-window lock,
  toward the ten in a row (stage 2 section 2.8), and for the "someone has your password" email.
- **Password-less.** Once the credential is found in the organisation, the attempt goes through the
  same functions: a locked or blocked account is refused and nothing is verified. A refused
  assertion, or one that another request overtook, counts toward the per-window lock only, **never
  toward the ten in a row** (the owner's decision on P-1): no password was given, so it says nothing
  about the password, and anyone who knows a credential's id can send one. The "someone has your
  password" email is not sent, for the same reason. A credential that is not found counts against no
  account.
- **Step-up.** As stage 2: a refused passkey counts on the session only, and the fifth refusal on
  a session ends it. While the password is blocked stage 2 compares no code at step-up, so that a
  session cannot be used to learn whether a code is right. That stays. A passkey is checked: there
  is nothing to guess, and it is what confirms the removal of that password (section 5.1). While
  the account is locked nothing is checked, as before.
- **Refused** means: anything the library refuses (signature, challenge, origin, relying party,
  user verification, type), a credential that is not the user's or is disabled, and the sign
  count. A challenge that is used or expired is refused and counts nowhere on the account, as a
  dead login challenge does in stage 2.
- **Sign count.** When the stored count is above zero and the verified new count is not above it,
  the sign-in or step-up is refused, the credential is disabled (`disabled_at`) and the sessions
  that used it are ended (section 2.4) in that same committed transaction, `mfa.passkey.disable` is
  written after it, and the user is emailed. A count that is zero and stays zero is accepted.
- A **disabled** passkey is refused everywhere and stays on the account until it is removed. It
  still counts in `user_has_second_factor()`, so the account does not become one without a second
  factor, and it still counts toward the limit of 10.
- A completed passkey sign-in, of either kind, is a completed second-factor sign-in: both failure
  counts are cleared (stage 2 section 2.8) and `last_login_at` is set.

### 2.8 Recovery codes (audit B-3)

- Ten are created, and shown once, when a user gets their first second factor of any kind: the
  app confirmed, a passkey registered, an invitation accepted with a passkey.
- They are kept when a factor is added and when the app is replaced. **This changes stage 2**,
  where confirming a replacement app made a new batch (stage 2 section 3; section 12 below).
- They are removed only when the last factor is removed, by an administrator's MFA reset, or by
  the owner recovery. `POST /me/mfa/recovery-codes/regenerate` works for a user with any second
  factor.
- Every other stage 2 rule holds: each works once, they are accepted at sign-in and never at
  step-up, and using one sends the email.

### 2.9 Pages and the one script (audit B-6)

- Every page follows stage 3 section 5.1, with one exception. **Passkey pages** (the pages of
  section 6 that call the browser's WebAuthn interface; section 6.5 lists them) load exactly one
  script, `GET /signin/passkey.js`, and send their own `Content-Security-Policy`:

  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'`

  Their other headers are stage 3's. Every other page keeps stage 3's headers, which have no
  `script-src`, and has no `<script>` element. The two are separate sets of headers; the shared
  one is not changed.
- A passkey page has no inline script, no event-handler attribute, no `javascript:` address and no
  code from anywhere else. The options are in a hidden form field `options`, as JSON, escaped
  like every value on a page. There is no `<script>` data block.
- **The script**, `GET /signin/passkey.js` (`Content-Type: text/javascript; charset=utf-8`,
  `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`), is about 30 readable lines with
  no build step. For each `form[data-passkey]`, when the form is submitted, it:
  1. reads the options from the hidden field `options`;
  2. turns them into the browser's form with `PublicKeyCredential.parseCreationOptionsFromJSON()`
     or `parseRequestOptionsFromJSON()` (`data-passkey` is `create` or `get`);
  3. calls `navigator.credentials.create()` or `navigator.credentials.get()`;
  4. writes `JSON.stringify(credential.toJSON())` into the hidden field `passkey`;
  5. submits the form.

  If the browser lacks those functions, or the person cancels, it submits the form with `passkey`
  empty, and the server shows the page's failure. It holds no other logic. No server check relies
  on it: the server verifies what it sends as if it came from anywhere.
- The script lives in `apps/api/src`, so the no-outside-calls check scans it, and the real-browser
  tests run it in Chromium (decision 133).
- A browser without those functions cannot use passkeys on these pages; it can still sign in with
  a password. The tested browsers, Chromium 161 and Firefox 162, both have them.

### 2.10 Errors added

JSON codes:

| HTTP | code | Meaning |
|---|---|---|
| 409 | `passkey_limit` | The user already has 10 passkeys |
| 409 | `passkey_required` | Removing the password of an account with no passkey that works, or the last one that works of an account with no password |
| 409 | `password_not_set` | Removing the password of an account that has none |

Existing codes with new uses: `401 mfa_verification_failed` (any refused passkey response,
registration included), `404 not_found` (a passkey that is not the caller's),
`409 mfa_not_enrolled` (step-up or recovery codes with no second factor),
`403 mfa_required_by_policy`, `403 step_up_required`, `403 password_required`,
`400 invalid_request` (a `passkey` field that is not shaped like the browser's JSON, or a bad
name).

Every refusal of a passkey response on one route gives the same status, body and headers,
whatever its cause. Pages say one sentence per page (section 6).

### 2.11 Audit

The new names are in section 8. The rules are unchanged: a success is written last in its
transaction and a failure after it. `metadata` never holds a challenge, options, a response, a
public key, a credential id, a user handle or a passkey's name. A passkey is named by its row id
(`resource_type` `passkey`).

### 2.12 Emails added

| Email | To | When |
|---|---|---|
| `passkey_added` | the user | a passkey was added (registration, invitation) |
| `passkey_removed` | the user | the user removed a passkey |
| `passkey_disabled` | the user | a passkey was disabled because its sign count went back: someone may have copied it; remove it and add a new one |
| `password_removed` | the user | the password was removed |

Sent after the answer through `notify()`, as stage 2 section 2.11: a mail failure never changes
the answer. No email holds a passkey's name, a credential id, an address or anything else taken
from the request. An administrator's reset still sends one `mfa_reset` email, which covers every
kind. The stage 2 emails keep their occasions; five are reworded where they were true only of an
account with an app and no passkey: `mfa_enrolled` and `mfa_removed` (about the app; the recovery
codes follow section 2.8), `mfa_reset`, and the two about a blocked password.

### 2.13 Settings

Removed (audit B-5): `WEBAUTHN_RP_ID`, `WEBAUTHN_RP_NAME`, `WEBAUTHN_ORIGIN`. If one of them is
set at start, a `config.warning` line names it, as for `RL_OIDC_AUTHORIZE_PER_CLIENT_PER_MIN`
(F2). `packages/core/tests/config.test.ts` lines 94 to 100 change with them (the owner's
approval 10).

Added: none. Fixed values, not settings: 10 passkeys per user, challenges of 5 minutes, passkey
names of 1 to 64 characters.

### 2.14 Rate limits

No new settings; existing buckets:

| Where | Buckets |
|---|---|
| `POST /t/{slug}/auth/mfa/options` | the second factor's per-address bucket (stage 2), as `/verify` |
| `POST /t/{slug}/auth/mfa/verify` with a passkey, and the second-factor page | as stage 2: per address, then per account |
| The passkey sign-in page, start and finish | the password sign-in's per-address bucket (`RL_LOGIN_PER_IP_PER_MIN`); once the credential's owner is known, the second factor's per-account bucket |
| Completing a registration (sections 3, 6.1, 6.3) | the per-account bucket that second-factor sign-in and confirming the app share (`mfaAccountRateLimit()`, stage 2) |
| `POST /t/{slug}/invitations/accept/options` | the accept route's per-address bucket |
| Step-up | none on the account, as stage 2 (the session's five) |

## 3. Passkeys on the JSON API

Same conventions as stage 2's `/me/mfa` routes: the session cookie, `Origin` and `X-CSRF-Token`
on every request that changes something, the organisation from the session only, another
person's passkey is `404`.

### GET /me/mfa (unchanged)

Its answer stays as in stage 2 (`mfa_required`, `totp`, `recovery_codes_remaining`). Passkeys are
listed by the next route.

### GET /me/mfa/passkeys

Authenticated. Any scope.

Response `200`:

```json
{
  "passkeys": [
    {
      "id": "6f1c…",
      "name": "Work laptop",
      "created_at": "2026-12-28T09:30:00Z",
      "last_used_at": null,
      "backup_eligible": true,
      "backup_state": true,
      "disabled_at": null
    }
  ],
  "password_set": true
}
```

Oldest first. Never the credential id, public key, count, transports or AAGUID.

Errors: `401 unauthenticated`.

### POST /me/mfa/passkeys/options

Authenticated. Any scope. The body is optional:

```json
{ "current_password": "…" }
```

The rule of section 2.3 for adding: a user with no second factor needs the password checked on
this session within 10 minutes (or `current_password`, checked as stage 2 section 2.6); a user
with one needs fresh step-up. A user with 10 passkeys: `409 passkey_limit`.

Response `200`:

```json
{ "passkey_options": { "challenge": "…", "rp": { "id": "iam.example", "name": "Acme Auditors" }, "…": "…" }, "expires_at": "2026-12-28T09:35:00Z" }
```

`passkey_options` is the library's creation options as JSON (section 2.2), for the browser's
`parseCreationOptionsFromJSON()`.

Effects: a `register` challenge for this session, which replaces any earlier one (section 2.6).

Errors: `400 invalid_request`, `401 unauthenticated`, `401 invalid_credentials` (wrong
`current_password`, or the account is locked), `403 csrf_failed`, `403 step_up_required`,
`403 password_required`, `409 passkey_limit`.

Audit: `mfa.passkey.start` (success, `metadata.first`); `mfa.passkey.start` (failure,
`metadata.reason` `limit`); `auth.step_up.required`, `auth.password.required`,
`auth.password.confirm` (failure or success, `metadata.action` `mfa.passkey.start`).

### POST /me/mfa/passkeys

Authenticated. Any scope.

Request:

```json
{ "name": "Work laptop", "passkey": { "id": "…", "rawId": "…", "type": "public-key", "response": { "…": "…" }, "clientExtensionResults": {} } }
```

`passkey` is what the browser's `credential.toJSON()` gives. `name` is optional, trimmed, 1 to
64 characters; without it the passkey is called "Passkey".

Order of work:

1. `Origin` and CSRF checks. The per-account rate limit (section 2.14).
2. The session's live `register` challenge is used up, in its own committed statement (section
   2.6). None: refused.
3. A format other than `none` is refused (section 2.2). The library verifies the response
   against that challenge, the origin and the relying party id, with user verification required.
4. In one transaction, under the user's row lock: the session is still live; the user has fewer
   than 10 passkeys; the credential id is not already in this organisation; the passkey is
   stored (section 2.2). If this is the user's first second factor (read under the lock): 10
   recovery codes are created; the session is rotated as when the app is confirmed (stage 2
   section 3: new token, scope `full`, `mfa_verified_at` now, `auth_methods` `{pwd,passkey}`,
   `passkey_ids` the new passkey, the old one's `auth_time` and absolute expiry); the user's other
   sessions are ended (`mfa_enrolled`); `users.mfa_enrollment_required_at` is cleared. Otherwise
   nothing else changes: no session is touched.
5. Then the `passkey_added` email.

Step-up and the password check are not repeated here: they were checked when the challenge was
made, and the challenge lives 5 minutes (the app's pending secret lives 15, stage 2).

Response `201`:

```json
{
  "passkey": { "id": "6f1c…", "name": "Work laptop", "created_at": "…", "last_used_at": null, "backup_eligible": true, "backup_state": false, "disabled_at": null },
  "recovery_codes": ["ABCD-EFGH-IJKL-MNOP", "…"],
  "session": { "scope": "full", "idle_expires_at": "…", "absolute_expires_at": "…" }
}
```

`recovery_codes` and `session` (with `Set-Cookie` for the new session) appear only for a first
factor. The client reads the new CSRF token from `GET /me`. If the session was ended while the
request was running, nothing is stored and the answer is `401 unauthenticated` (stage 2 section
2.12).

Every refusal in steps 2 to 4 that concerns the response is the same answer,
`401 mfa_verification_failed`: no live challenge, another session's challenge, a used or expired
one, another origin or relying party id, no user verification, another attestation format, a
credential id already in this organisation. A credential id that exists only in another
organisation is not a refusal: ids are unique within an organisation (audit B-4), so nothing
about another organisation can be learned here.

Errors: `400 invalid_request`, `401 unauthenticated`, `401 mfa_verification_failed`,
`403 csrf_failed`, `409 passkey_limit`, `429 rate_limited`.

Audit: `mfa.passkey.register` (success, resource the passkey, `metadata.first`, `metadata.via`
`account`); `mfa.passkey.register` (failure, resource the user, `metadata.reason` `not_pending`,
`bad_passkey`, `attestation`, `duplicate` or `limit`).

### PATCH /me/mfa/passkeys/{id}

Authenticated. Scope `full`.

```json
{ "name": "Old phone" }
```

Response `200`: the passkey, as in `GET /me/mfa/passkeys`. No step-up: a name changes nothing that
a check relies on.

Errors: `400 invalid_request`, `401 unauthenticated`, `403 csrf_failed`, `404 not_found`.

Audit: `mfa.passkey.rename` (success).

### DELETE /me/mfa/passkeys/{id}

Authenticated. Scope `full`. Fresh step-up.

Order of checks, under the user's row lock, as `DELETE /me/mfa`: the passkey is the caller's
(`404 not_found`); if it is the last second factor and the policy requires MFA,
`403 mfa_required_by_policy`; if the account has no password and no other passkey that is not
disabled, `409 passkey_required`; fresh step-up (`403 step_up_required`).

Response `204`. Effects, in one transaction: the passkey is deleted, with the user's open
challenges of the kinds it could answer (`second_factor`, `step_up`; nobody knows yet whose passkey
would answer a `passwordless` one);
sessions as section 2.4; the recovery codes, if it was the last factor (section 2.8). Then the
`passkey_removed` email.

Errors: `401 unauthenticated`, `403 csrf_failed`, `403 step_up_required`,
`403 mfa_required_by_policy`, `404 not_found`, `409 passkey_required`.

Audit: `mfa.passkey.remove` (success, resource the passkey, `metadata.last`,
`metadata.sessions_ended`); `mfa.passkey.remove` (failure, `metadata.reason` `policy` or
`passkey_required`); `auth.step_up.required` (failure).

### The authenticator app's routes (changed)

- `POST /me/mfa/totp/start`: fresh step-up when the user has any second factor (it was: a
  confirmed app). `metadata.replacement` is true only when an app is being replaced.
- `POST /me/mfa/totp/confirm`: recovery codes are created only when this is the user's first
  second factor, and `recovery_codes` is in the answer only then (section 2.8). Everything else
  is unchanged, also when the user already has a passkey: the session is rotated and the user's
  other sessions are ended (`mfa_enrolled`).
- `DELETE /me/mfa` removes the app and any pending app secret. It still answers
  `409 mfa_not_enrolled` without an app. It is refused under the policy only when the app is the
  last factor. The recovery codes go only with the last factor (section 2.8), and sessions follow
  section 2.4. Stage 2's five conditions (`remove mfa 1` to `5`) still hold.
- `POST /me/mfa/recovery-codes/regenerate`: needs any second factor (`409 mfa_not_enrolled`
  otherwise).

## 4. A passkey as the second factor, and at step-up

### 4.1 POST /t/{slug}/auth/mfa/options

Not authenticated: it needs the challenge cookie of a password sign-in (stage 2 section 2.7). No
body.

Response `200`:

```json
{ "methods": ["totp", "passkey", "recovery_code"], "passkey_options": { "challenge": "…", "allowCredentials": ["…"], "…": "…" } }
```

`methods`: the kinds the challenge's user holds now, in this order: `totp` with an app, `passkey`
with a passkey that is not disabled, `recovery_code` while unused codes remain. `passkey_options`
is there only with `passkey`; it makes a `second_factor` challenge tied to the login challenge
(section 2.6).

Order: `Origin` check; the per-address rate limit of `/verify`; the login challenge from the
cookie (`auth_challenge_lookup()`, purpose `login`); the path's organisation must be the
challenge's and active. Any failure is `401 mfa_verification_failed`, the same answer as
`/verify`. It verifies nothing, so nothing is counted on the challenge or the account.

The answer to `POST /t/{slug}/auth/login` stays `{ "status": "mfa_required" }`: a client asks this
route which kinds to offer.

Errors: `401 mfa_verification_failed`, `403 csrf_failed`, `429 rate_limited`.

Audit: none; a failure is written to the application log (`event` `auth.mfa.verify`, its reason).

### 4.2 POST /t/{slug}/auth/mfa/verify (changed)

Request, exactly one of three fields: `code`, `recovery_code` (stage 2), or `passkey`:

```json
{ "passkey": { "id": "…", "rawId": "…", "type": "public-key", "response": { "…": "…" }, "clientExtensionResults": {} } }
```

The order of work of stage 2 section 4 holds. For a passkey:

- Step 5 also uses up the login challenge's live `second_factor` challenge (section 2.6). None:
  the failure `challenge_dead`.
- Step 6: the comparison is the library's verification of the assertion against that challenge
  and the passkey the response names, which must be one of the challenge user's and not disabled,
  and then the sign-count rule (section 2.7). A refusal counts as a wrong second factor. A
  sign-count refusal disables the passkey in that same transaction.
- Step 7, the second transaction: the login challenge is consumed, as for a code; the passkey's
  count, backup state and last-used time are updated, guarded by "still there, not disabled,
  count unchanged since step 6". Zero rows: the failure `overtaken`, counted toward the window
  only, as a replayed code.
- Step 8: the new session has `auth_methods` `{pwd,passkey}` and the passkey in `passkey_ids`.

Response as stage 2, without `recovery_codes_remaining`. Every failure is stage 2's one answer,
`401 mfa_verification_failed`.

Audit: `auth.login.success` (`metadata.method` `passkey`); `auth.mfa.verify` (failure, with the
reasons added in section 8); `mfa.passkey.disable`; `auth.lockout`, `auth.password.exposed`,
`auth.password.reset_required` as stage 2.

### 4.3 POST /auth/step-up/options

Authenticated. Scope `full`. `X-CSRF-Token`. No body.

Response `200`:

```json
{ "methods": ["totp", "passkey"], "passkey_options": { "…": "…" } }
```

The kinds usable for step-up (recovery codes are not). `passkey_options` makes a `step_up`
challenge for this session.

Errors: `401 unauthenticated`, `403 csrf_failed`, `409 mfa_not_enrolled`.

Audit: none.

### 4.4 POST /auth/step-up (changed)

Request, exactly one of `code` (stage 2) or `passkey`.

For a passkey, stage 2 section 5 with the assertion in place of the code: in the committed
transaction under the user's row lock, the session's live `step_up` challenge is used up, the
library verifies the assertion against it and one of the user's passkeys that is not disabled,
and the sign-count rule is applied. A refusal, a dead challenge included, counts on the session
only; the fifth ends the session. On success, in the request's own transaction, guarded as at
sign-in (section 4.2, step 7): `mfa_verified_at` now, `passkey` added to `auth_methods`, the
passkey to `passkey_ids`, its count and last-used time updated; the per-window lock is cleared, as
stage 2.

Response and errors as stage 2.

Audit: `auth.step_up` (success, `metadata.method` `passkey`; the event of a code step-up is
unchanged); `auth.step_up` (failure, with the reasons added in section 8); `mfa.passkey.disable`;
`session.revoked` (`step_up_failures`) as stage 2.

## 5. Password-less accounts

### 5.1 DELETE /me/password

Authenticated. Scope `full`. Fresh step-up. No body.

Order of checks, under the user's row lock: the account has a password (`409 password_not_set`);
it has at least one passkey that is not disabled (`409 passkey_required`); fresh step-up
(`403 step_up_required`).

**A blocked password** (stage 2 section 2.8; the owner's decision on P-5, decision 136). Then only
step-up with a passkey on this session counts, and is fresh for as long as any step-up is
(`passkey_step_up_at`, section 2.4): no code, no recovery code and no sign-in, since a session
alone may be stolen, however fresh its sign-in or its last code is. The same holds for adding a
second factor (section 3 and stage 2 section 3), since a new passkey could confirm the removal. The
removal lifts the block, also from the third block on, and forgets its history:
`password_reset_required_at` NULL, `second_factor_failures` and `second_factor_blocks` 0. What
someone knew is worth nothing once the password is gone.

Response `200`, with `Set-Cookie` for the new session:

```json
{ "status": "password_removed", "session": { "scope": "full", "idle_expires_at": "…", "absolute_expires_at": "…" } }
```

Effects, in one transaction, as `POST /me/password` (stage 2 section 6) does for a change:
`password_hash` is set to NULL; the user's other sessions are ended (`password_removed`); the
current session is rotated, keeping its scope, `mfa_verified_at`, `auth_methods`, `passkey_ids`,
`auth_time` and absolute expiry, with `password_verified_at` NULL; the user's unused reset links
and open login challenges are removed. Then the `password_removed` email, which also says so when a
block was lifted. So no session that the password made goes on: the one that asked is replaced by a
new one, which the step-up has just confirmed.

Afterwards a password sign-in answers the generic `401 invalid_credentials` (stage 3 rule 20),
audited as for any account without a password.

Errors: `401 unauthenticated`, `403 csrf_failed`, `403 step_up_required`, `409 password_not_set`,
`409 passkey_required`.

Audit: `auth.password.remove` (success, `metadata.sessions_revoked`, and `metadata.block_lifted`
`true` when a block was lifted); `auth.password.remove` (failure, `metadata.reason` `passkey_required`); `auth.step_up.required` (failure).

### 5.2 The emailed reset link

`POST /t/{slug}/auth/password/forgot` and `/reset` are unchanged and work for an account with no
password: the link gives it one. This is the brief's decision, and closes decision 77's open
item. A reset never removes, weakens or bypasses a second factor (stage 2 section 6), so the next
sign-in still needs a passkey or a recovery code, after the new password or with a passkey alone
(acceptance test 24).

### 5.3 Invitations completed with a passkey

#### POST /t/{slug}/invitations/accept/options

Not authenticated. Request:

```json
{ "token": "…" }
```

Order: `Origin` check; the accept route's per-address rate limit; the organisation exists and is
active; the invitation is this organisation's, not accepted and not expired by the injected clock
(otherwise `400 invalid_token`); the address has no account yet (`409 already_member`).

Response `200`: `{ "passkey_options": { "…": "…" } }`. Its user id is a new id, kept with the
`invitation` challenge (section 2.6); it becomes the account's id.

Errors: `400 invalid_request`, `400 invalid_token`, `403 csrf_failed`, `409 already_member`,
`429 rate_limited`.

Audit: none.

#### POST /t/{slug}/invitations/accept (changed)

Request: `token`, and exactly one of `password` (stage 1) or `passkey`, with an optional `name`:

```json
{ "token": "…", "passkey": { "…": "…" }, "name": "My phone" }
```

With a passkey: the invitation's live `invitation` challenge is used up first, in its own
committed statement; the library verifies the response against it (section 2.2). Then, in one
transaction: the invitation row is locked and must still be unaccepted and unexpired; the address
must still have no account; the user is created with the challenge's id, no password, the email
address verified (as stage 1) and the invitation's role; the passkey is stored; 10 recovery codes
are created. No session is created, as with a password. Then the `passkey_added` email.

Response `200`:

```json
{ "status": "accepted", "recovery_codes": ["ABCD-EFGH-IJKL-MNOP", "…"] }
```

`recovery_codes` only with a passkey, shown once. A refused response is
`401 mfa_verification_failed` and leaves the invitation as it was, so it can be tried again with
new options. The person then signs in with the passkey alone on a product's sign-in page (section
6.2); without a password there is no sign-in on the JSON API (section 15).

Errors added: `401 mfa_verification_failed`.

Audit: `user.activated` (success, `metadata.method` `passkey`; the password case unchanged);
`mfa.passkey.register` (success, `metadata.via` `invitation`, `metadata.first` true);
`mfa.passkey.register` (failure, resource the invitation, since there is no user yet;
`not_pending`, `bad_passkey`, `attestation` or `duplicate`, as in section 3).

Signup of a new organisation (`POST /signup`) still requires a password. Unchanged.

## 6. Pages

Stage 3 section 5 holds for every page, and section 2.9 for passkey pages. Every page in this
section calls the same functions as the JSON routes above (stage 3 rule 19); no sign-in or
registration logic is written twice.

### 6.1 Sign-in pages (changed)

- **Sign-in page** (`GET /interaction/{uid}`, stage 3 sections 5.2 and 5.3): a second form,
  "Or without a password", with the `org` field, `csrf` and the button "Use a passkey", posting to
  `/interaction/{uid}/passkey/start`. The page stays script-free. The second `org` field is named
  by its title and the button does not say "Sign in", so that the page has one label "Organisation"
  and one button "Sign in".
- **Second-factor page** (shown after the password, stage 3 section 5.4): it offers every kind the
  user holds: the code field if the user has the app; "Use a passkey" if they have a passkey that
  is not disabled; the recovery-code field while unused codes remain. With "Use a passkey" it is
  a passkey page, and showing it makes the `second_factor` challenge whose options it carries.
  `POST /interaction/{uid}/mfa` takes `passkey` (the JSON text) as a third field, beside `org`
  and `csrf`, and calls `secondFactorLogin()`. A failure answers `401` with the page again (and a
  new challenge) and "That passkey did not work.", or stage 3's sentence for a code. Success as
  stage 3, F1's rule included.
- **Enrollment page** (stage 3 section 5.5) offers "Add a passkey" beside the authenticator app:
  - `POST /interaction/{uid}/enroll/passkey/start` (`csrf`; `password` when the session's password
    check is older than 10 minutes; `name`, optional) calls the function of
    `POST /me/mfa/passkeys/options` and shows the registration page (a passkey page) with one
    button. A wrong or missing password: the enrollment page with stage 3's sentences.
  - `POST /interaction/{uid}/enroll/passkey` (`passkey`, `name`, `csrf`) calls the function of
    `POST /me/mfa/passkeys`. On success it shows the recovery codes once, with "Continue" (stage 3
    section 5.5). The session was rotated, as for the app, so "Continue" follows decision 97. A
    refusal: `401`, the enrollment page with "That passkey could not be added."

### 6.2 Password-less sign-in

- `POST /interaction/{uid}/passkey/start` (`org`, `csrf`): the per-address limit (section 2.14).
  It shows the passkey sign-in page: the organisation's slug (escaped), one button, the options
  with no `allowCredentials`, and `org` as a hidden field. The `passwordless` challenge is tied
  to the interaction and the organisation. **For an organisation that does not exist or is not
  active, the same page is shown with a challenge that is not stored**, so a page never shows
  whether an organisation exists (stage 3 section 5.1); the next step then fails generically.
- `POST /interaction/{uid}/passkey` (`org`, `passkey`, `csrf`):
  1. The checks of stage 3 section 5.1 (the interaction cookie, `Origin`, the form token). The
     per-address limit.
  2. `org` must name an active organisation.
  3. The interaction's live `passwordless` challenge is used up (section 2.6); it must be that
     organisation's.
  4. The credential is found by the response's id within that organisation only. Not found, or
     its user is not active: refused, counted against no account.
  5. The per-account limit. Then `attemptSecondFactor()`: refused, verifying nothing, when the
     account is locked or blocked; otherwise the library verifies the assertion with user
     verification required, and the sign-count rule is applied; a disabled passkey is refused. A
     refusal counts as section 2.7 says.
  6. In one transaction under the user's row lock: the user is still active and the passkey still
     there, not disabled and with the count of step 5; its count, backup state and last-used time
     are updated; a `full` session is created with `auth_methods` `{passkey}`, the passkey in
     `passkey_ids`, `mfa_verified_at` now and `password_verified_at` NULL; the session the browser
     held is ended (F1, stage 3 section 5.3); both failure counts are cleared; `last_login_at` is
     set; `auth.passkey.login` is written last.
  7. The interaction goes on as after a password sign-in (stage 3 section 5.3). The new session is
     marked as signed in here, so `prompt=login` and `max_age` accept it as a fresh sign-in. When
     the browser held another person's session, F1's `303` applies.

  Every failure in steps 2 to 6 answers `401` with the sign-in page and "That passkey could not
  sign you in.": the same status and body for another organisation's credential, an unknown one,
  a disabled user, a suspended organisation, a locked or blocked account, no user verification, a
  bad signature, a dead challenge and a sign-count refusal. Over a limit: `429` with
  `Retry-After`.

  Audit: `auth.passkey.login` (success, resource the session, `metadata.passkey` the passkey's row
  id); `auth.passkey.login` (failure, `metadata.reason` as in section 8, with the actor once the
  credential's owner is known); `mfa.passkey.disable`; `auth.lockout`. An unknown organisation is
  written to the application log only.

### 6.3 Account pages: managing passkeys (new)

Pages for a signed-in person, outside any product sign-in, under `/account/`. Stage 3 section
5.1's rules hold, with these differences:

- The form token (hidden field `csrf`) is the stage 1 CSRF token computed for
  `account:{session id}`. There is no interaction cookie.
- They need a `full` service session (the session cookie). Without one: `401` and "You are not
  signed in." An `enroll_only` session: `403` and "Set up a second factor first." Neither page
  has a link built from the request.
- After a form succeeds, the list is shown again (`200`) with a one-line notice.
- A name that is empty or too long: `400`, the list with "Give the passkey a name of 1 to 64
  characters." A passkey that is not the person's: `404`, the list with "That passkey is not on your
  account."

Routes:

- `GET /account/passkeys`: the person's passkeys (name, when added, when last used, "disabled"
  when it is), each with a rename form and a remove button; an "Add a passkey" form (a name, and a
  password field when the account has no second factor and its password check is older than 10
  minutes); "Remove password" when the account has a password and at least one passkey that is not
  disabled; whether
  the account has an authenticator app (managed through the JSON API and the enrollment page).
  Script-free.
- `POST /account/passkeys/add` (`name`, `password` optional, `csrf`): the function of
  `POST /me/mfa/passkeys/options`. It shows the registration page (a passkey page); or the
  step-up page (section 6.4, `403`); or the list with "Enter your password to continue." (`403`),
  "That password is not right." (`401`) or "You already have 10 passkeys." (`409`).
- `POST /account/passkeys/register` (`name`, `passkey`, `csrf`): the function of
  `POST /me/mfa/passkeys`. A first factor: the recovery codes once, with a link to the list, and
  the new session's cookie. Otherwise the list with "Passkey added." A refusal: `401`, the list
  with "That passkey could not be added."
- `POST /account/passkeys/{id}/rename` (`name`, `csrf`): the function of
  `PATCH /me/mfa/passkeys/{id}`.
- `POST /account/passkeys/{id}/remove` (`csrf`): the function of `DELETE /me/mfa/passkeys/{id}`.
  Without fresh step-up: the step-up page. Refusals: "Your organisation requires a second factor,
  so you cannot remove your last one." (`403`); "Your account has no password, so it keeps at
  least one passkey." (`409`). When the removal ended this session (section 2.4): "Passkey
  removed. You have been signed out, because this session was signed in with it." (`200`, the
  session cookie cleared).
- `POST /account/password/remove` (`csrf`): the function of `DELETE /me/password`. Without fresh
  step-up: the step-up page. Refusals as section 5.1, in words. Success: the list with "Your
  password has been removed." and the rotated session's cookie.
- `POST /account/step-up` (`code` or `passkey`, `csrf`): the function of `POST /auth/step-up`.
  Success: the list with "Confirmed. You can make the change now." A refusal: `401`, the step-up
  page again with "That did not work."; after the fifth, the session has ended and the page says
  "You are not signed in."

### 6.4 The step-up page

Shown (`403`) when an action on the account pages needs fresh step-up: "Confirm it's you", with
the code field if the user has the app and "Use a passkey" if they have a passkey that is not
disabled. With "Use a passkey" it is a passkey page, and showing it makes the `step_up` challenge
whose options it carries. Recovery codes are not offered (stage 2). It posts to
`/account/step-up`.

### 6.5 Which pages carry the script

| Page | The script |
|---|---|
| Sign-in | no |
| Passkey sign-in (section 6.2) | yes |
| Second factor | only with "Use a passkey" |
| Enrollment choice | no |
| Passkey registration (enrollment, account pages) | yes |
| Step-up (account pages) | only with "Use a passkey" |
| Recovery codes, account list, signed out, sign-out, error | no |

## 7. Administrator reset, owner recovery, unlock

- `POST /users/{id}/mfa/reset` removes every kind: the app, any pending app secret, every
  passkey, the recovery codes and the target's open WebAuthn challenges. Sessions and challenges
  as stage 2. An account with no password then has no way in but the emailed reset link (section
  5.2), which gives it a password; its next sign-in follows the policy (enrollment where MFA is
  required). The answer and the audit are unchanged; the email is reworded (section 2.12).
- `iam recover-owner` and the hosted runbook (`docs/runbooks/owner-recovery.md`) also remove every
  passkey and the owner's open WebAuthn challenges. The runbook's SQL gains the statements; the
  tests that run the runbook's SQL (stage 2 acceptance test 24, `r2-1c`, `r3-1`) cover them.
- `POST /users/{id}/unlock` and `iam unlock-user`: unchanged.

## 8. Event catalogue

Added. Names may be added, never renamed or reused (stage 3 section 9).

| Action | Chains | Outcomes | Resource | Metadata and reasons | The brief's event |
|---|---|---|---|---|---|
| `mfa.passkey.start` | organisation | success, failure | user | success: `first`; failure: `limit` | registration started |
| `mfa.passkey.register` | organisation | success, failure | passkey (success), user or invitation (failure) | success: `first`, `via` (`account` or `invitation`); failure: `not_pending`, `bad_passkey`, `attestation`, `duplicate`, `limit` | registered, failed |
| `auth.passkey.login` | organisation, log | success, failure | session (success), user or organisation (failure) | success: `passkey`; failure: `challenge_dead`, `unknown_passkey`, `not_active`, `disabled_passkey`, `bad_passkey`, `sign_count`, `locked`, `password_reset_required`, `overtaken` | passkey sign-in succeeded, failed |
| `mfa.passkey.disable` | organisation | failure | passkey | `reason` `sign_count`, `stored_count`, `received_count`, `via` (`second_factor`, `passwordless`, `step_up`), `sessions_ended` | credential disabled for a sign-count problem |
| `mfa.passkey.rename` | organisation | success | passkey | — | passkey renamed |
| `mfa.passkey.remove` | organisation | success, failure | passkey | success: `last`, `sessions_ended`; failure: `policy`, `passkey_required` | passkey removed |
| `auth.password.remove` | organisation | success, failure | user | success: `sessions_revoked`, `block_lifted` (only when it was); failure: `passkey_required` | password removed |

**Session replaced (F1)** has been written since Phase 0 as `session.revoked` with
`metadata.reason` `replaced` (decision 121; stage 3 contract section 5.3). It gets no name of its
own: `session.revoked` already means that a session was ended, and its reason says why.

Existing names, new values:

- `auth.login.success`: `metadata.method` `passkey`.
- `auth.mfa.verify` (failure): reasons `bad_passkey`, `unknown_passkey`, `disabled_passkey`,
  `sign_count`, `overtaken`.
- `auth.step_up`: success `metadata.method` `passkey`; failure reasons `bad_passkey`,
  `unknown_passkey`, `disabled_passkey`, `sign_count`, `challenge_dead`, `overtaken` (the passkey
  was removed, disabled or used again after its response was verified).
- `auth.step_up.required`, `auth.password.required`, `auth.password.confirm`: `metadata.action`
  `mfa.passkey.start`, `mfa.passkey.remove`, `auth.password.remove`.
- `user.activated` (success): `metadata.method` `passkey`.
- `sessions.revoked_reason` (a column, not an event): `password_removed` and `passkey_disabled` added.

`docs/events.md` gets a row for each new name and the new values. Stage 3's test 28 and test 28
below check the document, the constant and every chain of the run.

## 9. Schema

Migrations `017_passkeys.sql` and `018_passkey_step_up_time.sql`. No applied migration is edited.

- **`webauthn_credentials`** (created in 001, unused until now): add
  `backup_eligible BOOLEAN NOT NULL`, `backup_state BOOLEAN NOT NULL`, `aaguid UUID`,
  `user_verified BOOLEAN NOT NULL`, `disabled_at TIMESTAMPTZ`; `name` becomes `NOT NULL` with a
  length check (1 to 64); `UNIQUE (credential_id)` is replaced by
  `UNIQUE (tenant_id, credential_id)` (audit B-4). The table already has `tenant_id`, the
  composite foreign key to `users` (cascade), forced row level security and the standard policy
  (001).
- **`sessions`**: add `passkey_ids UUID[] NOT NULL DEFAULT '{}'`, and in 018
  `passkey_step_up_at TIMESTAMPTZ` (section 2.4).
- **`webauthn_challenges`** (new): `id`, `tenant_id`, `purpose` (the five of section 2.6),
  `challenge BYTEA NOT NULL`, `user_id`, `session_id`, `login_challenge_id`, `interaction_hash`,
  `invitation_id`, `new_user_id`, `expires_at`, `used_at`, `created_at`. Composite foreign keys
  on `tenant_id` to `users`, `sessions`, `mfa_challenges` and `invitations`, deleting with them
  (the referenced tables get the `UNIQUE (tenant_id, id)` they need, if they lack it). A check
  that each purpose has exactly its own columns. Row level security enabled and forced, the
  standard policy; `SELECT`, `INSERT`, `UPDATE`, `DELETE` for the runtime role.
- **`user_has_second_factor(p_tenant UUID, p_user UUID) RETURNS BOOLEAN`**: SQL, `STABLE`, run with
  the caller's rights, so it reads only what the caller's organisation context allows: a
  confirmed `mfa_enrollments` row or any `webauthn_credentials` row of that user in that
  organisation. `EXECUTE` for the runtime role.
- **`oidc_service_session_usable()`** replaced (audit B-1): as in 015, with
  `user_has_second_factor()` in place of its own `EXISTS` on `mfa_enrollments`.
- **`iam prune`** also deletes `webauthn_challenges` rows that expired or were used longer ago than
  its grace period (stage 3 section 8.1).

Tests:

- `db/tests/rls_isolation.sql`'s structural check covers `webauthn_challenges` unchanged (every
  table with a `tenant_id` column).
- New `db/tests/stage4a_tables.sql`: with no context nothing is seen; one organisation never sees,
  writes or deletes another's passkeys or challenges; the same credential id in two organisations
  is accepted and twice in one is refused; a challenge does not outlive its session, login
  challenge or invitation; `user_has_second_factor()` is true with an app, with a passkey and with
  a disabled passkey, false with neither, and blind to another organisation's rows;
  `oidc_service_session_usable()` for a user whose only factor is a passkey (B-1).
- As stage 3's test 36: a test runs the SQL tests and checks that each table made or changed by
  017 is in one of them.

## 10. Integration guide

`docs/integration/connect-a-product.md` gains: the `amr` and `acr` of a passkey sign-in (section
2.5); a passkey sign-in is `urn:whh:acr:mfa`, so `require_mfa` and `acr_values` are satisfied;
`prompt=login` and `max_age` accept a passkey sign-in; products need no change; products may link
their users to `/account/passkeys`.

## 11. Acceptance tests

All in CI, against a real PostgreSQL, with no database mocks and time injected. **Every passkey
step runs in a real browser**: Chromium through Playwright, with the browser's WebAuthn virtual
authenticator set up through its DevTools protocol. No test builds, edits or replays a WebAuthn
response by hand, and no test helper does (CLAUDE.md rule 3). A test may ask the browser for
different options (for example another relying party id, or attestation `direct`) and post what
the browser made. For the JSON routes, a page of the service's origin calls the browser's
`navigator.credentials` with the options a route gave, and the test posts what the browser made to
the route. The pages are used in the browser itself, with their own script.

**Firefox (verified at build).** Playwright offers a virtual authenticator for Chromium only.
Firefox's built-in test token (the preference `security.webauth.webauthn_enable_softtoken`) refuses
every request, because it waits for a virtual authenticator that Playwright cannot add. So the
passkey flows run in Chromium only, and every other browser test runs in both (the owner's answer,
24 December 2026; decision 133).

Stage 3 fixes (built in Phase 0, `docs/STAGE-4A-AUDIT.md` section 2)

1. F1a, F1b and the different-person case: the earlier session and its grants end.
2. F2: a flood with a product's public id and no valid secret, from many addresses, does not
   block that product's real sign-ins or refreshes.
3. F3, F4 and F5 as specified.

Second factors in general

4. A user holds an app and three passkeys; `user_has_second_factor()` is true with any one of
   them, in SQL and at every place of section 2.3.
5. A user whose only factor is a passkey is treated as enrolled everywhere: the password gives a
   challenge, not a session; a session without the check is refused; password confirmation gives
   way to step-up; recovery codes can be regenerated; product sign-in, refresh and userinfo
   follow (B-1).
6. Removing a factor needs fresh step-up; removing the last one is refused under an MFA policy;
   an administrator's reset removes every kind, the recovery codes and the open challenges.
7. (B-2) Removing the app leaves a session signed in with a passkey untouched, and its product
   grant still refreshes; removing a passkey ends the sessions that used it, with their grants;
   the last factor follows stage 2.
8. (B-3) Recovery codes are created with a first passkey, kept when the app is added or replaced
   and when a passkey is added, and removed with the last factor.

Registration

9. Registration with user verification succeeds; the options are as section 2.2; the stored
   record has every field of section 2.2.
10. A replayed, an expired (the injected clock past 5 minutes) or another session's challenge is
    refused.
11. A response the browser made for another origin (a page on another port) or another relying
    party id (a page on another host name) is refused.
12. An already registered credential cannot be registered again: the browser refuses it through
    `excludeCredentials`, and the database refuses a second row with the same id in one
    organisation (SQL test). The same id in another organisation is accepted (SQL test), and every
    refusal the route gives is the same answer.
13. Adding a passkey with an existing factor needs fresh step-up; a first factor needs the
    password within 10 minutes, also from an `enroll_only` session.
14. (B-7) A response the browser made with attestation `direct` is refused, and no outbound call
    is made.

Sign-in

15. Password plus passkey gives a `full` session with `auth_methods` `{pwd,passkey}`, and a
    product's ID token says `amr` `["pwd","hwk","user","mfa"]` and `acr` `urn:whh:acr:mfa`; the
    password alone gives no session.
16. Password-less sign-in gives a `full` session, `amr` `["hwk","user","mfa"]` and `acr`
    `urn:whh:acr:mfa`, also for a `require_mfa` application.
17. A credential of organisation A on organisation B's page is refused; so are a disabled user
    and a suspended organisation; all with the one generic answer.
18. A sign-in without user verification (an authenticator that does not verify its user) is
    refused, for both kinds and at step-up.
19. A count that does not increase (the same credential copied to a second virtual authenticator,
    one use behind) disables the credential, ends the sessions that used it with their product
    grants, and emails the user; a count that stays zero works (verified at build: Chromium's
    virtual authenticator keeps the count of a passkey at zero when it is given one without a
    count).
20. Refused passkey assertions after a correct password count toward the stage 2 lockout and block
    exactly as wrong codes do: the window lock, the ten in a row, the emails. Password-less
    refusals count toward the window lock only, never toward the ten, and send no "someone has
    your password" email.
21. `prompt=login` and `max_age` accept a fresh passkey sign-in, of both kinds.
22. Step-up accepts a passkey, on the JSON API and on the account pages; a refusal counts on the
    session only.

Password-less accounts

23. Removing the password needs a passkey and fresh step-up; afterwards a password sign-in is
    refused with the generic answer (JSON and page), and the other sessions have ended.
    When the password is blocked, only step-up with a passkey within its five minutes allows the
    removal, which lifts the block (P-5): not a code, a recovery code or any sign-in, and not a
    passkey that a session confirmed by one of those tries to add first.
24. A reset link sets a password on a password-less account, and the next sign-in still needs a
    passkey or a recovery code.
25. An invitation completed with a passkey: the account has no password, one passkey and 10
    recovery codes, and signs in with the passkey alone.

Pages and browsers

26. Only passkey pages carry the script, with exactly section 2.9's policy; every other page has
    no `<script>` element and stage 3's policy; no page has an inline script or an event-handler
    attribute; the script is served at its fixed path with its headers.
27. In Chromium and Firefox: the demo product's sign-in and sign-out. In Chromium: password plus
    passkey, password-less sign-in, and adding a passkey on the account pages.

Hygiene

28. Every new action is in the catalogue and the document, and every chain verifies after the run.
29. The scan of logs, audit metadata and emails across every new route finds no password, code,
    recovery code, token, cookie, challenge, options, response, public key, credential id or user
    handle.
30. Every new route of sections 3 to 6 answers with success at least once and is in the scan.
31. All earlier tests pass, under both database owners, with only the changes of section 12.

The numbers above are this contract's. The brief's tests 4 to 28 map to them: brief 4 to 6 are 4
to 6; brief 7 to 11 are 9 to 13; brief 12 to 19 are 15 to 22; brief 20 to 22 are 23 to 25; brief
23 and 24 are 26 and 27; brief 25 to 28 are 28 to 31. Tests 7, 8 and 14 come from the owner's
answers on the audit.

Race paths (audit B-9): every place where two requests can meet (a challenge used twice, a count
overtaken, a removal during a sign-in) gets a test that makes them meet on purpose, so that the
coverage numbers do not depend on timing.

## 12. Existing tests that change

- `packages/core/tests/config.test.ts` lines 94 to 100 (the `WEBAUTHN_*` checks) go with the
  settings: the owner's approval 10 (B-5).
- `apps/api/tests/stage2.acceptance.test.ts`, test 3, lines 244 to 245 and 252: they assert that
  replacing the app makes a new batch of recovery codes and that the old codes stop working.
  Under B-3 they are kept. Those lines assert instead that the answer has no `recovery_codes` and
  that an old code still signs in, once (the owner's approval, 24 December 2026). Stage 2
  acceptance test 15 still proves that regenerating recovery codes cancels every old code.
- `apps/api/tests/stage3.acceptance.test.ts` line 672, test 13: its helper blanks the form token and
  the sign-in's id before it compares two sign-in pages. The page has a second form (section 6.1),
  so it now blanks every one of them, not the first only (the owner's approval, 24 December 2026).
  Every assertion stays.
- Lists that gain entries (brief rule 5a, named in the report): the catalogue and document checks,
  the prune table list, the route lists of the hygiene tests, the SQL tests' table list.
- Anything else the build turns up is stopped and asked about first.

## 13. Choices made while writing this contract

Each is also recorded in `docs/DECISIONS.md` (126 to 130).

- **The relying party is the issuer's host and origin**, one for every organisation; `rp.name` is
  the organisation's name; changing `APP_ORIGIN` breaks every passkey (section 2.1).
- **Only attestation `none`**, read with the library's decoder, so that the library never fetches
  revocation lists (B-7, section 2.2).
- **The library never refuses on the count**: the service applies the rule to the count of a
  verified signature, so a forged response cannot disable a passkey (section 2.2).
- **A disabled passkey still counts as a second factor** and toward the limit (section 2.7).
- **A session records every factor it used**; removing one ends the sessions that used it, the
  current one included when another factor remains (B-2, section 2.4).
- **Adding a passkey to an account that has a factor touches no session**; a first passkey
  rotates the session and ends the others, as the app's first enrollment does. Confirming the app
  is unchanged in every case; only its recovery codes follow B-3.
- **Password-less refusals count toward the window lock only**, never toward the ten, without the
  "someone has your password" email (section 2.7; the owner's decision on P-1).
- **One challenge table for every exchange**, each challenge tied to what the browser already
  proves and used once, success or not (section 2.6).
- **JSON routes for every passkey action; pages call the same functions.** Password-less sign-in
  is on the sign-in pages only (section 15).
- **`GET /me/mfa` and the answer to `POST /t/{slug}/auth/login` are unchanged**, since stage 2's
  tests pin them; passkeys have their own list, and a client asks `POST /t/{slug}/auth/mfa/options`
  which kinds to offer.
- **One answer for every refusal of a registration response**, a dead challenge included
  (section 3).
- **Removing the password works like changing it**: the other sessions end, the current one is
  rotated, reset links go, an email is sent (section 5.1). An account without a password keeps a
  passkey (`409 passkey_required`).
- **An invitation accepted with a passkey makes no session**, as with a password; its recovery
  codes are in the answer (section 5.3).
- **The removed `WEBAUTHN_*` settings are named in a start-up warning**, as F2's setting is
  (section 2.13).
- **Options routes write no audit event**: they change nothing about the account. The step-up
  event names its method for a passkey only, so the event of a code step-up stays as it is.
- **Session replaced (F1) stays `session.revoked` with reason `replaced`** (section 8).

## 14. The owner's decisions on the Phase 0 audit

| Item | Decision | Where |
|---|---|---|
| B-1 | `oidc_service_session_usable()` uses `user_has_second_factor()` like the other places | 2.3, 9 |
| B-2 | Removing a factor downgrades only the sessions that used it; a test proves that removing the app leaves a passkey session untouched | 2.4, test 7 |
| B-3 | Recovery codes come with the first second factor of any kind, are kept when factors are added or replaced, and go only with the last factor or an administrator's reset | 2.8, test 8, section 12 |
| B-4 | Credential ids unique within an organisation | 9, test 12 |
| B-5 | The `WEBAUTHN_*` settings are removed; the relying party comes from the issuer setting; `config.test.ts` lines 94 to 100 change | 2.1, 2.13 |
| B-6 | A separate set of headers for passkey pages | 2.9, test 26 |
| B-7 | Checked at install; the metadata service off; no outbound call | 2.2, test 14 |
| B-8 | Closed in Phase 0 (decision 123) | — |
| B-9 | The coverage gate set in Phase 0 (decision 119); new race paths get deliberate tests | 11 |

## 15. Open, not built

- Password-less sign-in on the JSON API. A passkey-only account reaches the JSON API with the
  session cookie that a product's sign-in pages set. Proposal: `POST /t/{slug}/auth/passkey/options`
  and `/login`, with a challenge cookie, when a front end needs them.
- Mobile sign-in and user import (Stage 4b).
- The first slop audit (after this stage merges).
- Attestation checks for organisations that require certified authenticators. They need the FIDO
  metadata, which needs an outbound call or a bundled copy.
- Passkey autofill (conditional mediation) and hints.
- Account pages for the authenticator app; it is managed through the JSON API and the enrollment
  page.
- **P-1 (decided, 24 December 2026).** Anyone who knows one of a user's credential ids can send
  refused assertions to the passkey sign-in page. They count toward the per-window lock only, never
  toward the ten (section 2.7). Failures after a correct password count as wrong second factors, as
  before. What remains: such a person can keep the account locked for a window at a time, as anyone
  who knows an email address can with wrong passwords (stage 1).
- **P-2 (decided, 24 December 2026).** A passkey disabled for its sign count ends the sessions made
  with it and their product grants, as removing it would (section 2.4).
- **P-3.** Changing `APP_ORIGIN` makes every passkey unusable (section 2.1). Proposal: say so in
  the install guide (stage 6).
- **P-4.** A passkey with a self attestation is refused (section 2.2). Proposal: if a real device
  is refused with reason `attestation`, accept the format `packed` when it holds no certificate: it
  is verified with the passkey's own key, and nothing is fetched. To be checked on real devices in
  the internal trial.
- **Real devices.** Every passkey test uses Chromium's virtual device. In the internal trial, before
  any customer uses passkeys: a real Android phone, an iPhone, Windows Hello and a security key.
- **P-5 (decided, 24 December 2026).** Removing a blocked password lifts the block, when fresh step-up
  with a passkey confirmed the removal (section 5.1, decision 136).
- A browser without the WebAuthn JSON functions cannot use passkeys on the pages (section 2.9).
