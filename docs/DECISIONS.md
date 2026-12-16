# Decisions

Short record of what was decided and why. Add to it; do not rewrite history. Newest at the bottom.

| # | Decision | Why |
|---|---|---|
| 1 | Build our own service. Do not adopt Keycloak, Zitadel, authentik or Authelia. | The owner wants a product to own, bundle and install at client sites with no licence conditions. |
| 2 | The sign-in protocol (OIDC) comes from a certified open-source library. It is never hand-written. | Protocol mistakes are easy to make and let an attacker log in as someone else. |
| 3 | Any standard authenticator app works from day one. Our own app is a later stage. | The codes are a standard (RFC 6238), so nothing waits on our app. |
| 4 | One person belongs to one organisation. Login happens at the organisation's address, `/t/{slug}`. | Simpler and safer isolation. Cost: a person in two organisations has two accounts. |
| 5 | TypeScript on Node 22, PostgreSQL 16. | One language for the team and the coding agents. |
| 6 | Password plus one-time code first. Passkeys after launch. | Passkeys resist phishing, but codes work with everything today. |
| 7 | One codebase, two deployment modes: `hosted` (many organisations, online) and `local` (one organisation on a client's own server, no internet). | Some clients require a locally installed, secured system. |
| 8 | Shipped code makes no outbound network calls unless a line is explicitly approved. `scripts/check-no-egress.mjs` enforces it. | Required for local mode, and it keeps hosted mode honest. |
| 9 | The audit chain uses a locked per-tenant head row and its own gap-free counter. Timestamps are hashed as integer microseconds. | The original design forked under concurrent writes and could not be re-verified from another time zone. Both were reproduced, fixed and tested. |
| 10 | `sessions` and `mfa_challenges` are behind row level security. The only pre-login lookup is through `auth_session_lookup()` and `auth_challenge_lookup()`. | Originally the runtime role could read every organisation's sessions. |
| 11 | Failure audit events and rate-limit counts are written in their own transactions. | Written inside the request transaction, they were erased when the request failed. |
| 12 | Product sign-in (OIDC) moves ahead of the admin console in the build order. | Every product that needs MFA login, IAM and login-log monitoring will connect, so sign-in is the core. |
| 13 | No switch exists to turn MFA enforcement off in code. Tests that need a full session without MFA set the organisation's policy in the database. | A bypass switch in a security product eventually gets left on. |
| 14 | Product/package name set to `whh-auth-iam` in `package.json` and `README.md`. | Development repository at `github.com/AvinashBayya/whh_auth_iam`; moves to company account later. |
| 15 | Stage 1 HTTP stack: `fastify` 5.12.8, `zod` 4.6.7, `fastify-type-provider-zod` 7.0.0. | Exact versions pinned; strict schema validation at every boundary with `z.strictObject`. |
| 16 | Password hashing: `@node-rs/argon2` 2.2.2 (Argon2id). | Maintained Rust N-API binding with prebuilt binaries; avoids `argon2` and `@aspect-security/argon2`. |
| 17 | Email delivery: `nodemailer` 10.6.6 over SMTP; `EMAIL_PROVIDER=console` prints links in dev. | Supports hosted SMTP and local air-gapped or client-SMTP deployments. |
| 18 | Password blocklist: NCSC 100k list from SecLists filtered to entries >= 15 characters, committed at `apps/api/data/password-blocklist.txt`. | Zero runtime network dependency for password policy checks; matches minimum password length of 15. |
| 19 | The account lockout is "reserve, verify, then success or failure". The reservation is one guarded `UPDATE` on the user row that both checks the lock and counts the attempt (migration 002). Every factor uses it: password, one-time code, recovery code, step-up, current password. | Stage 1 audit H-2: the lock was read before the attempt was counted, so a burst of 40 concurrent wrong passwords was verified 40 times. |
| 20 | No handler takes a second pooled connection while its transaction is open. A rate limit that depends on the caller runs after the guards and before the handler's transaction. | Stage 1 audit H-1: `POST /invitations` did this and, with as many concurrent requests as the pool has connections, the service stopped answering for good. |
| 21 | A route is `full`-only unless it opts in to `enroll_only` sessions. The scope is worked out on every request from the database. A session with no second-factor check is refused once its user has a confirmed enrollment. | Stage 1 made the restriction an option each route had to remember (audit M-2). A session created before a second factor existed must not outlive it. |
| 22 | A secret that is not confirmed yet lives in its own table, `mfa_pending_enrollments` (migration 003), sealed under its own purpose. `mfa_enrollments` holds confirmed secrets only. | "A pending secret must never satisfy a login" is then true by construction: login and step-up never read the pending table, and a pending ciphertext copied into the confirmed table does not decrypt. |
| 23 | The third field of the secret-box authenticated data carries the purpose (`mfa-totp`, `mfa-totp-pending`), not an enrollment id. `packages/core/src/secret-box.ts` is used unchanged. | The stage 2 design binds tenant id, user id and purpose. |
| 24 | `DELETE /me/mfa` exists. It needs fresh step-up and is refused while the organisation's policy requires MFA. | The design says a user cannot remove their own MFA while the policy requires it, which implies they can when it does not. The owner may still remove this endpoint; nothing else depends on it. |
| 25 | Confirming an enrollment (first or replacement) revokes the user's other sessions. | The design only rotates the current session. A password-only session opened earlier would otherwise stay usable after the account gained a second factor. |
| 26 | A recovery-code login counts as a fresh second-factor check. Recovery codes are not accepted for step-up. | Otherwise a person who lost their authenticator could log in but never replace it without an administrator. |
| 27 | A pending enrollment must be confirmed within 15 minutes. | A forgotten half-finished enrollment should not stay confirmable for ever. |
| 28 | After an administrator resets a user's MFA, that user's next session follows the policy: `enroll_only` under the default policy, `full` if the organisation has switched the requirement off. | One rule for session scope everywhere (decision 21). |
| 29 | `iam recover-owner` prints a password reset link as its one-time setup link. It does not change the password itself, and needs `--email` when the organisation has more than one active owner. | The link proves nothing about who uses it, so it is kept short-lived and single use like any reset link; the command never guesses which owner. |
| 30 | The per-account forgot-password limit is silent: `202` as usual, no email. Only the per-address limit answers `429`. | A visible per-account limit would tell an attacker which addresses have accounts. |
| 31 | `STEP_UP_SECONDS` defaults to 300 (it was 900). | The stage 2 design fixes step-up freshness at 5 minutes. |
| 32 | Every second-factor failure at login has one answer, including a locked account. A stored secret that fails to decrypt is a `500`, not a failed code. | The first tells an attacker nothing. The second is damaged or tampered data and should be noticed, not counted as a typing mistake. |
| 33 | A correct password for an account with MFA gives its sign-in reservation back but does not clear counted failures. Only a completed login clears them. | Otherwise someone who knows the password could reset the count between code guesses. |
| 34 | Security decisions read an injected clock: the time step, challenge and token expiry, pending enrollment expiry, step-up freshness, account locks. Session expiry, rate-limit windows and the live-row test inside `auth_challenge_lookup()` stay on the database clock. | Tests must not sleep. The database functions are part of an applied migration and are the only allowed way to find a session or a challenge; a challenge is therefore dead at the earlier of the two clocks. |
| 35 | Stage 2 adds no runtime dependency. The enrollment response carries the `otpauth://` address; drawing the QR code is left to the web client. | Nothing was unavoidable. A QR library in the API would be a new dependency for something the browser can do. |
| 36 | Hosted-mode owner recovery is a written procedure (`docs/runbooks/owner-recovery.md`) run as the runtime role. Its SQL block is executed by acceptance test 24. | The design says to build nothing for hosted mode. A procedure that is never run rots; the test keeps it in step with the schema. |
| 37 | `buildApp()` accepts a log destination (`logStream`). It changes no behaviour. | Request logging is off under `NODE_ENV=test`, so the stage 1 log scan scanned nothing (audit M-3). The stage 2 scan reads the real request log at trace level. |
| 38 | A transaction that changes a user's sign-in state locks the user's row first. The transaction that completes the password step of a login goes on only if the stored hash is still the one that was checked and the user is still active; a rehash is written only under that lock. | Stage 2 review finding 1: a login that overlapped a password reset got a session the reset could not revoke, and a pending rehash put the old password back. One lock order also stops these requests blocking each other. |
| 39 | Rotating a session creates the new one only if it revoked a session that was still live. | Stage 2 review finding 1: a session ended by a logout while its own request was running came back as a new session. |
| 40 | The replay statement also requires the secret's nonce to be the one the code was matched against. | Stage 2 review finding 5: replacing an enrollment keeps the row id, so a code from the old secret, matched just before the replacement, still completed a login. |
| 41 | `POST /me/mfa/totp/start` checks for a confirmed enrollment again after it has written the pending row. | Stage 2 review finding 6: a start that overlapped the first confirmation left behind a pending secret that had needed no step-up. |
| 42 | One reset link is live per user: requests for a link take turns on the user's row, and using a link deletes every other unused link of that user. | Stage 2 review finding 7: requests at the same moment left several links valid, and each could be used. |
| 43 | The design questions raised by the stage 2 review (findings 2, 3, 4, 8, 9, 10) are not changed in stage 2. They are listed under "Still open" with a proposal each in `docs/STAGE-2-REPORT.md`. | None was rated Critical or High. Each changes something the stage 2 brief fixed (the lockout rule, the list of sensitive actions, the enrollment endpoint, the recovery command, mail transport), so the owner decides. |

## Still open

| Item | Needed by |
|---|---|
| Which product connects first, and the list of products with their stacks | Product sign-in stage |
| Spec for cross-product login-log monitoring | Before the admin console stage |
| Production SMTP email provider account (for hosted mode) | Hosted staging / pilot |
| Always-on production host; backup and restore drill | Pilot |
| Legal role under the DPDP rules, data-processing agreement | Pilot |
| Independent security test | Before the first real customer |
| Hosted-mode owner recovery: which second channel proves the request is the owner's, and how long to wait after notifying them (`docs/runbooks/owner-recovery.md`) | Hosted staging / pilot |
| Whether a user may remove their own MFA when the policy does not require it (`DELETE /me/mfa`, decision 24) | Before the admin console stage |
| The real client address behind a reverse proxy (`trustProxy`); today every per-address limit sees the proxy (stage 1 audit M-5) | Hosted staging |
| A cap on consecutive second-factor failures, and an email to the user after repeated failures that follow a correct password. Today four wrong codes per window never lock the account (stage 2 review finding 2) | Before the pilot |
| Whether inviting an administrator (or any invitation) needs fresh step-up (stage 2 review finding 3) | Before the admin console stage |
| Whether starting a first enrollment needs the current password (stage 2 review finding 4) | Before the pilot |
| Whether `iam recover-owner` should also clear the owner's password, so that only the printed link can be used (stage 2 review finding 8; changes decision 29) | Before the first local installation |
| Whether SMTP must use TLS (`requireTLS`), with or without an opt-out for a local relay (stage 2 review finding 9) | With the production email provider |
| Whether recovery-code hashes should be bound to the organisation and the user. Needs a change in `packages/core` and a re-issue of codes (stage 2 review finding 10) | Not urgent |
