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

## Still open

| Item | Needed by |
|---|---|
| Which product connects first, and the list of products with their stacks | Product sign-in stage |
| Spec for cross-product login-log monitoring | Before the admin console stage |
| Production SMTP email provider account (for hosted mode) | Hosted staging / pilot |
| Always-on production host; backup and restore drill | Pilot |
| Legal role under the DPDP rules, data-processing agreement | Pilot |
| Independent security test | Before the first real customer |
| Break-glass recovery when an organisation's only owner is locked out | Stage 2 |
