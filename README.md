# whh-auth-iam — IAM and MFA service

A sign-in service for our products: organisations, users, password plus one-time-code login,
sessions and an audit log. One codebase runs either hosted online for many organisations or
installed on a client's own server with no internet.

The product name is a placeholder until it is chosen.

## Status

Stage 2 (second factor, recovery and password reset) is built and under review on the `stage-2`
branch. See `docs/STAGE-2-REPORT.md`.

| Stage | What | State |
|---|---|---|
| 0 | Foundation: repository, database, tests, CI | Done |
| 1 | Accounts and login | Done |
| 2 | Second factor (codes, recovery, password reset) | In review |
| 3 | Product sign-in (OIDC) | |
| 4 | Admin console | |
| 5 | Our authenticator app | |
| 6 | Hardening, offline installer, pilot | |

## Run the tests

Needs Node 22.18 or newer, and Docker for the local database.

```
npm ci
npm test            # unit tests, no-outside-calls check, type check
npm run db:up       # start PostgreSQL 16 in Docker
npm run test:db     # fresh test database, migration, isolation, integration & acceptance tests
npm run test:acceptance         # Stage 1 acceptance tests only
npm run test:acceptance:stage2  # Stage 2 acceptance tests only
npm run test:browser            # real browsers: Chromium and Firefox through Playwright (passkeys: Chromium)
```

`npm run test:browser` needs the two browsers once: `npx playwright install chromium firefox`
(about 1.4 GB, in `%LOCALAPPDATA%\ms-playwright` on Windows; decision 125 says how to remove them).

The Docker database listens on port 5433, so it does not clash with another PostgreSQL on 5432.
Set `IAM_DB_PORT` to use a different port (for both `db:up` and `test:db`).

`npm run test:db` drops and recreates a database called `iam_test` on every run. To use a
PostgreSQL that is not the Docker one, set `OWNER_DATABASE_URL` to an owner role that can create
databases and roles.

## Commands on the server

```
npm run bootstrap -- --org-name "Acme" --slug acme --email owner@acme.example   # local mode, once
npm run recover-owner -- --slug acme [--email owner@acme.example]               # local mode only
npm run unlock-user -- --slug acme --email user@acme.example                    # local mode only
```

Product sign-in (stage 3) needs signing keys before the server will start. Once, as the operator
(with `MIGRATION_DATABASE_URL` set): `node apps/api/src/cli/iam.ts keys init`. Without an active
key `npm start` stops with a message that names the command. Applications, roles and keys are
managed with `node apps/api/src/cli/iam.ts app …` and `… keys …` (`docs/api/stage-3-contract.md`
section 8).

`recover-owner` is for an organisation whose only owner has lost both the authenticator and the
recovery codes. It refuses to run unless `DEPLOYMENT_MODE=local`. For a hosted deployment follow
`docs/runbooks/owner-recovery.md`.

`unlock-user` prints a one-time password reset link for a user who cannot receive one by email,
for example one whose password stopped working after ten wrong codes. It changes nothing else
and never touches the second factor. It also refuses to run unless `DEPLOYMENT_MODE=local`.
After a third block in a row, a link the user asks for by email no longer helps: this command,
or an owner or admin of the organisation (`POST /users/{id}/unlock`), issues the link.

## Layout

```
db/migrations/     schema, row level security, audit chain, grants
db/tests/          SQL isolation tests
packages/core/     one-time codes, secret encryption, recovery codes, config validation
apps/api/src/db/        tenant transactions, session and challenge lookup, audit and rate-limit helpers
apps/api/src/http/      guards (scope, CSRF, step-up), errors, cookies, request schemas
apps/api/src/routes/    one file per group of endpoints
apps/api/src/security/  passwords, lockout, second-factor storage, the clock
apps/api/src/cli/       the `iam` command: bootstrap, recover-owner
apps/api/tests/         integration and acceptance tests against a real database
scripts/           migration runner, database test runner, no-outside-calls check
docs/              decisions, API contracts, stage reports, runbooks, original research
```

## Rules that are not negotiable

1. Every database access goes through `withTenant()` or `withAuth()`. The organisation comes from
   the session, the challenge row or the path, never from a body, query string or header.
   The exceptions are the few queries that must run before an organisation is known. They are all
   in `apps/api/src/db/`, none of them reads a table that holds an organisation's data, and no
   other code may use the connection pool directly:
   `findTenantBySlug()`, `hasAnyTenant()`, `isDbReady()`, `rateLimitHit()`, `rateLimitReached()`, the
   `auth_session_lookup()` call and the organisation status check inside `withAuth()`, and the
   `auth_challenge_lookup()` call in `findChallenge()`. `recordAudit()` opens its own transaction
   and sets the organisation the same way `withTenant()` does. Stage 3 adds, in
   `apps/api/src/db/oidc-records.ts`: the storage of the sign-in library's records, which is found
   by a hashed code, token or cookie before any organisation is known and goes only through the
   table's own functions (`oidcRecordUpsert()`, `oidcRecordFind()`, `oidcRecordFindByUid()`,
   `oidcRecordConsume()`, `oidcRecordDestroy()`, `oidcRecordRevokeGrant()`, and
   `oidcGrantOwner()`, which says whose grant a code or token belongs to, and `oidcSourceOwner()`,
   which says whose a code or token is, for the audit of a refused request), and two reads of
   platform-wide tables that hold no organisation's data (`findApplicationByKey()`,
   `loadSigningKeys()`). Stage 4a adds `runtimeRoleProblems()` in
   `apps/api/src/db/runtime-role.ts`: once, at startup, it reads from the system catalogue what the
   service's own role is (F5); for F1, `oidcSessionOwner()` in `oidc-records.ts`, which says whose
   service session a library session is behind, read before a sign-out ends it, and
   `endReplacedSession()` in `apps/api/src/db/sessions.ts`, which, inside the new session's
   `withTenant()` transaction, finds the session the browser held with `auth_session_lookup()`,
   ends it in that session's own organisation, and sets the transaction's organisation back. The
   operator commands for
   applications, signing keys and prune (stage 3) connect as the database owner role with
   `connectAsOwner()`, never with the pool, and never in the server.
2. Tenant isolation tests pass before any feature is merged.
3. Secrets never appear in code, logs, audit metadata or chat.
4. No outbound network calls without an approved line. See `scripts/check-no-egress.mjs`.
5. The sign-in protocol is never hand-written.
6. A contract in `docs/api/` is changed before the code that departs from it.

## Where to read next

- `docs/DECISIONS.md` for what was decided and what is still open
- `docs/api/stage-1-contract.md` and `docs/api/stage-2-contract.md` for what the API does
- `docs/STAGE-2-REPORT.md` for what stage 2 built, how it was tested and what is not done
- `docs/STAGE-1-AUDIT.md` for the review of stage 1 that preceded it
- `docs/runbooks/` for procedures done by hand
- `docs/STAGE-0-REPORT.md` for what was fixed and how it was tested
- `docs/research/` for the original research pack (reference only)
