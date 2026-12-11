# whh-auth-iam — IAM and MFA service

A sign-in service for our products: organisations, users, password plus one-time-code login,
sessions and an audit log. One codebase runs either hosted online for many organisations or
installed on a client's own server with no internet.

The product name is a placeholder until it is chosen.

## Status

Stage 1 (accounts and login) is complete. Stage 2 adds TOTP MFA enrollment, verification, recovery codes, and password reset.

| Stage | What | State |
|---|---|---|
| 0 | Foundation: repository, database, tests, CI | Done |
| 1 | Accounts and login | Done |
| 2 | Second factor (codes, recovery, password reset) | Next |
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
npm run test:acceptance  # run Stage 1 acceptance tests only
```

The Docker database listens on port 5433, so it does not clash with another PostgreSQL on 5432.
Set `IAM_DB_PORT` to use a different port (for both `db:up` and `test:db`).

`npm run test:db` drops and recreates a database called `iam_test` on every run. To use a
PostgreSQL that is not the Docker one, set `OWNER_DATABASE_URL` to an owner role that can create
databases and roles.

## Layout

```
db/migrations/     schema, row level security, audit chain, grants
db/tests/          SQL isolation tests
packages/core/     one-time codes, secret encryption, recovery codes, config validation
apps/api/src/db/   tenant transactions, session lookup, audit and rate-limit helpers
apps/api/tests/    integration tests against a real database
scripts/           migration runner, database test runner, no-outside-calls check
docs/              decisions, API contracts, stage reports, original research
```

## Rules that are not negotiable

1. Every database access goes through `withTenant()`. The organisation comes from the session or
   the path, never from the request body.
2. Tenant isolation tests pass before any feature is merged.
3. Secrets never appear in code, logs, audit metadata or chat.
4. No outbound network calls without an approved line. See `scripts/check-no-egress.mjs`.
5. The sign-in protocol is never hand-written.
6. A contract in `docs/api/` is changed before the code that departs from it.

## Where to read next

- `docs/DECISIONS.md` for what was decided and what is still open
- `docs/api/stage-1-contract.md` for the next piece of work
- `docs/STAGE-0-REPORT.md` for what was fixed and how it was tested
- `docs/research/` for the original research pack (reference only)
