# Stage 0 report: foundation

Date: 10 December 2026. Tested on PostgreSQL 16.15 and Node 22.23.

## Result

Stage 0 is complete. From a clean copy of the repository, `npm ci`, `npm test` and
`npm run test:db` all pass.

| Check | Result |
|---|---|
| Unit tests: one-time codes against every RFC 4226 and RFC 6238 vector (SHA-1, SHA-256, SHA-512), Base32, secret encryption, recovery codes | Pass |
| Config validation tests | Pass |
| No-outside-calls check | Pass (7 source files, 1 runtime dependency) |
| TypeScript type check, strict | Pass |
| Migration applied by a non-superuser owner | Pass |
| Migration applied by a superuser | Pass |
| SQL isolation tests, 11 groups | Pass |
| SQL audit tamper tests (edited row, deleted row) | Pass |
| Integration tests as the runtime role, 13 tests | Pass |
| Dependency audit | 0 vulnerabilities |

Not run here: `docker compose` (no Docker daemon in the build environment) and the GitHub Actions
workflow (no repository yet). Both files are written to match the commands that were run by hand.
Treat the first CI run as their test.

## What was fixed

| Problem found in the research pack | Fix | How it is tested |
|---|---|---|
| Audit chain forked under concurrent writes (15 forks in 4,800 events) | Each tenant has a locked chain-head row and a gap-free `chain_seq` | 4,800 events from 16 clients: 0 forks, chain verifies. Also an integration test with two tenants interleaved |
| Audit hash depended on the session time zone | Timestamp hashed as integer microseconds; fields hashed as a JSON array | Chain verifies under UTC, Asia/Kolkata and America/Los_Angeles |
| No way to check the chain | `audit_verify_chain()` returns the first broken position | `db/tests/audit_tamper.sql`: an edited row and a deleted row are each reported at the right position |
| Failure audit events vanished when the request rolled back | `withTenant(…, { auditOnFailure })` and `recordAudit()` write after the rollback | Integration test: success event gone, failure event kept |
| Runtime role could read every tenant's sessions | Row level security on `sessions` and `mfa_challenges`; lookup only through two owner-run functions | With no tenant set, 0 rows; lookup returns only the live row for an exact token hash |
| Isolation test could not run on a managed database | Migration grants the owner the right to switch into the runtime role, with a clear warning if it cannot | Run as a non-superuser owner; warning path tested with an owner that did not create the role |
| A one-character secret produced login codes from an empty key | Impossible Base32 lengths and empty keys are rejected | Unit tests |
| Passkey domain check accepted `evilexample.org` for `example.org` | Match on a dot boundary | Unit tests |
| About 1 in 800 valid random keys rejected as a "placeholder" | Placeholder wording applies only to values that are not 32 bytes | Unit tests with keys containing `xxx` and `TODO` |
| TypeScript reference compiled under one setting only | Rewritten as real modules, strict, Node-native module resolution | Type check in CI |
| Two TOTP engines, three `package.json` files, no folders | One engine, one layout; the old engine is removed | — |

## What was added

- `rate_limit_hit()` in the database and `rateLimitHit()` in code, counted outside the request
  transaction. Tested: hits still count when the request rolls back.
- `sessions.scope` (`full` or `enroll_only`), needed for "MFA required but not set up yet".
- `email_verification_tokens`, and a `pending` status for a new organisation.
- One pending invitation per email per organisation.
- `DEPLOYMENT_MODE` (`hosted` or `local`) in config.
- A migration runner that records what ran, and a database test runner that needs only Node, so
  it works the same on Windows, Linux and CI.
- The stage 1 contract, `docs/api/stage-1-contract.md`.

## Changes after independent verification

A second run on Windows (Node 24, `postgres:16-alpine`) passed every check and reported four gaps.
Three are closed:

- The tamper check is now an automated test, `db/tests/audit_tamper.sql`.
- CI now also runs the suite with a superuser owner, and checks the warning path for an owner that
  did not create the runtime role.
- The local database moved to port 5433 (`IAM_DB_PORT`), because 5432 is often taken by another
  PostgreSQL.

One is deferred: `packages/core` is plain JavaScript and is not type-checked. It is converted to
TypeScript in stage 1, when the API starts importing it.

## Known limits

- The no-outside-calls check is static. It reads source and dependencies; it does not watch the
  network. The runtime test comes with the offline installer.
- Behaviour behind a connection pooler has not been tested. The code uses only transaction-local
  settings, which is the pattern that is safe there, and one integration test checks that the
  tenant setting does not leak between pooled connections in the application's own pool.
- A database superuser can still disable the audit triggers and rewrite history. The chain detects
  edits, but a full rewrite needs the external anchor planned for the hardening stage.
- An audit insert holds the tenant's chain lock until its transaction ends. Follow rule 4 at the
  top of `apps/api/src/db/tenant-db.ts`.
