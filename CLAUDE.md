# Rules for every agent working in this repository

This is `whh-auth-iam`, a commercial identity and access service. A mistake here lets someone
sign in as another person. Correctness comes before speed. These rules apply in every session,
with or without a stage brief. A stage brief may add rules; it never removes these.

## Memory: start and end of every session

You remember nothing from earlier sessions. The repository is your memory.

**At the start of every session**, before any other work:

1. Read this file, then `docs/STATE.md`.
2. Read the brief named in `docs/STATE.md`, and `docs/ROADMAP.md` for scope.
3. Run `git status` and `git log -5` and check they match `docs/STATE.md`. If they do not, stop
   and tell the owner what differs.
4. Tell the owner in a few lines where the work stands and what you will do next.

**During the session:**

- After every build item, and before every commit, update `docs/STATE.md`: last commit, tests,
  item states, next step, uncommitted work, questions waiting for the owner.
- When the owner gives an approval or a standing permission, add it to "Approvals in force" in
  `docs/STATE.md` in the same commit as the work it covers.

**Before you stop**, for any reason:

- Update `docs/STATE.md` so a new agent can continue without asking anything, and commit it.
- If work is uncommitted, say so in `docs/STATE.md` and in your last message.

For questions about scope or future stages, answer from `docs/ROADMAP.md`. For the reason behind
an earlier choice, look in `docs/DECISIONS.md`.

## Security rules

1. Every database access goes through `withTenant()` / `withAuth()`, or a pre-context helper
   named in README rule 1. The organisation comes from the session, the challenge or grant row,
   or the `/t/{slug}` path. Never from a body, query or header.
2. Nothing secret is ever logged, returned (except where a contract says "shown once") or stored
   in audit metadata: passwords, codes, recovery codes, tokens, cookies, secrets, keys.
3. No hand-written cryptography or protocol code. Use `packages/core`, `node:crypto`, and
   certified libraries (`oidc-provider`). Never sign, parse or validate tokens by hand. This
   applies to tests and test helpers too.
4. No switch, flag or setting that turns a security check off.
5. No outbound network calls except SMTP through nodemailer. The no-outside-calls check must pass.
6. Audit writes: success last in the transaction, failures after it. Counters outside the
   request transaction. Every action name comes from the event catalogue.

## Change rules

7. Schema changes go in a new migration. Never edit an applied migration. Every new tenant table
   gets `tenant_id`, composite foreign keys, forced row level security, and coverage in
   `db/tests/rls_isolation.sql`'s structural check plus cross-organisation data checks in a SQL
   test file (`rls_isolation.sql` or the stage's own file, such as `stage3_tables.sql`).
8. Write the test first and see it fail. Prove a test catches the fault by breaking the code
   once, then restore it.
9. Never weaken, skip or delete an existing test. Before changing one, stop and ask the owner,
   unless "Approvals in force" in `docs/STATE.md` covers that exact kind of change.
10. Do not add security rules, features or abstractions that the brief does not ask for. Record
    gaps with a proposal instead.
11. Write the least code that meets the contract. No speculative options, no unused exports, no
    duplicated logic, no commented-out code.
12. Time is injectable. No test sleeps.

## Dependencies and tools

13. No new runtime dependency unless unavoidable. If one is needed: ask the owner first, pin the
    exact version, confirm a permissive licence, add it to the allowlist in
    `scripts/check-no-egress.mjs` with the reason, and record it in `docs/DECISIONS.md`.
14. Do not install plugins, skills, hooks or global tools on the owner's machine, and do not add
    any to this repository, without the owner's approval.
15. Never ask for, read or use production secrets, keys or server credentials.

## Working rules

16. Before every commit, run `npm test` and `npm run test:db` in full. Commit only on green.
17. Commit after each build item, with its tests. Never merge to `main` yourself.
18. Report what you ran and its output. Never report something as passing that you did not run in
    this session. State plainly what was not done or not verified.
