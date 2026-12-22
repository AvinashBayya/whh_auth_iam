# Working state

This file is the memory between agent sessions. Any agent, in any tool, reads it at the start of
a session and updates it after every build item and before it stops. Keep it short and current:
replace old content, do not append a diary. History lives in git, `docs/DECISIONS.md` and the
stage reports.

Last updated: 2026-12-21, Claude Opus 5.5 in Claude Code (VS Code extension).

## Where the work is

| Field | Value |
|---|---|
| Stage | Between stages. Stage 3 is merged into `main` (pull request #3, merge commit `98eaa7d`, 21 December 2026). Stage 4a has not started |
| Brief | None. The owner has not given the Stage 4a brief yet |
| Branch | `housekeeping`: this file and `.gitignore`, with a pull request to `main` that the agent does not merge |
| Last commit | The commit that adds this version: "chore: after Stage 3 merged, working state and ignored agent worktrees". Before it: `98eaa7d` Merge pull request #3 from AvinashBayya/stage-3 |
| Pushed? | `main` is at `98eaa7d`. This branch is pushed with this commit |
| Tests on last commit | `npm test` exit 0 (7 unit suites, no-outside-calls check on 55 files, type check). `npm run test:db` exit 0: 19 files, 227 of 227 tests, 5 SQL tests passed, catalogue check: 55 chain/action pairs, all in the catalogue |

## Stage 3: merged

Report: `docs/STAGE-3-REPORT.md`. Contract: `docs/api/stage-3-contract.md`. Decisions 72 to 113.
All 36 acceptance tests pass. The last CI runs on the pull request (50804533621 and 50804544360,
on `20e2395`) passed every step, the superuser-owner step included.

## Next step

Waiting for the owner's Stage 4a brief. Do not start Stage 4a work without it. When it arrives,
start a new branch from `main` and follow the brief phase by phase.

## Uncommitted work

None. `docs/prompts/` is the owner's brief folder and is never committed. Agent worktrees under
`.claude/worktrees/` are ignored by `.gitignore`.

## Waiting for the owner

- The Stage 4a brief.

## Approvals in force

None. The Stage 3 approvals and standing permissions ended when Stage 3 merged; each change they
covered is listed in `docs/STAGE-3-REPORT.md` ("Existing tests that were changed"). Until the
owner gives new ones, every change to an existing test needs the owner's approval first
(CLAUDE.md rule 9).

What Stage 3 settled stays, with its tests: D-1 and D-2, automatic `offline_access` consent for
first-party applications, the unused `oidc_clients` table (A-5), and the M-3 route checks
(contract and `docs/DECISIONS.md`). Changing those tests is a change to an existing test like any
other.

## Kept outside the repository

- The Stage 3 reviewer's proofs: `D:\iam-service-stage0\stage3-review-proofs\review.proofs.test.ts`
  on the owner's machine, moved there when the reviewer's worktree was removed. Written against
  `b47062b` and re-run on `27d5cc9`. To run it: copy it into `apps/api/tests/`, then
  `TEST_DB=iam_test_rev node scripts/db-test.mjs --only=review.proofs.test.ts`. Each passing test
  is a weakness that still exists. It is not part of the repository.

## Known open items carried from Stage 3

- G-1 to G-5, and running servers learning of a key rotation only at restart: contract section 16.
- G-6 to G-10, the independent review's findings F1 to F5 (two Medium, three Low): contract
  section 16, decision 112.
- G-5 is also explained to product developers in `docs/integration/connect-a-product.md`.
- A production install must never run the service or the operator commands as a database
  superuser: the owner's decision, for stage 6, with a proposal (decision 113).
- The library keeps the sign-out form token in its session record (`state.secret`) while the
  question is open: decision 109.
- The audit export's hash has no key, so a file rewritten from a line onwards, or cut short at
  its end, checks as intact: decision 105 (signed exports are on the roadmap for stage 6).
- Mutations that survived: M10 in item 9 (an attribution guard that cannot be reached) and N1 in
  item 10 (`user:read` and `audit:read` are held by the same roles): decisions 104 and 105.
- The guide's Python example was run once locally, not in CI (decision 107). The real-browser
  check (headless Chrome) was run locally only, Chrome only (decision 108).
- Test runner: one `DROP DATABASE ... WITH (FORCE)` permission error seen once (autovacuum); a
  rerun passed.
