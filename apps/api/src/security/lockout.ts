// Account lockout shared by every factor (password, one-time code, recovery code).
//
// The order is always: reserve -> verify -> success | failure. The reservation is one UPDATE
// that takes the user's row lock, so "is the account locked?" and "count this attempt" cannot
// be separated by a concurrent request. Each function below runs in its OWN committed
// transaction, so a failed request still counts (rule 4). Never call them from inside another
// open transaction (tenant-db.ts rule 5). The ...InTx functions are the exception: they are the
// success half and run inside the caller's transaction.
//
// Two limits live here, on the same row and in the same statements:
//
//  1. Per window (stage 1): RL_LOGIN_FAILS_PER_ACCOUNT failures of any factor within
//     RL_LOGIN_WINDOW_SECONDS lock the account for 15 minutes, doubling up to 24 hours.
//  2. Per password (stage 2 review, finding 2): SECOND_FACTOR_MAX_FAILURES wrong second
//     factors AT LOGIN in a row, across every window and every challenge, mean the password is
//     known to someone who does not have the second factor. From then on the password is refused
//     and no second factor is checked, until the user completes a password reset by link.
//     Only a completed second-factor sign-in sets this count back to zero: not a correct
//     password, not a step-up, not a password change. A password reset lifts the block but
//     does not hand back ten attempts (second review, R2-2), and each block leaves fewer
//     (third review, R3-2): the first reset after a block leaves 3 attempts, the second 1. From
//     the third block on, a link the user asked for by email no longer lifts the block: only a
//     link issued by an owner or admin of the organisation, or by the operator, does. That
//     history too is forgotten only by a completed second-factor sign-in.
//     The first wrong login code that follows a correct password is reported to the user by
//     email, at most once per account per NOTICE_INTERVAL_SECONDS.
//
// A code at STEP-UP is outside both limits (second review, R2-3; third review, R3-4). A session
// cookie is enough to try one, so a wrong one is not evidence about the password and must not be
// a way to lock the account's owner out. Its only limit is on the session
// (flows/step-up.ts). attemptStepUp() below counts nothing on the account.
//
// A password is verified between the reservation and the outcome, with no transaction open
// (Argon2id is slow on purpose). A second factor is different: comparing a code is fast, so
// attemptSecondFactor() reserves, compares and counts a wrong code in ONE committed transaction,
// under the user's row lock. Codes sent at the same moment are therefore compared one after
// another, and the eleventh wrong one is never compared at all.
import type { PoolClient } from "pg";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { withTenant } from "../db/tenant-db.ts";

const BASE_LOCK_SECONDS = 900;
const MAX_LOCK_SECONDS = 86400;

/**
 * Second-factor failures in a row after which the password is treated as compromised. Not
 * configurable: there is no setting that weakens or switches off a second-factor check.
 */
export const SECOND_FACTOR_MAX_FAILURES = 10;

/** Second-factor attempts left by the reset that follows the first block since a completed sign-in. */
const ATTEMPTS_AFTER_FIRST_RESET = 3;
/** ... and by every later one. */
const ATTEMPTS_AFTER_LATER_RESET = 1;
/**
 * From this many blocks with no completed second-factor sign-in in between, a link the user
 * asked for by email does not lift the block (third review, R3-2).
 */
export const BLOCKS_BEFORE_UNLOCK_REQUIRED = 3;

/** Who caused a password reset link to exist (password_reset_tokens.issued_by). */
export type ResetLinkIssuer = "email" | "admin" | "operator";

/** While the "someone has your password" email is being sent, nobody else sends it. */
const NOTICE_CLAIM_SECONDS = 300;

/** At most one "someone has your password" email per account in this long. */
const NOTICE_INTERVAL_SECONDS = 86_400;

/**
 * `second_factor`: a WRONG code or recovery code at login, after a correct password. The only
 *   factor that counts toward limit 2.
 * `overtaken`: a code that was right when it was compared but could not be used after all
 *   (replayed, or another request got there first). It is not a guess at the code and says
 *   nothing new about the password, so it counts toward limit 1 only. Otherwise one right code
 *   sent many times, by a retrying client or on purpose, would block the account.
 * `passwordless`: a refused sign-in with a passkey alone. No password was given, so it says
 *   nothing about the password: limit 1 only (stage 4a, the owner's decision on P-1).
 */
export type Factor = "password" | "second_factor" | "overtaken" | "passwordless";

type Limits = Pick<AppConfig["rateLimits"], "loginFailsPerAccount" | "loginWindowSeconds">;

/** `locked`: the window limit. `password_reset_required`: the password is treated as compromised. */
export type RefusalReason = "locked" | "password_reset_required";
export type Reservation = { reserved: true } | { reserved: false; reason: RefusalReason };

/** What counting a failure did. Each is reported by exactly one call, so the user is told once. */
export type FailureResult = {
  /** The lock length, when this failure locked the account. */
  lockedSeconds: number | null;
  /** TRUE when this failure was the one that made the password count as compromised. */
  passwordResetNowRequired: boolean;
  /** Which block that was, counted from the last completed second-factor sign-in. NULL otherwise. */
  blockNumber: number | null;
  /**
   * TRUE when a wrong second factor followed a correct password and the user has not been told
   * in the last 24 hours. Whether THIS request tells them is decided by claimPasswordKnownNotice().
   */
  passwordKnownNoticeDue: boolean;
};

const NOTHING_COUNTED: FailureResult = { lockedSeconds: null, passwordResetNowRequired: false, blockNumber: null, passwordKnownNoticeDue: false };

async function reserveInTx(
  db: PoolClient, tenantId: string, userId: string, limits: Limits, now: Date, factor: Factor,
): Promise<Reservation> {
  // A single-table guarded UPDATE: a concurrent caller blocks on the row, then re-checks the
  // WHERE clause and recomputes SET against the committed row.
  const expired = `(auth_attempts_window_start IS NULL
                    OR auth_attempts_window_start + make_interval(secs => $4::int) <= $3::timestamptz)`;
  const r = await db.query(
    `UPDATE users
        SET auth_attempts = CASE WHEN ${expired} THEN 1 ELSE auth_attempts + 1 END,
            auth_attempts_window_start = CASE WHEN ${expired} THEN $3::timestamptz ELSE auth_attempts_window_start END
      WHERE id = $1 AND tenant_id = $2
        AND password_reset_required_at IS NULL
        AND (locked_until IS NULL OR locked_until <= $3::timestamptz)
        AND (${expired} OR auth_attempts < $5::int)
        AND ($6::boolean IS NOT TRUE OR second_factor_failures < $7::int)
     RETURNING id`,
    [userId, tenantId, now, limits.loginWindowSeconds, limits.loginFailsPerAccount,
      factor === "second_factor", SECOND_FACTOR_MAX_FAILURES],
  );
  if (r.rowCount === 1) return { reserved: true };
  const cur = (await db.query<{ required: boolean }>(
    "SELECT password_reset_required_at IS NOT NULL AS required FROM users WHERE id = $1 AND tenant_id = $2",
    [userId, tenantId],
  )).rows.at(0);
  return { reserved: false, reason: cur?.required ? "password_reset_required" : "locked" };
}

async function countFailureInTx(
  db: PoolClient, tenantId: string, userId: string, limits: Limits, now: Date, factor: Factor,
): Promise<FailureResult> {
  const cur = (await db.query<{ failed_login_count: number; auth_attempts: number }>(
    "SELECT failed_login_count, auth_attempts FROM users WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE",
    [userId, tenantId],
  )).rows.at(0);
  if (!cur) return NOTHING_COUNTED;
  const fails = cur.failed_login_count + 1;
  const lock = cur.auth_attempts >= limits.loginFailsPerAccount;
  const lockedSeconds = lock
    ? Math.min(BASE_LOCK_SECONDS * 2 ** Math.max(0, Math.floor((fails - 1) / limits.loginFailsPerAccount)), MAX_LOCK_SECONDS)
    : null;
  await db.query(
    `UPDATE users
        SET failed_login_count = $3,
            locked_until = CASE WHEN $4::int IS NULL THEN locked_until ELSE $5::timestamptz + make_interval(secs => $4::int) END,
            auth_attempts = CASE WHEN $4::int IS NULL THEN auth_attempts ELSE 0 END,
            auth_attempts_window_start = CASE WHEN $4::int IS NULL THEN auth_attempts_window_start ELSE NULL END,
            second_factor_failures = second_factor_failures + $6::int,
            updated_at = now()
      WHERE id = $1 AND tenant_id = $2`,
    [userId, tenantId, fails, lockedSeconds, now, factor === "second_factor" ? 1 : 0],
  );
  if (factor !== "second_factor") return { ...NOTHING_COUNTED, lockedSeconds };
  // The failure that reaches the limit marks the password as compromised, and that is one more
  // block. One guarded UPDATE: of any number of callers exactly one is told it did so.
  const marked = await db.query<{ second_factor_blocks: number }>(
    `UPDATE users SET password_reset_required_at = $3::timestamptz, second_factor_blocks = second_factor_blocks + 1
      WHERE id = $1 AND tenant_id = $2
        AND password_reset_required_at IS NULL AND second_factor_failures >= $4::int
     RETURNING second_factor_blocks`,
    [userId, tenantId, now, SECOND_FACTOR_MAX_FAILURES],
  );
  // A wrong second factor at login means a correct password came first. The user is told, once
  // per interval. Nothing is written here: the slot is marked only after the email has been
  // sent (third review, R3-3).
  const notice = await db.query(
    `SELECT 1 FROM users
      WHERE id = $1 AND tenant_id = $2
        AND (password_known_notice_at IS NULL
             OR password_known_notice_at + make_interval(secs => $4::int) <= $3::timestamptz)`,
    [userId, tenantId, now, NOTICE_INTERVAL_SECONDS],
  );
  return {
    lockedSeconds,
    passwordResetNowRequired: marked.rowCount === 1,
    blockNumber: marked.rows.at(0)?.second_factor_blocks ?? null,
    passwordKnownNoticeDue: notice.rowCount === 1,
  };
}

/**
 * Take the right to send the "someone has your password" email, for a few minutes. Of any
 * number of requests at the same moment one gets it. Not given when the user was told within
 * the last NOTICE_INTERVAL_SECONDS. Its own committed transaction (rule 4).
 */
export async function claimPasswordKnownNotice(tenantId: string, userId: string, now: Date): Promise<boolean> {
  return withTenant(tenantId, async (db) => (await db.query(
    `UPDATE users SET password_known_notice_claimed_at = $3::timestamptz
      WHERE id = $1 AND tenant_id = $2
        AND (password_known_notice_at IS NULL
             OR password_known_notice_at + make_interval(secs => $4::int) <= $3::timestamptz)
        AND (password_known_notice_claimed_at IS NULL
             OR password_known_notice_claimed_at + make_interval(secs => $5::int) <= $3::timestamptz)
     RETURNING id`,
    [userId, tenantId, now, NOTICE_INTERVAL_SECONDS, NOTICE_CLAIM_SECONDS],
  )).rowCount === 1);
}

/**
 * Give the claim back. `sent` says whether the email was sent: only then is the 24-hour slot
 * used. If it was not, the next wrong code tries again.
 */
export async function settlePasswordKnownNotice(tenantId: string, userId: string, claimedAt: Date, sent: boolean): Promise<void> {
  await withTenant(tenantId, (db) => db.query(
    `UPDATE users
        SET password_known_notice_at = CASE WHEN $4::boolean THEN $3::timestamptz ELSE password_known_notice_at END,
            password_known_notice_claimed_at = NULL
      WHERE id = $1 AND tenant_id = $2 AND password_known_notice_claimed_at = $3::timestamptz`,
    [userId, tenantId, claimedAt, sent],
  ));
}

/**
 * Reserve one PASSWORD attempt. Not reserved means: the account is locked, or already has as
 * many unresolved attempts in this window as the limit allows, or its password is being treated
 * as compromised. Answer with the generic failure and verify nothing.
 */
export async function reserveAuthAttempt(tenantId: string, userId: string, limits: Limits, now: Date): Promise<Reservation> {
  return withTenant(tenantId, (db) => reserveInTx(db, tenantId, userId, limits, now, "password"));
}

export type SecondFactorAttempt =
  /** Nothing was compared: locked, or the password is compromised. */
  | { outcome: "refused"; reason: RefusalReason }
  /** There was nothing to compare against (no confirmed second factor). The reservation was given back. */
  | { outcome: "void" }
  /** The code was compared and was wrong. It has been counted; `result` says what that did. */
  | { outcome: "wrong"; result: FailureResult }
  /**
   * The code was compared and was right. The reservation stands: the caller now completes the
   * sign-in (clearAuthFailuresInTx) or, if that fails after all, counts a failure.
   */
  | { outcome: "right" };

/**
 * One second-factor attempt, in ONE committed transaction under the user's row lock: reserve,
 * compare, and count the failure if the code is wrong.
 *
 * `compare` only reads: it says whether what was submitted matches the user's confirmed second
 * factor. It must not consume anything; the caller's own transaction does that afterwards, with
 * the replay guard. Because the row lock is held from the check "may this account still verify?"
 * to the count, no interleaving of requests can have more than SECOND_FACTOR_MAX_FAILURES wrong
 * codes compared between two completed sign-ins.
 */
export async function attemptSecondFactor(
  tenantId: string, userId: string, limits: Limits, now: Date,
  compare: (db: PoolClient) => Promise<"right" | "wrong" | "void">,
  factor: "second_factor" | "passwordless" = "second_factor",
): Promise<SecondFactorAttempt> {
  return withTenant(tenantId, async (db) => {
    const reservation = await reserveInTx(db, tenantId, userId, limits, now, factor);
    if (!reservation.reserved) return { outcome: "refused", reason: reservation.reason };
    const compared = await compare(db);
    let out: SecondFactorAttempt;
    if (compared === "right") out = { outcome: "right" };
    else if (compared === "void") {
      await releaseAuthAttemptInTx(db, tenantId, userId);
      out = { outcome: "void" };
    } else out = { outcome: "wrong", result: await countFailureInTx(db, tenantId, userId, limits, now, factor) };
    return out;
  });
}

export type StepUpAttempt =
  | { outcome: "refused"; reason: RefusalReason }
  | { outcome: "void" }
  | { outcome: "wrong" }
  | { outcome: "right" };

/**
 * One step-up attempt, in ONE committed transaction under the user's row lock. Nothing is
 * reserved and nothing is counted on the account, whatever the code was (third review, R3-4):
 * the caller's `compare` counts a wrong code on the session, which is its only limit.
 *
 * The account's state is still respected. While the account is locked, or its password is being
 * treated as compromised, no code is compared: a session of that account cannot be used to
 * learn whether a code is right. A passkey is checked while the password is blocked: there is
 * nothing to guess, and it is what confirms the password's removal (stage 4a, decision 136).
 */
export async function attemptStepUp(
  tenantId: string, userId: string, what: "code" | "passkey", now: Date,
  compare: (db: PoolClient) => Promise<"right" | "wrong" | "void">,
  /** Runs last in the transaction, whatever was compared: the place for an audit event (rule 4). */
  last: (db: PoolClient) => Promise<void> = async () => {},
): Promise<StepUpAttempt> {
  return withTenant(tenantId, async (db) => {
    // The user's row lock first, as everywhere (tenant-db.ts rule 6).
    const cur = (await db.query<{ required: boolean; locked: boolean }>(
      `SELECT password_reset_required_at IS NOT NULL AS required,
              (locked_until IS NOT NULL AND locked_until > $3::timestamptz) AS locked
         FROM users WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE`,
      [userId, tenantId, now],
    )).rows.at(0);
    if (!cur || cur.locked) return { outcome: "refused", reason: "locked" };
    if (cur.required && what === "code") return { outcome: "refused", reason: "password_reset_required" };
    const compared = await compare(db);
    await last(db);
    return { outcome: compared };
  });
}

/**
 * Give a reservation back: the factor was correct but the sign-in is not complete yet (password
 * accepted, second factor still to come), or there was nothing to compare. It never clears
 * failures counted by other attempts, of either limit, so knowing the password is not a way to
 * reset a count between code guesses.
 * Runs inside the caller's transaction; if that rolls back the reservation simply stays counted.
 */
export async function releaseAuthAttemptInTx(db: PoolClient, tenantId: string, userId: string): Promise<void> {
  await db.query(
    "UPDATE users SET auth_attempts = GREATEST(auth_attempts - 1, 0) WHERE id = $1 AND tenant_id = $2",
    [userId, tenantId],
  );
}

/**
 * Count a failed attempt after the request's transaction has ended. The failure that brings the
 * window to the limit locks the account: 15 minutes, doubling with each repeat lock up to 24
 * hours, until a successful login. (A wrong code never gets here: attemptSecondFactor() has counted
 * it already. This is for a password, and, as `overtaken`, for a code that was right when
 * compared but could not be used after all: replayed, or overtaken by another request.)
 */
export async function recordAuthFailure(
  tenantId: string, userId: string, limits: Limits, now: Date, factor: Factor,
): Promise<FailureResult> {
  return withTenant(tenantId, (db) => countFailureInTx(db, tenantId, userId, limits, now, factor));
}

/**
 * Inside the success transaction of a sign-in without a second factor, a step-up, a password
 * change or a confirmed current password: forget the failures of limit 1 (the window and the
 * lock). It does not touch second_factor_failures or password_reset_required_at.
 */
export async function clearAuthFailuresInTx(db: PoolClient, tenantId: string, userId: string): Promise<void> {
  await db.query(
    `UPDATE users
        SET failed_login_count = 0, locked_until = NULL, auth_attempts = 0,
            auth_attempts_window_start = NULL, updated_at = now()
      WHERE id = $1 AND tenant_id = $2`,
    [userId, tenantId],
  );
}

/**
 * Inside the transaction that completes a sign-in WITH the second factor, and nowhere else:
 * the person who knows the password also has the second factor. Both limits start again.
 */
export async function secondFactorSignInCompletedInTx(db: PoolClient, tenantId: string, userId: string): Promise<void> {
  await clearAuthFailuresInTx(db, tenantId, userId);
  await db.query(
    "UPDATE users SET second_factor_failures = 0, second_factor_blocks = 0 WHERE id = $1 AND tenant_id = $2",
    [userId, tenantId],
  );
}

/**
 * Inside the transaction that removes a blocked password, confirmed with a passkey (stage 4a,
 * decision 136): what someone knew is worth nothing now, so the block goes, with its history.
 */
export async function blockLiftedInTx(db: PoolClient, tenantId: string, userId: string): Promise<void> {
  await db.query(
    "UPDATE users SET password_reset_required_at = NULL, second_factor_failures = 0, second_factor_blocks = 0 WHERE id = $1 AND tenant_id = $2",
    [userId, tenantId],
  );
}

/**
 * Inside the transaction that redeems a password reset link, under the user's row lock and
 * BEFORE anything is changed: may this link be used at all?
 *
 * FALSE for an account whose password has been blocked BLOCKS_BEFORE_UNLOCK_REQUIRED times or
 * more with no completed second-factor sign-in in between, when the link is one the user asked
 * for by email. Whoever keeps getting the password and the mailbox has had their turns; from
 * here a person decides (an owner or admin of the organisation, or the operator).
 */
export async function resetLinkMayBeUsedInTx(
  db: PoolClient, tenantId: string, userId: string, issuedBy: ResetLinkIssuer,
): Promise<boolean> {
  if (issuedBy !== "email") return true;
  return !(await unlockRequiredInTx(db, tenantId, userId));
}

/** TRUE while the account is blocked and only an owner, an admin or the operator can lift that. */
export async function unlockRequiredInTx(db: PoolClient, tenantId: string, userId: string): Promise<boolean> {
  const r = await db.query(
    `SELECT 1 FROM users
      WHERE id = $1 AND tenant_id = $2
        AND password_reset_required_at IS NOT NULL AND second_factor_blocks >= $3::int`,
    [userId, tenantId, BLOCKS_BEFORE_UNLOCK_REQUIRED],
  );
  return r.rowCount === 1;
}

/**
 * Inside the transaction that completes a password reset by link, and nowhere else, after
 * resetLinkMayBeUsedInTx() said yes. The password is new, so the block on the old one is lifted,
 * and the lock of limit 1 with it. The count of wrong second factors is NOT forgotten: an
 * account that was blocked gets 3 attempts after its first block and 1 after any later one, and
 * any other account keeps the count it had. Otherwise someone who has the mailbox as well as
 * the password could reset and guess for ever. (An account that was blocked before the blocks
 * were counted has the count 0: that is a first block.)
 */
export async function passwordResetCompletedInTx(db: PoolClient, tenantId: string, userId: string): Promise<void> {
  await clearAuthFailuresInTx(db, tenantId, userId);
  await db.query(
    `UPDATE users
        SET second_factor_failures = CASE
              WHEN password_reset_required_at IS NULL THEN second_factor_failures
              WHEN second_factor_blocks <= 1 THEN $3::int
              ELSE $4::int END,
            password_reset_required_at = NULL
      WHERE id = $1 AND tenant_id = $2`,
    [userId, tenantId, SECOND_FACTOR_MAX_FAILURES - ATTEMPTS_AFTER_FIRST_RESET, SECOND_FACTOR_MAX_FAILURES - ATTEMPTS_AFTER_LATER_RESET],
  );
}
