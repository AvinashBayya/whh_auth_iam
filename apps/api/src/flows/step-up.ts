// Step-up: prove a second factor again on an existing session (docs/api/stage-2-contract.md section
// 5, stage-4a-contract.md sections 4.3 and 4.4). One-time codes and passkeys only: there is no
// field for a recovery code. Moved here from routes/mfa-auth.ts.
import type { FastifyRequest } from "fastify";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import { revokeSession } from "../db/sessions.ts";
import { auditInTx } from "../db/tenant-db.ts";
import { mfaNotEnrolled, mfaVerificationFailed, unauthenticated } from "../http/errors.ts";
import {
  AuditedFailure, clientIp, clientUserAgent, lockOwnAccount, runWithAuth, settleFailures, type FormCsrf, type SettleDeps,
} from "../http/guards.ts";
import { attemptStepUp, clearAuthFailuresInTx } from "../security/lockout.ts";
import {
  compareSecondFactor, consumeTotpStep, hasSecondFactor, loadConfirmedEnrollment, matchTotpStep, openTotpSecret, PURPOSE_CONFIRMED,
} from "../security/mfa.ts";
import { checkAssertion, recordPasskeyUse, useUpChallenge, type CheckedAssertion, type DisabledPasskey, type WrongAssertion } from "../security/passkeys.ts";
import { usableFactors } from "./mfa-login.ts";

/**
 * Wrong step-up attempts after which a session is revoked (second review, R2-3). Not configurable.
 * It is the only limit on step-up: attempts count nowhere on the account (third review, R3-4).
 */
const STEP_UP_MAX_FAILURES = 5;

type FailureReason =
  "bad_code" | "replayed_code" | "locked" | "password_reset_required" | "challenge_dead" | "overtaken"
  | WrongAssertion["reason"];

// No CountedAttempt: a failed step-up is recorded and counted on the session, never on the account.
const failure = (ctx: { tenantId: string; userId: string; sessionId: string }, reason: FailureReason, disabled: DisabledPasskey | null = null) =>
  new AuditedFailure(mfaVerificationFailed(), ctx.tenantId, {
    actorUserId: ctx.userId, action: "auth.step_up", resourceType: "session", resourceId: ctx.sessionId,
    outcome: "failure", metadata: { reason },
  }, null, disabled);

/** What the session's user can step up with, and the options of their passkeys. */
export async function stepUpOptions(req: FastifyRequest, deps: Pick<SettleDeps, "config" | "clock">, csrf: true | FormCsrf) {
  return runWithAuth(req, deps.config, { csrf }, async (ctx, db) => {
    if (!ctx.hasConfirmedMfa) throw mfaNotEnrolled();
    return usableFactors(db, deps.config, ctx, "step_up", ctx.sessionId, deps.clock());
  });
}

/** Checks the code or the passkey, and makes the session's second-factor check fresh. Gives its time. */
export async function stepUp(
  req: FastifyRequest, deps: SettleDeps, input: { code?: string; passkey?: AuthenticationResponseJSON; csrf: true | FormCsrf },
): Promise<Date> {
  const { config: cfg, clock } = deps;
  const { code = "", passkey } = input;
  const ip = clientIp(req);
  const ua = clientUserAgent(req);
  let checked = null as CheckedAssertion | { outcome: "wrong"; reason: "challenge_dead" } | null;

  return settleFailures(req, deps, () =>
    runWithAuth(req, cfg, {
      csrf: input.csrf,
      // No rate limit of the account's: step-up is not in the bucket that login codes and
      // enrollment share, so a session cannot use it up for the account holder. The five
      // wrong attempts a session gets are the only limit (third review, R3-4).
      before: async (ctx) => {
        if (!ctx.hasConfirmedMfa) throw mfaNotEnrolled();
        // Compared and counted in one committed transaction under the user's row lock,
        // like a login code (mfa-login.ts). The difference: a wrong one here says
        // nothing about the password (a session cookie is enough to try one), and must not
        // be a way to lock the account holder out. So it counts nowhere on the account. It
        // counts on the SESSION, and the fifth ends the session. That count is never set back.
        const now = clock();
        let revoked = false;
        const attempt = await attemptStepUp(ctx.tenantId, ctx.userId, passkey ? "passkey" : "code", now,
          async (db) => {
            revoked = false;
            // Requests on one session take turns here. One that waited while an earlier
            // one ended the session compares nothing.
            const live = await db.query(
              "SELECT 1 FROM sessions WHERE id = $1 AND tenant_id = $2 AND user_id = $3 AND revoked_at IS NULL FOR UPDATE",
              [ctx.sessionId, ctx.tenantId, ctx.userId],
            );
            if (live.rowCount !== 1) throw unauthenticated();
            let compared: "right" | "wrong" | "void";
            if (!passkey) compared = await compareSecondFactor(db, cfg.keys, ctx, { code }, now);
            else if (!(await hasSecondFactor(db, ctx))) compared = "void";
            else {
              const asked = await useUpChallenge(db, ctx.tenantId, "step_up", ctx.sessionId, now);
              checked = asked ? await checkAssertion(db, cfg, ctx, passkey, asked, "step_up", now) : { outcome: "wrong", reason: "challenge_dead" };
              compared = checked.outcome;
            }
            if (compared !== "wrong") return compared;
            const counted = await db.query<{ step_up_failures: number }>(
              `UPDATE sessions SET step_up_failures = step_up_failures + 1
                WHERE id = $1 AND tenant_id = $2 RETURNING step_up_failures`,
              [ctx.sessionId, ctx.tenantId],
            );
            if ((counted.rows.at(0)?.step_up_failures ?? 0) >= STEP_UP_MAX_FAILURES) {
              revoked = await revokeSession(db, ctx.tenantId, ctx.sessionId, "step_up_failures");
            }
            return compared;
          },
          async (db) => {
            if (!revoked) return;
            await auditInTx(db, ctx.tenantId, {
              actorUserId: ctx.userId, action: "session.revoked", resourceType: "session", resourceId: ctx.sessionId,
              outcome: "success", ip, userAgent: ua, metadata: { reason: "step_up_failures", failures: STEP_UP_MAX_FAILURES },
            });
          });
        if (attempt.outcome === "refused") throw failure(ctx, attempt.reason);
        if (attempt.outcome === "void") throw mfaNotEnrolled();
        if (attempt.outcome === "wrong") {
          if (checked?.outcome === "wrong") throw failure(ctx, checked.reason, checked.reason === "sign_count" ? checked.disabled : null);
          throw failure(ctx, "bad_code");
        }
      },
    }, async (ctx, db) => {
      // The user's row lock first, as at sign-in.
      await lockOwnAccount(db, ctx);
      const now = clock();
      const use = checked?.outcome === "right" ? checked.use : null;
      if (use) {
        if (!(await recordPasskeyUse(db, ctx, use, now))) throw failure(ctx, "overtaken");
      } else {
        const enrollment = await loadConfirmedEnrollment(db, ctx);
        if (!enrollment) throw mfaNotEnrolled();
        const step = matchTotpStep(openTotpSecret(cfg.keys, ctx, PURPOSE_CONFIRMED, enrollment), code, now);
        if (step === null) throw failure(ctx, "bad_code");
        if (!(await consumeTotpStep(db, ctx, enrollment, step))) throw failure(ctx, "replayed_code");
      }

      await db.query(
        `UPDATE sessions
            SET mfa_verified_at = $3,
                auth_methods = CASE WHEN $4::text = ANY(auth_methods) THEN auth_methods ELSE array_append(auth_methods, $4::text) END,
                passkey_ids = CASE WHEN $5::uuid IS NULL OR $5::uuid = ANY(passkey_ids) THEN passkey_ids ELSE array_append(passkey_ids, $5::uuid) END,
                passkey_step_up_at = CASE WHEN $5::uuid IS NULL THEN passkey_step_up_at ELSE $3 END
          WHERE id = $1 AND tenant_id = $2`,
        [ctx.sessionId, ctx.tenantId, now, use ? "passkey" : "otp", use?.passkeyId ?? null],
      );
      await clearAuthFailuresInTx(db, ctx.tenantId, ctx.userId);
      await auditInTx(db, ctx.tenantId, {
        actorUserId: ctx.userId, action: "auth.step_up", resourceType: "session", resourceId: ctx.sessionId,
        outcome: "success", ip, userAgent: ua, ...(use ? { metadata: { method: "passkey" } } : {}),
      });
      return now;
    }));
}
