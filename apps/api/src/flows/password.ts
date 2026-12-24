// An account's password coming to an end, by a change (docs/api/stage-2-contract.md section 6) or by
// its removal (docs/api/stage-4a-contract.md section 5.1), for the JSON routes and the account pages.
import type { FastifyRequest } from "fastify";
import type { PoolClient } from "pg";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import type { AuthContext } from "../db/auth-context.ts";
import { consumeUserChallenges, revokeUserSessions, rotateSession, type NewSession } from "../db/sessions.ts";
import { auditInTx } from "../db/tenant-db.ts";
import { notify, type FullMailer } from "../email/mailer.ts";
import { passkeyRequired, passwordNotSet, unauthenticated } from "../http/errors.ts";
import { AuditedFailure, clientIp, clientUserAgent, lockOwnAccount, requireStepUpAgainstBlock, runWithAuth, settleFailures, type FormCsrf } from "../http/guards.ts";
import type { Clock } from "../security/clock.ts";
import { blockLiftedInTx } from "../security/lockout.ts";
import { hasUsablePasskey } from "../security/passkeys.ts";

/**
 * What a user's password was good for ends when they change or remove it: links, sign-ins half
 * done, and their other sessions. This session goes on as a new one: same person, same
 * second-factor state, new token. In the caller's transaction, under the account's row lock.
 */
export async function endOldPassword(
  req: FastifyRequest, db: PoolClient, cfg: AppConfig, ctx: AuthContext, reason: "password_changed" | "password_removed", passwordVerifiedAt: Date | null, now: Date,
): Promise<{ session: NewSession; revoked: number }> {
  await db.query(
    "DELETE FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL",
    [ctx.tenantId, ctx.userId],
  );
  await consumeUserChallenges(db, ctx.tenantId, ctx.userId, now);
  const revoked = await revokeUserSessions(db, ctx.tenantId, ctx.userId, reason, ctx.sessionId);
  const session = await rotateSession(db, ctx, cfg, {
    scope: ctx.scope, mfaVerifiedAt: ctx.mfaVerifiedAt, passwordVerifiedAt, ip: clientIp(req), userAgent: clientUserAgent(req),
  });
  // This session was ended while the request was running: undo everything.
  if (!session) throw unauthenticated();
  return { session, revoked };
}

/**
 * Removes the password of an account that can sign in with a passkey, and with it the block on that
 * password, if there is one. Gives the session that takes this one's place.
 */
export async function removePassword(
  req: FastifyRequest, deps: { config: AppConfig; mailer: FullMailer; clock: Clock }, csrf: true | FormCsrf,
): Promise<NewSession> {
  const { config: cfg, mailer, clock } = deps;
  const done = await settleFailures(req, deps, () => runWithAuth(req, cfg, { csrf }, async (ctx, db) => {
    const now = clock();
    await lockOwnAccount(db, ctx);
    const who = (await db.query<{ email: string; slug: string; password_set: boolean }>(
      `SELECT u.email, t.slug, u.password_hash IS NOT NULL AS password_set
         FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1 AND u.tenant_id = $2`, [ctx.userId, ctx.tenantId])).rows[0];
    const event = { actorUserId: ctx.userId, action: "auth.password.remove", resourceType: "user", resourceId: ctx.userId } as const;
    if (!who.password_set) throw passwordNotSet();
    // Without one, nothing but an emailed link would be left to sign in with.
    if (!(await hasUsablePasskey(db, ctx))) {
      throw new AuditedFailure(passkeyRequired(), ctx.tenantId, { ...event, outcome: "failure", metadata: { reason: "passkey_required" } });
    }
    const blocked = await requireStepUpAgainstBlock(db, ctx, cfg, now, event.action);
    await db.query("UPDATE users SET password_hash = NULL, updated_at = now() WHERE id = $1 AND tenant_id = $2", [ctx.userId, ctx.tenantId]);
    if (blocked) await blockLiftedInTx(db, ctx.tenantId, ctx.userId);
    const { session, revoked } = await endOldPassword(req, db, cfg, ctx, "password_removed", null, now);
    await auditInTx(db, ctx.tenantId, {
      ...event, outcome: "success", ip: clientIp(req), userAgent: clientUserAgent(req),
      metadata: { sessions_revoked: revoked, ...(blocked ? { block_lifted: true } : {}) },
    });
    return { session, blocked, ...who };
  }));
  notify(req.log, "password_removed", () => mailer.sendPasswordRemoved(done.email, done.slug, done.blocked));
  return done.session;
}
