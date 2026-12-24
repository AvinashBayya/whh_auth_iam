// Removing one of your own second factors, the authenticator app or a passkey, for the JSON routes
// (routes/mfa.ts, routes/passkeys.ts) and the account pages (routes/account.ts):
// docs/api/stage-4a-contract.md sections 2.3, 2.4 and 3.
import type { FastifyRequest } from "fastify";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { endSecondFactorOfSessions, endSessionsThatUsed, loadPolicy } from "../db/sessions.ts";
import { auditInTx } from "../db/tenant-db.ts";
import { notify, type FullMailer } from "../email/mailer.ts";
import { mfaNotEnrolled, mfaRequiredByPolicy, notFound, passkeyRequired, type HttpError } from "../http/errors.ts";
import {
  AuditedFailure, clientIp, clientUserAgent, lockOwnAccount, requireFreshStepUp, runWithAuth, settleFailures, type FormCsrf,
} from "../http/guards.ts";
import type { Clock } from "../security/clock.ts";
import { deleteSecondFactor, type SecondFactor } from "../security/mfa.ts";
import { hasUsablePasskey } from "../security/passkeys.ts";

export async function removeSecondFactor(
  req: FastifyRequest, deps: { config: AppConfig; mailer: FullMailer; clock: Clock }, factor: SecondFactor, csrf: true | FormCsrf,
): Promise<void> {
  const { config: cfg, mailer, clock } = deps;
  const app = factor === "app";
  const who = await settleFailures(req, deps, () => runWithAuth(req, cfg, { csrf }, async (ctx, db) => {
    const event = app
      ? { actorUserId: ctx.userId, action: "mfa.totp.remove", resourceType: "user", resourceId: ctx.userId } as const
      : { actorUserId: ctx.userId, action: "mfa.passkey.remove", resourceType: "passkey", resourceId: factor.passkeyId } as const;
    const refused = (error: HttpError, reason: "policy" | "passkey_required") =>
      new AuditedFailure(error, ctx.tenantId, { ...event, outcome: "failure", metadata: { reason } });

    // The account's row lock first; what is decided below is read under it.
    await lockOwnAccount(db, ctx);
    // Removed first, so that every question below is asked of what is left. A refusal ends the
    // transaction, and the factor is still there.
    const removed = await deleteSecondFactor(db, ctx, factor);
    if (removed === "none") throw app ? mfaNotEnrolled() : notFound();
    const last = removed === "last";
    if (last && (await loadPolicy(db, ctx.tenantId, cfg)).mfa_required) throw refused(mfaRequiredByPolicy(), "policy");
    const user = (await db.query<{ email: string; slug: string; password_set: boolean }>(
      `SELECT u.email, t.slug, u.password_hash IS NOT NULL AS password_set
         FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1 AND u.tenant_id = $2`,
      [ctx.userId, ctx.tenantId],
    )).rows[0];
    if (!app && !user.password_set && !(await hasUsablePasskey(db, ctx))) throw refused(passkeyRequired(), "passkey_required");
    requireFreshStepUp(ctx, cfg, clock(), event.action);

    const ended = last
      ? await endSecondFactorOfSessions(db, ctx.tenantId, ctx.userId, ctx.sessionId)
      : await endSessionsThatUsed(db, ctx.tenantId, ctx.userId, factor, "mfa_removed");
    await auditInTx(db, ctx.tenantId, {
      ...event, outcome: "success", ip: clientIp(req), userAgent: clientUserAgent(req),
      ...(app ? {} : { metadata: { last, sessions_ended: ended } }),
    });
    return user;
  }));
  if (app) notify(req.log, "mfa_removed", () => mailer.sendMfaRemoved(who.email, who.slug));
  else notify(req.log, "passkey_removed", () => mailer.sendPasskeyRemoved(who.email, who.slug));
}
