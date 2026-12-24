// A user's own second factor: status, enrollment, replacement, removal, recovery codes.
// Contract: docs/api/stage-2-contract.md sections 3 and 5.
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { endSecondFactorOfSessions, endSessionsThatUsed, loadPolicy } from "../db/sessions.ts";
import { auditInTx } from "../db/tenant-db.ts";
import { confirmTotpEnrollment, startTotpEnrollment } from "../flows/enroll.ts";
import { notify, type FullMailer } from "../email/mailer.ts";
import { sessionCookieHeader } from "../http/cookies.ts";
import { mfaNotEnrolled, mfaRequiredByPolicy } from "../http/errors.ts";
import {
  AuditedFailure, clientIp, clientUserAgent, lockOwnAccount, requireFreshStepUp, runWithAuth, settleFailures,
} from "../http/guards.ts";
import { codeBodySchema, startEnrollmentBodySchema } from "../http/schemas.ts";
import type { Clock } from "../security/clock.ts";
import { deleteSecondFactor, hasSecondFactor, loadConfirmedEnrollment, replaceRecoveryCodes } from "../security/mfa.ts";

export type MfaDeps = { config: AppConfig; mailer: FullMailer; dummyHash: string; clock: Clock };

export function mfaRoutes(deps: MfaDeps): FastifyPluginAsyncZod {
  const { config: cfg, mailer, clock } = deps;

  // eslint-disable-next-line @typescript-eslint/require-await -- Fastify's async plugin form; it only registers routes
  return async (app) => {
    // Status only. The secret is never returned by any GET.
    app.get("/me/mfa", async (req, reply) => {
      const payload = await runWithAuth(req, cfg, { allowEnrollOnly: true }, async (ctx, db) => {
        const r = (await db.query<{ confirmed_at: Date | null; pending: boolean; remaining: number }>(
          `SELECT (SELECT confirmed_at FROM mfa_enrollments
                    WHERE tenant_id = $1 AND user_id = $2 AND confirmed_at IS NOT NULL) AS confirmed_at,
                  EXISTS (SELECT 1 FROM mfa_pending_enrollments
                           WHERE tenant_id = $1 AND user_id = $2 AND expires_at > $3) AS pending,
                  (SELECT count(*)::int FROM recovery_codes
                    WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL) AS remaining`,
          [ctx.tenantId, ctx.userId, clock()],
        )).rows[0];
        return {
          mfa_required: ctx.mfaRequired,
          totp: {
            enrolled: r.confirmed_at !== null,
            confirmed_at: r.confirmed_at ? r.confirmed_at.toISOString() : null,
            pending: r.pending,
          },
          recovery_codes_remaining: r.remaining,
        };
      });
      return reply.status(200).send(payload);
    });

    // Create a PENDING secret. It lives in its own table and nothing but /confirm ever reads it.
    //
    // Who may start one:
    //  - an account that HAS a second factor, of any kind: fresh step-up;
    //  - an account that has none (a first enrollment): there is no second factor to check, so
    //    the password stands in for it. It must have been verified on THIS session within the
    //    last 10 minutes. If not the answer is 403 password_required, and the request is sent
    //    again with `current_password`. A session cookie on its own is not enough to give an
    //    account a second factor.
    app.post("/me/mfa/totp/start", { schema: { body: startEnrollmentBodySchema } }, async (req, reply) => {
      const payload = await startTotpEnrollment(req, deps, { currentPassword: req.body?.current_password, csrf: true });
      return reply.status(200).send(payload);
    });

    app.post("/me/mfa/totp/confirm", { schema: { body: codeBodySchema } }, async (req, reply) => {
      const done = await confirmTotpEnrollment(req, deps, { code: req.body.code, csrf: true });
      reply.header("Set-Cookie", sessionCookieHeader(cfg.session.cookieName, done.session.rawToken));
      return reply.status(200).send({
        status: "enrolled",
        ...(done.recoveryCodes ? { recovery_codes: done.recoveryCodes } : {}),
        session: {
          scope: done.session.scope,
          idle_expires_at: done.session.idleExpiresAt.toISOString(),
          absolute_expires_at: done.session.absoluteExpiresAt.toISOString(),
        },
      });
    });

    // Remove your own authenticator app. As the last second factor, never while the organisation
    // requires one (stage 4a contract sections 2.3 and 2.4).
    app.delete("/me/mfa", async (req, reply) => {
      const ip = clientIp(req);
      const ua = clientUserAgent(req);

      const who = await settleFailures(req, deps, () =>
        runWithAuth(req, cfg, { csrf: true }, async (ctx, db) => {
          // The account's row lock first; what is decided below is read under it.
          await lockOwnAccount(db, ctx);
          if ((await loadConfirmedEnrollment(db, ctx)) === null) throw mfaNotEnrolled();
          // Removed first, so that "was it the last?" is asked of what is left. A refusal below
          // ends the transaction, and the app is still there.
          const last = await deleteSecondFactor(db, ctx);
          if (last && (await loadPolicy(db, ctx.tenantId, cfg)).mfa_required) {
            throw new AuditedFailure(mfaRequiredByPolicy(), ctx.tenantId, {
              actorUserId: ctx.userId, action: "mfa.totp.remove", resourceType: "user", resourceId: ctx.userId,
              outcome: "failure", metadata: { reason: "policy" },
            });
          }
          requireFreshStepUp(ctx, cfg, clock(), "mfa.totp.remove");

          if (last) await endSecondFactorOfSessions(db, ctx.tenantId, ctx.userId, ctx.sessionId);
          else await endSessionsThatUsed(db, ctx.tenantId, ctx.userId, "app", "mfa_removed");
          const w = (await db.query<{ email: string; slug: string }>(
            `SELECT u.email, t.slug FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1 AND u.tenant_id = $2`,
            [ctx.userId, ctx.tenantId],
          )).rows[0];
          await auditInTx(db, ctx.tenantId, {
            actorUserId: ctx.userId, action: "mfa.totp.remove", resourceType: "user", resourceId: ctx.userId,
            outcome: "success", ip, userAgent: ua,
          });
          return w;
        }));

      notify(req.log, "mfa_removed", () => mailer.sendMfaRemoved(who.email, who.slug));
      return reply.status(204).send();
    });

    app.post("/me/mfa/recovery-codes/regenerate", async (req, reply) => {
      const ip = clientIp(req);
      const ua = clientUserAgent(req);

      const recoveryCodes = await settleFailures(req, deps, () =>
        runWithAuth(req, cfg, { csrf: true }, async (ctx, db) => {
          await lockOwnAccount(db, ctx);
          if (!(await hasSecondFactor(db, ctx))) throw mfaNotEnrolled();
          requireFreshStepUp(ctx, cfg, clock(), "mfa.recovery_codes.regenerate");

          // Deletes the whole previous batch, used or not, then creates a new one.
          const codes = await replaceRecoveryCodes(db, ctx, cfg.keys);
          await auditInTx(db, ctx.tenantId, {
            actorUserId: ctx.userId, action: "mfa.recovery_codes.regenerate", resourceType: "user", resourceId: ctx.userId,
            outcome: "success", ip, userAgent: ua,
          });
          return codes;
        }));

      return reply.status(200).send({ recovery_codes: recoveryCodes });
    });
  };
}
