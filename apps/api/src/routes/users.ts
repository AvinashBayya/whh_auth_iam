import { randomBytes } from "node:crypto";
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { hashToken, type Role } from "../db/auth-context.ts";
import { consumeUserChallenges, revokeUserSessions } from "../db/sessions.ts";
import { auditInTx } from "../db/tenant-db.ts";
import { notify, type FullMailer } from "../email/mailer.ts";
import { cannotUnlock, forbidden, notFound } from "../http/errors.ts";
import {
  AuditedFailure, clientIp, clientUserAgent, requireFreshStepUp, runWithAuth, settleFailures,
} from "../http/guards.ts";
import { usersQuerySchema, uuidParamsSchema } from "../http/schemas.ts";
import type { Clock } from "../security/clock.ts";
import { deleteSecondFactor } from "../security/mfa.ts";

/** Same lifetime as an emailed password reset link (contract 2.1). */
const UNLOCK_LINK_TTL_SECONDS = 1800;

export type UserDeps = { config: AppConfig; mailer: FullMailer; clock: Clock };

/**
 * Who may reset whose second factor, and who may unlock whose account (contract section 7). An admin may reset a member or an
 * auditor. Only an owner may reset an admin or another owner. Nobody may reset themselves; that
 * is checked separately, before this.
 */
export function mayResetMfa(actor: Role, target: Role): boolean {
  if (actor === "owner") return true;
  if (actor === "admin") return target === "member" || target === "auditor";
  return false;
}

export function userRoutes(deps: UserDeps): FastifyPluginAsyncZod {
  const { config: cfg, mailer, clock } = deps;
  return async (app) => {
    app.post(
      "/users/:id/mfa/reset",
      { schema: { params: uuidParamsSchema } },
      async (req, reply) => {
        const ip = clientIp(req);
        const ua = clientUserAgent(req);
        const targetId = req.params.id;

        const target = await settleFailures(req, deps, () =>
          runWithAuth(req, cfg, { csrf: true, permission: "mfa:reset:any" }, async (ctx, db) => {
            const now = clock();
            // Checked before the target is looked at, so the answer says nothing about the target.
            requireFreshStepUp(ctx, cfg, now, "mfa.reset");

            // Tenant-scoped by the session and by row level security: a user of another
            // organisation is simply not there. The target's row lock is the first lock this
            // transaction takes (tenant-db.ts rule 6).
            const t = (await db.query<{ id: string; email: string; role: Role; slug: string }>(
              `SELECT u.id, u.email, u.role, tn.slug
                 FROM users u JOIN tenants tn ON tn.id = u.tenant_id
                WHERE u.id = $1 AND u.tenant_id = $2
                FOR NO KEY UPDATE OF u`,
              [targetId, ctx.tenantId],
            )).rows[0];
            if (!t) throw notFound();

            const refused = (reason: "self" | "role") =>
              new AuditedFailure(forbidden(), ctx.tenantId, {
                actorUserId: ctx.userId, action: "mfa.reset", resourceType: "user", resourceId: t.id,
                outcome: "failure", metadata: { reason, target_role: t.role },
              });
            if (t.id === ctx.userId) throw refused("self");
            if (!mayResetMfa(ctx.role, t.role)) throw refused("role");

            await deleteSecondFactor(db, { tenantId: ctx.tenantId, userId: t.id });
            const revoked = await revokeUserSessions(db, ctx.tenantId, t.id, "mfa_reset");
            await consumeUserChallenges(db, ctx.tenantId, t.id, now);

            await auditInTx(db, ctx.tenantId, {
              actorUserId: ctx.userId, action: "mfa.reset", resourceType: "user", resourceId: t.id,
              outcome: "success", ip, userAgent: ua, metadata: { target_role: t.role, sessions_revoked: revoked },
            });
            return t;
          }));

        notify(req.log, "mfa_reset", () => mailer.sendMfaReset(target.email, target.slug));
        return reply.status(204).send();
      },
    );

    // Unlock a colleague whose password is blocked (contract section 7; third review, R3-2).
    // After a third block this, or `iam unlock-user`, is the only way back in. It changes
    // nothing on the account: it stores a one-time link and emails it to the account holder.
    // Using the link is a password reset, which lifts the block and never touches the second
    // factor. The role rules are those of the second-factor reset (mayResetMfa): an admin may
    // unlock a member or an auditor, only an owner may unlock an admin or another owner, and
    // nobody unlocks themselves. A blocked sole owner needs the operator.
    app.post(
      "/users/:id/unlock",
      { schema: { params: uuidParamsSchema } },
      async (req, reply) => {
        const ip = clientIp(req);
        const ua = clientUserAgent(req);
        const targetId = req.params.id;
        const rawToken = randomBytes(32).toString("base64url");

        const target = await settleFailures(req, deps, () =>
          runWithAuth(req, cfg, { csrf: true, permission: "user:unlock" }, async (ctx, db) => {
            const now = clock();
            // Checked before the target is looked at, so the answer says nothing about the target.
            requireFreshStepUp(ctx, cfg, now, "user.unlock");

            // The target's row lock is the first lock this transaction takes (tenant-db.ts rule 6).
            const t = (await db.query<{
              id: string; email: string; role: Role; status: string; slug: string; blocked: boolean; in_recovery: boolean; blocks: number;
            }>(
              `SELECT u.id, u.email, u.role, u.status, tn.slug,
                      u.password_reset_required_at IS NOT NULL AS blocked,
                      u.mfa_enrollment_required_at IS NOT NULL AS in_recovery,
                      u.second_factor_blocks AS blocks
                 FROM users u JOIN tenants tn ON tn.id = u.tenant_id
                WHERE u.id = $1 AND u.tenant_id = $2
                FOR NO KEY UPDATE OF u`,
              [targetId, ctx.tenantId],
            )).rows[0];
            if (!t) throw notFound();

            const refused = (reason: "self" | "role") =>
              new AuditedFailure(forbidden(), ctx.tenantId, {
                actorUserId: ctx.userId, action: "user.unlock", resourceType: "user", resourceId: t.id,
                outcome: "failure", metadata: { reason, target_role: t.role },
              });
            if (t.id === ctx.userId) throw refused("self");
            if (!mayResetMfa(ctx.role, t.role)) throw refused("role");
            if (t.status !== "active") throw cannotUnlock("That account is not active.");
            if (t.in_recovery) throw cannotUnlock("That account is in owner recovery. Its link comes from the operator.");
            if (!t.blocked) throw cannotUnlock("That account is not blocked.");

            // One live link per user: this one replaces any other.
            await db.query(
              "DELETE FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL",
              [ctx.tenantId, t.id],
            );
            await db.query(
              "INSERT INTO password_reset_tokens (tenant_id, user_id, token_hash, expires_at, issued_by) VALUES ($1, $2, $3, $4, 'admin')",
              [ctx.tenantId, t.id, hashToken(rawToken), new Date(now.getTime() + UNLOCK_LINK_TTL_SECONDS * 1000)],
            );
            await auditInTx(db, ctx.tenantId, {
              actorUserId: ctx.userId, action: "user.unlock", resourceType: "user", resourceId: t.id,
              outcome: "success", ip, userAgent: ua, metadata: { via: "admin", target_role: t.role, block: t.blocks },
            });
            return t;
          }));

        notify(req.log, "password_reset", () => mailer.sendPasswordReset(target.email, target.slug, rawToken));
        return reply.status(204).send();
      },
    );

    app.get(
      "/users",
      { schema: { querystring: usersQuerySchema } },
      async (req, reply) => {
        const { limit, after } = req.query;

        const payload = await runWithAuth(
          req,
          cfg,
          { permission: "user:read" },
          async (ctx, db) => {
            let rows: Array<{
              id: string;
              email: string;
              role: string;
              status: string;
              last_login_at: Date | null;
              created_at: Date;
            }>;

            if (after) {
              const cursorExists = await db.query(
                "SELECT 1 FROM users WHERE id = $1 AND tenant_id = $2",
                [after, ctx.tenantId],
              );
              if (cursorExists.rowCount !== 1) {
                throw notFound();
              }
              rows = (
                await db.query(
                  `SELECT id, email, role, status, last_login_at, created_at
                     FROM users
                    WHERE tenant_id = $1
                      AND (created_at, id) > (
                        SELECT created_at, id FROM users WHERE id = $2 AND tenant_id = $1
                      )
                    ORDER BY created_at ASC, id ASC
                    LIMIT $3`,
                  [ctx.tenantId, after, limit + 1],
                )
              ).rows;
            } else {
              rows = (
                await db.query(
                  `SELECT id, email, role, status, last_login_at, created_at
                     FROM users
                    WHERE tenant_id = $1
                    ORDER BY created_at ASC, id ASC
                    LIMIT $2`,
                  [ctx.tenantId, limit + 1],
                )
              ).rows;
            }

            const hasMore = rows.length > limit;
            const page = hasMore ? rows.slice(0, limit) : rows;
            return {
              users: page.map((u) => ({
                id: u.id,
                email: u.email,
                role: u.role,
                status: u.status,
                last_login_at: u.last_login_at ? u.last_login_at.toISOString() : null,
                created_at: u.created_at.toISOString(),
              })),
              next_after: hasMore ? page[page.length - 1].id : null,
            };
          },
        );

        return reply.status(200).send(payload);
      },
    );
  };
}
