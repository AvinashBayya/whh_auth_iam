// Product roles for an organisation (docs/api/stage-3-contract.md section 6). The applications
// are the operator's; an organisation sees only those enabled for it, and gives its users role
// keys in them. Same conventions as stages 1 and 2: session cookie, scope full, the organisation
// from the session only, another organisation's objects are 404.
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import { mayResetMfa, type Role } from "../db/auth-context.ts";
import { auditInTx } from "../db/tenant-db.ts";
import { forbidden, invalidRequest, notFound } from "../http/errors.ts";
import {
  AuditedFailure, clientIp, clientUserAgent, confirmCurrentPassword, requireFreshCheck, runWithAuth, settleFailures,
  type PasswordCheckDeps,
} from "../http/guards.ts";
import { setApplicationRolesBodySchema, userApplicationParamsSchema, uuidParamsSchema } from "../http/schemas.ts";

/** A password sent with a change is checked like a login password, which can block the account and send its emails. */
export type ApplicationRouteDeps = PasswordCheckDeps;

/** Byte order, as the claims sort them (`COLLATE "C"`). */
const sorted = (keys: readonly string[]): string[] => [...keys].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

export function applicationRoutes(deps: ApplicationRouteDeps): FastifyPluginAsyncZod {
  const { config: cfg, clock } = deps;
  // eslint-disable-next-line @typescript-eslint/require-await -- Fastify's async plugin form; it only registers routes
  return async (app) => {
    app.get("/applications", async (req, reply) => {
      const payload = await runWithAuth(req, cfg, { permission: "user:read" }, async (ctx, db) => {
        const rows = (await db.query<{
          id: string; key: string; name: string; type: string; require_mfa: boolean; status: string; roles: string[];
        }>(
          `SELECT a.id, a.key, a.name, a.type, a.require_mfa, a.status,
                  ARRAY(SELECT r.role_key FROM application_roles r WHERE r.application_id = a.id
                         ORDER BY r.role_key COLLATE "C") AS roles
             FROM application_entitlements e JOIN applications a ON a.id = e.application_id
            WHERE e.tenant_id = $1
            ORDER BY a.key COLLATE "C"`,
          [ctx.tenantId],
        )).rows;
        return { applications: rows };
      });
      return reply.status(200).send(payload);
    });

    app.get(
      "/users/:id/applications",
      { schema: { params: uuidParamsSchema } },
      async (req, reply) => {
        const payload = await runWithAuth(req, cfg, { permission: "user:read" }, async (ctx, db) => {
          const user = await db.query("SELECT 1 FROM users WHERE id = $1 AND tenant_id = $2", [req.params.id, ctx.tenantId]);
          if (user.rowCount !== 1) throw notFound();
          const rows = (await db.query<{ id: string; key: string; name: string; roles: string[] }>(
            `SELECT a.id, a.key, a.name,
                    ARRAY(SELECT u.role_key FROM user_application_roles u
                           WHERE u.tenant_id = e.tenant_id AND u.user_id = $2 AND u.application_id = a.id
                           ORDER BY u.role_key COLLATE "C") AS roles
               FROM application_entitlements e JOIN applications a ON a.id = e.application_id
              WHERE e.tenant_id = $1
              ORDER BY a.key COLLATE "C"`,
            [ctx.tenantId, req.params.id],
          )).rows;
          return { applications: rows };
        });
        return reply.status(200).send(payload);
      },
    );

    app.put(
      "/users/:id/applications/:applicationId/roles",
      { schema: { params: userApplicationParamsSchema, body: setApplicationRolesBodySchema } },
      async (req, reply) => {
        const ip = clientIp(req);
        const ua = clientUserAgent(req);
        const { id: targetId, applicationId } = req.params;
        const wanted = req.body.roles;
        const currentPassword = req.body.current_password;

        const payload = await settleFailures(req, deps, async () => {
          // A password sent with the request is verified first, like a login password, in its own
          // transactions. When it is right, this session's password check is fresh.
          if (currentPassword !== undefined) {
            await confirmCurrentPassword(req, deps, { permission: "user:update" }, currentPassword, "application.roles.update");
          }
          return runWithAuth(req, cfg, { csrf: true, permission: "user:update" }, async (ctx, db) => {
            // 1. Fresh step-up, or for an actor without a second factor a fresh password check.
            //    Before the target is looked at, so the answer says nothing about it.
            await requireFreshCheck(db, ctx, cfg, clock(), "application.roles.update");

            // 2. The target, whose row lock is the first lock this transaction takes (tenant-db.ts
            //    rule 6), and the application, which must be enabled for this organisation.
            const target = (await db.query<{ id: string; role: Role }>(
              "SELECT id, role FROM users WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE",
              [targetId, ctx.tenantId],
            )).rows.at(0);
            if (!target) throw notFound();
            const application = (await db.query<{ id: string; key: string; keys: string[] }>(
              `SELECT a.id, a.key, ARRAY(SELECT r.role_key FROM application_roles r WHERE r.application_id = a.id) AS keys
                 FROM application_entitlements e JOIN applications a ON a.id = e.application_id
                WHERE e.tenant_id = $1 AND a.id = $2`,
              [ctx.tenantId, applicationId],
            )).rows.at(0);
            if (!application) throw notFound();

            // 3. The role rules of POST /users/{id}/unlock, except that an owner may change their
            //    own product roles: an admin may change a member or an auditor; only an owner may
            //    change an admin or an owner.
            const allowed = target.id === ctx.userId ? ctx.role === "owner" : mayResetMfa(ctx.role, target.role);
            if (!allowed) {
              throw new AuditedFailure(forbidden(), ctx.tenantId, {
                actorUserId: ctx.userId, action: "application.roles.update", resourceType: "user", resourceId: target.id,
                outcome: "failure", metadata: { reason: "role", application: application.key, target_role: target.role },
              });
            }

            // 4. The keys: the application's own, no repeats.
            if (new Set(wanted).size !== wanted.length) throw invalidRequest("Request validation failed.", { roles: "must not repeat a key" });
            if (wanted.some((k) => !application.keys.includes(k))) {
              throw invalidRequest("Request validation failed.", { roles: "must be role keys of the application" });
            }

            // 5. The assignment rows are replaced; the audit events are written last.
            const current = (await db.query<{ role_key: string }>(
              "SELECT role_key FROM user_application_roles WHERE tenant_id = $1 AND user_id = $2 AND application_id = $3",
              [ctx.tenantId, target.id, application.id],
            )).rows.map((r) => r.role_key);
            const added = sorted(wanted.filter((k) => !current.includes(k)));
            const removed = sorted(current.filter((k) => !wanted.includes(k)));
            if (removed.length > 0) {
              await db.query(
                "DELETE FROM user_application_roles WHERE tenant_id = $1 AND user_id = $2 AND application_id = $3 AND role_key = ANY($4::text[])",
                [ctx.tenantId, target.id, application.id, removed],
              );
            }
            if (added.length > 0) {
              await db.query(
                `INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key, granted_by)
                 SELECT $1, $2, $3, k, $5 FROM unnest($4::text[]) AS k`,
                [ctx.tenantId, target.id, application.id, added, ctx.userId],
              );
            }
            const event = { actorUserId: ctx.userId, resourceType: "user", resourceId: target.id, outcome: "success" as const, ip, userAgent: ua };
            if (added.length > 0) {
              await auditInTx(db, ctx.tenantId, { ...event, action: "application.role.grant", metadata: { application: application.key, keys: added } });
            }
            if (removed.length > 0) {
              await auditInTx(db, ctx.tenantId, { ...event, action: "application.role.revoke", metadata: { application: application.key, keys: removed } });
            }
            return { application_id: application.id, roles: sorted(wanted) };
          });
        });
        return reply.status(200).send(payload);
      },
    );
  };
}
