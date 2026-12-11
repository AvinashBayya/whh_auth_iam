import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { notFound } from "../http/errors.ts";
import { runWithAuth } from "../http/guards.ts";
import { usersQuerySchema } from "../http/schemas.ts";

export function userRoutes(cfg: AppConfig): FastifyPluginAsyncZod {
  return async (app) => {
    app.get(
      "/users",
      { schema: { querystring: usersQuerySchema } },
      async (req, reply) => {
        const { limit, after } = req.query;

        const payload = await runWithAuth(
          req,
          cfg,
          { fullScope: true, permission: "user:read" },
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
