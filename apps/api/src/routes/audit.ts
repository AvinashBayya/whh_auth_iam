// GET /audit/events (docs/api/stage-3-contract.md section 7; decision 105). Permission
// audit:read (owner, admin, auditor), the organisation from the session only, keyset pages by
// sequence. A read writes no audit event.
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { runWithAuth } from "../http/guards.ts";
import { auditEventsQuerySchema } from "../http/schemas.ts";

type EventRow = {
  seq: string; time: string; action: string; outcome: string; reason: string | null; actor_user_id: string | null;
  resource_type: string; resource_id: string | null; ip: string | null; user_agent: string | null; metadata: unknown;
};

export function auditRoutes(deps: { config: AppConfig }): FastifyPluginAsyncZod {
  const cfg = deps.config;
  // eslint-disable-next-line @typescript-eslint/require-await -- Fastify's async plugin form; it only registers routes
  return async (app) => {
    app.get("/audit/events", { schema: { querystring: auditEventsQuerySchema } }, async (req, reply) => {
      const q = req.query;
      const payload = await runWithAuth(req, cfg, { permission: "audit:read" }, async (ctx, db) => {
        const rows = (await db.query<EventRow>(
          `SELECT chain_seq::text AS seq,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS time,
                  action, outcome,
                  CASE WHEN jsonb_typeof(metadata->'reason') = 'string' THEN metadata->>'reason' END AS reason,
                  actor_user_id, resource_type, resource_id, host(ip) AS ip, user_agent, metadata
             FROM audit_events
            WHERE tenant_id = $1 AND chain_seq > $2
              AND ($3::text IS NULL OR action = $3)
              AND ($4::uuid IS NULL OR actor_user_id = $4)
              AND ($5::timestamptz IS NULL OR created_at >= $5)
              AND ($6::timestamptz IS NULL OR created_at < $6)
            ORDER BY chain_seq
            LIMIT $7`,
          [ctx.tenantId, q.after_seq, q.action ?? null, q.actor ?? null, q.since ?? null, q.until ?? null, q.limit],
        )).rows;
        const events = rows.map((r) => ({ ...r, seq: Number(r.seq) }));
        return { events, next_after_seq: events.length === q.limit ? events[events.length - 1].seq : null };
      });
      return reply.status(200).send(payload);
    });
  };
}
