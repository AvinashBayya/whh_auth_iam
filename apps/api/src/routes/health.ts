import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import { isDbReady } from "../db/tenant-db.ts";

// eslint-disable-next-line @typescript-eslint/require-await -- Fastify's async plugin form; it only registers routes
export const healthRoutes: FastifyPluginAsyncZod = async (app) => {
  app.get("/healthz", async (_req, reply) => {
    return reply.status(200).send({ status: "ok" });
  });

  app.get("/readyz", async (_req, reply) => {
    const ok = await isDbReady();
    if (!ok) {
      return reply.status(503).send({ status: "unavailable" });
    }
    return reply.status(200).send({ status: "ready" });
  });
};
