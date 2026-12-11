import { loadConfig, summarize } from "../../../packages/core/src/config.ts";
import { buildApp } from "./app.ts";
import { pool } from "./db/tenant-db.ts";

const cfg = loadConfig(process.env);
const app = await buildApp({ config: cfg });

const shutdown = async () => {
  await app.close();
  await pool.end();
};

process.on("SIGINT", () => {
  void shutdown().finally(() => process.exit(0));
});
process.on("SIGTERM", () => {
  void shutdown().finally(() => process.exit(0));
});

await app.listen({ port: cfg.port, host: "0.0.0.0" });
app.log.info({ config: summarize(cfg) }, "iam api listening");
