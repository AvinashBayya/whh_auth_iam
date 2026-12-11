// Applies db/migrations/*.sql in name order, each in its own transaction, and records what ran in
// schema_migrations. Usage: MIGRATION_DATABASE_URL=postgres://owner:…@host/db node scripts/migrate.mjs
import { readdir, readFile } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";
import pg from "pg";

const MIGRATIONS_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "db", "migrations");

export async function migrate(connectionString, log = console.log) {
  const db = new pg.Client({ connectionString });
  await db.connect();
  db.on("notice", (n) => { if (n.severity === "WARNING") log(`  warning: ${n.message}`); });
  try {
    await db.query(`CREATE TABLE IF NOT EXISTS schema_migrations (
      name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await db.query("REVOKE ALL ON schema_migrations FROM PUBLIC");
    const done = new Set((await db.query("SELECT name FROM schema_migrations")).rows.map((r) => r.name));
    const files = (await readdir(MIGRATIONS_DIR)).filter((f) => f.endsWith(".sql")).sort();
    for (const f of files) {
      if (done.has(f)) continue;
      const sql = await readFile(path.join(MIGRATIONS_DIR, f), "utf8");
      await db.query("BEGIN");
      try {
        await db.query(sql);
        await db.query("INSERT INTO schema_migrations (name) VALUES ($1)", [f]);
        await db.query("COMMIT");
        log(`applied ${f}`);
      } catch (err) {
        await db.query("ROLLBACK");
        throw new Error(`migration ${f} failed: ${err.message}`);
      }
    }
  } finally {
    await db.end();
  }
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const url = process.env.MIGRATION_DATABASE_URL;
  if (!url) { console.error("MIGRATION_DATABASE_URL is required"); process.exit(1); }
  migrate(url).catch((e) => { console.error(e.message); process.exit(1); });
}
