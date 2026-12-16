// Runs db/tests/*.sql against one database, as the migration owner. Each file does its work in a
// transaction it rolls back, raises on any failed assertion, and must end with a NOTICE that
// contains "PASSED". Used by scripts/db-test.mjs and by the stage 2 acceptance test 28.
import { readdir, readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import pg from "pg";

const SQL_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "db", "tests");

/** Returns [{ file, notice }] for every file. Throws if a file fails or does not report PASSED. */
export async function runSqlTests(ownerConnectionString) {
  const results = [];
  for (const file of (await readdir(SQL_DIR)).filter((x) => x.endsWith(".sql")).sort()) {
    const notices = [];
    const db = new pg.Client({ connectionString: ownerConnectionString });
    await db.connect();
    try {
      db.on("notice", (n) => notices.push(n.message));
      await db.query(await readFile(path.join(SQL_DIR, file), "utf8"));
    } catch (err) {
      throw new Error(`${file}: ${err.message}`);
    } finally {
      await db.end();
    }
    const notice = notices.find((n) => n.includes("PASSED"));
    if (!notice) throw new Error(`${file}: did not report PASSED`);
    results.push({ file, notice });
  }
  return results;
}
