// Database test run: fresh test database -> migrations -> SQL isolation tests -> integration tests.
// Needs only Node and a reachable PostgreSQL 16+ (no psql), so it runs the same on Windows, Linux
// and CI. Defaults match docker-compose.yml.
//
//   IAM_DB_PORT         port of the docker-compose database (default 5433)
//   OWNER_DATABASE_URL  owner role (not the app role), pointing at any existing database; overrides the port
//   TEST_DB             name of the throwaway database; must contain "test"
//   IAM_APP_PASSWORD    password to give the runtime role for this run
import { readdir } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import pg from "pg";
import { migrate } from "./migrate.mjs";
import { runSqlTests } from "./sql-tests.mjs";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const onlyArg = process.argv.find((a) => a.startsWith("--only="))?.slice("--only=".length);
// --name=<pattern>: with --only, run just the tests of that file whose name matches (node --test-name-pattern).
const nameArg = process.argv.find((a) => a.startsWith("--name="))?.slice("--name=".length);
const port = process.env.IAM_DB_PORT ?? "5433";
const ownerUrl = new URL(process.env.OWNER_DATABASE_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${port}/postgres`);
const testDb = process.env.TEST_DB ?? "iam_test";
const appPassword = process.env.IAM_APP_PASSWORD ?? "iam_app_dev";
if (!/test/i.test(testDb) || !/^[a-z0-9_]+$/.test(testDb)) {
  console.error(`Refusing to run: TEST_DB "${testDb}" must contain "test" and use only a-z, 0-9 and _`);
  process.exit(1);
}
const urlFor = (user, password, db) => {
  const u = new URL(ownerUrl); u.username = user; u.password = password; u.pathname = `/${db}`; return u.toString();
};
const ownerTestUrl = urlFor(ownerUrl.username, decodeURIComponent(ownerUrl.password), testDb);

async function run(connectionString, fn) {
  const db = new pg.Client({ connectionString });
  await db.connect();
  try { return await fn(db); } finally { await db.end(); }
}

async function resetAndMigrate(quiet = false) {
  if (!quiet) console.log(`1/4 fresh database ${testDb}`);
  await run(ownerUrl.toString(), async (db) => {
    await db.query(`DROP DATABASE IF EXISTS ${testDb} WITH (FORCE)`);
    await db.query(`CREATE DATABASE ${testDb}`);
  });
  if (!quiet) console.log("2/4 migrations");
  await migrate(ownerTestUrl, quiet ? () => {} : (m) => console.log(`  ${m}`));
  await run(ownerTestUrl, (db) => db.query(`ALTER ROLE iam_app PASSWORD '${appPassword.replace(/'/g, "''")}'`));
}

await resetAndMigrate(false);

if (!onlyArg) {
  console.log("3/4 SQL tests");
  try {
    for (const r of await runSqlTests(ownerTestUrl)) console.log(`  ${r.file}: ${r.notice}`);
  } catch (err) {
    console.error(`  ${err.message}`); process.exit(1);
  }
}

console.log("4/4 integration & acceptance tests (as the runtime role iam_app)");
const testDir = path.join(root, "apps", "api", "tests");
let testFiles = (await readdir(testDir)).filter((f) => f.endsWith(".test.ts")).sort();
if (onlyArg) {
  testFiles = testFiles.filter((f) => f === onlyArg);
  if (testFiles.length === 0) {
    console.error(`No test file matched --only=${onlyArg}`);
    process.exit(1);
  }
}

for (const [idx, f] of testFiles.entries()) {
  if (idx > 0) await resetAndMigrate(true);
  console.log(`  running ${f}`);
  const pattern = onlyArg && nameArg ? [`--test-name-pattern=${nameArg}`] : [];
  const r = spawnSync(process.execPath, ["--test", "--test-reporter=spec", ...pattern, path.join(testDir, f)], {
    cwd: root, stdio: "inherit",
    // IAM_TEST_OWNER_URL lets a test create its own throwaway database (stage 2 acceptance test 28).
    env: {
      ...process.env, DATABASE_URL: urlFor("iam_app", appPassword, testDb), NODE_ENV: "test",
      IAM_TEST_OWNER_URL: ownerUrl.toString(),
    },
  });
  if ((r.status ?? 1) !== 0) process.exit(r.status ?? 1);
}
