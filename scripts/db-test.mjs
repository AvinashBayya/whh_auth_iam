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
import { setTimeout } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import pg from "pg";
import { migrate } from "./migrate.mjs";
import { runSqlTests } from "./sql-tests.mjs";
import { AUDIT_CATALOGUE } from "../apps/api/src/audit/catalogue.ts";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const onlyArg = process.argv.find((a) => a.startsWith("--only="))?.slice("--only=".length);
// --name=<pattern>: with --only, run just the tests of that file whose name matches (node --test-name-pattern).
const nameArg = process.argv.find((a) => a.startsWith("--name="))?.slice("--name=".length);
// --browser: the real-browser tests (apps/api/tests/browser, Playwright; decision 125) instead of the
// others. They need the browsers: npx playwright install chromium firefox.
const browserArg = process.argv.includes("--browser");
// --all: both, in one run, so that the coverage counts what only a real browser can test (decision 133).
const allArg = process.argv.includes("--all");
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

// PostgreSQL's own background work can be connected to the old database for a moment, and the owner role
// may not end it ("permission denied to terminate process"). So: at most three more tries, a second apart.
async function dropTestDb(db) {
  for (let retries = 0; ; retries++) {
    try {
      await db.query(`DROP DATABASE IF EXISTS ${testDb} WITH (FORCE)`);
      return;
    } catch (err) {
      if (retries === 3) throw new Error(`Could not delete the temporary database ${testDb}, also after ${retries} retries: ${err.message}`, { cause: err });
      console.warn(`  could not delete the temporary database ${testDb} (${err.message}); trying again`);
      await setTimeout(1000);
    }
  }
}

async function resetAndMigrate(quiet = false) {
  if (!quiet) console.log(`1/4 fresh database ${testDb}`);
  await run(ownerUrl.toString(), async (db) => {
    await dropTestDb(db);
    await db.query(`CREATE DATABASE ${testDb}`);
  });
  if (!quiet) console.log("2/4 migrations");
  await migrate(ownerTestUrl, quiet ? () => {} : (m) => console.log(`  ${m}`));
  await run(ownerTestUrl, (db) => db.query(`ALTER ROLE iam_app PASSWORD '${appPassword.replace(/'/g, "''")}'`));
}

// Stage 3 contract section 9, acceptance test 28: every action written during the whole run is in
// the catalogue, on the chain it was written to. Each test file gets a fresh database, so the
// actions are read after each file, before the next reset. Row security binds this role too, so
// each organisation's chain is read with its own app.tenant_id, as the service reads it.
const written = new Map(); // "chain action" -> the first file that wrote it
async function collectActions(file) {
  const note = (chain, action) => { if (!written.has(`${chain} ${action}`)) written.set(`${chain} ${action}`, file); };
  await run(ownerTestUrl, async (db) => {
    for (const { id } of (await db.query("SELECT id FROM tenants")).rows) {
      await db.query("BEGIN");
      await db.query("SELECT set_config('app.tenant_id', $1, true)", [id]);
      for (const r of (await db.query("SELECT DISTINCT action FROM audit_events")).rows) note("organisation", r.action);
      await db.query("COMMIT");
    }
    for (const r of (await db.query("SELECT DISTINCT action FROM platform_audit_events")).rows) note("operator", r.action);
  });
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
let testFiles = [];
for (const dir of allArg ? ["", "browser"] : [browserArg ? "browser" : ""]) {
  const names = (await readdir(path.join(testDir, dir))).filter((f) => f.endsWith(".test.ts")).sort();
  testFiles.push(...names.map((f) => path.join(dir, f)));
}
if (onlyArg) {
  testFiles = testFiles.filter((f) => path.basename(f) === onlyArg);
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
  await collectActions(f);
}

const outside = [...written].filter(([key]) => {
  const [chain, action] = key.split(" ");
  return !(AUDIT_CATALOGUE[action] ?? []).includes(chain);
});
for (const [key, file] of outside) console.error(`  not in the catalogue: ${key} (written by ${file})`);
if (outside.length > 0) process.exit(1);
console.log(`catalogue: ${written.size} chain/action pairs written in this run, all in the catalogue`);
