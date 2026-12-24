// Stage 4a, Phase 0: the fixes for the Stage 3 review (docs/stage-4a-prompt.md, F1 to F5).
// Real PostgreSQL. Where a finding is about starting the service, the service runs as its own
// process, exactly as an operator starts it.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer } from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { ROLE_FACTS_SQL, roleProblems } from "../src/db/runtime-role.ts";
import { makeTestEnv } from "./helpers.ts";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const SERVER = path.join(ROOT, "apps", "api", "src", "server.ts");
const IAM = path.join(ROOT, "apps", "api", "src", "cli", "iam.ts");
const appUrl = new URL(process.env.DATABASE_URL ?? "postgres://iam_app:iam_app_dev@127.0.0.1:5433/iam_test");
const ownerUrl = new URL(process.env.IAM_TEST_OWNER_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${appUrl.port}/postgres`);
ownerUrl.pathname = appUrl.pathname;
const ENV = makeTestEnv({ MIGRATION_DATABASE_URL: ownerUrl.toString(), TEST_DATABASE_URL: ownerUrl.toString() });

async function withClient<T>(url: string, fn: (db: pg.Client) => Promise<T>): Promise<T> {
  const db = new pg.Client({ connectionString: url });
  await db.connect();
  try { return await fn(db); } finally { await db.end(); }
}
/** The environment of a child process: the settings given, and what Node needs to run at all. */
const processEnv = (env: Record<string, string | undefined>): Record<string, string> =>
  Object.fromEntries(Object.entries({ ...env, PATH: process.env.PATH, SystemRoot: process.env.SystemRoot })
    .filter((e): e is [string, string] => typeof e[1] === "string"));

// ---------- F5: the service never runs as a role that can get round row level security ----------

// Roles are shared by every database of the server, so their names carry this run's database.
const DB = decodeURIComponent(appUrl.pathname.slice(1));
const OWNS = `${DB}_f5_owns`; // owns a table
const MEMBER = `${DB}_f5_member`; // owns nothing itself, but is a member of OWNS
const PASSWORD = randomBytes(16).toString("hex");
const urlAs = (role: string): string => {
  const u = new URL(appUrl);
  u.username = role;
  u.password = PASSWORD;
  return u.toString();
};
const REFUSAL = "Refusing to start: the database role in DATABASE_URL";

before(async () => {
  await withClient(ownerUrl.toString(), async (db) => {
    await db.query(`DROP ROLE IF EXISTS ${MEMBER}`);
    await db.query(`DROP ROLE IF EXISTS ${OWNS}`);
    await db.query(`CREATE ROLE ${OWNS} LOGIN PASSWORD '${PASSWORD}'`);
    await db.query(`CREATE ROLE ${MEMBER} LOGIN PASSWORD '${PASSWORD}'`);
    await db.query(`GRANT CREATE ON SCHEMA public TO ${OWNS}`);
    await db.query(`GRANT ${OWNS} TO ${MEMBER}`);
  });
  await withClient(urlAs(OWNS), (db) => db.query("CREATE TABLE f5_owned (x int)"));
});
after(async () => {
  await withClient(urlAs(OWNS), (db) => db.query("DROP TABLE f5_owned"));
  await withClient(ownerUrl.toString(), async (db) => {
    await db.query(`REVOKE CREATE ON SCHEMA public FROM ${OWNS}`);
    await db.query(`DROP ROLE ${MEMBER}`);
    await db.query(`DROP ROLE ${OWNS}`);
  });
});

/** NODE_ENV=production on this machine: https origins and real SMTP settings (nothing is sent). */
const production = (over: Record<string, string | undefined>): Record<string, string | undefined> => ({
  ...ENV,
  NODE_ENV: "production",
  APP_ORIGIN: "https://id.whh-test.invalid", WEB_ORIGIN: "https://admin.whh-test.invalid",
  CORS_ALLOWED_ORIGINS: "https://admin.whh-test.invalid",
  EMAIL_PROVIDER: "smtp", EMAIL_FROM: "no-reply@whh-test.invalid",
  SMTP_HOST: "smtp.whh-test.invalid", SMTP_PORT: "587", SMTP_USER: "u", SMTP_PASS: "p",
  TEST_DATABASE_URL: undefined,
  ...over,
});
function refusesToStart(env: Record<string, string | undefined>, what: string): string {
  const run = spawnSync(process.execPath, [SERVER], { env: processEnv(env), encoding: "utf8", timeout: 60_000 });
  assert.equal(run.status, 1, `${what}: ${run.stderr}`);
  assert.ok(run.stderr.includes(REFUSAL), `${what}: ${run.stderr}`);
  return run.stderr;
}
const freePort = (): Promise<number> => new Promise((resolve, reject) => {
  const s = createServer();
  s.once("error", reject);
  s.listen(0, "127.0.0.1", () => {
    const { port } = s.address() as { port: number };
    s.close(() => { resolve(port); });
  });
});
/** Starts the service and waits for it to say it is listening; then stops it. */
async function startsAndListens(env: Record<string, string | undefined>): Promise<void> {
  const child = spawn(process.execPath, [SERVER], { env: processEnv(env) });
  let out = "";
  let err = "";
  try {
    await new Promise<void>((resolve, reject) => {
      child.stdout.on("data", (d: Buffer) => { out += d.toString(); if (out.includes("iam api listening")) resolve(); });
      child.stderr.on("data", (d: Buffer) => { err += d.toString(); });
      child.once("exit", (code) => { reject(new Error(`the service stopped (exit ${String(code)}): ${err}`)); });
    });
  } finally {
    child.kill();
  }
  assert.ok(!err.includes(REFUSAL), err);
}

test("F5: the check reads what a role is and what it can become", async () => {
  // The owner of this run is a superuser in CI's superuser run, and the non-superuser owner otherwise.
  const ownerIsSuperuser = await withClient(ownerUrl.toString(), async (db) =>
    (await db.query<{ s: string }>("SELECT current_setting('is_superuser') AS s")).rows[0].s === "on");
  const problemsAs = (url: string) => withClient(url, async (db) =>
    roleProblems((await db.query<Parameters<typeof roleProblems>[0]>(ROLE_FACTS_SQL)).rows[0]));
  assert.deepEqual(await problemsAs(ownerUrl.toString()),
    ownerIsSuperuser ? ["is a superuser", "can bypass row level security", "owns tables"] : ["owns tables"]);
  assert.deepEqual(await problemsAs(urlAs(OWNS)), ["owns tables"]);
  assert.deepEqual(await problemsAs(urlAs(MEMBER)), ["owns tables"], "a member of a table's owner acts as its owner");
  assert.deepEqual(await problemsAs(appUrl.toString()), [], "the runtime role");
});

test("F5: in hosted mode the service refuses to start as a role that owns a table, or can become one that does", () => {
  const stderr = refusesToStart({ ...ENV, DEPLOYMENT_MODE: "hosted", DATABASE_URL: urlAs(OWNS) }, "owner of a table");
  assert.match(stderr, /owns tables/);
  assert.ok(!stderr.includes(PASSWORD), "the refusal does not print the connection string");
  refusesToStart({ ...ENV, DEPLOYMENT_MODE: "hosted", DATABASE_URL: urlAs(MEMBER) }, "member of a table's owner");
});

test("F5: with NODE_ENV=production the service refuses to start in local mode too", () => {
  const stderr = refusesToStart(production({ DEPLOYMENT_MODE: "local", DATABASE_URL: urlAs(OWNS) }), "production, local mode");
  assert.match(stderr, /owns tables/);
});

test("F5: the operator commands keep the owner role, and the runtime role starts in hosted production", { timeout: 120_000 }, async () => {
  // An operator command run with the production settings: it connects with MIGRATION_DATABASE_URL.
  const keys = spawnSync(process.execPath, [IAM, "keys", "init"], {
    env: processEnv(production({ DEPLOYMENT_MODE: "hosted" })), encoding: "utf8", timeout: 60_000,
  });
  assert.equal(keys.status, 0, keys.stderr);
  await startsAndListens(production({ DEPLOYMENT_MODE: "hosted", PORT: String(await freePort()) }));
});
