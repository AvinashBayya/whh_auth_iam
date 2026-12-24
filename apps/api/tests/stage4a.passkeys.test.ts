// Stage 4a, Phase 2: what can be tested about passkeys without a browser (docs/api/
// stage-4a-contract.md). Every WebAuthn step itself runs in a real browser: apps/api/tests/browser.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import pg from "pg";
import { runPruneCommand } from "../src/cli/prune.ts";
import { pool, withTenant } from "../src/db/tenant-db.ts";
import { testConfig } from "./helpers.ts";

const appUrl = new URL(process.env.DATABASE_URL ?? "postgres://iam_app:iam_app_dev@127.0.0.1:5433/iam_test");
const ownerUrl = new URL(process.env.IAM_TEST_OWNER_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${appUrl.port}/postgres`);
ownerUrl.pathname = appUrl.pathname;
const cfg = testConfig({ MIGRATION_DATABASE_URL: ownerUrl.toString() });
const owner = new pg.Client({ connectionString: ownerUrl.toString() });
await owner.connect();

after(async () => {
  await owner.end();
  await pool.end();
});

// ---------- item 1: the schema ----------

test("iam prune deletes passkey challenges an hour after they were used or expired, and no passkey", async () => {
  const org = randomUUID();
  await owner.query("INSERT INTO tenants (id, slug, name, status) VALUES ($1, $2, 'Prune', 'active')", [org, `prune-${org.slice(0, 8)}`]);
  await withTenant(org, async (db) => {
    const user = (await db.query<{ id: string }>(
      "INSERT INTO users (tenant_id, email, role, status) VALUES ($1, 'p@prune.test', 'member', 'active') RETURNING id", [org])).rows[0].id;
    await db.query(
      `INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, public_key, name, backup_eligible, backup_state, user_verified, disabled_at)
       VALUES ($1, $2, $3, '\\x00', 'Old', false, false, true, now() - interval '1 year')`, [org, user, randomBytes(32)]);
    for (const [what, expires, used] of [
      ["live", "now() + interval '5 minutes'", "NULL"],
      ["expired 2h ago", "now() - interval '2 hours'", "NULL"],
      ["expired 30m ago", "now() - interval '30 minutes'", "NULL"],
      ["used 2h ago", "now() + interval '5 minutes'", "now() - interval '2 hours'"],
      ["used 30m ago", "now() + interval '5 minutes'", "now() - interval '30 minutes'"],
    ]) {
      await db.query(
        `INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, interaction_hash, expires_at, used_at)
         VALUES ($1, 'passwordless', $2, convert_to($3, 'UTF8'), ${expires}, ${used})`, [org, randomBytes(32), what]);
    }
  });
  const lines = await runPruneCommand([], cfg);
  assert.match(lines.join(" "), /webauthn_challenges 2/);
  await withTenant(org, async (db) => {
    const left = (await db.query<{ what: string }>("SELECT convert_from(interaction_hash, 'UTF8') AS what FROM webauthn_challenges ORDER BY 1")).rows;
    assert.deepEqual(left.map((r) => r.what), ["expired 30m ago", "live", "used 30m ago"]);
    assert.equal((await db.query("SELECT 1 FROM webauthn_credentials")).rowCount, 1, "a passkey is never pruned, disabled or not");
  });
});
