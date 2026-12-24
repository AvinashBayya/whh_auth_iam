// Stage 3, build item 2: the operator commands (docs/api/stage-3-contract.md sections 2.7, 3, 8).
// iam app …, iam keys …, iam prune. Run against a real database as the owner role, as the
// commands are; nothing mocked.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createPrivateKey, createPublicKey, createHash, randomBytes, randomUUID, sign, verify } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import type { AppConfig } from "../../../packages/core/src/config.ts";
import { openFor } from "../../../packages/core/src/secret-box.ts";
import { runAppCommand } from "../src/cli/applications.ts";
import { runKeysCommand } from "../src/cli/keys.ts";
import { OperatorError } from "../src/cli/operator.ts";
import { runPruneCommand } from "../src/cli/prune.ts";
import { pool, withTenant } from "../src/db/tenant-db.ts";
import { makeTestEnv, must, testConfig } from "./helpers.ts";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

// The owner role on the test database (the commands' MIGRATION_DATABASE_URL).
const appUrl = new URL(process.env.DATABASE_URL ?? "postgres://iam_app:iam_app_dev@127.0.0.1:5433/iam_test");
const ownerUrl = new URL(process.env.IAM_TEST_OWNER_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${appUrl.port}/postgres`);
ownerUrl.pathname = appUrl.pathname;
const ENV = makeTestEnv({ MIGRATION_DATABASE_URL: ownerUrl.toString() });
const cfg: AppConfig = testConfig({ MIGRATION_DATABASE_URL: ownerUrl.toString() });

const owner = new pg.Client({ connectionString: ownerUrl.toString() });
await owner.connect();
after(async () => {
  await owner.end();
  await pool.end();
});

/** A query as the owner, optionally inside one organisation (for tables whose row level security is forced). */
async function q<T extends pg.QueryResultRow = Record<string, unknown>>(sql: string, params: unknown[] = [], tenantId?: string): Promise<T[]> {
  await owner.query("BEGIN");
  try {
    if (tenantId) await owner.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const r = await owner.query<T>(sql, params);
    await owner.query("COMMIT");
    return r.rows;
  } catch (err) {
    await owner.query("ROLLBACK");
    throw err;
  }
}

type PEvent = { chain_seq: string; action: string; outcome: string; resource_id: string | null; metadata: Record<string, unknown> };
const platformEvents = () => q<PEvent>("SELECT chain_seq, action, outcome, resource_id, metadata FROM platform_audit_events ORDER BY chain_seq");
// Names the organisation: an owner role that bypasses row level security (a superuser) would
// otherwise read every organisation's events.
const orgEvents = (tenantId: string) =>
  q<PEvent & { actor_user_id: string | null }>(
    "SELECT chain_seq, action, outcome, resource_id, metadata, actor_user_id FROM audit_events WHERE tenant_id = $1 ORDER BY chain_seq", [tenantId], tenantId);

const app = (...argv: string[]) => runAppCommand(argv, cfg);
const keys = (...argv: string[]) => runKeysCommand(argv, cfg);

/** Every command writes exactly one event, in the operator chain or in one organisation's chain. */
async function oneEvent<T>(fn: () => Promise<T>, tenantId?: string): Promise<{ result?: T; error?: unknown; event: PEvent }> {
  const before = await platformEvents();
  const orgBefore = tenantId ? await orgEvents(tenantId) : [];
  let result: T | undefined, error: unknown;
  try { result = await fn(); } catch (err) { error = err; }
  const after = await platformEvents();
  const orgAfter = tenantId ? await orgEvents(tenantId) : [];
  const added = after.length - before.length + orgAfter.length - orgBefore.length;
  assert.equal(added, 1, `expected exactly one audit event, got ${String(added)}`);
  return { result, error, event: after.length > before.length ? must(after.at(-1)) : must(orgAfter.at(-1)) };
}

async function refused(fn: () => Promise<unknown>, reason: string, tenantId?: string): Promise<PEvent> {
  const { error, event } = await oneEvent(fn, tenantId);
  assert.ok(error instanceof OperatorError, `expected an OperatorError, got ${String(error)}`);
  assert.equal(error.reason, reason, error.message);
  assert.equal(event.outcome, "failure");
  assert.equal(event.metadata.reason, reason);
  assert.ok(!error.message.includes("\n"), "one line of error");
  return event;
}

/** An unknown sub-command names no action: refused before the database is touched, so no event. */
async function unaudited(fn: () => Promise<unknown>): Promise<void> {
  const before = (await platformEvents()).length;
  await assert.rejects(fn(), (e: unknown) => e instanceof OperatorError && e.reason === "bad_arguments" && /^Usage:/.test(e.message));
  assert.equal((await platformEvents()).length, before);
}

async function makeOrg(slug: string, users = 2): Promise<{ id: string; userIds: string[] }> {
  const id = randomUUID();
  await q("INSERT INTO tenants (id, slug, name, status) VALUES ($1, $2, $3, 'active')", [id, slug, slug]);
  const userIds = Array.from({ length: users }, () => randomUUID());
  for (const [i, u] of userIds.entries()) {
    await q("INSERT INTO users (id, tenant_id, email, role, status) VALUES ($1, $2, $3, 'member', 'active')", [u, id, `u${String(i)}@${slug}.test`], id);
  }
  return { id, userIds };
}

const printed: string[] = [];   // every line any command printed, scanned for secrets at the end
const secrets: string[] = [];   // every client secret printed

const secretFrom = (lines: string[]): string => {
  const m = /: ([A-Za-z0-9_-]{43})$/.exec(lines.find((l) => /secret/i.test(l)) ?? "");
  assert.ok(m, `a secret line was expected in ${JSON.stringify(lines)}`);
  secrets.push(m[1]);
  return m[1];
};

// ---------- the owner role is required ----------

test("operator: the commands refuse to run without MIGRATION_DATABASE_URL, and the runtime role cannot do their work", async () => {
  const noOwner = { ...cfg, db: { ...cfg.db, migrationUrl: undefined } } as AppConfig;
  const before = (await platformEvents()).length;
  await assert.rejects(runAppCommand(["create", "--key", "nope", "--name", "N", "--type", "public", "--redirect-uri", "https://n.test/cb"], noOwner),
    (e: unknown) => e instanceof OperatorError && e.reason === "no_owner_connection" && /MIGRATION_DATABASE_URL/.test(e.message));
  await assert.rejects(runKeysCommand(["init"], noOwner), (e: unknown) => e instanceof OperatorError && e.reason === "no_owner_connection");
  await assert.rejects(runPruneCommand([], noOwner), (e: unknown) => e instanceof OperatorError && e.reason === "no_owner_connection");

  // Pointed at the runtime role instead, the database itself refuses (section 3.4).
  const asRuntime = { ...cfg, db: { ...cfg.db, migrationUrl: cfg.db.appUrl } } as AppConfig;
  await assert.rejects(runAppCommand(["create", "--key", "nope", "--name", "N", "--type", "public", "--redirect-uri", "https://n.test/cb"], asRuntime),
    /permission denied/);
  await assert.rejects(runKeysCommand(["init"], asRuntime), /permission denied/);
  assert.equal((await q("SELECT 1 FROM applications WHERE key = 'nope'")).length, 0);
  assert.equal((await q("SELECT 1 FROM signing_keys")).length, 0);
  assert.equal((await platformEvents()).length, before, "nothing was written, not even by the runtime role's failed attempt");
});

// ---------- applications ----------

test("app create: a web application gets a secret, printed once and stored sealed to that application only (test 20)", async () => {
  const { result: lines, event } = await oneEvent(() => app("create", "--key", "crm", "--name", "CRM <b>", "--type", "web",
    "--redirect-uri", "https://crm.example.org/cb", "--redirect-uri", "http://localhost:3001/cb",
    "--post-logout-uri", "https://crm.example.org/bye", "--require-mfa"));
  printed.push(...must(lines));
  const secret = secretFrom(must(lines));
  assert.equal(event.action, "platform.application.create");
  assert.equal(event.outcome, "success");
  assert.deepEqual(event.metadata, { application: "crm", type: "web", require_mfa: true, redirect_uris: 2, post_logout_uris: 1 });

  const [a] = await q<{ id: string; name: string; type: string; require_mfa: boolean; status: string; owner_tenant_id: string | null }>(
    "SELECT id, name, type, require_mfa, status, owner_tenant_id FROM applications WHERE key = 'crm'");
  assert.deepEqual({ ...a, id: undefined }, { id: undefined, name: "CRM <b>", type: "web", require_mfa: true, status: "active", owner_tenant_id: null });
  assert.equal(event.resource_id, a.id);
  assert.deepEqual((await q("SELECT kind, uri FROM application_redirect_uris WHERE application_id = $1 ORDER BY kind, uri", [a.id])),
    [{ kind: "login", uri: "http://localhost:3001/cb" }, { kind: "login", uri: "https://crm.example.org/cb" }, { kind: "post_logout", uri: "https://crm.example.org/bye" }]);

  const [s] = await q<{ secret_ciphertext: Buffer; secret_nonce: Buffer; key_version: number }>(
    "SELECT secret_ciphertext, secret_nonce, key_version FROM application_secrets WHERE application_id = $1", [a.id]);
  assert.ok(!s.secret_ciphertext.includes(Buffer.from(secret)), "not stored as plaintext");
  assert.ok(!s.secret_ciphertext.includes(Buffer.from(secret, "base64url")), "not stored as its bytes");
  const sealed = { masterKeys: cfg.keys.byVersion, keyVersion: s.key_version, ciphertext: s.secret_ciphertext, nonce: s.secret_nonce };
  assert.equal(openFor({ ...sealed, purpose: "application-secret", id: a.id }).toString("utf8"), secret);
  assert.throws(() => openFor({ ...sealed, purpose: "application-secret", id: randomUUID() }), "another application's id does not open it");
  assert.throws(() => openFor({ ...sealed, purpose: "signing-key", id: a.id }), "another purpose does not open it");
});

test("app create: a public application has no secret; loopback http is refused outside local mode, development and test", async () => {
  const { result: lines } = await oneEvent(() => app("create", "--key", "wiki", "--name", "Wiki", "--type", "public",
    "--redirect-uri", "https://wiki.example.org/cb"));
  printed.push(...must(lines));
  assert.ok(!must(lines).some((l) => /secret/i.test(l)), must(lines).join("\n"));
  const [a] = await q<{ id: string }>("SELECT id FROM applications WHERE key = 'wiki'");
  assert.equal((await q("SELECT 1 FROM application_secrets WHERE application_id = $1", [a.id])).length, 0);

  const staging = { ...cfg, nodeEnv: "staging" } as AppConfig;
  const event = await refused(() => runAppCommand(["create", "--key", "staged", "--name", "S", "--type", "public",
    "--redirect-uri", "http://localhost:3001/cb"], staging), "address_refused");
  assert.equal(event.metadata.application, "staged");
  assert.equal((await q("SELECT 1 FROM applications WHERE key = 'staged'")).length, 0);
});

test("app create: refused addresses, bad arguments and an existing key are refused, audited, and store nothing", async () => {
  const base = ["create", "--key", "bad-app", "--name", "Bad", "--type", "web"];
  for (const uri of ["https://x.test/cb#f", "https://*.x.test/cb", "https://u:p@x.test/cb", "ftp://x.test/cb", "/cb", "http://x.test:80/cb", "https:///cb"]) {
    await refused(() => app(...base, "--redirect-uri", uri), "address_refused");
  }
  await refused(() => app(...base, "--redirect-uri", "https://x.test/cb", "--post-logout-uri", "https://x.test/out#x"), "address_refused");
  await refused(() => app(...base, "--redirect-uri", "https://x.test/cb", "--redirect-uri", "https://x.test/cb"), "address_refused");
  const many = Array.from({ length: 21 }, (_, i) => ["--redirect-uri", `https://x.test/cb${String(i)}`]).flat();
  await refused(() => app(...base, ...many), "address_refused");
  await refused(() => app(...base), "bad_arguments");                                          // no address
  await refused(() => app("create", "--key", "Bad_Key", "--name", "B", "--type", "web", "--redirect-uri", "https://x.test/cb"), "bad_arguments");
  await refused(() => app("create", "--key", "bad-app", "--name", "", "--type", "web", "--redirect-uri", "https://x.test/cb"), "bad_arguments");
  await refused(() => app("create", "--key", "bad-app", "--name", "x".repeat(101), "--type", "web", "--redirect-uri", "https://x.test/cb"), "bad_arguments");
  await refused(() => app("create", "--key", "bad-app", "--name", "B", "--type", "confidential", "--redirect-uri", "https://x.test/cb"), "bad_arguments");
  await refused(() => app(...base, "--redirect-uri", "https://x.test/cb", "--secret", "mine"), "bad_arguments");
  await refused(() => app("create", "--key", "bad-app", "--key", "bad-app2", "--name", "B", "--type", "web", "--redirect-uri", "https://x.test/cb"), "bad_arguments");
  assert.equal((await q("SELECT 1 FROM applications WHERE key LIKE 'bad%'")).length, 0);

  const event = await refused(() => app("create", "--key", "crm", "--name", "Again", "--type", "public", "--redirect-uri", "https://x.test/cb"), "exists");
  assert.equal(event.metadata.application, "crm");
  assert.equal((await q<{ name: string }>("SELECT name FROM applications WHERE key = 'crm'"))[0].name, "CRM <b>", "the existing one is unchanged");
});

test("app list and show: never a secret", async () => {
  const { result: list, event } = await oneEvent(() => app("list"));
  printed.push(...must(list));
  assert.equal(event.action, "platform.application.list");
  assert.deepEqual(must(list).map((l) => l.split("\t")[0]), ["crm", "wiki"]);
  const { result: shown, event: e2 } = await oneEvent(() => app("show", "--app", "crm"));
  printed.push(...must(shown));
  assert.equal(e2.action, "platform.application.show");
  assert.ok(must(shown).includes("redirect_uri: https://crm.example.org/cb"));
  assert.ok(must(shown).includes("post_logout_redirect_uri: https://crm.example.org/bye"));
  assert.ok(must(shown).includes("secret: set (never shown again)"));
  await refused(() => app("show", "--app", "no-such-app"), "unknown_application");
  await unaudited(() => app("frobnicate"));
  await unaudited(() => app("role", "rename", "--app", "crm"));
});

test("app update: a list given replaces the stored list; only the changed fields are named", async () => {
  const { event } = await oneEvent(() => app("update", "--app", "wiki", "--redirect-uri", "https://wiki.example.org/new",
    "--redirect-uri", "https://wiki.example.org/other", "--require-mfa", "true", "--name", "Wiki 2"));
  assert.deepEqual(event.metadata, { application: "wiki", changed: ["name", "redirect_uris", "require_mfa"] });
  const [a] = await q<{ id: string; name: string; require_mfa: boolean }>("SELECT id, name, require_mfa FROM applications WHERE key = 'wiki'");
  assert.equal(a.name, "Wiki 2");
  assert.equal(a.require_mfa, true);
  assert.deepEqual((await q<{ uri: string }>("SELECT uri FROM application_redirect_uris WHERE application_id = $1 ORDER BY uri", [a.id])).map((r) => r.uri),
    ["https://wiki.example.org/new", "https://wiki.example.org/other"]);
  await refused(() => app("update", "--app", "wiki"), "bad_arguments");
  await refused(() => app("update", "--app", "wiki", "--status", "disabled"), "bad_arguments");
  await refused(() => app("update", "--app", "wiki", "--require-mfa", "yes"), "bad_arguments");
  await refused(() => app("update", "--app", "wiki", "--redirect-uri", "http://wiki.example.org/cb"), "address_refused");
  assert.equal((await q("SELECT 1 FROM application_redirect_uris WHERE application_id = $1", [a.id])).length, 2, "a refused update changed nothing");
});

test("app rotate-secret: a new secret, printed once; the stored one is replaced; refused for a public application", async () => {
  const [a] = await q<{ id: string }>("SELECT id FROM applications WHERE key = 'crm'");
  const { result: lines, event } = await oneEvent(() => app("rotate-secret", "--app", "crm"));
  printed.push(...must(lines));
  const secret = secretFrom(must(lines));
  assert.notEqual(secret, secrets[0]);
  assert.equal(event.action, "platform.application.secret_rotate");
  assert.deepEqual(event.metadata, { application: "crm" });
  const rows = await q<{ secret_ciphertext: Buffer; secret_nonce: Buffer; key_version: number }>(
    "SELECT secret_ciphertext, secret_nonce, key_version FROM application_secrets WHERE application_id = $1", [a.id]);
  assert.equal(rows.length, 1, "one secret per application");
  assert.equal(openFor({ masterKeys: cfg.keys.byVersion, keyVersion: rows[0].key_version, ciphertext: rows[0].secret_ciphertext,
    nonce: rows[0].secret_nonce, purpose: "application-secret", id: a.id }).toString("utf8"), secret);
  await refused(() => app("rotate-secret", "--app", "wiki"), "public_application");
});

test("app role add/remove and enable/revoke: removing a key or revoking an entitlement removes the assignments", async () => {
  const orgA = await makeOrg("op-org-a");
  const orgB = await makeOrg("op-org-b");
  const [crm] = await q<{ id: string }>("SELECT id FROM applications WHERE key = 'crm'");
  for (const role of ["staff", "partner"]) {
    const { event } = await oneEvent(() => app("role", "add", "--app", "crm", "--role", role));
    assert.deepEqual(event.metadata, { application: "crm", role });
  }
  await refused(() => app("role", "add", "--app", "crm", "--role", "staff"), "role_exists");
  await refused(() => app("role", "add", "--app", "crm", "--role", "Staff!"), "bad_arguments");
  await refused(() => app("role", "remove", "--app", "crm", "--role", "nobody"), "unknown_role");

  // enable: the organisation's own chain, no actor, via operator
  for (const org of [orgA, orgB]) {
    const { event } = await oneEvent(() => app("enable", "--slug", org === orgA ? "op-org-a" : "op-org-b", "--app", "crm"), org.id);
    assert.equal(event.action, "application.enable");
    assert.equal(event.outcome, "success");
    assert.deepEqual(event.metadata, { via: "operator", application: "crm", already_enabled: false });
    assert.equal((event as unknown as { actor_user_id: string | null }).actor_user_id, null);
  }
  const again = await oneEvent(() => app("enable", "--slug", "op-org-a", "--app", "crm"), orgA.id);
  assert.equal(again.event.metadata.already_enabled, true);
  // an organisation that does not exist has no chain: the failure goes to the operator chain
  const missing = await refused(() => app("enable", "--slug", "no-such-org", "--app", "crm"), "unknown_organisation");
  assert.equal(missing.action, "application.enable");
  // an application that does not exist, for an organisation that does: that organisation's chain
  await refused(() => app("enable", "--slug", "op-org-a", "--app", "no-such-app"), "unknown_application", orgA.id);

  for (const org of [orgA, orgB]) {
    for (const [i, u] of org.userIds.entries()) {
      await q("INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key) VALUES ($1, $2, $3, $4)",
        [org.id, u, crm.id, i === 0 ? "staff" : "partner"], org.id);
    }
  }
  // Each count names the organisation: an owner role that bypasses row level security (a
  // superuser) would otherwise see every organisation's rows.
  const count = async (org: { id: string }, role?: string) => (await q(
    `SELECT 1 FROM user_application_roles WHERE tenant_id = $1 AND application_id = $2 ${role ? "AND role_key = $3" : ""}`,
    role ? [org.id, crm.id, role] : [org.id, crm.id], org.id)).length;

  const { event: removed } = await oneEvent(() => app("role", "remove", "--app", "crm", "--role", "staff"));
  assert.deepEqual(removed.metadata, { application: "crm", role: "staff", assignments_removed: 2 });
  assert.deepEqual([await count(orgA, "staff"), await count(orgB, "staff"), await count(orgA), await count(orgB)], [0, 0, 1, 1]);

  const { event: revoked } = await oneEvent(() => app("revoke", "--slug", "op-org-a", "--app", "crm"), orgA.id);
  assert.equal(revoked.action, "application.revoke");
  assert.deepEqual(revoked.metadata, { via: "operator", application: "crm", assignments_removed: 1, was_enabled: true });
  assert.deepEqual([await count(orgA), await count(orgB)], [0, 1], "only that organisation's assignments go");
  assert.equal((await q("SELECT 1 FROM application_entitlements WHERE tenant_id = $1", [orgA.id], orgA.id)).length, 0);
  assert.equal((await q("SELECT 1 FROM application_entitlements WHERE tenant_id = $1", [orgB.id], orgB.id)).length, 1);
});

test("app disable: the application's records stop at once; other applications' records stay", async () => {
  const hash = (s: string) => createHash("sha256").update(s).digest();
  await q("SELECT oidc_record_upsert('Interaction', $1, $2, 600, NULL, NULL, NULL)", [hash("disable-1"), JSON.stringify({ clientId: "wiki" })]);
  await q("SELECT oidc_record_upsert('Interaction', $1, $2, 600, NULL, NULL, NULL)", [hash("disable-2"), JSON.stringify({ clientId: "crm" })]);
  const { event } = await oneEvent(() => app("disable", "--app", "wiki"));
  assert.deepEqual(event.metadata, { application: "wiki", records_removed: 1 });
  assert.equal((await q<{ status: string }>("SELECT status FROM applications WHERE key = 'wiki'"))[0].status, "disabled");
  assert.equal((await q("SELECT 1 FROM oidc_record_find('Interaction', $1)", [hash("disable-1")])).length, 0);
  assert.equal((await q("SELECT 1 FROM oidc_record_find('Interaction', $1)", [hash("disable-2")])).length, 1);
  const { event: back } = await oneEvent(() => app("update", "--app", "wiki", "--status", "active"));
  assert.deepEqual(back.metadata.changed, ["status"]);
  assert.equal((await q<{ status: string }>("SELECT status FROM applications WHERE key = 'wiki'"))[0].status, "active");
});

// ---------- signing keys ----------

type KeyRow = { id: string; kid: string; state: string; public_jwk: Record<string, string>; private_ciphertext: Buffer; private_nonce: Buffer;
  key_version: number; activated_at: Date | null; retired_at: Date | null; published_until: Date | null };
const keyRows = () => q<KeyRow>("SELECT * FROM signing_keys ORDER BY created_at");

test("keys init: an active and a next key, RS256 2048, private part sealed to its own id; refused when keys exist", async () => {
  await refused(() => keys("rotate"), "no_active_key");
  const { result: lines, event } = await oneEvent(() => keys("init"));
  printed.push(...must(lines));
  const rows = await keyRows();
  assert.deepEqual(rows.map((r) => r.state).sort(), ["active", "next"]);
  assert.deepEqual(event.metadata, { kids: [must(rows.find((r) => r.state === "active")).kid, must(rows.find((r) => r.state === "next")).kid] });
  for (const r of rows) {
    assert.deepEqual(Object.keys(r.public_jwk).sort(), ["alg", "e", "kid", "kty", "n", "use"], "public parts only");
    assert.equal(r.public_jwk.alg, "RS256");
    assert.equal(r.public_jwk.kid, r.kid);
    const der = openFor({ masterKeys: cfg.keys.byVersion, keyVersion: r.key_version, ciphertext: r.private_ciphertext, nonce: r.private_nonce,
      purpose: "signing-key", id: r.id });
    assert.ok(!r.private_ciphertext.includes(der.subarray(0, 64)), "not stored as plaintext");
    const priv = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
    assert.equal(priv.asymmetricKeyDetails?.modulusLength, 2048);
    const pub = createPublicKey({ key: r.public_jwk, format: "jwk" });
    const sig = sign("sha256", Buffer.from("probe"), priv);
    assert.ok(verify("sha256", Buffer.from("probe"), pub, sig), "the published key belongs to the sealed private key");
    assert.throws(() => openFor({ masterKeys: cfg.keys.byVersion, keyVersion: r.key_version, ciphertext: r.private_ciphertext, nonce: r.private_nonce,
      purpose: "signing-key", id: randomUUID() }), "another key's id does not open it");
  }
  await refused(() => keys("init"), "keys_present");
  assert.equal((await keyRows()).length, 2, "nothing added");
});

test("keys rotate: active retires (published 24 hours), next signs, a new next is made; the command says to restart", async () => {
  const before = await keyRows();
  const oldActive = must(before.find((r) => r.state === "active"));
  const oldNext = must(before.find((r) => r.state === "next"));
  const { result: lines, event } = await oneEvent(() => keys("rotate"));
  printed.push(...must(lines));
  const rows = await keyRows();
  const byKid = new Map(rows.map((r) => [r.kid, r]));
  assert.equal(must(byKid.get(oldActive.kid)).state, "retired");
  assert.equal(must(byKid.get(oldNext.kid)).state, "active");
  const newNext = must(rows.find((r) => r.state === "next"));
  assert.ok(![oldActive.kid, oldNext.kid].includes(newNext.kid));
  assert.deepEqual(event.metadata, { old: oldActive.kid, new: oldNext.kid, next: newNext.kid });
  const [{ diff }] = await q<{ diff: number }>(
    "SELECT extract(epoch FROM (published_until - retired_at))::int AS diff FROM signing_keys WHERE kid = $1", [oldActive.kid]) as [{ diff: number }];
  assert.equal(diff, 24 * 3600);
  assert.match(must(lines).join(" "), /Restart every running instance within 23 hours/);

  const { result: list, event: e2 } = await oneEvent(() => keys("list"));
  printed.push(...must(list));
  assert.equal(e2.action, "platform.key.list");
  assert.deepEqual(must(list).map((l) => l.split("\t").slice(0, 2).join(" ")), [`${oldNext.kid} active`, `${newNext.kid} next`, `${oldActive.kid} retired`]);
  await refused(() => keys("init", "--force"), "bad_arguments");
  await unaudited(() => keys("delete"));
});

// ---------- prune ----------

test("iam prune: deletes what section 8.1 lists, one hour after it stopped being usable, and nothing else", async () => {
  const org = await makeOrg("op-prune", 3);
  const [user] = org.userIds;
  const ago = (s: string) => `now() - interval '${s}'`;
  const later = "now() + interval '1 hour'";
  const tag = randomBytes(4).toString("hex");
  // sessions: [label, should go]
  const sessions: Array<[string, string, string, string, boolean]> = [
    ["live", later, "now() + interval '1 day'", "NULL", false],
    ["revoked 2h", later, "now() + interval '1 day'", ago("2 hours"), true],
    ["revoked 30m", later, "now() + interval '1 day'", ago("30 minutes"), false],
    ["idle 2h", ago("2 hours"), "now() + interval '1 day'", "NULL", true],
    ["idle 30m", ago("30 minutes"), "now() + interval '1 day'", "NULL", false],
    ["absolute 2h", later, ago("2 hours"), "NULL", true],
  ];
  for (const [label, idle, abs, revoked] of sessions) {
    await q(`INSERT INTO sessions (tenant_id, user_id, token_hash, idle_expires_at, absolute_expires_at, revoked_at, user_agent)
             VALUES ($1, $2, $3, ${idle}, ${abs}, ${revoked}, $4)`, [org.id, user, randomBytes(32), `${tag} ${label}`]);
  }
  const challenges: Array<[string, string, string, boolean]> = [
    ["live", later, "NULL", false], ["expired 2h", ago("2 hours"), "NULL", true], ["expired 30m", ago("30 minutes"), "NULL", false],
    ["consumed 2h", later, ago("2 hours"), true], ["consumed 30m", later, ago("30 minutes"), false],
  ];
  for (const [, exp, consumed] of challenges) {
    await q(`INSERT INTO mfa_challenges (tenant_id, user_id, token_hash, purpose, expires_at, consumed_at)
             VALUES ($1, $2, $3, 'login', ${exp}, ${consumed})`, [org.id, user, randomBytes(32)]);
  }
  const tokens: Array<[string, string, boolean]> = [
    [later, "NULL", false], [ago("2 hours"), "NULL", true], [ago("30 minutes"), "NULL", false], [later, ago("2 hours"), true], [later, ago("30 minutes"), false],
  ];
  for (const table of ["password_reset_tokens", "email_verification_tokens"]) {
    for (const [exp, used] of tokens) {
      await q(`INSERT INTO ${table} (tenant_id, user_id, token_hash, expires_at, used_at) VALUES ($1, $2, $3, ${exp}, ${used})`,
        [org.id, user, randomBytes(32)], org.id);
    }
  }
  const invites: Array<[string, string, boolean]> = [
    [later, "NULL", false], [ago("2 hours"), "NULL", true], [ago("30 minutes"), "NULL", false], [later, ago("2 hours"), true], [later, ago("30 minutes"), false],
  ];
  for (const [i, [exp, accepted]] of invites.entries()) {
    await q(`INSERT INTO invitations (tenant_id, email, role, token_hash, invited_by, expires_at, accepted_at)
             VALUES ($1, $2, 'member', $3, $4, ${exp}, ${accepted})`, [org.id, `inv${String(i)}-${tag}@op-prune.test`, randomBytes(32), user], org.id);
  }
  for (const [i, exp] of [later, ago("2 hours"), ago("30 minutes")].entries()) {   // one pending enrollment per user
    await q(`INSERT INTO mfa_pending_enrollments (tenant_id, user_id, secret_ciphertext, secret_nonce, key_version, expires_at)
             VALUES ($1, $2, '\\x00', '\\x00', 1, ${exp})`, [org.id, org.userIds[i]], org.id);
  }
  for (const [k, start] of [["live", "now()"], ["24h", ago("24 hours 30 minutes")], ["26h", ago("26 hours")]] as const) {
    await q(`INSERT INTO rate_limits (bucket_key, window_start, hits) VALUES ($1, ${start}, 1)`, [`prune-test:${tag}:${k}`]);
  }
  const hash = (s: string) => createHash("sha256").update(s).digest();
  await q("SELECT oidc_record_upsert('Interaction', $1, '{}', 600, NULL, NULL, NULL)", [hash(`${tag}-live`)]);
  await q("SELECT oidc_record_upsert('Interaction', $1, '{}', -1800, NULL, NULL, NULL)", [hash(`${tag}-30m`)]);
  await q("SELECT oidc_record_upsert('Interaction', $1, '{}', -7200, NULL, NULL, NULL)", [hash(`${tag}-2h`)]);
  await q("INSERT INTO audit_events (tenant_id, action, resource_type, outcome) VALUES ($1, 'auth.logout', 'test', 'success')", [org.id], org.id);
  const auditBefore = (await q("SELECT 1 FROM audit_events WHERE tenant_id = $1", [org.id], org.id)).length;
  const platformBefore = (await platformEvents()).length;

  // Everything that already existed in the database before this test is counted as well, so the
  // expected numbers are taken from the database just before the run.
  const due = {
    oidc_records: (await q("SELECT 1 FROM oidc_records WHERE expires_at < now() - interval '1 hour'")).length,
    sessions: (await q(`SELECT 1 FROM sessions WHERE revoked_at < now() - interval '1 hour' OR idle_expires_at < now() - interval '1 hour'
                        OR absolute_expires_at < now() - interval '1 hour'`)).length,
    mfa_challenges: (await q("SELECT 1 FROM mfa_challenges WHERE expires_at < now() - interval '1 hour' OR consumed_at < now() - interval '1 hour'")).length,
    rate_limits: (await q("SELECT 1 FROM rate_limits WHERE window_start < now() - interval '25 hours'")).length,
  };
  assert.ok(due.sessions >= 3 && due.mfa_challenges >= 2 && due.oidc_records >= 1 && due.rate_limits >= 1);

  const { result: lines, event } = await oneEvent(() => runPruneCommand([], cfg));
  printed.push(...must(lines));
  assert.equal(event.action, "platform.prune");
  const counts = event.metadata.counts as Record<string, number>;
  assert.deepEqual(Object.keys(event.metadata), ["counts"], "counts only");
  assert.deepEqual(Object.keys(counts).sort(), ["email_verification_tokens", "invitations", "mfa_challenges", "mfa_pending_enrollments",
    "oidc_records", "password_reset_tokens", "rate_limits", "sessions", "webauthn_challenges"]);
  for (const [table, n] of Object.entries(due)) assert.equal(counts[table], n, table);
  assert.ok(counts.password_reset_tokens >= 2 && counts.email_verification_tokens >= 2 && counts.invitations >= 2 && counts.mfa_pending_enrollments >= 1, JSON.stringify(counts));

  // What was due is gone; what is still usable, or ended less than an hour ago, stays.
  const left = async (sql: string, params: unknown[] = [], t?: string) => (await q(sql, params, t)).length;
  assert.deepEqual((await q<{ user_agent: string }>("SELECT user_agent FROM sessions WHERE user_agent LIKE $1 ORDER BY user_agent", [`${tag} %`]))
    .map((r) => r.user_agent.slice(tag.length + 1)).sort(), ["idle 30m", "live", "revoked 30m"]);
  assert.equal(await left("SELECT 1 FROM mfa_challenges WHERE tenant_id = $1", [org.id]), 3);
  assert.equal(await left("SELECT 1 FROM password_reset_tokens WHERE tenant_id = $1", [org.id], org.id), 3);
  assert.equal(await left("SELECT 1 FROM email_verification_tokens WHERE tenant_id = $1", [org.id], org.id), 3);
  assert.equal(await left("SELECT 1 FROM invitations WHERE tenant_id = $1", [org.id], org.id), 3);
  assert.equal(await left("SELECT 1 FROM mfa_pending_enrollments WHERE tenant_id = $1", [org.id], org.id), 2);
  assert.deepEqual((await q<{ bucket_key: string }>("SELECT bucket_key FROM rate_limits WHERE bucket_key LIKE $1 ORDER BY bucket_key", [`prune-test:${tag}:%`]))
    .map((r) => r.bucket_key.split(":")[2]).sort(), ["24h", "live"]);
  assert.equal(await left("SELECT 1 FROM oidc_records WHERE id_hash = ANY($1)", [[hash(`${tag}-live`), hash(`${tag}-30m`)]]), 2);
  assert.equal(await left("SELECT 1 FROM oidc_records WHERE id_hash = $1", [hash(`${tag}-2h`)]), 0);
  // Never the audit chains.
  assert.equal((await q("SELECT 1 FROM audit_events WHERE tenant_id = $1", [org.id], org.id)).length, auditBefore);
  assert.equal((await platformEvents()).length, platformBefore + 1);
  assert.equal(await left("SELECT 1 FROM users WHERE tenant_id = $1", [org.id], org.id), 3, "users are never pruned");

  // A second run right after finds nothing more of this test's rows.
  const { event: second } = await oneEvent(() => runPruneCommand([], cfg));
  assert.equal((second.metadata.counts as Record<string, number>).sessions, 0);
  await refused(() => runPruneCommand(["--all"], cfg), "bad_arguments");
});

// ---------- the command line itself ----------

test("the iam command prints one line of result or one line of error, exit 1", () => {
  const cli = path.join(ROOT, "apps", "api", "src", "cli", "iam.ts");
  const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { cwd: ROOT, env: { ...process.env, ...ENV }, encoding: "utf8" });
  const ok = run("app", "show", "--app", "crm");
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /^key: crm$/m);
  printed.push(ok.stdout);
  const bad = run("app", "show", "--app", "no-such-app");
  assert.equal(bad.status, 1);
  assert.equal(bad.stdout, "");
  assert.equal(bad.stderr.trim().split("\n").length, 1, bad.stderr);
  assert.match(bad.stderr, /No application with the key "no-such-app"/);
  const unknown = run("keys", "frobnicate");
  assert.equal(unknown.status, 1);
  assert.match(unknown.stderr, /iam keys init/);
});

// ---------- every chain verifies, and nothing secret is in any event ----------

test("operator: the operator chain and the organisations' chains verify; no secret or private key in any event", async () => {
  assert.equal((await q<{ broken: string | null }>("SELECT platform_audit_verify_chain() AS broken"))[0].broken, null);
  for (const t of await q<{ id: string }>("SELECT id FROM tenants")) {
    // Through the runtime role, as the function is meant to be called: it walks the chain that
    // row level security shows, which for an owner role that bypasses it is every organisation's.
    assert.equal((await withTenant(t.id, (db) => db.query<{ broken: string | null }>("SELECT audit_verify_chain() AS broken"))).rows[0].broken, null);
  }
  let allEvents = JSON.stringify(await platformEvents());
  for (const t of await q<{ id: string }>("SELECT id FROM tenants")) allEvents += JSON.stringify(await orgEvents(t.id));
  assert.ok(secrets.length >= 2);
  for (const s of secrets) {
    assert.ok(!allEvents.includes(s), "a client secret is in an audit event");
    assert.ok(!allEvents.includes(Buffer.from(s, "base64url").toString("hex")));
  }
  for (const r of await keyRows()) {
    const der = openFor({ masterKeys: cfg.keys.byVersion, keyVersion: r.key_version, ciphertext: r.private_ciphertext, nonce: r.private_nonce, purpose: "signing-key", id: r.id });
    const jwk = createPrivateKey({ key: der, format: "der", type: "pkcs8" }).export({ format: "jwk" });
    for (const part of [must(jwk.d), must(jwk.p), must(jwk.q), der.toString("base64")]) {
      assert.ok(!allEvents.includes(part), "a private key is in an audit event");
      assert.ok(!printed.some((l) => l.includes(part)), "a private key was printed");
    }
  }
});
