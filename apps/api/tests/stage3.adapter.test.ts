// Stage 3, build item 3: the library's storage adapter (docs/api/stage-3-contract.md section 2.8),
// against the real database, with the library's own error class.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import pg from "pg";
import { errors } from "oidc-provider";
import type { AppConfig } from "../../../packages/core/src/config.ts";
import { runAppCommand } from "../src/cli/applications.ts";
import { pool } from "../src/db/tenant-db.ts";
import { makeAdapter, sha256 } from "../src/oidc/adapter.ts";
import { must, testConfig } from "./helpers.ts";

const appUrl = new URL(process.env.DATABASE_URL ?? "postgres://iam_app:iam_app_dev@127.0.0.1:5433/iam_test");
const ownerUrl = new URL(process.env.IAM_TEST_OWNER_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${appUrl.port}/postgres`);
ownerUrl.pathname = appUrl.pathname;
const cfg: AppConfig = testConfig({ MIGRATION_DATABASE_URL: ownerUrl.toString() });

const owner = new pg.Client({ connectionString: ownerUrl.toString() });
await owner.connect();
after(async () => {
  await owner.end();
  await pool.end();
});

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

// One organisation, one user, two service sessions.
const tenantId = randomUUID();
const userId = randomUUID();
const otherUserId = randomUUID();
const sessionA = randomUUID();
const sessionOther = randomUUID();
await q("INSERT INTO tenants (id, slug, name, status) VALUES ($1, 'adapter-org', 'Adapter', 'active')", [tenantId]);
// The organisation does not require a second factor (a missing row means it does, as in withAuth()).
await q("INSERT INTO tenant_policies (tenant_id, mfa_required) VALUES ($1, false)", [tenantId], tenantId);
await q("INSERT INTO users (id, tenant_id, email, role, status) VALUES ($1, $2, 'a@adapter.test', 'member', 'active'), ($3, $2, 'b@adapter.test', 'member', 'active')",
  [userId, tenantId, otherUserId], tenantId);
for (const [id, uid] of [[sessionA, userId], [sessionOther, otherUserId]]) {
  await q(`INSERT INTO sessions (id, tenant_id, user_id, token_hash, idle_expires_at, absolute_expires_at)
           VALUES ($1, $2, $3, $4, now() + interval '1 hour', now() + interval '1 day')`, [id, tenantId, uid, randomBytes(32)]);
}

let current: string | undefined;
const Adapter = makeAdapter({
  keys: cfg.keys,
  serviceSessionId: () => current,
  invalidGrant: (d) => new errors.InvalidGrant(d),
});
const A = (name: string) => new Adapter(name);
// Every identifier handed to the adapter, scanned for at the end. Codes, tokens, cookie values and
// interaction ids must appear nowhere; a grant's id appears in its codes and tokens (a reference the
// library needs back), never in its own record.
const ids: string[] = [];
const grantIds: string[] = [];
const newId = (what: "bearer" | "grant" = "bearer") => {
  const id = randomBytes(32).toString("base64url");
  (what === "grant" ? grantIds : ids).push(id);
  return id;
};
const row = async (kind: string, id: string) =>
  (await q<{ payload: Record<string, unknown>; tenant_id: string | null; user_id: string | null; session_id: string | null; uid_hash: Buffer | null; grant_hash: Buffer | null }>(
    "SELECT payload, tenant_id, user_id, session_id, uid_hash, grant_hash FROM oidc_records WHERE kind = $1 AND id_hash = $2", [kind, sha256(id)]))[0];

test("adapter: only the six kinds are stored; the others belong to features that are off", async () => {
  for (const kind of ["PushedAuthorizationRequest", "DeviceCode", "ClientCredentials", "BackchannelAuthenticationRequest", "RegistrationAccessToken", "ReplayDetection"]) {
    await assert.rejects(A(kind).upsert(newId(), {}, 60), /not stored/);
    assert.equal(await A(kind).find(newId()), undefined);
  }
  await assert.rejects(A("Client").upsert("crm", {}, 60), /not stored/);
  // eslint-disable-next-line @typescript-eslint/no-confusing-void-expression -- the answer is checked: the device-flow lookup finds nothing
  assert.equal(await A("Session").findByUserCode(), undefined);
  await assert.rejects(A("Interaction").upsert(newId(), {}, 0), /lifetime/);
});

test("adapter: an interaction is stored without its own id or the library session's cookie, and comes back whole", async () => {
  const id = newId();
  const cookie = newId();
  const payload = { jti: id, kind: "Interaction", returnTo: `http://localhost:3000/oidc/auth/${id}`, params: { client_id: "crm" },
    session: { accountId: userId, uid: "u-1", cookie }, exp: 1 };
  current = sessionA;
  await A("Interaction").upsert(id, payload, 600);
  const stored = await row("Interaction", id);
  assert.ok(stored);
  assert.ok(!JSON.stringify(stored.payload).includes(id), "the id is not in the stored payload");
  assert.ok(!JSON.stringify(stored.payload).includes(cookie), "the session cookie is not stored");
  assert.equal(stored.payload.returnTo, "http://localhost:3000/oidc/auth/{jti}");
  assert.equal(stored.session_id, null, "an interaction is not linked to a service session");
  const found = await A("Interaction").find(id);
  assert.deepEqual(found, { ...payload, session: { accountId: userId, uid: "u-1" } });
  assert.equal(await A("Interaction").find(newId()), undefined);
  assert.equal(await A("Session").find(id), undefined, "a record is found only as its own kind");
});

test("adapter: a library session follows the service session it was linked to; found by uid while it lives", async () => {
  const anon = newId();
  current = undefined;
  await A("Session").upsert(anon, { jti: anon, uid: "uid-anon", kind: "Session" }, 600);
  assert.equal((await A("Session").find(anon))?.uid, "uid-anon", "before sign-in: no user, found");
  assert.equal((await row("Session", anon)).session_id, null);

  const id = newId();
  current = sessionA;
  await A("Session").upsert(id, { jti: id, uid: "uid-a", accountId: userId, kind: "Session", authorizations: {} }, 3600);
  const stored = await row("Session", id);
  assert.deepEqual([stored.tenant_id, stored.user_id, stored.session_id], [tenantId, userId, sessionA]);
  assert.deepEqual(stored.uid_hash, sha256("uid-a"));
  assert.equal((await A("Session").find(id))?.jti, id);
  const byUid = await A("Session").findByUid("uid-a");
  assert.equal(byUid?.accountId, userId);
  assert.notEqual(byUid.jti, id, "the cookie value is never returned by a uid lookup");

  // Saved again by a request made with another user's service session: the link stays.
  current = sessionOther;
  await A("Session").upsert(id, { jti: id, uid: "uid-a", accountId: userId, kind: "Session", authorizations: { crm: {} } }, 3600);
  assert.equal((await row("Session", id)).session_id, sessionA);

  await q("UPDATE sessions SET revoked_at = now() WHERE id = $1", [sessionA]);
  assert.equal(await A("Session").find(id), undefined, "gone with its service session");
  assert.equal(await A("Session").findByUid("uid-a"), undefined);
  await q("UPDATE sessions SET revoked_at = NULL WHERE id = $1", [sessionA]);
  assert.ok(await A("Session").find(id));
});

test("adapter: codes and tokens take their owner from their grant; revoking the grant ends them, also those saved afterwards", async () => {
  const grant = newId("grant");
  current = sessionA;
  await A("Grant").upsert(grant, { jti: grant, accountId: userId, clientId: "crm", kind: "Grant" }, 3600);
  current = undefined;   // a token request carries no service session
  const at = newId();
  const rt = newId();
  await A("AccessToken").upsert(at, { jti: at, grantId: grant, accountId: userId, clientId: "crm", kind: "AccessToken" }, 600);
  await A("RefreshToken").upsert(rt, { jti: rt, grantId: grant, accountId: userId, clientId: "crm", kind: "RefreshToken" }, 3600);
  const stored = await row("AccessToken", at);
  assert.deepEqual([stored.tenant_id, stored.user_id, stored.session_id], [tenantId, userId, sessionA]);
  assert.deepEqual(stored.grant_hash, sha256(grant));
  assert.equal((await A("AccessToken").find(at))?.grantId, grant);

  await A("AccessToken").revokeByGrantId(grant);
  assert.equal(await A("AccessToken").find(at), undefined);
  assert.equal(await A("RefreshToken").find(rt), undefined);
  assert.equal(await A("Grant").find(grant), undefined);
  const late = newId();
  await A("AccessToken").upsert(late, { jti: late, grantId: grant, accountId: userId, clientId: "crm" }, 600);
  assert.equal(await A("AccessToken").find(late), undefined, "a token saved after its grant was revoked does not work");

  // destroy
  const g2 = newId("grant");
  current = sessionA;
  await A("Grant").upsert(g2, { jti: g2, accountId: userId, clientId: "crm" }, 3600);
  await A("Grant").destroy(g2);
  assert.equal(await A("Grant").find(g2), undefined);
});

test("adapter: a grant is not linked to a service session of another user", async () => {
  const grant = newId("grant");
  current = sessionOther;
  await A("Grant").upsert(grant, { jti: grant, accountId: userId, clientId: "crm" }, 3600);
  assert.equal(await A("Grant").find(grant), undefined);
  assert.equal((await row("Grant", grant)).session_id, null);
});

test("adapter: consume is single-use; a second use answers invalid_grant and revokes what the first use produced", async () => {
  const grant = newId("grant");
  current = sessionA;
  await A("Grant").upsert(grant, { jti: grant, accountId: userId, clientId: "crm" }, 3600);
  current = undefined;
  const code = newId();
  await A("AuthorizationCode").upsert(code, { jti: code, grantId: grant, accountId: userId, clientId: "crm" }, 60);
  await A("AuthorizationCode").consume(code);
  assert.equal((await A("AuthorizationCode").find(code))?.consumed, true, "returned, marked consumed");
  const at = newId();
  await A("AccessToken").upsert(at, { jti: at, grantId: grant, accountId: userId, clientId: "crm" }, 600);
  assert.ok(await A("AccessToken").find(at), "the first use's token works");

  await assert.rejects(A("AuthorizationCode").consume(code), (e: unknown) =>
    e instanceof errors.InvalidGrant && (e as { error?: string }).error === "invalid_grant");
  assert.equal(await A("AccessToken").find(at), undefined, "a second use revokes the first use's tokens");
  assert.equal(await A("Grant").find(grant), undefined);
  await assert.rejects(A("AuthorizationCode").consume(newId()), errors.InvalidGrant, "an unknown code");
});

test("adapter: of 16 concurrent consumes of one refresh token exactly one succeeds; the losers revoke the grant", async () => {
  const grant = newId("grant");
  current = sessionA;
  await A("Grant").upsert(grant, { jti: grant, accountId: userId, clientId: "crm" }, 3600);
  current = undefined;
  const rt = newId();
  await A("RefreshToken").upsert(rt, { jti: rt, grantId: grant, accountId: userId, clientId: "crm" }, 3600);
  const results = await Promise.allSettled(Array.from({ length: 16 }, () => A("RefreshToken").consume(rt)));
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
  const lost = results.filter((r): r is PromiseRejectedResult => r.status === "rejected");
  assert.equal(lost.length, 15);
  for (const l of lost) assert.ok(l.reason instanceof errors.InvalidGrant, String(l.reason));
  assert.equal(await A("Grant").find(grant), undefined, "a race counts as a second use");
});

test("adapter: an expired record is not found (time moved in the database, no sleep)", async () => {
  const id = newId();
  await A("Interaction").upsert(id, { jti: id }, 600);
  assert.ok(await A("Interaction").find(id));
  await q("UPDATE oidc_records SET expires_at = now() - interval '1 second' WHERE kind = 'Interaction' AND id_hash = $1", [sha256(id)]);
  assert.equal(await A("Interaction").find(id), undefined);
});

test("adapter: a client is read from the applications; disabled or unknown is not found; the secret is opened in memory", async () => {
  const lines = await runAppCommand(["create", "--key", "adapter-web", "--name", "Web", "--type", "web",
    "--redirect-uri", "https://web.example.org/cb", "--post-logout-uri", "https://web.example.org/bye"], cfg);
  const secret = must(/: ([A-Za-z0-9_-]{43})$/.exec(must(lines.find((l) => /secret/i.test(l)))))[1];
  await runAppCommand(["create", "--key", "adapter-spa", "--name", "SPA", "--type", "public", "--redirect-uri", "http://localhost:3005/cb"], cfg);

  const web = await A("Client").find("adapter-web");
  assert.deepEqual(web, {
    client_id: "adapter-web", client_name: "Web", application_type: "web",
    redirect_uris: ["https://web.example.org/cb"], post_logout_redirect_uris: ["https://web.example.org/bye"],
    response_types: ["code"], grant_types: ["authorization_code", "refresh_token"], response_modes: ["query"],
    token_endpoint_auth_method: "client_secret_basic", id_token_signed_response_alg: "RS256", client_secret: secret,
  });
  const spa = await A("Client").find("adapter-spa");
  assert.equal(spa?.token_endpoint_auth_method, "none");
  assert.equal("client_secret" in spa, false);

  // A rotated secret is what the next lookup sees.
  const rotated = must(/: ([A-Za-z0-9_-]{43})$/.exec((await runAppCommand(["rotate-secret", "--app", "adapter-web"], cfg))[0]))[1];
  assert.equal((await A("Client").find("adapter-web"))?.client_secret, rotated);

  await runAppCommand(["disable", "--app", "adapter-web"], cfg);
  assert.equal(await A("Client").find("adapter-web"), undefined, "a disabled application is not found");
  assert.equal(await A("Client").find("no-such-app"), undefined);
  assert.equal(await A("Client").find(""), undefined);
});

test("adapter: no identifier handed to it is stored anywhere in the table", async () => {
  const all = (await q<{ t: string }>("SELECT payload::text AS t FROM oidc_records")).map((r) => r.t).join("\n");
  assert.ok(ids.length > 20);
  for (const id of ids) assert.ok(!all.includes(id), "a code, token, cookie value or interaction id is stored in a payload");
  assert.ok(grantIds.length >= 5);
  for (const g of grantIds) {
    const own = (await row("Grant", g)) as { payload: Record<string, unknown> } | undefined; // a grant ended earlier has no row
    if (own) assert.ok(!JSON.stringify(own.payload).includes(g), "a grant's own id is stored in its payload");
  }
  const hashes = new Set((await q<{ h: string }>("SELECT encode(id_hash, 'hex') AS h FROM oidc_records")).map((r) => r.h));
  assert.ok(hashes.size >= 5, `only ${String(hashes.size)} records were left to scan`);
  for (const h of hashes) assert.ok(!ids.some((id) => Buffer.from(id).toString("hex") === h), "an id stored raw");
  assert.equal(createHash("sha256").update("x").digest("hex"), sha256("x").toString("hex"));
});
