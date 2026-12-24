// Stage 4a, Phase 2: passkeys (docs/api/stage-4a-contract.md), in a real browser. Chromium only:
// Playwright offers no working virtual authenticator for Firefox (decision 133). The service
// listens at http://localhost:{port}, because a browser refuses an IP address as a relying party.
// The JSON routes are given what the browser made on a page of the service's origin; the pages are
// used by the browser itself. Run: npm run test:browser.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import pg from "pg";
import { chromium, type Browser as Chromium } from "playwright";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { runAppCommand } from "../../src/cli/applications.ts";
import { runKeysCommand } from "../../src/cli/keys.ts";
import { pool, withTenant } from "../../src/db/tenant-db.ts";
import { computeCsrfToken } from "../../src/http/cookies.ts";
import { storePasskey } from "../../src/security/passkeys.ts";
import { createDummyHash, loadBlocklist } from "../../src/security/passwords.ts";
import {
  addUser, ALT_PW, cookieFrom, createOrg, json, login, loginSession, must, testConfig, whoAmI, type App, type OAuthError, type Org, type RecoveryCodes, type SentMail, type SessionAnswer, type Signed,
} from "../helpers.ts";
import { Device, exchanged, type Json } from "../passkey.browser.ts";
import {
  advance, allSent, answered, auditOf, blockedOrDone, capturedLogs, clock, closeApps, countAudit, expectError, freshCode, hasAudit, holdStatement, isAlive,
  makeApp, mfaLogin, orgWithEnrolledOwner, passwordStep, rows, seen, sess, stepUp, userIdByEmail, userRow, verify, type Res, type Shared,
} from "../stage2.helpers.ts";
import { Browser, csrfOf, readIdToken, titleOf, tokenRequest, tokensFor, type Client, type Tokens } from "../stage3.browser.ts";
import { routeTable } from "../stage3-routes.ts";
import { STAGE4A_ROUTES } from "../stage4a-routes.ts";

const appUrl = new URL(process.env.DATABASE_URL ?? "postgres://iam_app:iam_app_dev@127.0.0.1:5433/iam_test");
const ownerUrl = new URL(process.env.IAM_TEST_OWNER_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${appUrl.port}/postgres`);
ownerUrl.pathname = appUrl.pathname;
const owner = new pg.Client({ connectionString: ownerUrl.toString() });

/** A plain page on a port of its own: another website, or the product a person comes back to. */
const servers: Server[] = [];
async function website(title: string): Promise<string> {
  const server = createServer((_req, res) => { res.setHeader("Content-Type", "text/html"); res.end(`<!DOCTYPE html><title>${title}</title>`); });
  servers.push(server);
  await new Promise<void>((resolve) => { server.listen(0, "localhost", resolve); });
  return `http://localhost:${String((server.address() as AddressInfo).port)}`;
}
async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((resolve) => { s.listen(0, "localhost", resolve); });
  const { port } = s.address() as AddressInfo;
  await new Promise<void>((resolve) => { s.close(() => { resolve(); }); });
  return port;
}
async function serviceAt(host: string, env: Record<string, string | undefined> = {}): Promise<{ app: App; sent: SentMail[]; origin: string; config: AppConfig }> {
  const port = await freePort();
  const origin = `http://${host}:${String(port)}`;
  const built = await makeApp(shared, { APP_ORIGIN: origin, PORT: String(port), MIGRATION_DATABASE_URL: ownerUrl.toString(), ...env });
  await built.app.listen({ port, host: "localhost" });
  return { app: built.app, sent: built.sent, origin, config: built.config };
}

const PRODUCT: Client = { key: "passkey-product", redirect: "" };
/** A product that asks for a second factor, whatever the organisation asks for. */
const STRICT: Client = { key: "passkey-strict", redirect: "" };
let shared: Shared;
let chrome: Chromium;
let A: App;
let sentA: SentMail[];
let ORIGIN: string;

before(async () => {
  chrome = await chromium.launch();
  await owner.connect();
  const cfg = testConfig({ MIGRATION_DATABASE_URL: ownerUrl.toString() });
  shared = { blocklist: loadBlocklist(), dummyHash: await createDummyHash(cfg.argon2) };
  await runKeysCommand(["init"], cfg);
  for (const product of [PRODUCT, STRICT]) {
    product.redirect = `${await website("Back at the product")}/cb`;
    await runAppCommand(["create", "--key", product.key, "--name", "Product", "--type", "public", "--redirect-uri", product.redirect,
      ...(product === STRICT ? ["--require-mfa"] : [])], cfg);
    await runAppCommand(["role", "add", "--app", product.key, "--role", "member"], cfg);
  }
  // This file makes more authorizations in a minute, all from one address, than the default allows.
  ({ app: A, sent: sentA, origin: ORIGIN } = await serviceAt("localhost", { RL_OIDC_AUTHORIZE_PER_IP_PER_MIN: "6000" }));
});
after(async () => {
  for (const s of servers) s.close();
  await chrome.close();
  await closeApps();
  await owner.end();
  await pool.end();
});

// ---------- the routes ----------

type Passkey = { id: string; name: string; created_at: string; last_used_at: string | null; backup_eligible: boolean; backup_state: boolean; disabled_at: string | null };
type Options = { passkey_options: Json & { challenge: string; excludeCredentials: Json[]; user: Json }; expires_at: string };
type Registered = { passkey: Passkey } & Partial<RecoveryCodes> & Partial<Pick<SessionAnswer, "session">>;

const askOptions = (s: Signed, payload?: Json, app = A): Promise<Res> =>
  app.inject({ method: "POST", url: "/me/mfa/passkeys/options", headers: sess(s, payload !== undefined), ...(payload ? { payload } : {}) });
const register = (s: Signed, passkey: unknown, name?: string, app = A): Promise<Res> =>
  app.inject({ method: "POST", url: "/me/mfa/passkeys", headers: sess(s), payload: { passkey, ...(name !== undefined ? { name } : {}) } });
const list = async (s: Signed): Promise<{ passkeys: Passkey[]; password_set: boolean }> => {
  const res = await A.inject({ method: "GET", url: "/me/mfa/passkeys", headers: { cookie: `sid=${s.cookie}` } });
  assert.equal(res.statusCode, 200, res.body);
  return res.json();
};
async function optionsOf(s: Signed, payload?: Json): Promise<Options["passkey_options"]> {
  const res = await askOptions(s, payload);
  assert.equal(res.statusCode, 200, res.body);
  return res.json<Options>().passkey_options;
}
const device = (over?: Parameters<typeof Device.open>[2]): Promise<Device> => Device.open(chrome, `${ORIGIN}/healthz`, over);

/** An organisation whose owner's first second factor is a passkey, and the browser that holds it. */
async function passkeyOwner(slug: string, opts: { mfaRequired?: boolean } = {}): Promise<{ org: Org; s: Signed; passkey: Passkey; codes: string[]; d: Device }> {
  const org = await createOrg(A, sentA, { slug, ...opts });
  const s = await loginSession(A, slug, org.ownerEmail, org.ownerPassword);
  const d = await device();
  const res = await register(s, await d.create(await optionsOf(s)), "First");
  assert.equal(res.statusCode, 201, res.body);
  const body = res.json<Registered>();
  return { org, s: await whoAmI(A, must(cookieFrom(res.headers["set-cookie"], "sid"))), passkey: body.passkey, codes: must(body.recovery_codes), d };
}

const stored = (tenantId: string, userId: string) => rows<{
  id: string; credential_id: Buffer; public_key: Buffer; sign_count: string; transports: string[] | null; name: string;
  backup_eligible: boolean; backup_state: boolean; aaguid: string | null; user_verified: boolean; disabled_at: Date | null; last_used_at: Date | null;
}>(tenantId, "SELECT * FROM webauthn_credentials WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at, id", [tenantId, userId]);
const sessionRow = async (tenantId: string, id: string) =>
  (await rows<{ auth_methods: string[]; passkey_ids: string[]; mfa_verified_at: Date | null; revoked_reason: string | null; absolute_expires_at: Date; auth_time: Date }>(tenantId,
    "SELECT auth_methods, passkey_ids, mfa_verified_at, revoked_reason, absolute_expires_at, auth_time FROM sessions WHERE id = $1", [id]))[0];
/** Rows that say a user has these passkeys: a fixture for the limit, never an answer to WebAuthn. */
const fill = (tenantId: string, userId: string, count: number, credentialId?: Buffer) =>
  rows(tenantId,
    `INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, public_key, name, backup_eligible, backup_state, user_verified)
     SELECT $1, $2, coalesce($4, $5 || int4send(n)), '\\x00', 'Fixture', false, false, true FROM generate_series(1, $3) AS n`,
    [tenantId, userId, count, credentialId ?? null, randomBytes(28)]);
const uuidBytes = (id: string): Buffer => Buffer.from(id.replaceAll("-", ""), "hex");
const mailsTo = (to: string, kind: string): number => sentA.filter((m) => m.to === to && m.kind === kind).length;

// ---------- registration ----------

test("9. a first passkey: the options, what is stored, the recovery codes, the session (contract sections 2.2, 2.4, 3)", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-first", orgName: "Acme Auditors" });
  const s = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const other = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  assert.equal(s.scope, "enroll_only", "the organisation requires a second factor");
  await rows(org.tenantId, "UPDATE users SET mfa_enrollment_required_at = now() WHERE id = $1", [s.userId]); // as after an owner recovery
  assert.deepEqual(await list(s), { passkeys: [], password_set: true });

  const res = await askOptions(s);
  assert.equal(res.statusCode, 200, res.body);
  const { passkey_options: options, expires_at } = res.json<Options>();
  assert.equal(expires_at, new Date(clock().getTime() + 300_000).toISOString());
  const challenge = (await rows<{ challenge: Buffer }>(org.tenantId, "SELECT challenge FROM webauthn_challenges WHERE session_id = $1", [s.sessionId]))[0].challenge;
  assert.equal(challenge.length, 32);
  assert.deepEqual(options, {
    challenge: challenge.toString("base64url"),
    rp: { id: "localhost", name: "Acme Auditors" },
    user: { id: uuidBytes(s.userId).toString("base64url"), name: org.ownerEmail, displayName: `${org.ownerEmail} (Acme Auditors)` },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    timeout: 300_000,
    attestation: "none",
    excludeCredentials: [],
    authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
    extensions: { credProps: true },
    hints: [],
  });
  assert.ok(hasAudit(await auditOf(org.tenantId), "mfa.passkey.start", "success", { first: true }));

  const before = await sessionRow(org.tenantId, s.sessionId);
  const d = await device({ defaultBackupEligibility: true, defaultBackupState: true });
  const made = await d.create(options);
  const done = await register(s, made, "  Work laptop ");
  assert.equal(done.statusCode, 201, done.body);
  const body = done.json<Registered>();
  const [row, ...more] = await stored(org.tenantId, s.userId);
  assert.equal(more.length, 0);
  assert.deepEqual(body.passkey, {
    id: row.id, name: "Work laptop", created_at: body.passkey.created_at, last_used_at: null, backup_eligible: true, backup_state: true, disabled_at: null,
  });
  assert.ok(Math.abs(Date.parse(body.passkey.created_at) - Date.now()) < 60_000);
  assert.equal(must(body.recovery_codes).length, 10);

  // What the browser's authenticator holds is what is stored.
  const held = must((await d.cdp.send("WebAuthn.getCredentials", { authenticatorId: d.authenticatorId })).credentials.at(0));
  assert.deepEqual(row.credential_id, Buffer.from(made.rawId, "base64url"));
  assert.deepEqual(row.credential_id, Buffer.from(held.credentialId, "base64"));
  assert.deepEqual(Buffer.from(must(held.userHandle), "base64"), uuidBytes(s.userId));
  assert.ok(row.public_key.length > 60);
  assert.equal(Number(row.sign_count), held.signCount);
  assert.deepEqual([row.transports, row.user_verified, row.backup_eligible, row.backup_state, row.disabled_at, row.last_used_at],
    [["internal"], true, true, true, null, null]);
  assert.equal(row.aaguid, "01020304-0506-0708-0102-030405060708", "the model that Chromium's virtual authenticators name");

  // The session was replaced by a full one, as when the app is confirmed; the others have ended.
  const cookie = must(cookieFrom(done.headers["set-cookie"], "sid"));
  const now = await whoAmI(A, cookie);
  assert.equal(now.scope, "full");
  assert.equal(must(body.session).scope, "full");
  const after = await sessionRow(org.tenantId, now.sessionId);
  assert.deepEqual([after.auth_methods, after.passkey_ids, after.mfa_verified_at?.toISOString()], [["pwd", "passkey"], [row.id], clock().toISOString()]);
  assert.deepEqual([after.auth_time, after.absolute_expires_at], [before.auth_time, before.absolute_expires_at]);
  assert.equal(await isAlive(A, s.cookie), false);
  assert.equal(await isAlive(A, other.cookie), false);
  assert.equal((await sessionRow(org.tenantId, other.sessionId)).revoked_reason, "mfa_enrolled");
  assert.deepEqual(await rows(org.tenantId, "SELECT mfa_enrollment_required_at AS at FROM users WHERE id = $1", [s.userId]), [{ at: null }]);

  assert.deepEqual(await list(now), { passkeys: [body.passkey], password_set: true });
  const event = must((await auditOf(org.tenantId)).findLast((e) => e.action === "mfa.passkey.register"));
  assert.deepEqual([event.outcome, event.resource_type, event.resource_id, event.actor_user_id, event.metadata],
    ["success", "passkey", row.id, s.userId, { first: true, via: "account" }]);
  assert.equal(mailsTo(org.ownerEmail, "passkey_added"), 1);
  await d.close();
});

test("8. (B-3) another passkey changes nothing else: no recovery codes, no session touched; the browser refuses a second one on the same authenticator (12)", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-second");
  const other = await loginSession(A, (await createOrg(A, sentA, { slug: "pk-second-other" })).slug, "owner@pk-second-other.test", "correct-horse-battery-staple-99");
  const before = await rows(org.tenantId, "SELECT * FROM sessions WHERE tenant_id = $1 ORDER BY id", [org.tenantId]);
  const codes = await rows(org.tenantId, "SELECT id, code_hmac, used_at FROM recovery_codes WHERE tenant_id = $1 ORDER BY id", [org.tenantId]);

  // The options name the passkey the user has, a disabled one included.
  await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = now() WHERE id = $1", [passkey.id]);
  const options = await optionsOf(s);
  const [first] = await stored(org.tenantId, s.userId);
  assert.deepEqual(options.excludeCredentials, [{ id: first.credential_id.toString("base64url"), transports: ["internal"], type: "public-key" }]);
  assert.equal(await d.refusal("create", options), "InvalidStateError");
  assert.ok(hasAudit(await auditOf(org.tenantId), "mfa.passkey.start", "success", { first: false }));

  const key = await device({ transport: "usb" });
  const res = await register(s, await key.create(options));
  assert.equal(res.statusCode, 201, res.body);
  assert.deepEqual(Object.keys(res.json<object>()), ["passkey"], "no recovery codes and no new session");
  assert.equal(res.headers["set-cookie"], undefined);
  assert.equal(res.json<Registered>().passkey.name, "Passkey", "the name when none is given");
  assert.deepEqual((await list(s)).passkeys.map((p) => p.name), ["First", "Passkey"]);
  assert.deepEqual((await list(s)).passkeys.map((p) => p.disabled_at !== null), [true, false]);

  const now = await rows(org.tenantId, "SELECT * FROM sessions WHERE tenant_id = $1 ORDER BY id", [org.tenantId]);
  assert.deepEqual(now, before);
  assert.deepEqual(await rows(org.tenantId, "SELECT id, code_hmac, used_at FROM recovery_codes WHERE tenant_id = $1 ORDER BY id", [org.tenantId]), codes);
  assert.ok(hasAudit(await auditOf(org.tenantId), "mfa.passkey.register", "success", { first: false, via: "account" }));
  assert.equal(mailsTo(org.ownerEmail, "passkey_added"), 2);
  assert.deepEqual((await list(other)).passkeys, [], "another organisation's person sees none of it");
  await d.close();
  await key.close();
});

test("10. a challenge is good for one response, in its own session, for five minutes", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-challenge", mfaRequired: false });
  const login = () => loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const [s, two] = [await login(), await login()];
  const d = await device();
  const refusals: string[] = [];
  const refused = async (res: Promise<Res>) => {
    const r = await res;
    expectError(r, 401, "mfa_verification_failed");
    refusals.push(r.body);
  };

  const old = await d.create(await optionsOf(s));
  await refused(register(two, old)); // the other session has no challenge
  const latest = await optionsOf(two);
  await refused(register(two, old)); // it has its own, and this response answers another
  await refused(register(two, await d.create(latest))); // and that try used it up
  await optionsOf(s); // replaces the first
  await refused(register(s, old));
  const late = await d.create(await optionsOf(s));
  advance(301);
  await refused(register(s, late));
  assert.equal((await stored(org.tenantId, s.userId)).length, 0);
  assert.equal(new Set(refusals).size, 1, "one answer for every refusal");

  // One second before the five minutes it works, once.
  const good = await optionsOf(s);
  advance(299);
  const made = await d.create(good);
  const res = await register(s, made);
  assert.equal(res.statusCode, 201, res.body);
  const now = await whoAmI(A, must(cookieFrom(res.headers["set-cookie"], "sid")));
  await refused(register(now, made));
  assert.equal((await stored(org.tenantId, s.userId)).length, 1);
  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "mfa.passkey.register", "failure", "not_pending"), 4);
  assert.equal(countAudit(audit, "mfa.passkey.register", "failure", "bad_passkey"), 2);
  const failure = must(audit.find((e) => e.action === "mfa.passkey.register" && e.outcome === "failure"));
  assert.deepEqual([failure.resource_type, failure.resource_id, failure.actor_user_id], ["user", s.userId, s.userId]);
  await d.close();
});

test("11. a response made on another origin, or for another relying party, is refused", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-origin", mfaRequired: false });
  const s = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const elsewhere = await Device.open(chrome, await website("Another website"));
  expectError(await register(s, await elsewhere.create(await optionsOf(s))), 401, "mfa_verification_failed");
  await elsewhere.close();

  // The same organisation at a service whose host has a parent domain: its page can ask for the
  // parent as the relying party, with the right origin.
  // (A service in test mode runs on localhost or 127.0.0.1 only, so this one is in development mode.)
  const B = await serviceAt("login.iam.localhost", { NODE_ENV: "development", DEPLOYMENT_MODE: "local", TEST_DATABASE_URL: undefined });
  const t = await loginSession(B.app, org.slug, org.ownerEmail, org.ownerPassword);
  const d = await Device.open(chrome, `${B.origin}/healthz`);
  const ask = async () => (await askOptions(t, undefined, B.app)).json<Options>().passkey_options;
  const options = await ask();
  assert.deepEqual(options.rp, { id: "login.iam.localhost", name: org.name });
  expectError(await register(t, await d.create({ ...options, rp: { id: "iam.localhost", name: org.name } }), "Parent", B.app), 401, "mfa_verification_failed");
  assert.equal((await register(t, await d.create(await ask()), "Right", B.app)).statusCode, 201);
  assert.deepEqual((await stored(org.tenantId, s.userId)).map((p) => p.name), ["Right"]);
  assert.equal(countAudit(await auditOf(org.tenantId), "mfa.passkey.register", "failure", "bad_passkey"), 2);
  await d.close();
});

test("12. a credential id that is already in the organisation is refused with the same answer", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "pk-duplicate");
  const d = await device();
  const made = await d.create(await optionsOf(o.session));
  await fill(org.tenantId, o.userId, 1, Buffer.from(made.rawId, "base64url"));
  expectError(await register(o.session, made), 401, "mfa_verification_failed");
  assert.deepEqual((await stored(org.tenantId, o.userId)).map((p) => p.name), ["Fixture"]);
  assert.equal(countAudit(await auditOf(org.tenantId), "mfa.passkey.register", "failure", "duplicate"), 1);
  await d.close();
});

test("an authenticator that names no model (an AAGUID of zeros) is stored without one", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "pk-no-model");
  await withTenant(org.tenantId, (db) => storePasskey(db, { tenantId: org.tenantId, userId: o.userId }, "Fixture", {
    credentialId: randomBytes(32), publicKey: randomBytes(77), signCount: 0, transports: null, aaguid: "00000000-0000-0000-0000-000000000000",
    backupEligible: false, backupState: false, userVerified: true,
  }));
  assert.deepEqual((await stored(org.tenantId, o.userId)).map((p) => p.aaguid), [null]);
});

test("13. adding a passkey: the password within ten minutes for a first factor, fresh step-up for a user who has one", async () => {
  // No factor yet, in an enroll_only session and in a full one.
  for (const [slug, mfaRequired, scope] of [["pk-pw-enroll", true, "enroll_only"], ["pk-pw-full", false, "full"]] as const) {
    const org = await createOrg(A, sentA, { slug, mfaRequired });
    const s = await loginSession(A, slug, org.ownerEmail, org.ownerPassword);
    assert.equal(s.scope, scope);
    advance(601);
    expectError(await askOptions(s), 403, "password_required");
    expectError(await askOptions(s, { current_password: "not-the-password-at-all" }), 401, "invalid_credentials");
    assert.deepEqual(await rows(org.tenantId, "SELECT 1 FROM webauthn_challenges WHERE tenant_id = $1", [org.tenantId]), []);
    assert.equal((await askOptions(s, { current_password: org.ownerPassword })).statusCode, 200);
    const audit = await auditOf(org.tenantId);
    assert.ok(hasAudit(audit, "auth.password.required", "failure", { action: "mfa.passkey.start" }));
    assert.ok(hasAudit(audit, "auth.password.confirm", "failure", { action: "mfa.passkey.start" }));
    assert.ok(hasAudit(audit, "auth.password.confirm", "success", { action: "mfa.passkey.start" }));
  }
  // An authenticator app: step-up, and the password is no way round it. The app and its recovery codes stay.
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "pk-step-up");
  advance(301);
  expectError(await askOptions(o.session), 403, "step_up_required");
  expectError(await askOptions(o.session, { current_password: o.password }), 403, "step_up_required");
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.step_up.required", "failure", { action: "mfa.passkey.start" }));
  assert.equal((await stepUp(A, o.session, freshCode(o.secret))).statusCode, 200);
  const d = await device();
  const res = await register(o.session, await d.create(await optionsOf(o.session)), "Beside the app");
  assert.equal(res.statusCode, 201, res.body);
  assert.deepEqual(Object.keys(res.json<object>()), ["passkey"]);
  assert.equal(await isAlive(A, o.session.cookie), true);
  assert.equal((await mfaLogin(A, org.slug, o.email, o.password, o.secret)).scope, "full", "the app still works");
  await d.close();
});

test("14. (B-7) a response with attestation is refused, and nothing is fetched", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-attestation", mfaRequired: false });
  const s = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const d = await device();
  const made = await d.create({ ...await optionsOf(s), attestation: "direct" });
  const real = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = () => { calls++; return Promise.reject(new Error("no outside calls")); };
  try {
    expectError(await register(s, made), 401, "mfa_verification_failed");
    assert.equal((await register(s, await d.create(await optionsOf(s)))).statusCode, 201);
  } finally { globalThis.fetch = real; }
  assert.equal(calls, 0);
  assert.equal(countAudit(await auditOf(org.tenantId), "mfa.passkey.register", "failure", "attestation"), 1);
  await d.close();
});

test("18. a passkey made without user verification is refused", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-unverified", mfaRequired: false });
  const s = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const d = await device({ transport: "usb", hasUserVerification: false, isUserVerified: false });
  const options = await optionsOf(s);
  assert.equal(await d.refusal("create", options), "NotAllowedError", "the browser does not make one from the service's options");
  const made = await d.create({ ...options, authenticatorSelection: { residentKey: "discouraged", userVerification: "discouraged" } });
  expectError(await register(s, made), 401, "mfa_verification_failed");
  assert.equal(countAudit(await auditOf(org.tenantId), "mfa.passkey.register", "failure", "bad_passkey"), 1);
  assert.deepEqual(await stored(org.tenantId, s.userId), []);
  await d.close();
});

test("a user has at most 10 passkeys, disabled ones included, also when the tenth arrives in between", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "pk-limit");
  await fill(org.tenantId, o.userId, 9);
  const d = await device();
  const made = await d.create(await optionsOf(o.session));
  await fill(org.tenantId, o.userId, 1);
  await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = now() WHERE user_id = $1", [o.userId]);
  expectError(await register(o.session, made), 409, "passkey_limit");
  expectError(await askOptions(o.session), 409, "passkey_limit");
  assert.equal((await stored(org.tenantId, o.userId)).length, 10);
  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "mfa.passkey.register", "failure", "limit"), 1);
  assert.equal(countAudit(audit, "mfa.passkey.start", "failure", "limit"), 1);
  await d.close();
});

test("registration: the request's form, its guards and its rate limit", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-requests", mfaRequired: false });
  const s = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const d = await device();
  const options = await optionsOf(s);
  const made = await d.create(options);
  for (const [passkey, name] of [
    [made, " "], [made, "x".repeat(65)], ["text", "Name"], [{ ...made, type: "password" }, "Name"], [{ ...made, rawId: "not base64url!" }, "Name"],
    [{ ...made, response: {} }, "Name"], [undefined, "Name"],
  ] as Array<[unknown, string]>) {
    expectError(await register(s, passkey, name), 400, "invalid_request");
  }
  expectError(await askOptions({ ...s, csrf: "wrong" }), 403, "csrf_failed");
  expectError(await register({ ...s, csrf: "wrong" }, made), 403, "csrf_failed");
  expectError(await A.inject({ method: "GET", url: "/me/mfa/passkeys" }), 401, "unauthenticated");
  // None of these used the challenge.
  const strict = (await makeApp(shared, { APP_ORIGIN: ORIGIN, RL_MFA_PER_ACCOUNT: "3" })).app;
  assert.equal((await register(s, made, "x".repeat(64), strict)).statusCode, 201);
  const now = (await rows<{ id: string }>(org.tenantId, "SELECT id FROM sessions WHERE user_id = $1 AND revoked_at IS NULL", [s.userId]));
  assert.equal(now.length, 1);
  const again = await passkeyLogin(org, d); // counted in the same bucket
  expectError(await register(again, made, "Again", strict), 401, "mfa_verification_failed");
  const res = await register(again, made, "Again", strict);
  expectError(res, 429, "rate_limited");
  assert.ok(Number(res.headers["retry-after"]) > 0);
  await d.close();
});

test("registration that meets another request: one response is stored once, and a session that has ended stores nothing", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-overlap", mfaRequired: false });
  const login = () => loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const lock = /SELECT 1 FROM users .* FOR NO KEY UPDATE/;
  const d = await device();

  // The session signs out after the response was verified and before it is stored, and after it is
  // stored and before the session is replaced.
  for (const [at, last] of [[lock, false], [/SET revoked_at = now\(\), revoked_reason = 'rotated'/, true]] as const) {
    const leaving = await login();
    const lost = await d.create(await optionsOf(leaving));
    const held = holdStatement(at);
    const stopped = register(leaving, lost);
    try {
      await held.reachedBy(stopped);
      assert.equal((await A.inject({ method: "POST", url: "/auth/logout", headers: sess(leaving, false) })).statusCode, 204);
    } finally { held.release(); }
    expectError(await stopped, 401, "unauthenticated");
    assert.deepEqual(await stored(org.tenantId, leaving.userId), [], last ? "undone" : "not stored");
    assert.equal(mailsTo(org.ownerEmail, "passkey_added"), 0);
    // The browser made it all the same, and would refuse this account a second one.
    await d.cdp.send("WebAuthn.clearCredentials", { authenticatorId: d.authenticatorId });
  }

  // The same response twice: the first has used the challenge up when the second comes.
  const [s, other] = [await login(), await login()];
  const [made, second] = [await d.create(await optionsOf(s)), await (await device()).create(await optionsOf(other))];
  const held = holdStatement(lock);
  const waiting = register(s, made);
  try {
    await held.reachedBy(waiting);
    const again = register(s, made);
    assert.equal(await blockedOrDone(again), "done", "refused before it waits for the account");
    expectError(await again, 401, "mfa_verification_failed");
    // Another first passkey from another session gets there first: this session has ended with it.
    const winner = await register(other, second);
    assert.equal(winner.statusCode, 201, winner.body);
  } finally { held.release(); }
  expectError(await waiting, 401, "unauthenticated");
  assert.equal((await stored(org.tenantId, s.userId)).length, 1);
  assert.equal(mailsTo(org.ownerEmail, "passkey_added"), 1);
  await d.close();
});

// ---------- a passkey as the second factor (contract sections 4.1, 4.2) ----------

type Choices = { methods: string[]; passkey_options?: Json & { challenge: string; allowCredentials?: Json[] } };
const askChoices = (slug: string, loginChallenge: string | null, app = A, remoteAddress = "127.0.0.1"): Promise<Res> =>
  app.inject({
    method: "POST", url: `/t/${slug}/auth/mfa/options`, remoteAddress,
    headers: { origin: json.origin, ...(loginChallenge ? { cookie: `mfa=${loginChallenge}` } : {}) },
  });
async function choices(slug: string, loginChallenge: string, app = A): Promise<Choices> {
  const res = await askChoices(slug, loginChallenge, app);
  assert.equal(res.statusCode, 200, res.body);
  return res.json();
}
const signOptions = async (slug: string, loginChallenge: string, app = A) => must((await choices(slug, loginChallenge, app)).passkey_options);
const ownerPassword = (org: Org, app = A) => passwordStep(app, org.slug, org.ownerEmail, org.ownerPassword);
/** The organisation's owner signs in with the password and the passkey on `d`. */
async function passkeyLogin(org: Org, d: Device): Promise<Signed> {
  const ch = await ownerPassword(org);
  const res = await verify(A, org.slug, ch, { passkey: await d.get(await signOptions(org.slug, ch)) });
  assert.equal(res.statusCode, 200, res.body);
  return whoAmI(A, must(cookieFrom(res.headers["set-cookie"], "sid")));
}
const counts = async (tenantId: string, userId: string) =>
  (await rows<{ window: number; row: number; blocked: boolean }>(tenantId,
    `SELECT failed_login_count AS "window", second_factor_failures AS "row", password_reset_required_at IS NOT NULL AS blocked
       FROM users WHERE tenant_id = $1 AND id = $2`, [tenantId, userId]))[0];
/** Every failure of the second factor's routes is this one answer. */
const wrongFactor = (res: Res) => { expectError(res, 401, "mfa_verification_failed"); assert.equal(res.headers["set-cookie"], undefined); };

test("15. a password and a passkey: what the account may use, the options, and a full session", async () => {
  const { org, passkey, codes, d } = await passkeyOwner("pk-signin");
  const userId = await userIdByEmail(org.tenantId, org.ownerEmail);
  const ch = await ownerPassword(org); // the password alone gives no session (checked by the helper)
  wrongFactor(await verify(A, org.slug, ch, { code: "000000" })); // a failure, to see it forgotten
  const { methods, passkey_options: options } = await choices(org.slug, ch);
  assert.deepEqual(methods, ["passkey", "recovery_code"]);
  const [before] = await stored(org.tenantId, userId);
  const [kept] = await rows<{ challenge: Buffer; ttl: number }>(org.tenantId,
    `SELECT w.challenge, w.expires_at FROM webauthn_challenges w JOIN mfa_challenges m ON m.id = w.login_challenge_id
      WHERE w.tenant_id = $1 AND w.purpose = 'second_factor' AND w.user_id = $2 AND m.user_id = $2`, [org.tenantId, userId]);
  assert.deepEqual(options, {
    rpId: "localhost", challenge: kept.challenge.toString("base64url"), timeout: 300_000, userVerification: "required",
    allowCredentials: [{ id: before.credential_id.toString("base64url"), type: "public-key", transports: ["internal"] }],
  });

  const res = await verify(A, org.slug, ch, { passkey: await d.get(must(options)) });
  assert.equal(res.statusCode, 200, res.body);
  const body = res.json<SessionAnswer>();
  assert.deepEqual(Object.keys(body), ["status", "session"]);
  assert.equal(body.session.scope, "full");
  assert.equal(cookieFrom(res.headers["set-cookie"], "mfa"), "");
  const s = await whoAmI(A, must(cookieFrom(res.headers["set-cookie"], "sid")));
  const row = await sessionRow(org.tenantId, s.sessionId);
  assert.deepEqual([row.auth_methods, row.passkey_ids, row.mfa_verified_at?.toISOString()], [["pwd", "passkey"], [passkey.id], clock().toISOString()]);
  const [after] = await stored(org.tenantId, userId);
  assert.deepEqual([Number(before.sign_count), Number(after.sign_count), after.last_used_at?.toISOString()], [1, 2, clock().toISOString()]);
  assert.deepEqual(await counts(org.tenantId, userId), { window: 0, row: 0, blocked: false });
  assert.ok((await userRow(org.tenantId, userId)).last_login_at);
  const event = must((await auditOf(org.tenantId)).findLast((e) => e.action === "auth.login.success"));
  assert.deepEqual([event.resource_id, event.metadata], [s.sessionId, { scope: "full", method: "passkey" }]);

  // The recovery codes are still a way in, and one of them does not end the passkey's session.
  const back = await verify(A, org.slug, await ownerPassword(org), { recovery_code: codes[0] });
  assert.equal(back.json<{ recovery_codes_remaining: number }>().recovery_codes_remaining, 9);
  assert.equal(await isAlive(A, s.cookie), true);
  await d.close();
});

test("what the account may use follows what it has: the app, a passkey that is not disabled, recovery codes that are left", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "pk-methods");
  const methods = async () => { const c = await choices(org.slug, await ownerPassword(org)); return [...c.methods, ...(c.passkey_options ? ["(options)"] : [])]; };
  assert.deepEqual(await methods(), ["totp", "recovery_code"]);
  const d = await device({ defaultBackupEligibility: true });
  assert.equal((await register(o.session, await d.create(await optionsOf(o.session)))).statusCode, 201);
  assert.deepEqual(await methods(), ["totp", "passkey", "recovery_code", "(options)"]);
  assert.equal((await mfaLogin(A, org.slug, o.email, o.password, o.secret)).scope, "full");

  // The passkey was backed up since: the flag follows at its next use.
  assert.equal((await stored(org.tenantId, o.userId))[0].backup_state, false);
  const { credentials: [held] } = await d.cdp.send("WebAuthn.getCredentials", { authenticatorId: d.authenticatorId });
  await d.cdp.send("WebAuthn.setCredentialProperties", { authenticatorId: d.authenticatorId, credentialId: held.credentialId, backupEligibility: true, backupState: true });
  assert.equal((await passkeyLogin(org, d)).scope, "full");
  assert.equal((await stored(org.tenantId, o.userId))[0].backup_state, true);

  await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = now() WHERE user_id = $1", [o.userId]);
  await rows(org.tenantId, "UPDATE recovery_codes SET used_at = now() WHERE user_id = $1", [o.userId]);
  assert.deepEqual(await methods(), ["totp"]);
  await d.close();
});

test("the second factor's options need the challenge of a correct password, at its own organisation", async () => {
  const { org, d } = await passkeyOwner("pk-options");
  const other = await createOrg(A, sentA, { slug: "pk-options-other" });
  const ch = await ownerPassword(org);
  const refused = [await askChoices(org.slug, null), await askChoices(org.slug, "not-a-challenge"), await askChoices(other.slug, ch), await askChoices("no-such-org", ch)];
  await pool.query("UPDATE tenants SET status = 'suspended' WHERE id = $1", [org.tenantId]);
  refused.push(await askChoices(org.slug, ch));
  await pool.query("UPDATE tenants SET status = 'active' WHERE id = $1", [org.tenantId]);
  const options = await signOptions(org.slug, ch);
  assert.equal((await verify(A, org.slug, ch, { passkey: await d.get(options) })).statusCode, 200);
  refused.push(await askChoices(org.slug, ch)); // the challenge has been used
  for (const res of refused) wrongFactor(res);
  assert.equal(new Set(refused.map((r) => r.body)).size, 1);
  expectError(await A.inject({ method: "POST", url: `/t/${org.slug}/auth/mfa/options`, headers: { origin: "https://elsewhere.example", cookie: `mfa=${ch}` } }), 403, "csrf_failed");
  assert.equal((await rows(org.tenantId, "SELECT 1 FROM webauthn_challenges WHERE purpose = 'second_factor' AND tenant_id = $1", [org.tenantId])).length, 1, "a refusal makes no challenge");

  // One limit per address, for the options and the check together.
  const strict = (await makeApp(shared, { APP_ORIGIN: ORIGIN, RL_MFA_PER_IP_PER_MIN: "1" })).app;
  const again = await ownerPassword(org);
  const from = "203.0.113.20";
  assert.equal((await askChoices(org.slug, again, strict, from)).statusCode, 200);
  expectError(await askChoices(org.slug, again, strict, from), 429, "rate_limited");
  expectError(await verify(strict, org.slug, again, { recovery_code: "x" }, from), 429, "rate_limited");
  await d.close();
});

test("20. a refused passkey after a correct password counts as a wrong code does; a dead challenge counts nowhere", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-refused");
  await addUser(A, sentA, s, org.slug, "colleague@pk-refused.test", "member");
  const c = await loginSession(A, org.slug, "colleague@pk-refused.test", ALT_PW);
  const theirs = await device();
  assert.equal((await register(c, await theirs.create(await optionsOf(c)))).statusCode, 201);

  const ch = await ownerPassword(org);
  const row = async () => (await counts(org.tenantId, s.userId)).row;
  // Made for a challenge that a newer one has replaced.
  const old = await d.get(await signOptions(org.slug, ch));
  const options = await signOptions(org.slug, ch);
  wrongFactor(await verify(A, org.slug, ch, { passkey: old }));
  assert.equal(await row(), 1);
  // That try used the newer challenge up: a right response to it is no longer compared, and not counted.
  wrongFactor(await verify(A, org.slug, ch, { passkey: await d.get(options) }));
  assert.deepEqual(await counts(org.tenantId, s.userId), { window: 1, row: 1, blocked: false });
  // 18. Without user verification.
  await d.verifiesUser(false);
  wrongFactor(await verify(A, org.slug, ch, { passkey: await d.get({ ...await signOptions(org.slug, ch), userVerification: "discouraged" }) }));
  await d.verifiesUser(true);
  assert.equal(await row(), 2);
  // A colleague's passkey.
  wrongFactor(await verify(A, org.slug, ch, { passkey: await theirs.get({ ...await signOptions(org.slug, ch), allowCredentials: [] }) }));
  assert.equal(await row(), 3);
  // Another website's page, and a disabled passkey.
  const next = await ownerPassword(org);
  const elsewhere = await Device.open(chrome, await website("Another website"));
  await d.copyTo(elsewhere, 100);
  wrongFactor(await verify(A, org.slug, next, { passkey: await elsewhere.get(await signOptions(org.slug, next)) }));
  assert.equal(await row(), 4);
  const live = await signOptions(org.slug, next);
  await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = now() WHERE id = $1", [passkey.id]);
  wrongFactor(await verify(A, org.slug, next, { passkey: await d.get(live) }));
  assert.equal(await row(), 5);
  await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = NULL WHERE id = $1", [passkey.id]);
  // A wrong code does not use the passkey's challenge.
  const mixed = await d.get(await signOptions(org.slug, next));
  wrongFactor(await verify(A, org.slug, next, { recovery_code: "AAAA-AAAA-AAAA-AAAA" }));
  assert.equal(await row(), 6);

  const audit = await auditOf(org.tenantId);
  const reasons = audit.filter((e) => e.action === "auth.mfa.verify").map((e) => e.metadata.reason);
  assert.deepEqual(reasons, ["bad_passkey", "challenge_dead", "bad_passkey", "unknown_passkey", "bad_passkey", "disabled_passkey", "bad_recovery_code"]);
  await A.backgroundIdle();
  assert.equal(mailsTo(org.ownerEmail, "password_known"), 1, "someone has the password: told once");

  const done = await verify(A, org.slug, next, { passkey: mixed });
  assert.equal(done.statusCode, 200, done.body);
  assert.equal(await row(), 0, "a completed sign-in starts the count again");
  await theirs.close();
  await elsewhere.close();

  // Exactly one of the three.
  expectError(await verify(A, org.slug, next, { passkey: mixed, code: "123456" }), 400, "invalid_request");
  expectError(await verify(A, org.slug, next, { passkey: { ...mixed, response: {} } }), 400, "invalid_request");
  await d.close();
});

test("20. ten refused passkeys in a row block the password, and the window limit locks the account; nothing is then verified", async () => {
  const { org, s, d } = await passkeyOwner("pk-ten");
  const wrong = async (app = A) => {
    const ch = await ownerPassword(org, app);
    const old = await d.get(await signOptions(org.slug, ch, app));
    await signOptions(org.slug, ch, app);
    wrongFactor(await verify(app, org.slug, ch, { passkey: old }));
  };
  // The window: three failures lock the account in a service with that limit.
  const strict = (await makeApp(shared, { APP_ORIGIN: ORIGIN, RL_LOGIN_FAILS_PER_ACCOUNT: "3" })).app;
  const waiting = await ownerPassword(org, strict);
  for (let i = 0; i < 3; i++) await wrong(strict);
  wrongFactor(await verify(strict, org.slug, waiting, { passkey: await d.get(await signOptions(org.slug, waiting, strict)) }));
  let audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "auth.lockout", "failure"), 1);
  assert.equal(countAudit(audit, "auth.mfa.verify", "failure", "locked"), 1);
  advance(901);

  const later = await ownerPassword(org);
  for (let i = 3; i < 10; i++) await wrong();
  assert.deepEqual([(await counts(org.tenantId, s.userId)).row, (await counts(org.tenantId, s.userId)).blocked], [10, true]);
  wrongFactor(await verify(A, org.slug, later, { passkey: await d.get(await signOptions(org.slug, later)) }));
  assert.equal((await login(A, org.slug, org.ownerEmail, org.ownerPassword)).statusCode, 401, "the password no longer works");
  audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "auth.password.reset_required", "failure", "second_factor_failures"), 1);
  assert.equal(countAudit(audit, "auth.mfa.verify", "failure", "password_reset_required"), 1);
  await A.backgroundIdle();
  assert.equal(mailsTo(org.ownerEmail, "password_reset_required"), 1);
  await d.close();
});

test("10. the second factor's challenge lives five minutes, also when the sign-in's lives longer", async () => {
  const { org, d } = await passkeyOwner("pk-expiry");
  const long = (await makeApp(shared, { APP_ORIGIN: ORIGIN, MFA_CHALLENGE_TTL_SECONDS: "900" })).app;
  const ch = await ownerPassword(org, long);
  const late = await d.get(await signOptions(org.slug, ch, long));
  advance(301);
  wrongFactor(await verify(long, org.slug, ch, { passkey: late }));
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.mfa.verify", "failure", "challenge_dead"), 1);
  const good = await signOptions(org.slug, ch, long);
  advance(299);
  assert.equal((await verify(long, org.slug, ch, { passkey: await d.get(good) })).statusCode, 200);
  await d.close();
});

test("19. a count that does not go up disables the passkey, ends the sessions that used it with their product grants, and tells the user; a count that stays zero works", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "pk-count", { mfaRequired: false });
  await giveProduct(org);
  const d = await device();
  const passkey = (await register(o.session, await d.create(await optionsOf(o.session)))).json<Registered>().passkey;
  const thief = await device();
  await d.copyTo(thief, 1); // one use behind from the next line on
  const used = await passkeyLogin(org, d);
  await toSignIn(d, { scope: "openid offline_access", prompt: "consent" });
  await passwordOnPage(d, org);
  await press(d, "Use a passkey");
  const tokens = await tokensAtProduct(d);
  assert.equal(Number((await stored(org.tenantId, o.userId))[0].sign_count), 3);

  const ch = await ownerPassword(org);
  wrongFactor(await verify(A, org.slug, ch, { passkey: await thief.get(await signOptions(org.slug, ch)) }));
  const [row] = await stored(org.tenantId, o.userId);
  assert.ok(row.disabled_at);
  assert.equal(Number(row.sign_count), 3, "the count that was refused is not kept");
  assert.equal(await isAlive(A, used.cookie), false);
  assert.equal((await sessionRow(org.tenantId, used.sessionId)).revoked_reason, "passkey_disabled");
  const refreshed = await refresh(tokens.refresh_token);
  assert.deepEqual([refreshed.statusCode, refreshed.json<OAuthError>().error], [400, "invalid_grant"]);
  assert.equal(await isAlive(A, o.session.cookie), true, "a session that never used it");
  assert.deepEqual(await counts(org.tenantId, o.userId), { window: 1, row: 1, blocked: false });
  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "auth.mfa.verify", "failure", "sign_count"), 1);
  const event = must(audit.find((e) => e.action === "mfa.passkey.disable"));
  assert.deepEqual([event.outcome, event.resource_type, event.resource_id, event.actor_user_id, event.metadata],
    ["failure", "passkey", passkey.id, o.userId, { reason: "sign_count", stored_count: 3, received_count: 2, via: "second_factor", sessions_ended: 2 }]);
  assert.equal(mailsTo(o.email, "passkey_disabled"), 1);

  // From now on it is refused, on the device it came from too, and it still counts as a second factor.
  assert.deepEqual((await choices(org.slug, ch)).methods, ["totp", "recovery_code"]);
  assert.equal((await mfaLogin(A, org.slug, o.email, o.password, o.secret)).scope, "full");
  await rows(org.tenantId, "DELETE FROM mfa_enrollments WHERE user_id = $1", [o.userId]);
  await ownerPassword(org);

  // An authenticator that does not count: zero stays zero.
  await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = NULL, sign_count = 0 WHERE id = $1", [passkey.id]);
  const uncounted = await device();
  await d.copyTo(uncounted, -1);
  for (let i = 0; i < 2; i++) await passkeyLogin(org, uncounted);
  assert.deepEqual((await stored(org.tenantId, o.userId)).map((p) => [Number(p.sign_count), p.disabled_at]), [[0, null]]);
  for (const x of [d, thief, uncounted]) await x.close();
});

test("7. (B-2) removing the app leaves a passkey's session untouched, and its product grant still refreshes", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "pk-app-removed");
  await giveProduct(org);
  const d = await device();
  assert.equal((await register(o.session, await d.create(await optionsOf(o.session)))).statusCode, 201);
  const kept = await passkeyLogin(org, d);
  await toSignIn(d, { scope: "openid offline_access", prompt: "consent" });
  await passwordOnPage(d, org);
  await press(d, "Use a passkey");
  const tokens = await tokensAtProduct(d);

  assert.equal((await A.inject({ method: "DELETE", url: "/me/mfa", headers: sess(kept, false) })).statusCode, 204);
  assert.equal(await isAlive(A, o.session.cookie), false, "a session signed in with the app");
  assert.equal(await isAlive(A, kept.cookie), true);
  const again = await refresh(tokens.refresh_token);
  assert.equal(again.statusCode, 200, again.body);
  const { claims } = await readIdToken(A, ORIGIN, again.json<Tokens>().id_token);
  assert.deepEqual([claims.amr, claims.acr], [["pwd", "hwk", "user", "mfa"], "urn:whh:acr:mfa"]);
  await d.close();
});

test("a passkey sign-in that meets another request: one response signs in once, a count that moved or a passkey that went is refused", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-signin-overlap");
  const complete = /SELECT email, status FROM users .* FOR NO KEY UPDATE/;
  const start = async () => { const ch = await ownerPassword(org); return { ch, passkey: await d.get(await signOptions(org.slug, ch)) }; };
  const send = (x: { ch: string; passkey: Json }) => verify(A, org.slug, x.ch, { passkey: x.passkey });

  // The same response twice at once.
  const one = await start();
  let held = holdStatement(complete);
  let first = send(one);
  try { await held.reachedBy(first); wrongFactor(await send(one)); } finally { held.release(); }
  assert.equal((await first).statusCode, 200);

  // A later use of the same passkey finishes first.
  const [slow, quick] = [await start(), await start()];
  held = holdStatement(complete);
  first = send(slow);
  try { await held.reachedBy(first); assert.equal((await send(quick)).statusCode, 200); } finally { held.release(); }
  wrongFactor(await first);
  assert.deepEqual(await counts(org.tenantId, s.userId), { window: 1, row: 0, blocked: false }, "counted toward the window only");

  // The passkey is removed, or everything is, after the response was verified.
  for (const [remove, reason] of [
    [() => rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = now() WHERE id = $1", [passkey.id]), "overtaken"],
    [() => rows(org.tenantId, "DELETE FROM webauthn_credentials WHERE id = $1", [passkey.id]), "challenge_dead"],
  ] as const) {
    await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = NULL WHERE id = $1", [passkey.id]);
    const x = await start();
    held = holdStatement(complete);
    first = send(x);
    try { await held.reachedBy(first); await remove(); } finally { held.release(); }
    wrongFactor(await first);
    assert.equal(must((await auditOf(org.tenantId)).findLast((e) => e.action === "auth.mfa.verify")).metadata.reason, reason);
  }
  assert.deepEqual(countAudit(await auditOf(org.tenantId), "auth.mfa.verify", "failure", "overtaken"), 2);
  await d.close();
});

// ---------- step-up (contract sections 4.3, 4.4) ----------

const askStepUp = (s: Signed): Promise<Res> => A.inject({ method: "POST", url: "/auth/step-up/options", headers: sess(s, false) });
const stepUpOptions = async (s: Signed) => {
  const res = await askStepUp(s);
  assert.equal(res.statusCode, 200, res.body);
  return res.json<Choices>();
};
const stepUpWith = (s: Signed, passkey: Json): Promise<Res> => A.inject({ method: "POST", url: "/auth/step-up", headers: sess(s), payload: { passkey } });
const regenerate = (s: Signed): Promise<Res> => A.inject({ method: "POST", url: "/me/mfa/recovery-codes/regenerate", headers: sess(s, false) });

test("22, 5. step-up with a passkey: the session's check is fresh again, and recovery codes can be made anew", async () => {
  const { org, s, passkey, codes, d } = await passkeyOwner("pk-stepup");
  advance(301);
  expectError(await regenerate(s), 403, "step_up_required");
  const { methods, passkey_options: options } = await stepUpOptions(s);
  assert.deepEqual(methods, ["passkey"], "recovery codes are not offered at step-up");
  const [kept] = await rows<{ challenge: Buffer }>(org.tenantId, "SELECT challenge FROM webauthn_challenges WHERE purpose = 'step_up' AND session_id = $1", [s.sessionId]);
  const [row] = await stored(org.tenantId, s.userId);
  assert.deepEqual(options, {
    rpId: "localhost", challenge: kept.challenge.toString("base64url"), timeout: 300_000, userVerification: "required",
    allowCredentials: [{ id: row.credential_id.toString("base64url"), type: "public-key", transports: ["internal"] }],
  });
  const res = await stepUpWith(s, await d.get(must(options)));
  assert.equal(res.statusCode, 200, res.body);
  assert.deepEqual(res.json(), { status: "verified", mfa_verified_at: clock().toISOString() });
  const after = await sessionRow(org.tenantId, s.sessionId);
  assert.deepEqual([after.auth_methods, after.passkey_ids, after.mfa_verified_at?.toISOString()], [["pwd", "passkey"], [passkey.id], clock().toISOString()]);
  assert.deepEqual((await stored(org.tenantId, s.userId)).map((p) => [Number(p.sign_count), p.last_used_at?.toISOString()]), [[2, clock().toISOString()]]);
  const event = must((await auditOf(org.tenantId)).findLast((e) => e.action === "auth.step_up"));
  assert.deepEqual([event.outcome, event.resource_id, event.metadata], ["success", s.sessionId, { method: "passkey" }]);

  const fresh = await regenerate(s);
  assert.equal(fresh.statusCode, 200, fresh.body);
  assert.equal(fresh.json<RecoveryCodes>().recovery_codes.length, 10);
  wrongFactor(await verify(A, org.slug, await ownerPassword(org), { recovery_code: codes[0] }));
  await d.close();

  // A session signed in with the app: the passkey is added to what it used. The app still works there.
  const both = await orgWithEnrolledOwner(A, sentA, "pk-stepup-both");
  const o = both.owner;
  const key = await device();
  const added = (await register(o.session, await key.create(await optionsOf(o.session)))).json<Registered>().passkey;
  assert.deepEqual((await stepUpOptions(o.session)).methods, ["totp", "passkey"]);
  for (let i = 0; i < 2; i++) assert.equal((await stepUpWith(o.session, await key.get(must((await stepUpOptions(o.session)).passkey_options)))).statusCode, 200);
  const used = await sessionRow(both.org.tenantId, o.session.sessionId);
  assert.deepEqual([used.auth_methods, used.passkey_ids], [["pwd", "otp", "passkey"], [added.id]]);
  assert.equal((await stepUp(A, o.session, freshCode(o.secret))).statusCode, 200);
  await key.close();

  // No second factor: nothing to step up with.
  const none = await createOrg(A, sentA, { slug: "pk-stepup-none", mfaRequired: false });
  const n = await loginSession(A, none.slug, none.ownerEmail, none.ownerPassword);
  expectError(await askStepUp(n), 409, "mfa_not_enrolled");
  expectError(await askStepUp({ ...n, csrf: "wrong" }), 403, "csrf_failed");
});

test("22. a refused passkey at step-up counts on the session only, and the fifth ends it", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-stepup-refused");
  const two = await passkeyLogin(org, d);
  const refused = async (x: Signed, made: Json) => { wrongFactor(await stepUpWith(x, made)); };
  const options = async (x = s) => must((await stepUpOptions(x)).passkey_options);

  const made = await d.get(await options());
  await refused(two, made); // the other session has no challenge
  const old = await d.get(await options(two));
  await options(two);
  await refused(two, old); // replaced by a newer one
  assert.equal((await stepUpWith(s, made)).statusCode, 200);
  await refused(s, made); // used
  await d.verifiesUser(false);
  await refused(s, await d.get({ ...await options(), userVerification: "discouraged" }));
  await d.verifiesUser(true);
  const late = await d.get(await options());
  advance(301);
  await refused(s, late);
  const live = await options();
  await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = now() WHERE id = $1", [passkey.id]);
  await refused(s, await d.get(live));
  assert.equal(await isAlive(A, s.cookie), true, "four refusals");
  await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = NULL WHERE id = $1", [passkey.id]);
  const stranger = await device();
  const elsewhere = await createOrg(A, sentA, { slug: "pk-stepup-stranger", mfaRequired: false });
  const e = await loginSession(A, elsewhere.slug, elsewhere.ownerEmail, elsewhere.ownerPassword);
  assert.equal((await register(e, await stranger.create(await optionsOf(e)))).statusCode, 201);
  await refused(s, await stranger.get({ ...await options(), allowCredentials: [] }));
  assert.equal(await isAlive(A, s.cookie), false, "the fifth");
  assert.equal(await isAlive(A, two.cookie), true);

  assert.deepEqual(await counts(org.tenantId, s.userId), { window: 0, row: 0, blocked: false }, "nothing on the account");
  const audit = await auditOf(org.tenantId);
  assert.deepEqual(audit.filter((x) => x.action === "auth.step_up" && x.outcome === "failure").map((x) => x.metadata.reason),
    ["challenge_dead", "bad_passkey", "challenge_dead", "bad_passkey", "challenge_dead", "disabled_passkey", "unknown_passkey"]);
  assert.ok(hasAudit(audit, "session.revoked", "success", { reason: "step_up_failures", failures: 5 }));
  expectError(await A.inject({ method: "POST", url: "/auth/step-up", headers: sess(two), payload: { passkey: made, code: "123456" } }), 400, "invalid_request");
  expectError(await A.inject({ method: "POST", url: "/auth/step-up", headers: sess(two), payload: {} }), 400, "invalid_request");
  await d.close();
  await stranger.close();
});

test("19. a count that does not go up at step-up: the passkey is disabled, and this session, which used it, ends", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-stepup-count");
  const thief = await device();
  await d.copyTo(thief, 1);
  assert.equal((await stepUpWith(s, await d.get(must((await stepUpOptions(s)).passkey_options)))).statusCode, 200);
  wrongFactor(await stepUpWith(s, await thief.get(must((await stepUpOptions(s)).passkey_options))));
  assert.equal(await isAlive(A, s.cookie), false);
  assert.equal((await sessionRow(org.tenantId, s.sessionId)).revoked_reason, "passkey_disabled");
  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "auth.step_up", "failure", "sign_count"), 1);
  assert.deepEqual(must(audit.find((e) => e.action === "mfa.passkey.disable")).metadata,
    { reason: "sign_count", stored_count: 2, received_count: 2, via: "step_up", sessions_ended: 1 });
  assert.equal(must(audit.find((e) => e.action === "mfa.passkey.disable")).resource_id, passkey.id);
  assert.equal(mailsTo(org.ownerEmail, "passkey_disabled"), 1);
  assert.deepEqual(await counts(org.tenantId, s.userId), { window: 0, row: 0, blocked: false });
  await d.close();
  await thief.close();
});

test("step-up that meets another request: a passkey that was disabled in between does not make the check fresh", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-stepup-overlap");
  advance(301);
  const made = await d.get(must((await stepUpOptions(s)).passkey_options));
  const held = holdStatement(/SELECT 1 FROM users .* FOR NO KEY UPDATE/);
  const waiting = stepUpWith(s, made);
  try { await held.reachedBy(waiting); await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = now() WHERE id = $1", [passkey.id]); } finally { held.release(); }
  wrongFactor(await waiting);
  expectError(await regenerate(s), 403, "step_up_required");
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.step_up", "failure", "overtaken"), 1);
  await d.close();
});

// ---------- the sign-in pages: adding a passkey, and using one after the password ----------

const PASSKEY_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'";
const PAGE_CSP = "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'";

/** A product, for the organisation and its owner. Gives the owner's id. */
async function giveProduct(org: Org, product = PRODUCT): Promise<string> {
  await runAppCommand(["enable", "--slug", org.slug, "--app", product.key], testConfig({ MIGRATION_DATABASE_URL: ownerUrl.toString() }));
  const userId = await userIdByEmail(org.tenantId, org.ownerEmail);
  await rows(org.tenantId,
    "INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key) SELECT $1, $2, id, 'member' FROM applications WHERE key = $3",
    [org.tenantId, userId, product.key]);
  return userId;
}
/** The browser follows the product's link to the sign-in page. */
const toSignIn = (d: Device, over: Record<string, string> = {}, product = PRODUCT) => d.page.goto(ORIGIN + new Browser(A, ORIGIN).authUrl(product, over));
/** The owner's password on the sign-in page. */
async function passwordOnPage(d: Device, org: Org) {
  await d.page.getByLabel("Organisation").fill(org.slug);
  await d.page.getByLabel("Email").fill(org.ownerEmail);
  await d.page.getByLabel("Password").fill(org.ownerPassword);
  return press(d, "Sign in");
}
/** The browser is back at the product: the tokens it gets there. */
async function tokensAtProduct(d: Device, product = PRODUCT) {
  assert.equal(await d.page.title(), "Back at the product");
  return tokensFor(A, ORIGIN, product, must(new URL(d.page.url()).searchParams.get("code")));
}
const refresh = (refreshToken: string | undefined): Promise<Res> =>
  tokenRequest(A, ORIGIN, PRODUCT, { grant_type: "refresh_token", refresh_token: must(refreshToken) });

/** Clicks a button, and gives the answer of the page it leads to on the service. */
async function press(d: Device, name: string): Promise<{ status: number; headers: Record<string, string>; body: string }> {
  const [res] = await Promise.all([
    d.page.waitForResponse((r) => r.request().isNavigationRequest() && r.status() !== 303),
    d.page.waitForEvent("load"),
    d.page.getByRole("button", { name, exact: true }).click(),
  ]);
  return { status: res.status(), headers: res.headers(), body: res.url().startsWith(ORIGIN) ? await d.page.content() : "" };
}

test("the enrollment page offers a passkey: the one script, the recovery codes once, and back at the product (sections 2.9, 6.1)", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-page" }); // requires a second factor
  const userId = await giveProduct(org);

  const script = await A.inject({ method: "GET", url: "/signin/passkey.js" });
  assert.deepEqual([script.statusCode, script.headers["content-type"], script.headers["cache-control"], script.headers["x-content-type-options"]],
    [200, "text/javascript; charset=utf-8", "no-store", "nosniff"]);
  assert.ok(script.body.split("\n").length <= 40, "a short script");

  const d = await device();
  const complaints: string[] = [];
  d.page.on("pageerror", (e) => { complaints.push(e.message); });
  d.page.on("console", (m) => { if (m.type() === "error" && !m.text().includes("status of 401")) complaints.push(m.text()); });
  await toSignIn(d);
  const choice = await passwordOnPage(d, org);
  assert.equal(await d.page.title(), "Set up a second factor");
  assert.equal(choice.headers["content-security-policy"], PAGE_CSP);
  assert.doesNotMatch(choice.body, /<script/);

  // The person cancels in the browser: the page says so, and nothing is stored.
  await d.page.getByLabel("Name for the passkey").fill("Kitchen <tablet>");
  await d.cdp.send("WebAuthn.setUserVerified", { authenticatorId: d.authenticatorId, isUserVerified: false });
  const start = await press(d, "Add a passkey");
  assert.equal(await d.page.title(), "Add a passkey");
  assert.deepEqual([start.status, start.headers["content-security-policy"], start.headers["cache-control"]], [200, PASSKEY_CSP, "no-store"]);
  assert.equal(start.body.match(/<script/g)?.length, 1);
  assert.match(start.body, /<script src="\/signin\/passkey\.js" defer=""><\/script>/);
  assert.doesNotMatch(start.body, /\son[a-z]+=|javascript:/i);
  const cancelled = await press(d, "Continue");
  assert.equal(cancelled.status, 401);
  assert.equal(await d.page.getByText("That passkey could not be added.").count(), 1);
  assert.equal((await stored(org.tenantId, userId)).length, 0);

  await d.cdp.send("WebAuthn.setUserVerified", { authenticatorId: d.authenticatorId, isUserVerified: true });
  await d.page.getByLabel("Name for the passkey").fill("Kitchen <tablet>");
  await press(d, "Add a passkey");
  const codes = await press(d, "Continue");
  assert.equal(codes.status, 200);
  assert.equal(await d.page.title(), "Your recovery codes");
  assert.equal(codes.headers["content-security-policy"], PAGE_CSP);
  assert.equal(await d.page.locator(".codes li").count(), 10);
  assert.deepEqual((await stored(org.tenantId, userId)).map((p) => p.name), ["Kitchen <tablet>"]);

  await press(d, "Continue");
  const { claims } = await readIdToken(A, ORIGIN, (await tokensAtProduct(d)).id_token);
  assert.deepEqual([claims.sub, claims.amr, claims.acr], [userId, ["pwd", "hwk", "user", "mfa"], "urn:whh:acr:mfa"]);
  assert.deepEqual(complaints, []);
  await d.close();
});

test("a first passkey added during a sign-in that prompt=login asked for: Continue ends at the product, with no second sign-in", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-page-fresh", mfaRequired: false });
  const userId = await giveProduct(org);
  const d = await device();
  // The organisation asks for no second factor; the product does. So the password gives a full session first.
  await toSignIn(d, { prompt: "login", acr_values: "urn:whh:acr:mfa" });
  await passwordOnPage(d, org);
  assert.equal(await d.page.title(), "Set up a second factor");
  await d.page.getByLabel("Name for the passkey").fill("Laptop");
  await press(d, "Add a passkey");
  await press(d, "Continue");
  assert.equal(await d.page.title(), "Your recovery codes");
  await press(d, "Continue");
  const { claims } = await readIdToken(A, ORIGIN, (await tokensAtProduct(d)).id_token);
  assert.deepEqual([claims.sub, claims.acr], [userId, "urn:whh:acr:mfa"]);
  await d.close();
});

test("15, 21. the second-factor page: it offers what the account has, a passkey signs in, and prompt=login and max_age accept it", async () => {
  const { org, passkey, d } = await passkeyOwner("pk-factor-page");
  const userId = await giveProduct(org);
  await toSignIn(d);
  const asked = await passwordOnPage(d, org);
  assert.equal(await d.page.title(), "Second factor");
  assert.deepEqual([asked.status, asked.headers["content-security-policy"], asked.body.match(/<script/g)?.length], [200, PASSKEY_CSP, 1]);
  assert.equal(await d.page.getByLabel("Code from your authenticator app").count(), 0, "the account has no app");
  assert.equal(await d.page.getByLabel("Recovery code").count(), 1);

  // Cancelled in the browser: the page again, with a new challenge. A wrong recovery code: its own sentence.
  const challenge = () => d.page.locator("#options").inputValue().then((v) => (JSON.parse(v) as { challenge: string }).challenge);
  const before = await challenge();
  await d.verifiesUser(false);
  assert.equal((await press(d, "Use a passkey")).status, 401);
  assert.equal(await d.page.getByText("That passkey did not work.").count(), 1);
  assert.notEqual(await challenge(), before);
  assert.deepEqual(await counts(org.tenantId, userId), { window: 0, row: 0, blocked: false }, "nothing was sent, nothing is counted");
  await d.page.getByLabel("Recovery code").fill("AAAA-AAAA-AAAA-AAAA");
  assert.equal((await press(d, "Continue")).status, 401);
  assert.equal(await d.page.getByText("That code did not work.").count(), 1);

  await d.verifiesUser(true);
  await press(d, "Use a passkey");
  const { claims } = await readIdToken(A, ORIGIN, (await tokensAtProduct(d)).id_token);
  assert.deepEqual([claims.sub, claims.amr, claims.acr], [userId, ["pwd", "hwk", "user", "mfa"], "urn:whh:acr:mfa"]);
  const [signedIn] = await rows<{ passkey_ids: string[] }>(org.tenantId, "SELECT passkey_ids FROM sessions WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1", [userId]);
  assert.deepEqual(signedIn.passkey_ids, [passkey.id]);

  // Asked to sign in again: the passkey sign-in on these pages is the fresh one.
  for (const again of [{ prompt: "login" }, { max_age: "0" }] as Array<Record<string, string>>) {
    advance(5);
    await toSignIn(d, again);
    await passwordOnPage(d, org);
    await press(d, "Use a passkey");
    const fresh = await readIdToken(A, ORIGIN, (await tokensAtProduct(d)).id_token);
    assert.deepEqual(fresh.claims.amr, ["pwd", "hwk", "user", "mfa"]);
  }

  // A passkey that is disabled is not offered, and the page has no script.
  await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = now() WHERE id = $1", [passkey.id]);
  await d.context.clearCookies();
  await toSignIn(d);
  const without = await passwordOnPage(d, org);
  assert.equal(await d.page.title(), "Second factor");
  assert.deepEqual([without.headers["content-security-policy"], without.body.match(/<script/g)], [PAGE_CSP, null]);
  assert.equal(await d.page.getByRole("button", { name: "Use a passkey" }).count(), 0);
  await d.close();
});

test("the enrollment page's passkey forms: the password, the name, and what every form post needs", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-forms" }); // requires a second factor
  const b = new Browser(A, ORIGIN);
  const { uid, page } = await b.interaction(PRODUCT);
  const csrf = csrfOf(page);
  const start = (form: Record<string, string>, headers = {}) => b.post(`/interaction/${uid}/enroll/passkey/start`, { csrf, ...form }, headers);
  const finish = (form: Record<string, string>, headers = {}) => b.post(`/interaction/${uid}/enroll/passkey`, { csrf, ...form }, headers);
  const shows = (res: Res, status: number, title: string, sentence: string) => {
    assert.deepEqual([res.statusCode, titleOf(res), res.body.includes(sentence)], [status, title, true], res.body);
    assert.equal(res.headers["content-security-policy"], PAGE_CSP);
    assert.doesNotMatch(res.body, /<script/);
  };
  const CHOICE = "Set up a second factor";
  assert.equal(titleOf(await b.post(`/interaction/${uid}/login`, { csrf, org: org.slug, email: org.ownerEmail, password: org.ownerPassword })), CHOICE);

  // The password check is ten minutes old: both forms ask for it.
  advance(601);
  const old = await b.get(`/interaction/${uid}`);
  assert.equal(old.body.match(/type="password"/g)?.length, 2);
  shows(await start({ name: "Key" }), 403, CHOICE, "Enter your password to continue.");
  shows(await start({ name: "Key", password: "not-the-password-at-all" }), 401, CHOICE, "That password is not right.");
  shows(await start({ name: "x".repeat(65), password: org.ownerPassword }), 400, CHOICE, "Give the passkey a name of 1 to 64 characters.");
  const made = await start({ name: "\"><script>alert(1)</script>", password: org.ownerPassword });
  assert.deepEqual([made.statusCode, titleOf(made), made.headers["content-security-policy"]], [200, "Add a passkey", PASSKEY_CSP]);
  assert.ok(made.body.includes('name="name" value="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"'));
  assert.equal(made.body.match(/<script/g)?.length, 1);
  assert.equal((await b.get(`/interaction/${uid}`)).body.match(/type="password"/g), null, "the password check is fresh again");

  // What did not come from a browser's passkey.
  for (const passkey of ["", "not JSON", "{}", "null"]) shows(await finish({ name: "Key", passkey }), 401, CHOICE, "That passkey could not be added.");
  // No form token, or another website's page.
  for (const post of [start, finish]) {
    for (const [form, headers] of [[{ csrf: "wrong" }, {}], [{}, { origin: "https://elsewhere.example" }]] as Array<[Record<string, string>, Record<string, string>]>) {
      const res = await post(form, headers);
      assert.deepEqual([res.statusCode, titleOf(res)], [403, "Sign-in error"]);
    }
  }
});

// ---------- signing in with a passkey alone (contract section 6.2) ----------

const NOT_SIGNED_IN = "That passkey could not sign you in.";
/** The passkey form of the sign-in page. */
async function passkeyOnPage(d: Device, org: Org) {
  await d.page.getByTitle("Organisation").fill(org.slug);
  return press(d, "Use a passkey");
}
/** The options that a passkey page gives its script. */
const pageOptions = (body: string): Json & { challenge: string } => {
  const value = must(/id="options" value="([^"]*)"/.exec(body))[1];
  return JSON.parse(value.replaceAll("&quot;", "\"").replaceAll("&amp;", "&")) as Json & { challenge: string };
};

/** One sign-in of its own at the two routes, so that a test can post what another device made. */
async function alone(slug: string, over: { app?: App; b?: Browser; params?: Record<string, string> } = {}) {
  const b = over.b ?? new Browser(over.app ?? A, ORIGIN);
  const { uid, page } = await b.interaction(PRODUCT, over.params);
  const csrf = csrfOf(page);
  const start = (org = slug) => b.post(`/interaction/${uid}/passkey/start`, { csrf, org });
  return {
    b, uid, csrf, start,
    options: async (org = slug): Promise<Json> => {
      const res = await start(org);
      assert.deepEqual([res.statusCode, titleOf(res)], [200, "Sign in with a passkey"], res.body);
      return pageOptions(res.body);
    },
    finish: (passkey: Json | string, org = slug) =>
      b.post(`/interaction/${uid}/passkey`, { csrf, org, passkey: typeof passkey === "string" ? passkey : JSON.stringify(passkey) }),
  };
}
type Alone = Awaited<ReturnType<typeof alone>>;
/** The sign-in page again, with the one sentence, no script and no session. Gives the page without what belongs to this sign-in alone. */
function notSignedIn(x: Alone, res: Res): string {
  assert.deepEqual([res.statusCode, titleOf(res), res.body.includes(NOT_SIGNED_IN)], [401, "Sign in", true], res.body);
  assert.deepEqual([res.headers["content-security-policy"], res.headers["cache-control"], res.headers["set-cookie"]], [PAGE_CSP, "no-store", undefined]);
  assert.doesNotMatch(res.body, /<script/);
  return res.body.replaceAll(x.uid, "{uid}").replaceAll(x.csrf, "{csrf}").replace(/ value="pk-alone[a-z-]*"/g, " value=\"{org}\"");
}
/** Signs in with the device's passkey alone, at the routes. */
async function signedInAlone(org: Org, d: Device, over: Parameters<typeof alone>[1] = {}): Promise<{ x: Alone; res: Res }> {
  const x = await alone(org.slug, over);
  const res = await x.finish(await d.get(await x.options()));
  assert.equal(res.statusCode, 303, res.body);
  return { x, res };
}
const reasonsOf = async (tenantId: string) =>
  (await auditOf(tenantId)).filter((e) => e.action === "auth.passkey.login" && e.outcome === "failure").map((e) => e.metadata.reason);

test("16, 21. a passkey alone signs in, also where a second factor is required; prompt=login and max_age accept it as a fresh sign-in", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-alone-page");
  const userId = await giveProduct(org);
  await giveProduct(org, STRICT);
  wrongFactor(await verify(A, org.slug, await ownerPassword(org), { code: "000000" })); // a failure, to see it forgotten
  const { last_login_at: lastLogin } = await userRow(org.tenantId, userId);

  await toSignIn(d);
  assert.doesNotMatch(await d.page.content(), /<script/);
  const asked = await passkeyOnPage(d, org);
  assert.equal(await d.page.title(), "Sign in with a passkey");
  assert.deepEqual([asked.status, asked.headers["content-security-policy"], asked.headers["cache-control"], asked.body.match(/<script/g)?.length],
    [200, PASSKEY_CSP, "no-store", 1]);
  assert.ok(asked.body.includes(org.slug));
  const { challenge, ...options } = pageOptions(asked.body);
  assert.equal(Buffer.from(challenge, "base64url").length, 32);
  assert.deepEqual(options, { rpId: "localhost", timeout: 300_000, userVerification: "required" }, "no passkey is named");

  // Cancelled in the browser: the sign-in page, with the organisation kept.
  await d.verifiesUser(false);
  assert.equal((await press(d, "Continue")).status, 401);
  assert.deepEqual([await d.page.title(), await d.page.getByText(NOT_SIGNED_IN).count()], ["Sign in", 1]);
  assert.equal(await d.page.getByTitle("Organisation").inputValue(), org.slug);
  await d.verifiesUser(true);
  await passkeyOnPage(d, org);
  await press(d, "Continue");
  const first = await readIdToken(A, ORIGIN, (await tokensAtProduct(d)).id_token);
  assert.deepEqual([first.claims.sub, first.claims.amr, first.claims.acr], [userId, ["hwk", "user", "mfa"], "urn:whh:acr:mfa"]);

  const [signedIn] = await rows<{ id: string; scope: string; auth_methods: string[]; passkey_ids: string[]; checked: boolean; password: Date | null }>(org.tenantId,
    `SELECT id, scope, auth_methods, passkey_ids, mfa_verified_at IS NOT NULL AS checked, password_verified_at AS password
       FROM sessions WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1`, [userId]);
  const { id, ...rest } = signedIn;
  assert.deepEqual(rest, { scope: "full", auth_methods: ["passkey"], passkey_ids: [passkey.id], checked: true, password: null });
  const success = (await auditOf(org.tenantId)).filter((e) => e.action === "auth.passkey.login" && e.outcome === "success");
  assert.deepEqual(success.map((e) => [e.resource_type, e.resource_id, e.actor_user_id, e.metadata]), [["session", id, userId, { passkey: passkey.id }]]);
  const [row] = await stored(org.tenantId, userId);
  assert.deepEqual([Number(row.sign_count), row.last_used_at !== null], [2, true]);
  assert.deepEqual(await counts(org.tenantId, userId), { window: 0, row: 0, blocked: false }, "both counts start again");
  assert.notDeepEqual((await userRow(org.tenantId, userId)).last_login_at, lastLogin);

  // Asked to sign in again: the passkey sign-in on these pages is the fresh one.
  for (const again of [{ prompt: "login" }, { max_age: "0" }] as Array<Record<string, string>>) {
    advance(5);
    await toSignIn(d, again);
    await passkeyOnPage(d, org);
    await press(d, "Continue");
    const fresh = await readIdToken(A, ORIGIN, (await tokensAtProduct(d)).id_token);
    assert.deepEqual(fresh.claims.amr, ["hwk", "user", "mfa"]);
  }
  // A product that asks for a second factor: this was one.
  await d.context.clearCookies();
  await toSignIn(d, {}, STRICT);
  await passkeyOnPage(d, org);
  await press(d, "Continue");
  const strict = await readIdToken(A, ORIGIN, (await tokensAtProduct(d, STRICT)).id_token);
  assert.deepEqual([strict.claims.sub, strict.claims.acr], [s.userId, "urn:whh:acr:mfa"]);
  await d.close();
});

test("17, 18. every passkey that may not sign in gets the one generic answer; only one that was compared counts, and toward the window alone", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-alone");
  const other = await passkeyOwner("pk-alone-b");
  const elsewhere = await Device.open(chrome, await website("Another website"));
  await d.copyTo(elsewhere, 100);
  const set = (tenantId: string, text: string, id: string) => () => rows(tenantId, text, [id]);
  const answers = new Map<string, string>();
  const refused = async (name: string, slug: string, run: (x: Alone) => Promise<Res>) => {
    const x = await alone(slug);
    answers.set(name, notSignedIn(x, await run(x)));
  };

  // Nothing was compared.
  await refused("no such organisation", "pk-alone-none", async (x) => x.finish(await d.get(await x.options())));
  await refused("another organisation's passkey", org.slug, async (x) => x.finish(await other.d.get(await x.options())));
  await refused("a sign-in that never asked", org.slug, async (x) => x.finish(await d.get(await (await alone(org.slug)).options())));
  await refused("asked at another organisation", org.slug, async (x) => x.finish(await d.get(await x.options(other.org.slug))));
  await refused("a challenge five minutes old", org.slug, async (x) => { const made = await d.get(await x.options()); advance(301); return x.finish(made); });
  for (const nothing of ["", "not JSON", "{}", "null"]) await refused(`"${nothing}"`, org.slug, async (x) => { await x.options(); return x.finish(nothing); });
  await rows(org.tenantId, "UPDATE users SET status = 'disabled' WHERE id = $1", [s.userId]);
  await refused("a disabled user", org.slug, async (x) => x.finish(await d.get(await x.options())));
  await refused("a disabled user, and not the right response either", org.slug, async (x) => x.finish(await elsewhere.get(await x.options())));
  await rows(org.tenantId, "UPDATE users SET status = 'active' WHERE id = $1", [s.userId]);
  assert.deepEqual(await counts(org.tenantId, s.userId), { window: 0, row: 0, blocked: false });

  const suspend = (status: string) => pool.query("UPDATE tenants SET status = $1 WHERE id = $2", [status, other.org.tenantId]);
  await suspend("suspended");
  await refused("a suspended organisation", other.org.slug, async (x) => x.finish(await other.d.get(await x.options())));
  await suspend("active");

  // Compared, and refused.
  await refused("not verified", org.slug, async (x) => {
    await d.verifiesUser(false);
    const made = await d.get({ ...await x.options(), userVerification: "discouraged" });
    await d.verifiesUser(true);
    return x.finish(made);
  });
  await refused("another website", org.slug, async (x) => x.finish(await elsewhere.get(await x.options())));
  await refused("another sign-in's challenge", org.slug, async (x) => { const made = await d.get(await (await alone(org.slug)).options()); await x.options(); return x.finish(made); });
  await refused("an earlier challenge, and then the same again", org.slug, async (x) => {
    const made = await d.get(await x.options());
    const newer = await d.get(await x.options());
    notSignedIn(x, await x.finish(made));
    return x.finish(newer); // its challenge went with that try
  });
  const disable = set(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = now() WHERE id = $1", passkey.id);
  await disable();
  await refused("a disabled passkey", org.slug, async (x) => x.finish(await d.get(await x.options())));
  await set(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = NULL WHERE id = $1", passkey.id)();

  assert.deepEqual([...answers].filter(([, body]) => body !== [...answers.values()][0]).map(([name]) => name), [], "all the same page");
  assert.deepEqual(await reasonsOf(org.tenantId), ["unknown_passkey", "challenge_dead", "challenge_dead", "challenge_dead", "not_active", "not_active",
    "bad_passkey", "bad_passkey", "bad_passkey", "bad_passkey", "challenge_dead", "disabled_passkey"]);
  assert.deepEqual(await reasonsOf(other.org.tenantId), ["not_active"]);
  const failures = (await auditOf(org.tenantId)).filter((e) => e.action === "auth.passkey.login");
  for (const e of failures) {
    const known = !["unknown_passkey", "challenge_dead"].includes(String(e.metadata.reason));
    assert.deepEqual([e.actor_user_id, e.resource_type, e.resource_id], known ? [s.userId, "user", s.userId] : [null, "tenant", org.tenantId], String(e.metadata.reason));
  }
  assert.deepEqual(await counts(org.tenantId, s.userId), { window: 5, row: 0, blocked: false });
  await A.backgroundIdle();
  assert.equal(mailsTo(org.ownerEmail, "password_known"), 0, "no password was given");

  // The page before it says as little.
  const shown = new Set<string>();
  await suspend("suspended");
  for (const slug of [org.slug, other.org.slug, "pk-alone-none"]) {
    const x = await alone(slug);
    const res = await x.start();
    assert.equal(res.statusCode, 200);
    const { challenge } = pageOptions(res.body);
    shown.add(res.body.replaceAll(x.uid, "{uid}").replaceAll(x.csrf, "{csrf}").replaceAll(slug, "{org}").replace(challenge, "{challenge}"));
  }
  await suspend("active");
  assert.equal(shown.size, 1);

  // And after all that, the passkey signs in.
  await giveProduct(org);
  await signedInAlone(org, d);
  assert.equal((await counts(org.tenantId, s.userId)).window, 0);
  for (const x of [d, other.d, elsewhere]) await x.close();
});

test("the passkey sign-in's forms: the form token, the Origin, and the limits per address and per account", async () => {
  const { org, d } = await passkeyOwner("pk-alone-forms");
  const x = await alone(org.slug);
  for (const path of ["passkey/start", "passkey"]) {
    for (const [form, headers] of [[{ csrf: "wrong" }, {}], [{ csrf: x.csrf }, { origin: "https://elsewhere.example" }]] as Array<[Record<string, string>, Record<string, string>]>) {
      const res = await x.b.post(`/interaction/${x.uid}/${path}`, { org: org.slug, ...form }, headers);
      assert.deepEqual([res.statusCode, titleOf(res)], [403, "Sign-in error"]);
    }
  }
  const hostile = await x.start("\"><script>alert(1)</script>");
  assert.equal(hostile.body.match(/<script/g)?.length, 1, "the organisation is escaped");

  const tooMany = (res: Res) => { assert.deepEqual([res.statusCode, titleOf(res), res.headers["retry-after"] !== undefined], [429, "Too many requests", true], res.body); };
  // Per address: the bucket of the password sign-in, for both steps.
  const perAddress = (await makeApp(shared, { APP_ORIGIN: ORIGIN, RL_LOGIN_PER_IP_PER_MIN: "2" })).app;
  await owner.query("DELETE FROM rate_limits WHERE bucket_key LIKE 'login:ip:%'");
  const y = await alone(org.slug, { app: perAddress });
  const made = await d.get(await y.options());
  await y.options();
  tooMany(await y.finish(made));
  tooMany(await y.start());
  await owner.query("DELETE FROM rate_limits WHERE bucket_key LIKE 'login:ip:%'");
  // Per account: the bucket of the second factor.
  const perAccount = (await makeApp(shared, { APP_ORIGIN: ORIGIN, RL_MFA_PER_ACCOUNT: "3" })).app;
  await owner.query("DELETE FROM rate_limits WHERE bucket_key LIKE 'mfa:%'");
  const z = await alone(org.slug, { app: perAccount });
  for (let i = 0; i < 3; i++) {
    const old = await d.get(await z.options());
    await z.options();
    notSignedIn(z, await z.finish(old));
  }
  tooMany(await z.finish(await d.get(await z.options())));
  await d.close();
});

test("a passkey sign-in ends the session this browser held, and goes on for another person", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-alone-first", mfaRequired: false });
  const { org: next, d } = await passkeyOwner("pk-alone-next");
  await giveProduct(org);
  const nextId = await giveProduct(next);
  const b = new Browser(A, ORIGIN);
  await b.signIn(PRODUCT, { org: org.slug, email: org.ownerEmail, password: org.ownerPassword });
  const held = [must(b.jar.get("sid"))];
  // Another person: the library's sign-in in this browser went with the session, so the same request is made again.
  const { res } = await signedInAlone(next, d, { b, params: { prompt: "login" } });
  const again = new URL(String(res.headers.location), ORIGIN);
  assert.deepEqual([again.pathname, again.searchParams.has("prompt")], ["/oidc/auth", false]);
  const to = (at: Res) => new URL(String(at.headers.location), ORIGIN);
  let at = await b.resume(res);
  while (at.statusCode === 303 && to(at).origin === ORIGIN) at = await b.resume(at);
  const code = must(to(at).searchParams.get("code"));
  assert.equal((await readIdToken(A, ORIGIN, (await tokensFor(A, ORIGIN, PRODUCT, code)).id_token)).claims.sub, nextId);
  held.push(must(b.jar.get("sid")));
  // The same person again.
  await signedInAlone(next, d, { b, params: { prompt: "login" } });
  for (const cookie of held) assert.equal(await isAlive(A, cookie), false);
  assert.equal(await isAlive(A, must(b.jar.get("sid"))), true);
  await d.close();
});

test("19. a count that does not go up, with the passkey alone: refused, disabled, its sessions ended, and the user told; a count that stays zero works", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-alone-count");
  await giveProduct(org);
  const thief = await device();
  await d.copyTo(thief, 1);
  const { x: used } = await signedInAlone(org, d);
  const x = await alone(org.slug);
  notSignedIn(x, await x.finish(await thief.get(await x.options())));
  assert.equal(await isAlive(A, must(used.b.jar.get("sid"))), false);
  const audit = await auditOf(org.tenantId);
  assert.deepEqual(must(audit.find((e) => e.action === "mfa.passkey.disable")).metadata,
    { reason: "sign_count", stored_count: 2, received_count: 2, via: "passwordless", sessions_ended: 2 });
  assert.deepEqual(await reasonsOf(org.tenantId), ["sign_count"]);
  assert.notEqual((await stored(org.tenantId, s.userId))[0].disabled_at, null);
  assert.equal(mailsTo(org.ownerEmail, "passkey_disabled"), 1);

  const zero = await device();
  await d.copyTo(zero, -1);
  await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = NULL, sign_count = 0 WHERE id = $1", [passkey.id]);
  for (let i = 0; i < 2; i++) await signedInAlone(org, zero);
  assert.equal(Number((await stored(org.tenantId, s.userId))[0].sign_count), 0);
  for (const each of [d, thief, zero]) await each.close();
});

test("a passkey sign-in that meets another request: one response signs in once; a passkey or a user that changed in between is refused", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-alone-overlap");
  await giveProduct(org);
  const complete = /SELECT status FROM users .* FOR NO KEY UPDATE/;
  const start = async () => { const x = await alone(org.slug); return { x, made: await d.get(await x.options()) }; };

  const one = await start();
  let held = holdStatement(complete);
  let first = one.x.finish(one.made);
  try { await held.reachedBy(first); notSignedIn(one.x, await one.x.finish(one.made)); } finally { held.release(); }
  assert.equal((await first).statusCode, 303);

  const [slow, quick] = [await start(), await start()];
  held = holdStatement(complete);
  first = slow.x.finish(slow.made);
  try { await held.reachedBy(first); assert.equal((await quick.x.finish(quick.made)).statusCode, 303); } finally { held.release(); }
  notSignedIn(slow.x, await first);
  assert.deepEqual(await counts(org.tenantId, s.userId), { window: 1, row: 0, blocked: false });

  for (const [change, back, id] of [
    ["UPDATE webauthn_credentials SET disabled_at = now() WHERE id = $1", "UPDATE webauthn_credentials SET disabled_at = NULL WHERE id = $1", passkey.id],
    ["UPDATE users SET status = 'disabled' WHERE id = $1", "UPDATE users SET status = 'active' WHERE id = $1", s.userId],
  ] as const) {
    const next = await start();
    held = holdStatement(complete);
    first = next.x.finish(next.made);
    try { await held.reachedBy(first); await rows(org.tenantId, change, [id]); } finally { held.release(); }
    notSignedIn(next.x, await first);
    await rows(org.tenantId, back, [id]);
  }
  assert.deepEqual(await reasonsOf(org.tenantId), ["challenge_dead", "overtaken", "overtaken", "not_active"]);
  await d.close();
});

test("20. refused passkeys without a password lock the account for a while, and never block it, however many there are", async () => {
  const { org, s, d } = await passkeyOwner("pk-alone-many");
  await giveProduct(org);
  const strict = (await makeApp(shared, { APP_ORIGIN: ORIGIN, RL_LOGIN_FAILS_PER_ACCOUNT: "3" })).app;
  const used = async () => Number((await stored(org.tenantId, s.userId))[0].sign_count);
  for (const lockSeconds of [900, 1800, 3600, 7200]) {
    for (let i = 0; i < 3; i++) {
      const x = await alone(org.slug, { app: strict });
      const old = await d.get(await x.options());
      await x.options();
      notSignedIn(x, await x.finish(old));
    }
    // Locked: a right one is not even compared.
    const before = await used();
    const x = await alone(org.slug, { app: strict });
    notSignedIn(x, await x.finish(await d.get(await x.options())));
    assert.equal(await used(), before);
    const lock = must((await auditOf(org.tenantId)).findLast((e) => e.action === "auth.lockout"));
    assert.equal(lock.metadata.lock_seconds, lockSeconds);
    advance(lockSeconds + 1);
  }
  assert.deepEqual(await counts(org.tenantId, s.userId), { window: 12, row: 0, blocked: false });
  assert.equal((await reasonsOf(org.tenantId)).filter((r) => r === "locked").length, 4);
  await A.backgroundIdle();
  assert.deepEqual(["password_known", "password_reset_required"].map((kind) => mailsTo(org.ownerEmail, kind)), [0, 0]);
  await ownerPassword(org); // the password still works
  await signedInAlone(org, d);

  // A blocked account: ten refused after a correct password. The passkey alone does not open it either.
  await rows(org.tenantId, "UPDATE users SET password_reset_required_at = now(), second_factor_failures = 10 WHERE id = $1", [s.userId]);
  const x = await alone(org.slug);
  notSignedIn(x, await x.finish(await d.get(await x.options())));
  assert.equal((await reasonsOf(org.tenantId)).at(-1), "password_reset_required");
  await d.close();
});

// ---------- accounts without a password (contract section 5) ----------

const removePassword = (s: Signed, csrf = true): Promise<Res> =>
  A.inject({ method: "DELETE", url: "/me/password", headers: csrf ? sess(s, false) : { cookie: `sid=${s.cookie}`, origin: ORIGIN } });
/** The token of the last link of this kind sent to an address. */
const linkTo = (to: string, kind: string): string => must(must(sentA.findLast((m) => m.kind === kind && m.to === to)).token);
async function resetLink(org: Org): Promise<string> {
  const res = await A.inject({ method: "POST", url: `/t/${org.slug}/auth/password/forgot`, headers: json, payload: { email: org.ownerEmail } });
  assert.equal(res.statusCode, 202, res.body);
  await A.backgroundIdle();
  return linkTo(org.ownerEmail, "password_reset");
}
const reset = (org: Org, token: string, password: string): Promise<Res> =>
  A.inject({ method: "POST", url: `/t/${org.slug}/auth/password/reset`, headers: json, payload: { token, password } });

test("23. removing the password needs a passkey that works and a fresh step-up; then no password signs in, and the other sessions have ended", async () => {
  // An app alone is not enough: nothing would be left to sign in with.
  const app = await orgWithEnrolledOwner(A, sentA, "pk-remove-app");
  advance(301);
  expectError(await removePassword(app.owner.session), 409, "passkey_required");
  assert.equal(countAudit(await auditOf(app.org.tenantId), "auth.password.remove", "failure", "passkey_required"), 1);

  const { org, s, passkey, d } = await passkeyOwner("pk-remove");
  await giveProduct(org);
  const disabled = (at: string) => rows(org.tenantId, `UPDATE webauthn_credentials SET disabled_at = ${at} WHERE id = $1`, [passkey.id]);
  await disabled("now()");
  expectError(await removePassword(s), 409, "passkey_required");
  await disabled("NULL");
  expectError(await removePassword(s, false), 403, "csrf_failed");
  advance(301);
  expectError(await removePassword(s), 403, "step_up_required");
  assert.equal((await list(s)).password_set, true);
  assert.deepEqual(must((await auditOf(org.tenantId)).findLast((e) => e.action === "auth.step_up.required")).metadata, { action: "auth.password.remove" });

  // What is open when it goes: another session with a product, a link, a sign-in half done.
  await toSignIn(d, { scope: "openid offline_access", prompt: "consent" });
  await passkeyOnPage(d, org);
  await press(d, "Continue");
  const tokens = await tokensAtProduct(d);
  const link = await resetLink(org);
  const half = await ownerPassword(org);
  await d.page.goto(`${ORIGIN}/healthz`);
  assert.equal((await stepUpWith(s, await d.get(must((await stepUpOptions(s)).passkey_options)))).statusCode, 200);
  const before = await sessionRow(org.tenantId, s.sessionId);

  const res = await removePassword(s);
  assert.equal(res.statusCode, 200, res.body);
  const { status, session } = res.json<{ status: string } & Pick<SessionAnswer, "session">>();
  assert.deepEqual([status, session.scope, session.absolute_expires_at], ["password_removed", "full", before.absolute_expires_at.toISOString()]);
  const next = await whoAmI(A, must(cookieFrom(res.headers["set-cookie"], "sid")));
  const after = await sessionRow(org.tenantId, next.sessionId);
  for (const kept of ["auth_methods", "passkey_ids", "mfa_verified_at", "auth_time", "absolute_expires_at"] as const) assert.deepEqual(after[kept], before[kept], kept);
  const [{ password }] = await rows<{ password: Date | null }>(org.tenantId, "SELECT password_verified_at AS password FROM sessions WHERE id = $1", [next.sessionId]);
  assert.equal(password, null);
  assert.equal((await userRow(org.tenantId, s.userId)).password_hash, null);
  assert.deepEqual([(await list(next)).password_set, (await list(next)).passkeys.length], [false, 1]);
  await A.backgroundIdle();
  assert.equal(mailsTo(org.ownerEmail, "password_removed"), 1);

  assert.equal(await isAlive(A, s.cookie), false);
  const others = await rows<{ revoked_reason: string }>(org.tenantId, "SELECT revoked_reason FROM sessions WHERE user_id = $1 AND revoked_reason = 'password_removed'", [s.userId]);
  assert.equal((await refresh(tokens.refresh_token)).json<OAuthError>().error, "invalid_grant");
  assert.deepEqual(must((await auditOf(org.tenantId)).findLast((e) => e.action === "auth.password.remove")).metadata, { sessions_revoked: others.length });
  assert.ok(others.length >= 1);
  expectError(await reset(org, link, "A-New-Password-42!"), 400, "invalid_token");
  wrongFactor(await askChoices(org.slug, half));

  // The password signs in nowhere, with the answer of a wrong one.
  const refused = await login(A, org.slug, org.ownerEmail, org.ownerPassword);
  const wrong = await login(A, org.slug, org.ownerEmail, "not-the-password-at-all");
  assert.deepEqual([refused.statusCode, refused.body], [401, wrong.body]);
  await d.context.clearCookies();
  await toSignIn(d);
  assert.equal((await passwordOnPage(d, org)).status, 401);
  assert.equal(await d.page.getByText("The organisation, email or password is not right.").count(), 1);
  expectError(await removePassword(next), 409, "password_not_set");
  // The passkey does.
  await passkeyOnPage(d, org);
  await press(d, "Continue");
  assert.deepEqual((await readIdToken(A, ORIGIN, (await tokensAtProduct(d)).id_token)).claims.amr, ["hwk", "user", "mfa"]);
  await d.close();
});

// ---------- removing a password that is blocked (contract section 5.1, decision 136) ----------

const blockOf = async (org: Org) => (await rows<{ password: boolean; blocked: boolean; failures: number; blocks: number }>(org.tenantId,
  `SELECT password_hash IS NOT NULL AS password, password_reset_required_at IS NOT NULL AS blocked, second_factor_failures AS failures, second_factor_blocks AS blocks
     FROM users WHERE email = $1`, [org.ownerEmail]))[0];
const passkeyStepUp = async (s: Signed, d: Device): Promise<Res> => stepUpWith(s, await d.get(must((await stepUpOptions(s)).passkey_options)));

test("P-5. removing a blocked password lifts the block, once a passkey has confirmed it: counts, sessions, audit and email", async () => {
  const { org, s, codes, d } = await passkeyOwner("pk-unblock");
  const two = await passkeyLogin(org, d); // made with the password
  for (let i = 0; i < 10; i++) {
    wrongFactor(await verify(A, org.slug, await ownerPassword(org), { code: "000000" }));
    if (i % 4 === 3) advance(901); // the limit per window is another one
  }
  advance(901);
  // From the third block on nothing the user does by email lifts it.
  await rows(org.tenantId, "UPDATE users SET second_factor_blocks = 3 WHERE id = $1", [s.userId]);
  const blocked = { password: true, blocked: true, failures: 10, blocks: 3 };
  assert.deepEqual(await blockOf(org), blocked);
  const x = await alone(org.slug);
  notSignedIn(x, await x.finish(await d.get(await x.options())));

  expectError(await removePassword(s), 403, "step_up_required");
  assert.equal((await passkeyStepUp(s, d)).statusCode, 200, "a passkey is checked while the password is blocked");
  assert.deepEqual(await blockOf(org), blocked, "that alone lifts nothing");
  const res = await removePassword(s);
  assert.equal(res.statusCode, 200, res.body);
  const next = await whoAmI(A, must(cookieFrom(res.headers["set-cookie"], "sid")));
  assert.deepEqual(await blockOf(org), { password: false, blocked: false, failures: 0, blocks: 0 });
  const sessions = await rows<{ id: string; revoked_reason: string | null }>(org.tenantId, "SELECT id, revoked_reason FROM sessions WHERE user_id = $1", [s.userId]);
  assert.deepEqual(sessions.filter((r) => r.revoked_reason === null).map((r) => r.id), [next.sessionId], "every session there was has ended");
  assert.equal((await sessionRow(org.tenantId, two.sessionId)).revoked_reason, "password_removed");
  const removed = async () => must((await auditOf(org.tenantId)).findLast((e) => e.action === "auth.password.remove")).metadata;
  assert.deepEqual(await removed(), { sessions_revoked: 1, block_lifted: true });
  const mail = async () => { await A.backgroundIdle(); return must(sentA.findLast((m) => m.kind === "password_removed" && m.to === org.ownerEmail)).args; };
  assert.deepEqual(await mail(), [true]);
  await signedInAlone(org, d);

  // A password that is not blocked: nothing is lifted, and nothing says so. A recovery code's check is enough.
  const password = "A-New-Password-42!";
  seen.passwords.add(password);
  assert.equal((await reset(org, await resetLink(org), password)).statusCode, 200);
  const back = await verify(A, org.slug, await passwordStep(A, org.slug, org.ownerEmail, password), { recovery_code: codes[0] });
  assert.equal((await removePassword(await whoAmI(A, must(cookieFrom(back.headers["set-cookie"], "sid"))))).statusCode, 200);
  assert.deepEqual(Object.keys(await removed()), ["sessions_revoked"]);
  assert.deepEqual(await mail(), [false]);
  await d.close();
});

test("P-5. a stolen session without the passkey cannot lift the block, however fresh its last code is", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "pk-unblock-stolen", { mfaRequired: false });
  const { d } = await another(o.session, "Key");
  // One session used the passkey some time ago and the app just now; the other came from a recovery code.
  const byApp = await passkeyLogin(org, d);
  const byRecovery = await verify(A, org.slug, await ownerPassword(org), { recovery_code: o.recoveryCodes[0] });
  const stolen = [byApp, await whoAmI(A, must(cookieFrom(byRecovery.headers["set-cookie"], "sid")))];
  advance(301);
  for (const s of stolen) assert.equal((await stepUp(A, s, freshCode(o.secret))).statusCode, 200);
  await rows(org.tenantId, "UPDATE users SET password_reset_required_at = now(), second_factor_failures = 10, second_factor_blocks = 1 WHERE id = $1", [o.userId]);
  const thief = await device();
  const elsewhere = await createOrg(A, sentA, { slug: "pk-unblock-thief", mfaRequired: false });
  const e = await loginSession(A, elsewhere.slug, elsewhere.ownerEmail, elsewhere.ownerPassword);
  assert.equal((await register(e, await thief.create(await optionsOf(e)))).statusCode, 201);

  const before = await blockOf(org);
  assert.deepEqual(before, { password: true, blocked: true, failures: 10, blocks: 1 });
  for (const s of stolen) {
    expectError(await removePassword(s), 403, "step_up_required");
    // Nor by adding a passkey of their own first, or by any check but the account's passkey.
    expectError(await askOptions(s), 403, "step_up_required");
    expectError(await stepUp(A, s, freshCode(o.secret)), 401, "mfa_verification_failed");
    wrongFactor(await stepUpWith(s, await thief.get({ ...must((await stepUpOptions(s)).passkey_options), allowCredentials: [] })));
    expectError(await removePassword(s), 403, "step_up_required");
    shows(await account(s).post("password/remove"), 403, CONFIRM, "Use a passkey", true);
    assert.equal(await isAlive(A, s.cookie), true);
  }
  assert.deepEqual(await blockOf(org), before);
  assert.equal((await list(byApp)).passkeys.length, 1);
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.password.remove", "success"), 0);
  await A.backgroundIdle();
  assert.equal(mailsTo(org.ownerEmail, "password_removed"), 0);
  // The person with the passkey can, on the same session.
  assert.equal((await passkeyStepUp(byApp, d)).statusCode, 200);
  assert.equal((await removePassword(byApp)).statusCode, 200);
  assert.deepEqual(await blockOf(org), { password: false, blocked: false, failures: 0, blocks: 0 });
  await d.close();
  await thief.close();
});

test("P-5. on a blocked account only step-up with a passkey, within its five minutes, confirms: no sign-in does, and it goes with the last factor", async () => {
  const { org, s, passkey, codes, d } = await passkeyOwner("pk-unblock-fresh", { mfaRequired: false });
  const code = await verify(A, org.slug, await ownerPassword(org), { recovery_code: codes[0] });
  const justNow = [await passkeyLogin(org, d), await whoAmI(A, must(cookieFrom(code.headers["set-cookie"], "sid")))];
  await rows(org.tenantId, "UPDATE users SET password_reset_required_at = now() WHERE id = $1", [s.userId]);
  const refused = async (one: Signed) => {
    expectError(await removePassword(one), 403, "step_up_required");
    expectError(await askOptions(one), 403, "step_up_required");
  };
  for (const one of justNow) await refused(one);
  assert.equal((await passkeyStepUp(s, d)).statusCode, 200);
  advance(301);
  await refused(s);
  // Confirmed, it allows another passkey too; and nothing of it is left when the last factor goes.
  assert.equal((await passkeyStepUp(s, d)).statusCode, 200);
  assert.equal((await askOptions(s)).statusCode, 200);
  const at = async () => (await rows<{ at: Date | null }>(org.tenantId, "SELECT passkey_step_up_at AS at FROM sessions WHERE id = $1", [s.sessionId]))[0].at;
  assert.ok(await at());
  assert.equal((await remove(s, passkey.id)).statusCode, 204);
  assert.equal(await isAlive(A, s.cookie), true);
  assert.equal(await at(), null);
  await d.close();
});

test("24. a reset link gives an account without a password one, and its next sign-in still needs the passkey or a recovery code", async () => {
  const { org, s, codes, d } = await passkeyOwner("pk-reset");
  await giveProduct(org);
  assert.equal((await removePassword(s)).statusCode, 200);
  const password = "A-New-Password-42!";
  seen.passwords.add(password);
  assert.equal((await reset(org, await resetLink(org), password)).statusCode, 200);
  const ch = await passwordStep(A, org.slug, org.ownerEmail, password); // no session yet
  assert.equal((await verify(A, org.slug, ch, { passkey: await d.get(await signOptions(org.slug, ch)) })).statusCode, 200);
  assert.equal((await verify(A, org.slug, await passwordStep(A, org.slug, org.ownerEmail, password), { recovery_code: codes[0] })).statusCode, 200);
  await signedInAlone(org, d);
  await d.close();
});

test("removing the password when the session ends in between: nothing is changed", async () => {
  const { org, s, d } = await passkeyOwner("pk-remove-overlap");
  const held = holdStatement(/SET revoked_at = now\(\), revoked_reason = 'rotated'/);
  const waiting = removePassword(s);
  try {
    await held.reachedBy(waiting);
    assert.equal((await A.inject({ method: "POST", url: "/auth/logout", headers: sess(s, false) })).statusCode, 204);
  } finally { held.release(); }
  expectError(await waiting, 401, "unauthenticated");
  await ownerPassword(org);
  assert.equal(mailsTo(org.ownerEmail, "password_removed"), 0);
  await d.close();
});

/** Invites an address, and gives the token of the emailed link. */
async function invite(s: Signed, email: string, role = "member"): Promise<string> {
  const res = await A.inject({ method: "POST", url: "/invitations", headers: sess(s), payload: { email, role } });
  assert.equal(res.statusCode, 201, res.body);
  await A.backgroundIdle();
  return linkTo(email, "invite");
}
const askAccept = (slug: string, token: string, app = A, headers: Record<string, string> = json): Promise<Res> =>
  app.inject({ method: "POST", url: `/t/${slug}/invitations/accept/options`, headers, payload: { token } });
const acceptOptions = async (slug: string, token: string): Promise<Options["passkey_options"]> => {
  const res = await askAccept(slug, token);
  assert.equal(res.statusCode, 200, res.body);
  return res.json<Options>().passkey_options;
};
const accept = (slug: string, body: Json): Promise<Res> => A.inject({ method: "POST", url: `/t/${slug}/invitations/accept`, headers: json, payload: body });

test("25. an invitation completed with a passkey: no password, one passkey, 10 recovery codes, and a sign-in with the passkey alone", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "pk-invite");
  const email = "new@pk-invite.test";
  const token = await invite(o.session, email, "auditor");
  const d = await device();
  const options = await acceptOptions(org.slug, token);
  const { challenge, user, ...rest } = options;
  assert.equal(Buffer.from(challenge, "base64url").length, 32);
  assert.deepEqual([user.name, Buffer.from(String(user.id), "base64url").length], [email, 16]);
  assert.deepEqual({ ...await optionsOf(o.session), challenge, user, excludeCredentials: [] }, { ...rest, challenge, user }, "as for a person who adds one");
  const res = await accept(org.slug, { token, passkey: await d.create(options), name: "My phone" });
  assert.equal(res.statusCode, 200, res.body);
  const { status, recovery_codes: codes, ...nothing } = res.json<{ status: string } & RecoveryCodes>();
  assert.deepEqual([status, codes.length, new Set(codes).size, nothing, res.headers["set-cookie"]], ["accepted", 10, 10, {}, undefined]);

  const [account] = await rows<{ id: string; role: string; status: string; password: boolean; verified: boolean }>(org.tenantId,
    "SELECT id, role, status, password_hash IS NOT NULL AS password, email_verified_at IS NOT NULL AS verified FROM users WHERE tenant_id = $1 AND email = $2", [org.tenantId, email]);
  assert.deepEqual(account, { id: account.id, role: "auditor", status: "active", password: false, verified: true });
  assert.deepEqual(uuidBytes(account.id), Buffer.from(String(user.id), "base64url"), "the id the passkey was made for");
  const kept = await stored(org.tenantId, account.id);
  assert.deepEqual(kept.map((p) => [p.name, p.user_verified, p.disabled_at]), [["My phone", true, null]]);
  const events = (await auditOf(org.tenantId)).filter((e) => e.actor_user_id === account.id);
  assert.deepEqual(events.map((e) => [e.action, e.resource_type, e.resource_id, e.outcome, e.metadata]), [
    ["mfa.passkey.register", "passkey", kept[0].id, "success", { first: true, via: "invitation" }],
    ["user.activated", "user", account.id, "success", { method: "passkey" }],
  ]);
  await A.backgroundIdle();
  assert.equal(mailsTo(email, "passkey_added"), 1);

  // The link is used up, and there is no password to sign in with.
  expectError(await askAccept(org.slug, token), 400, "invalid_token");
  expectError(await accept(org.slug, { token, password: ALT_PW }), 400, "invalid_token");
  expectError(await login(A, org.slug, email, ALT_PW), 401, "invalid_credentials");
  await giveProduct(org);
  await rows(org.tenantId, "INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key) SELECT $1, $2, id, 'member' FROM applications WHERE key = $3",
    [org.tenantId, account.id, PRODUCT.key]);
  await toSignIn(d);
  await passkeyOnPage(d, org);
  await press(d, "Continue");
  assert.equal((await readIdToken(A, ORIGIN, (await tokensAtProduct(d)).id_token)).claims.sub, account.id);
  await d.close();
});

test("an invitation's passkey that is refused leaves the invitation as it was; one that cannot be used gets no options", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "pk-invite-no");
  const other = await createOrg(A, sentA, { slug: "pk-invite-other", mfaRequired: false });
  const d = await device();
  const email = "guest@pk-invite-no.test";
  const token = await invite(o.session, email);
  const second = await invite(o.session, "second@pk-invite-no.test");
  // The virtual authenticator has room for three passkeys that are kept on it.
  const refused = async (passkey: Json) => {
    expectError(await accept(org.slug, { token, passkey }), 401, "mfa_verification_failed");
    await d.cdp.send("WebAuthn.clearCredentials", { authenticatorId: d.authenticatorId });
  };

  // Never asked; another invitation's; older than five minutes; replaced by a newer one; used once.
  await refused(await d.create(await acceptOptions(org.slug, second)));
  const late = await d.create(await acceptOptions(org.slug, token));
  advance(301);
  await refused(late);
  const old = await d.create(await acceptOptions(org.slug, token));
  const newer = await d.create(await acceptOptions(org.slug, token));
  await refused(old);
  await refused(newer);
  // Without user verification, and with an attestation.
  const plain = await device({ transport: "usb", hasUserVerification: false, isUserVerified: false });
  await refused(await plain.create({ ...await acceptOptions(org.slug, token), authenticatorSelection: { residentKey: "discouraged", userVerification: "discouraged" } }));
  await plain.close();
  await refused(await d.create({ ...await acceptOptions(org.slug, token), attestation: "direct" }));
  // A credential id that the organisation has already.
  const twin = await d.create(await acceptOptions(org.slug, token));
  await fill(org.tenantId, o.userId, 1, Buffer.from(twin.rawId, "base64url"));
  await refused(twin);
  const failures = (await auditOf(org.tenantId)).filter((e) => e.action === "mfa.passkey.register");
  assert.deepEqual(failures.map((e) => e.metadata.reason), ["not_pending", "not_pending", "bad_passkey", "not_pending", "bad_passkey", "attestation", "duplicate"]);
  const [{ id }] = await rows<{ id: string }>(org.tenantId, "SELECT id FROM invitations WHERE tenant_id = $1 AND email = $2", [org.tenantId, email]);
  for (const e of failures) assert.deepEqual([e.actor_user_id, e.resource_type, e.resource_id, e.outcome], [null, "invitation", id, "failure"]);

  // The request's form.
  const passkey = await d.create(await acceptOptions(org.slug, token));
  for (const body of [{ token }, { token, passkey, password: ALT_PW }, { token, passkey: { ...passkey, response: {} } }, { token, passkey, name: "x".repeat(65) }]) {
    expectError(await accept(org.slug, body), 400, "invalid_request");
  }
  // No invitation to answer: a made-up token, another organisation's page, a suspended organisation, an expired link, a new account.
  expectError(await askAccept(org.slug, "no-such-token"), 400, "invalid_token");
  expectError(await accept(org.slug, { token: "no-such-token", passkey }), 400, "invalid_token");
  expectError(await askAccept(other.slug, token), 400, "invalid_token");
  expectError(await askAccept(org.slug, token, A, { ...json, origin: "https://elsewhere.example" }), 403, "csrf_failed");
  const suspend = (status: string) => pool.query("UPDATE tenants SET status = $1 WHERE id = $2", [status, org.tenantId]);
  await suspend("suspended");
  expectError(await askAccept(org.slug, token), 400, "invalid_token");
  await suspend("active");
  await rows(org.tenantId, "UPDATE invitations SET expires_at = $2 WHERE id = $1", [id, clock()]);
  expectError(await askAccept(org.slug, token), 400, "invalid_token");
  await rows(org.tenantId, "UPDATE invitations SET expires_at = $2 WHERE id = $1", [id, new Date(clock().getTime() + 3_600_000)]);
  const strict = (await makeApp(shared, { APP_ORIGIN: ORIGIN, RL_LOGIN_PER_IP_PER_MIN: "1" })).app;
  await owner.query("DELETE FROM rate_limits WHERE bucket_key LIKE 'redeem:ip:%'");
  assert.equal((await askAccept(org.slug, token, strict)).statusCode, 200);
  expectError(await askAccept(org.slug, token, strict), 429, "rate_limited");
  await owner.query("DELETE FROM rate_limits WHERE bucket_key LIKE 'redeem:ip:%'");

  // The same invitation still works, with a passkey.
  const last = await d.create(await acceptOptions(org.slug, token));
  const done = await accept(org.slug, { token, passkey: last });
  assert.equal(done.statusCode, 200, done.body);
  await rows(org.tenantId, "UPDATE invitations SET accepted_at = NULL WHERE id = $1", [id]);
  expectError(await askAccept(org.slug, token), 409, "already_member");
  expectError(await accept(org.slug, { token, passkey: last }), 409, "already_member");
  assert.equal(countAudit(await auditOf(org.tenantId), "user.activated", "failure", "already_member"), 1, "asking for options is not recorded");
  await d.close();
});

test("an invitation that meets another request: it is accepted once, and an address that got an account in between keeps it", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "pk-invite-overlap");
  const locked = /FROM invitations[^]*FOR UPDATE/;
  for (const [n, [between, status, code]] of ([
    [(token: string) => accept(org.slug, { token, password: ALT_PW }), 400, "invalid_token"],
    [(_token: string, email: string) => rows(org.tenantId, "INSERT INTO users (tenant_id, email, role, status) VALUES ($1, $2, 'member', 'active')", [org.tenantId, email]), 409, "already_member"],
  ] as const).entries()) {
    const email = `both-${String(n)}@pk-invite-overlap.test`;
    const token = await invite(o.session, email);
    const d = await device();
    const passkey = await d.create(await acceptOptions(org.slug, token));
    const held = holdStatement(locked);
    const waiting = accept(org.slug, { token, passkey });
    try { await held.reachedBy(waiting); await between(token, email); } finally { held.release(); }
    expectError(await waiting, status, code);
    assert.equal(countAudit(await auditOf(org.tenantId), "user.activated", "failure", "already_member"), n);
    const users = await rows<{ id: string }>(org.tenantId, "SELECT id FROM users WHERE tenant_id = $1 AND email = $2", [org.tenantId, email]);
    assert.equal(users.length, 1);
    assert.equal((await stored(org.tenantId, users[0].id)).length, 0);
    await A.backgroundIdle();
    assert.equal(mailsTo(email, "passkey_added"), 0);
    await d.close();
  }
});

// ---------- managing passkeys on the JSON API (contract section 3) ----------

const rename = (s: Signed, id: string, name: unknown): Promise<Res> =>
  A.inject({ method: "PATCH", url: `/me/mfa/passkeys/${id}`, headers: sess(s), payload: { name } });
const remove = (s: Signed, id: string): Promise<Res> => A.inject({ method: "DELETE", url: `/me/mfa/passkeys/${id}`, headers: sess(s, false) });
/** Another passkey of the user, on a device of its own. */
async function another(s: Signed, name: string): Promise<{ d: Device; passkey: Passkey }> {
  const d = await device();
  const res = await register(s, await d.create(await optionsOf(s)), name);
  assert.equal(res.statusCode, 201, res.body);
  return { d, passkey: res.json<Registered>().passkey };
}
const openChallenges = async (tenantId: string, userId: string) =>
  (await rows(tenantId, "SELECT 1 FROM webauthn_challenges WHERE user_id = $1 AND purpose IN ('second_factor', 'step_up') AND used_at IS NULL", [userId])).length;
const removals = async (tenantId: string) =>
  (await auditOf(tenantId)).filter((e) => e.action === "mfa.passkey.remove").map((e) => [e.outcome, e.resource_type, e.resource_id, e.metadata]);

test("a passkey can be renamed by its owner only, and its name changes nothing else", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-rename", { mfaRequired: false });
  await addUser(A, sentA, s, org.slug, "colleague@pk-rename.test", "member");
  const c = await loginSession(A, org.slug, "colleague@pk-rename.test", ALT_PW);
  const [before] = await stored(org.tenantId, s.userId);
  advance(301); // no fresh step-up is needed
  const res = await rename(s, passkey.id, "  Old phone ");
  assert.equal(res.statusCode, 200, res.body);
  assert.deepEqual(res.json(), { ...passkey, name: "Old phone" });
  assert.deepEqual(await stored(org.tenantId, s.userId), [{ ...before, name: "Old phone" }]);
  for (const name of ["", "   ", "x".repeat(65), 7, undefined]) expectError(await rename(s, passkey.id, name), 400, "invalid_request");
  expectError(await rename(c, passkey.id, "Mine now"), 404, "not_found");
  expectError(await rename(s, "not-an-id", "A name"), 400, "invalid_request");
  expectError(await rename({ ...s, csrf: "wrong" }, passkey.id, "A name"), 403, "csrf_failed");
  assert.equal((await list(s)).passkeys[0].name, "Old phone");
  const events = (await auditOf(org.tenantId)).filter((e) => e.action === "mfa.passkey.rename");
  assert.deepEqual(events.map((e) => [e.outcome, e.resource_type, e.resource_id, e.metadata]), [["success", "passkey", passkey.id, {}]]);
  await d.close();
});

test("4. an app and three passkeys side by side: each of them signs in, and the account has a second factor until the last one goes", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "pk-side-by-side", { mfaRequired: false });
  const held = [await another(o.session, "One"), await another(o.session, "Two"), await another(o.session, "Three")];
  assert.deepEqual((await list(o.session)).passkeys.map((p) => p.name).sort(), ["One", "Three", "Two"]);
  const has = async () => (await rows<{ has: boolean }>(org.tenantId, "SELECT user_has_second_factor($1, $2) AS has", [org.tenantId, o.userId]))[0].has;

  // Each sign-in below checks first that the password alone gives a challenge and no session.
  await mfaLogin(A, org.slug, o.email, o.password, o.secret);
  for (const { d } of held) await passkeyLogin(org, d);
  assert.equal((await A.inject({ method: "DELETE", url: "/me/mfa", headers: sess(await passkeyLogin(org, held[0].d), false) })).statusCode, 204);
  for (const { d, passkey } of held) {
    assert.equal(await has(), true, `before ${passkey.name} goes`);
    assert.equal((await remove(await passkeyLogin(org, d), passkey.id)).statusCode, 204);
    await d.close();
  }
  assert.equal(await has(), false);
  assert.equal((await loginSession(A, org.slug, o.email, o.password)).scope, "full", "the password is enough again");
});

test("6, 7, 8. removing one of several passkeys needs fresh step-up, and ends the sessions that used it, with their grants, and no other", async () => {
  const { org, s, passkey: first, codes, d } = await passkeyOwner("pk-remove-one"); // requires a second factor
  await giveProduct(org);
  const { d: tablet, passkey: second } = await another(s, "Tablet");
  const product = async (on: Device) => {
    await toSignIn(on, { scope: "openid offline_access", prompt: "consent" });
    await passkeyOnPage(on, org);
    await press(on, "Continue");
    return (await tokensAtProduct(on)).refresh_token;
  };
  const [kept, ended] = [await product(d), await product(tablet)];
  await tablet.page.goto(`${ORIGIN}/healthz`);
  const other = await passkeyLogin(org, tablet);

  advance(301);
  expectError(await remove(s, second.id), 403, "step_up_required");
  assert.deepEqual(must((await auditOf(org.tenantId)).findLast((e) => e.action === "auth.step_up.required")).metadata, { action: "mfa.passkey.remove" });
  assert.equal((await list(s)).passkeys.length, 2);
  await d.page.goto(`${ORIGIN}/healthz`);
  assert.equal((await stepUpWith(s, await d.get(must((await stepUpOptions(s)).passkey_options)))).statusCode, 200);
  expectError(await remove({ ...s, csrf: "wrong" }, second.id), 403, "csrf_failed");
  expectError(await remove(s, "00000000-0000-4000-8000-000000000000"), 404, "not_found");
  expectError(await remove(s, "not-an-id"), 400, "invalid_request");
  await signOptions(org.slug, await ownerPassword(org)); // a sign-in half done
  assert.equal(await openChallenges(org.tenantId, s.userId), 1);

  const res = await remove(s, second.id);
  assert.deepEqual([res.statusCode, res.body], [204, ""]);
  assert.deepEqual((await list(s)).passkeys.map((p) => p.id), [first.id]);
  assert.equal(await openChallenges(org.tenantId, s.userId), 0);
  assert.equal(await isAlive(A, other.cookie), false);
  assert.equal((await sessionRow(org.tenantId, other.sessionId)).revoked_reason, "mfa_removed");
  assert.equal((await refresh(ended)).json<OAuthError>().error, "invalid_grant");
  assert.equal((await refresh(kept)).statusCode, 200);
  assert.equal(await isAlive(A, s.cookie), true);
  await A.backgroundIdle();
  assert.equal(mailsTo(org.ownerEmail, "passkey_removed"), 1);
  assert.deepEqual(await removals(org.tenantId), [["success", "passkey", second.id, { last: false, sessions_ended: 2 }]]);
  // The recovery codes stay.
  assert.equal((await verify(A, org.slug, await ownerPassword(org), { recovery_code: codes[0] })).statusCode, 200);

  // The last one, while the organisation asks for a second factor.
  expectError(await remove(s, first.id), 403, "mfa_required_by_policy");
  assert.deepEqual((await removals(org.tenantId))[1], ["failure", "passkey", first.id, { reason: "policy" }]);
  assert.deepEqual((await list(s)).passkeys.map((p) => p.id), [first.id]);
  await d.close();
  await tablet.close();
});

test("removing the passkey that this session was signed in with ends this session too, when another factor remains", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-remove-own");
  const { d: tablet, passkey: second } = await another(s, "Tablet");
  const two = await passkeyLogin(org, tablet);
  assert.equal((await remove(s, passkey.id)).statusCode, 204);
  assert.equal(await isAlive(A, s.cookie), false);
  assert.deepEqual([await isAlive(A, two.cookie), (await list(two)).passkeys.map((p) => p.id)], [true, [second.id]]);
  expectError(await remove(two, passkey.id), 404, "not_found");
  await d.close();
  await tablet.close();
});

test("7, 8. removing the last second factor: the recovery codes go, the other sessions end, and this one keeps what its password gives", async () => {
  const { org, s, passkey, codes, d } = await passkeyOwner("pk-remove-last", { mfaRequired: false });
  await addUser(A, sentA, s, org.slug, "colleague@pk-remove-last.test", "member");
  expectError(await remove(await loginSession(A, org.slug, "colleague@pk-remove-last.test", ALT_PW), passkey.id), 404, "not_found");
  assert.equal((await list(s)).passkeys.length, 1, "a colleague's request removes nothing");
  const two = await passkeyLogin(org, d);
  assert.equal((await remove(s, passkey.id)).statusCode, 204);
  assert.deepEqual([await isAlive(A, s.cookie), await isAlive(A, two.cookie)], [true, false]);
  const kept = await sessionRow(org.tenantId, s.sessionId);
  assert.deepEqual([kept.auth_methods, kept.passkey_ids, kept.mfa_verified_at], [["pwd"], [], null]);
  assert.deepEqual(await rows(org.tenantId, "SELECT 1 FROM recovery_codes WHERE user_id = $1", [s.userId]), []);
  assert.deepEqual(await removals(org.tenantId), [["success", "passkey", passkey.id, { last: true, sessions_ended: 1 }]]);
  assert.equal((await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword)).scope, "full", "the password is enough again");
  assert.equal(codes.length, 10);
  await d.close();
});

test("an account without a password keeps a passkey that works", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-remove-only", { mfaRequired: false });
  const { d: tablet, passkey: second } = await another(s, "Tablet");
  const res = await removePassword(s);
  assert.equal(res.statusCode, 200, res.body);
  const now = await whoAmI(A, must(cookieFrom(res.headers["set-cookie"], "sid")));
  // The other one is disabled: it signs nobody in, so it does not count. It may go itself.
  await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = now() WHERE id = $1", [second.id]);
  expectError(await remove(now, passkey.id), 409, "passkey_required");
  assert.deepEqual(await removals(org.tenantId), [["failure", "passkey", passkey.id, { reason: "passkey_required" }]]);
  assert.equal((await remove(now, second.id)).statusCode, 204);
  expectError(await remove(now, passkey.id), 409, "passkey_required");
  assert.deepEqual((await list(now)).passkeys.map((p) => p.id), [passkey.id]);
  await d.close();
  await tablet.close();
});

test("removals that meet another request: two at once leave one passkey, and a session that has ended removes nothing", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-remove-overlap-two", { mfaRequired: false });
  const { d: tablet, passkey: second } = await another(s, "Tablet");
  const now = await whoAmI(A, must(cookieFrom((await removePassword(s)).headers["set-cookie"], "sid")));
  // The password is gone, and each request would leave the other passkey.
  let held = holdStatement(/DELETE FROM webauthn_credentials/);
  const one = remove(now, second.id);
  let two: Promise<Res>;
  try {
    await held.reachedBy(one);
    two = remove(now, passkey.id);
    assert.equal(await blockedOrDone(two), "blocked", "the second waits for the first");
  } finally { held.release(); }
  assert.equal((await one).statusCode, 204);
  expectError(await two, 409, "passkey_required");
  assert.equal((await stored(org.tenantId, s.userId)).length, 1);

  held = holdStatement(/SELECT 1 FROM users .* FOR NO KEY UPDATE/);
  const waiting = remove(now, passkey.id);
  try {
    await held.reachedBy(waiting);
    assert.equal((await A.inject({ method: "POST", url: "/auth/logout", headers: sess(now, false) })).statusCode, 204);
  } finally { held.release(); }
  expectError(await waiting, 401, "unauthenticated");
  assert.equal((await stored(org.tenantId, s.userId)).length, 1);
  await d.close();
  await tablet.close();
});

// ---------- the account pages (contract sections 6.3, 6.4) ----------

/** Contract sections 2.9 and 6.5: a page's headers, and its one script or none. */
function pageRule(res: { headers: Record<string, unknown>; body: string }, script: boolean): void {
  assert.deepEqual(["content-security-policy", "cache-control", "x-content-type-options", "referrer-policy"].map((h) => res.headers[h]),
    [script ? PASSKEY_CSP : PAGE_CSP, "no-store", "nosniff", "same-origin"]);
  assert.deepEqual((res.body.match(/<script[^]*?<\/script>|<script/g) ?? []).map((t) => t.replace('defer=""', "defer")),
    script ? ['<script src="/signin/passkey.js" defer></script>'] : []);
  assert.doesNotMatch(res.body, /<[^>]*\son[a-z]+\s*=|javascript:/i);
}
const says = async (d: Device, sentence: string) => { assert.equal(await d.page.getByText(sentence).count(), 1, `${sentence}\n${await d.page.content()}`); };
const LIST = "Your passkeys";
const CONFIRM = "Confirm it's you";

test("22, 27. the account pages in the browser: add, confirm, remove the password, rename, remove, and signed out with the passkey that went", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-account", mfaRequired: false });
  const userId = await giveProduct(org);
  const d = await device();
  const complaints: string[] = [];
  d.page.on("pageerror", (e) => { complaints.push(e.message); });
  d.page.on("console", (m) => { if (m.type() === "error" && !/status of 40[13]/.test(m.text())) complaints.push(m.text()); });
  const open = async () => { const res = must(await d.page.goto(`${ORIGIN}/account/passkeys`)); return { status: res.status(), headers: res.headers(), body: await d.page.content() }; };
  await toSignIn(d);
  await passwordOnPage(d, org);

  // The first passkey: the password was checked just now. The recovery codes, once, and back to the list.
  const empty = await open();
  assert.deepEqual([empty.status, await d.page.title()], [200, LIST]);
  pageRule(empty, false);
  assert.equal(await d.page.getByLabel("Your password").count(), 0);
  assert.equal(await d.page.getByRole("button", { name: "Remove password" }).count(), 0, "no passkey to sign in with yet");
  await d.page.getByLabel("Name for the new passkey").fill("Phone");
  const adding = await press(d, "Add a passkey");
  assert.deepEqual([adding.status, await d.page.title()], [200, "Add a passkey"]);
  pageRule(adding, true);
  const codes = await press(d, "Continue");
  assert.deepEqual([codes.status, await d.page.title(), await d.page.locator(".codes li").count()], [200, "Your recovery codes", 10]);
  pageRule(codes, false);
  await Promise.all([d.page.waitForEvent("load"), d.page.getByRole("link", { name: "Back to your passkeys" }).click()]);
  assert.equal(await d.page.title(), LIST);
  const item = (name: string) => d.page.getByRole("listitem").filter({ has: d.page.getByText(name, { exact: true }) });
  assert.equal(await item("Phone").count(), 1);
  const day = clock().toISOString().slice(0, 10);
  assert.ok((await item("Phone").innerText()).includes(`Added ${day}. Not used yet.`));

  // The same authenticator is refused by the browser itself.
  await press(d, "Add a passkey");
  assert.equal((await press(d, "Continue")).status, 401);
  await says(d, "That passkey could not be added.");

  // Six minutes later: the step-up page first. Refused, then confirmed with the passkey.
  advance(301);
  const confirm = await press(d, "Remove password");
  assert.deepEqual([confirm.status, await d.page.title()], [403, CONFIRM]);
  pageRule(confirm, true);
  assert.deepEqual([await d.page.getByLabel(/code/i).count(), await d.page.getByRole("button", { name: "Use a passkey" }).count()], [0, 1], "no app, and no recovery codes here");
  await d.verifiesUser(false);
  assert.equal((await press(d, "Use a passkey")).status, 401);
  await says(d, "That did not work.");
  await d.verifiesUser(true);
  const confirmed = await press(d, "Use a passkey");
  assert.deepEqual([confirmed.status, await d.page.title()], [200, LIST]);
  await says(d, "Confirmed. You can make the change now.");
  assert.ok((await item("Phone").innerText()).includes(`Last used ${day}.`));
  const old = must((await d.context.cookies()).find((c) => c.name === "sid")).value;
  const gone = await press(d, "Remove password");
  assert.equal(gone.status, 200);
  pageRule(gone, false);
  await says(d, "Your password has been removed.");
  assert.equal(await d.page.getByRole("button", { name: "Remove password" }).count(), 0);
  assert.equal((await userRow(org.tenantId, userId)).password_hash, null);
  assert.equal(await isAlive(A, old), false, "the session has a new cookie");

  // A second passkey, on another authenticator, and a name that is not HTML.
  await d.cdp.send("WebAuthn.clearCredentials", { authenticatorId: d.authenticatorId });
  await d.page.getByLabel("Name for the new passkey").fill("Tablet");
  await press(d, "Add a passkey");
  assert.equal((await press(d, "Continue")).status, 200);
  await says(d, "Passkey added.");
  assert.deepEqual((await stored(org.tenantId, userId)).map((p) => p.name), ["Phone", "Tablet"]);
  const within = async (name: string, button: string) => {
    const [res] = await Promise.all([
      d.page.waitForResponse((r) => r.request().isNavigationRequest()), d.page.waitForEvent("load"),
      item(name).getByRole("button", { name: button, exact: true }).click(),
    ]);
    return { status: res.status(), headers: res.headers(), body: await d.page.content() };
  };
  await item("Tablet").getByLabel("New name").fill("<b>Tablet</b> & \"more\"");
  assert.equal((await within("Tablet", "Rename")).status, 200);
  await says(d, "Name changed.");
  assert.deepEqual([await item("<b>Tablet</b> & \"more\"").count(), await d.page.locator("b").count()], [1, 0]);

  // This session was signed in with the first one, on the way.
  const out = await within("Phone", "Remove");
  assert.deepEqual([out.status, await d.page.title()], [200, "Signed out"]);
  pageRule(out, false);
  await says(d, "Passkey removed. You have been signed out, because this session was signed in with it.");
  assert.equal((await d.context.cookies()).find((c) => c.name === "sid"), undefined);
  assert.equal((await open()).status, 401);
  await says(d, "You are not signed in.");
  assert.deepEqual(complaints, []);
  await d.close();
});

/** The account pages of one session, at the routes. */
const account = (s: Signed | null) => {
  const cookie: Record<string, string> = s ? { cookie: `sid=${s.cookie}` } : {};
  const get = (): Promise<Res> => A.inject({ method: "GET", url: "/account/passkeys", headers: cookie });
  return {
    get,
    /** A form with the token of the session's own page, or, when it may not have the page, the one it would have. */
    post: async (path: string, form: Record<string, string> = {}, headers: Record<string, string> = {}): Promise<Res> => {
      const own = async (x: Signed) => x.scope === "full" ? csrfOf(await get()) : computeCsrfToken(testConfig().keys.csrfSecret, `account:${x.sessionId}`);
      const csrf: Record<string, string> = s && !Object.hasOwn(form, "csrf") ? { csrf: await own(s) } : {};
      return A.inject({
        method: "POST", url: `/account/${path}`, headers: { origin: ORIGIN, "content-type": "application/x-www-form-urlencoded", ...cookie, ...headers },
        payload: new URLSearchParams({ ...csrf, ...form }).toString(),
      });
    },
  };
};
const headingOf = (res: Res): string => titleOf(res).replace("&#39;", "'");
const shows = (res: Res, status: number, title: string, sentence: string, script = false): void => {
  assert.deepEqual([res.statusCode, headingOf(res), res.body.includes(sentence)], [status, title, true], res.body);
  pageRule(res, script);
};

test("the account pages need a full session, and every form its own token and the service's Origin", async () => {
  const { org, s, passkey, d } = await passkeyOwner("pk-account-guard");
  const two = await passkeyLogin(org, d);
  const strict = await createOrg(A, sentA, { slug: "pk-account-enroll" });
  const enrolling = await loginSession(A, strict.slug, strict.ownerEmail, strict.ownerPassword);
  assert.equal(enrolling.scope, "enroll_only");
  const forms = [`passkeys/${passkey.id}/rename`, `passkeys/${passkey.id}/remove`, "passkeys/add", "passkeys/register", "password/remove", "step-up"];

  shows(await account(null).get(), 401, "Account", "You are not signed in.");
  shows(await account(enrolling).get(), 403, "Account", "Set up a second factor first.");
  const before = await list(s);
  const page = await account(s).get();
  shows(page, 200, LIST, "First");
  const other = csrfOf(await account(two).get());
  assert.notEqual(other, csrfOf(page));
  for (const path of forms) {
    shows(await account(null).post(path), 401, "Account", "You are not signed in.");
    shows(await account(enrolling).post(path), 403, "Account", "Set up a second factor first.");
    for (const [form, headers] of [
      [{ csrf: "" }, {}], [{ csrf: other }, {}], [{ csrf: s.csrf }, {}], [{}, { origin: "https://elsewhere.example" }],
    ] as Array<[Record<string, string>, Record<string, string>]>) {
      shows(await account(s).post(path, { name: "Changed", ...form }, headers), 403, "Account", "This form could not be accepted.");
    }
  }
  // The page's token is not the JSON API's.
  expectError(await remove({ ...s, csrf: csrfOf(page) }, passkey.id), 403, "csrf_failed");
  assert.deepEqual(await list(s), before);
  assert.equal((await account(s).post("step-up", { code: "1".repeat(20_000) })).statusCode, 413);
  await d.close();
});

test("the account pages say what is wrong: the password, the name, the limit, the policy, and an account that keeps a passkey", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-account-said", mfaRequired: false });
  const plain = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  advance(601);
  // The first second factor needs the password again.
  assert.match((await account(plain).get()).body, /type="password"/);
  shows(await account(plain).post("passkeys/add", { name: "Key" }), 403, LIST, "Enter your password to continue.");
  shows(await account(plain).post("passkeys/add", { name: "Key", password: "not-the-password-at-all" }), 401, LIST, "That password is not right.");
  shows(await account(plain).post("passkeys/add", { name: "x".repeat(65), password: org.ownerPassword }), 400, LIST, "Give the passkey a name of 1 to 64 characters.");
  shows(await account(plain).post("passkeys/add", { name: "\"><script>alert(1)</script>", password: org.ownerPassword }), 200, "Add a passkey",
    'name="name" value="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"', true);
  assert.doesNotMatch((await account(plain).get()).body, /type="password"/);
  for (const passkey of ["", "not JSON", "{}"]) shows(await account(plain).post("passkeys/register", { name: "Key", passkey }), 401, LIST, "That passkey could not be added.");
  shows(await account(plain).post("password/remove"), 409, LIST, "Add a passkey first. Without one you could not sign in.");

  // An organisation that asks for a second factor.
  const { org: strict, s, passkey, d } = await passkeyOwner("pk-account-policy");
  shows(await account(s).post(`passkeys/${passkey.id}/remove`), 403, LIST, "Your organisation requires a second factor, so you cannot remove your last one.");
  shows(await account(s).post(`passkeys/${passkey.id}/rename`), 400, LIST, "Give the passkey a name of 1 to 64 characters.");
  shows(await account(s).post("passkeys/00000000-0000-4000-8000-000000000000/remove"), 404, LIST, "That passkey is not on your account.");
  shows(await account(s).post("passkeys/00000000-0000-4000-8000-000000000000/rename", { name: "A name" }), 404, LIST, "That passkey is not on your account.");
  assert.equal((await account(s).post("passkeys/not-an-id/remove")).statusCode, 404);
  await rows(strict.tenantId, "UPDATE webauthn_credentials SET disabled_at = now() WHERE id = $1", [passkey.id]);
  const disabled = await account(s).get();
  shows(disabled, 200, LIST, "First</strong> (disabled)");
  assert.doesNotMatch(disabled.body, /password\/remove/, "a disabled passkey signs nobody in");
  await fill(strict.tenantId, s.userId, 9);
  shows(await account(s).post("passkeys/add", { name: "Eleventh" }), 409, LIST, "You already have 10 passkeys.");
  await d.close();

  // An account without a password.
  const { s: alone, passkey: only, d: phone } = await passkeyOwner("pk-account-only", { mfaRequired: false });
  const now = await whoAmI(A, must(cookieFrom((await removePassword(alone)).headers["set-cookie"], "sid")));
  shows(await account(now).post(`passkeys/${only.id}/remove`), 409, LIST, "Your account has no password, so it keeps at least one passkey.");
  shows(await account(now).post("password/remove"), 409, LIST, "Your account has no password.");
  await phone.close();
});

test("22. the step-up page with the app: a code confirms, a wrong one is said, and the fifth ends the session", async () => {
  const { owner: o } = await orgWithEnrolledOwner(A, sentA, "pk-account-stepup");
  const { d, passkey } = await another(o.session, "Key");
  const page = await account(o.session).get();
  shows(page, 200, LIST, "Authenticator app: set up.");
  advance(301);
  shows(await account(o.session).post(`passkeys/${passkey.id}/remove`), 403, CONFIRM, "Code from your authenticator app", true);
  shows(await account(o.session).post("step-up", { code: freshCode(o.secret) }), 200, LIST, "Confirmed. You can make the change now.");
  shows(await account(o.session).post(`passkeys/${passkey.id}/remove`), 200, LIST, "Passkey removed.");
  // Without a passkey the page has no script. What is not an answer at all is not counted.
  advance(301);
  shows(await account(o.session).post("passkeys/add"), 403, CONFIRM, "Code from your authenticator app");
  for (const form of [{}, { code: "12" }, { recovery_code: "AAAA-AAAA-AAAA-AAAA" }] as Array<Record<string, string>>) {
    shows(await account(o.session).post("step-up", form), 401, CONFIRM, "That did not work.");
  }
  for (let i = 1; i <= 4; i++) shows(await account(o.session).post("step-up", { code: "000000" }), 401, CONFIRM, "That did not work.");
  shows(await account(o.session).post("step-up", { code: "000000" }), 401, "Account", "You are not signed in.");
  assert.equal(await isAlive(A, o.session.cookie), false);
  await d.close();
});

test("26. only the passkey pages carry the script, with their own policy; every other page has none", async () => {
  const { org, s, d } = await passkeyOwner("pk-csp", { mfaRequired: false });
  await giveProduct(org);
  const credentials = { org: org.slug, email: org.ownerEmail, password: org.ownerPassword };
  const at = async () => { const b = new Browser(A, ORIGIN); const { uid, page } = await b.interaction(PRODUCT); return { b, uid, page, csrf: csrfOf(page) }; };
  const page = async (res: Res | Promise<Res>, title: string, script: boolean) => {
    const got = await res;
    assert.equal(headingOf(got), title, got.body);
    pageRule(got, script);
  };

  const x = await at();
  await page(x.page, "Sign in", false);
  await page(x.b.post(`/interaction/${x.uid}/login`, { csrf: x.csrf, ...credentials, password: "not-the-password-at-all" }), "Sign in", false);
  await page(x.b.post(`/interaction/${x.uid}/passkey/start`, { csrf: x.csrf, org: org.slug }), "Sign in with a passkey", true);
  await page(x.b.post(`/interaction/${x.uid}/passkey`, { csrf: x.csrf, org: org.slug }), "Sign in", false);
  await page(x.b.post(`/interaction/${x.uid}/login`, { csrf: x.csrf, ...credentials }), "Second factor", true);
  await page(x.b.get("/interaction/no-such-sign-in"), "Sign-in error", false);

  const other = await orgWithEnrolledOwner(A, sentA, "pk-csp-app");
  const y = await at();
  await page(y.b.post(`/interaction/${y.uid}/login`, { csrf: y.csrf, org: other.org.slug, email: other.org.ownerEmail, password: other.org.ownerPassword }), "Second factor", false);
  const strict = await createOrg(A, sentA, { slug: "pk-csp-enroll" });
  const z = await at();
  await page(z.b.post(`/interaction/${z.uid}/login`, { csrf: z.csrf, org: strict.slug, email: strict.ownerEmail, password: strict.ownerPassword }), "Set up a second factor", false);
  await page(z.b.post(`/interaction/${z.uid}/enroll/passkey/start`, { csrf: z.csrf }), "Add a passkey", true);
  await page(z.b.post(`/interaction/${z.uid}/enroll/start`, { csrf: z.csrf }), "Set up a second factor", false);

  await page(account(s).get(), LIST, false);
  await page(account(s).post("passkeys/add"), "Add a passkey", true);
  advance(301);
  await page(account(s).post("password/remove"), CONFIRM, true);
  await page(account(null).get(), "Account", false);
  await d.close();
});

// ---------- hygiene: the last test, over the whole run of this file ----------

test("29, 30. every stage 4a route succeeded and is in the scanned log; nothing secret and nothing of a passkey is in the log, the audit trail or an email", async () => {
  const table = routeTable(A);
  const logged = capturedLogs().split("\n").filter(Boolean).map((l) => JSON.parse(l) as { msg?: string; req?: { method?: string; url?: string } });
  for (const route of STAGE4A_ROUTES) {
    assert.ok(table.includes(route), `${route} is not served`);
    const [method, pattern] = route.split(" ") as [string, string];
    const shape = new RegExp(`^${pattern.replace(/\./g, "\\.").replace(/:[A-Za-z]+/g, "[^/?]+")}(\\?.*)?$`);
    assert.ok(answered.some((r) => r.method === method && shape.test(r.url) && r.status >= 200 && r.status < 400), `${route} never succeeded in this run`);
    assert.ok(logged.some((l) => l.msg === "incoming request" && l.req?.method === method && shape.test(l.req.url ?? "")), `the scanned log has no ${route}`);
  }

  const secrets = new Map<string, string>();
  const add = (value: string, kind: string): void => { if (value.length >= 16) secrets.set(value, kind); };
  const interactions = new Set(answered.flatMap((r) => [...r.url.matchAll(/\/(?:interaction|oidc\/auth)\/([A-Za-z0-9_-]{10,})/g)].map((m) => m[1])));
  for (const v of seen.passwords) add(v, "password");
  for (const v of seen.tokens) add(v, "token");
  for (const v of seen.cookies) if (!interactions.has(v)) add(v, "cookie");
  for (const v of seen.recoveryCodes) for (const form of [v, v.replaceAll("-", "")]) add(form, "recovery code");
  // What the browser was given and what it made, by name, wherever it is in the JSON.
  const PARTS = new Set(["challenge", "id", "rawId", "clientDataJSON", "attestationObject", "authenticatorData", "publicKey", "signature", "userHandle"]);
  const parts = (value: unknown): void => {
    if (typeof value !== "object" || value === null) return;
    for (const [name, v] of Object.entries(value)) {
      if (typeof v === "string" && PARTS.has(name)) add(v, `passkey ${name}`);
      else if (name !== "rp") parts(v);
    }
  };
  parts(exchanged);
  // And what is stored of it, in every form it might be written in.
  const tenants = (await pool.query<{ id: string }>("SELECT id FROM tenants")).rows;
  let audit = "";
  for (const { id } of tenants) {
    const kept = [
      ...(await rows<{ v: Buffer }>(id, "SELECT challenge AS v FROM webauthn_challenges WHERE tenant_id = $1", [id])).map((r) => ({ ...r, kind: "challenge" })),
      ...(await rows<{ v: Buffer }>(id, "SELECT credential_id AS v FROM webauthn_credentials WHERE tenant_id = $1", [id])).map((r) => ({ ...r, kind: "credential id" })),
      ...(await rows<{ v: Buffer }>(id, "SELECT public_key AS v FROM webauthn_credentials WHERE tenant_id = $1", [id])).map((r) => ({ ...r, kind: "public key" })),
    ];
    for (const { v, kind } of kept) for (const form of ["hex", "base64", "base64url"] as const) add(v.toString(form), kind);
    for (const r of await rows<{ j: string }>(id, "SELECT row_to_json(a)::text AS j FROM audit_events a WHERE tenant_id = $1", [id])) audit += `${r.j}\n`;
  }
  const kinds = new Set(secrets.values());
  for (const kind of ["password", "token", "cookie", "recovery code", "challenge", "credential id", "public key", "passkey attestationObject", "passkey clientDataJSON", "passkey id"]) {
    assert.ok(kinds.has(kind), `no ${kind} is looked for`);
  }
  const emails = JSON.stringify(allSent.flat().filter((mail) => !["verify", "invite", "password_reset"].includes(mail.kind)));
  assert.ok(emails.includes("passkey_added") && audit.includes('"action":"mfa.passkey.register"'));
  const leaksIn = (where: string, text: string): string[] => [...secrets].filter(([value]) => text.includes(value)).map(([, kind]) => `${kind} in ${where}`);
  assert.equal(leaksIn("a probe", JSON.stringify([...secrets.keys()])).length, secrets.size, "the scan can see");
  assert.deepEqual([...new Set([...leaksIn("the log", capturedLogs()), ...leaksIn("the audit trail", audit), ...leaksIn("an email", emails)])], []);
});
