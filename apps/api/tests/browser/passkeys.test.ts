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
  PRODUCT.redirect = `${await website("Back at the product")}/cb`;
  await runKeysCommand(["init"], cfg);
  await runAppCommand(["create", "--key", PRODUCT.key, "--name", "Product", "--type", "public", "--redirect-uri", PRODUCT.redirect], cfg);
  await runAppCommand(["role", "add", "--app", PRODUCT.key, "--role", "member"], cfg);
  ({ app: A, sent: sentA, origin: ORIGIN } = await serviceAt("localhost"));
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
  assert.equal(await row(), 1);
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
  await held.reachedBy(first);
  try { wrongFactor(await send(one)); } finally { held.release(); }
  assert.equal((await first).statusCode, 200);

  // A later use of the same passkey finishes first.
  const [slow, quick] = [await start(), await start()];
  held = holdStatement(complete);
  first = send(slow);
  await held.reachedBy(first);
  try { assert.equal((await send(quick)).statusCode, 200); } finally { held.release(); }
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
    await held.reachedBy(first);
    try { await remove(); } finally { held.release(); }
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
  await held.reachedBy(waiting);
  try { await rows(org.tenantId, "UPDATE webauthn_credentials SET disabled_at = now() WHERE id = $1", [passkey.id]); } finally { held.release(); }
  wrongFactor(await waiting);
  expectError(await regenerate(s), 403, "step_up_required");
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.step_up", "failure", "overtaken"), 1);
  await d.close();
});

// ---------- the sign-in pages: adding a passkey, and using one after the password ----------

const PASSKEY_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'";
const PAGE_CSP = "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'";

/** The product, for the organisation and its owner. Gives the owner's id. */
async function giveProduct(org: Org): Promise<string> {
  await runAppCommand(["enable", "--slug", org.slug, "--app", PRODUCT.key], testConfig({ MIGRATION_DATABASE_URL: ownerUrl.toString() }));
  const userId = await userIdByEmail(org.tenantId, org.ownerEmail);
  await rows(org.tenantId,
    "INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key) SELECT $1, $2, id, 'member' FROM applications WHERE key = $3",
    [org.tenantId, userId, PRODUCT.key]);
  return userId;
}
/** The browser follows the product's link to the sign-in page. */
const toSignIn = (d: Device, over: Record<string, string> = {}) => d.page.goto(ORIGIN + new Browser(A, ORIGIN).authUrl(PRODUCT, over));
/** The owner's password on the sign-in page. */
async function passwordOnPage(d: Device, org: Org) {
  await d.page.getByLabel("Organisation").fill(org.slug);
  await d.page.getByLabel("Email").fill(org.ownerEmail);
  await d.page.getByLabel("Password").fill(org.ownerPassword);
  return press(d, "Sign in");
}
/** The browser is back at the product: the tokens it gets there. */
async function tokensAtProduct(d: Device) {
  assert.equal(await d.page.title(), "Back at the product");
  return tokensFor(A, ORIGIN, PRODUCT, must(new URL(d.page.url()).searchParams.get("code")));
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
