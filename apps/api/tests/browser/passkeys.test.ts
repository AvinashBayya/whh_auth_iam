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
  cookieFrom, createOrg, loginSession, must, testConfig, whoAmI, type App, type Org, type RecoveryCodes, type SentMail, type SessionAnswer, type Signed,
} from "../helpers.ts";
import { Device, exchanged, type Json } from "../passkey.browser.ts";
import {
  advance, allSent, answered, auditOf, blockedOrDone, capturedLogs, clock, closeApps, countAudit, expectError, freshCode, hasAudit, holdStatement, isAlive,
  makeApp, mfaLogin, orgWithEnrolledOwner, rows, seen, sess, stepUp, type Res, type Shared,
} from "../stage2.helpers.ts";
import { Browser, csrfOf, readIdToken, titleOf, tokensFor, type Client } from "../stage3.browser.ts";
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
  const again = await loginAgain(org, s.userId);
  for (let i = 0; i < 2; i++) expectError(await register(again, made, "Again", strict), 401, "mfa_verification_failed");
  const res = await register(again, made, "Again", strict);
  expectError(res, 429, "rate_limited");
  assert.ok(Number(res.headers["retry-after"]) > 0);
  await d.close();
});

/** A new session of a user whose second factor is a passkey, made in the database: sign-in with a passkey comes later in this file. */
async function loginAgain(org: Org, userId: string): Promise<Signed> {
  const token = randomBytes(32).toString("base64url");
  await rows(org.tenantId,
    `INSERT INTO sessions (tenant_id, user_id, token_hash, scope, auth_methods, mfa_verified_at, idle_expires_at, absolute_expires_at)
     VALUES ($1, $2, sha256(convert_to($3, 'UTF8')), 'full', '{pwd,passkey}', $4, now() + interval '1 hour', now() + interval '1 hour')`,
    [org.tenantId, userId, token, clock()]);
  return whoAmI(A, token);
}

test("registration that meets another request: one response is stored once, and a session that has ended stores nothing", async () => {
  const org = await createOrg(A, sentA, { slug: "pk-overlap", mfaRequired: false });
  const login = () => loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const lock = /SELECT 1 FROM users .* FOR NO KEY UPDATE/;
  const d = await device();

  // The session signs out after the response was verified and before it is stored.
  const leaving = await login();
  const lost = await d.create(await optionsOf(leaving));
  let held = holdStatement(lock);
  const stopped = register(leaving, lost);
  await held.reachedBy(stopped);
  assert.equal((await A.inject({ method: "POST", url: "/auth/logout", headers: sess(leaving, false) })).statusCode, 204);
  held.release();
  expectError(await stopped, 401, "unauthenticated");
  assert.deepEqual(await stored(org.tenantId, leaving.userId), []);
  assert.equal(mailsTo(org.ownerEmail, "passkey_added"), 0);

  // The same response twice: the first has used the challenge up when the second comes.
  const [s, other] = [await login(), await login()];
  const [made, second] = [await d.create(await optionsOf(s)), await (await device()).create(await optionsOf(other))];
  held = holdStatement(lock);
  const waiting = register(s, made);
  await held.reachedBy(waiting);
  try {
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

// ---------- registration on the sign-in pages ----------

const PASSKEY_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'";
const PAGE_CSP = "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'";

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
  await runAppCommand(["enable", "--slug", org.slug, "--app", PRODUCT.key], testConfig({ MIGRATION_DATABASE_URL: ownerUrl.toString() }));
  const userId = (await rows<{ id: string }>(org.tenantId, "SELECT id FROM users WHERE tenant_id = $1", [org.tenantId]))[0].id;
  await rows(org.tenantId,
    "INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key) SELECT $1, $2, id, 'member' FROM applications WHERE key = $3",
    [org.tenantId, userId, PRODUCT.key]);

  const script = await A.inject({ method: "GET", url: "/signin/passkey.js" });
  assert.deepEqual([script.statusCode, script.headers["content-type"], script.headers["cache-control"], script.headers["x-content-type-options"]],
    [200, "text/javascript; charset=utf-8", "no-store", "nosniff"]);
  assert.ok(script.body.split("\n").length <= 40, "a short script");

  const d = await device();
  const complaints: string[] = [];
  d.page.on("pageerror", (e) => { complaints.push(e.message); });
  d.page.on("console", (m) => { if (m.type() === "error" && !m.text().includes("status of 401")) complaints.push(m.text()); });
  await d.page.goto(ORIGIN + new Browser(A, ORIGIN).authUrl(PRODUCT));
  await d.page.getByLabel("Organisation").fill(org.slug);
  await d.page.getByLabel("Email").fill(org.ownerEmail);
  await d.page.getByLabel("Password").fill(org.ownerPassword);
  const choice = await press(d, "Sign in");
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
  assert.equal(await d.page.title(), "Back at the product");
  const back = new URL(d.page.url());
  const code = must(back.searchParams.get("code"));
  const { claims } = await readIdToken(A, ORIGIN, (await tokensFor(A, ORIGIN, PRODUCT, code)).id_token);
  assert.deepEqual([claims.sub, claims.amr, claims.acr], [userId, ["pwd", "hwk", "user", "mfa"], "urn:whh:acr:mfa"]);
  assert.deepEqual(complaints, []);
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
