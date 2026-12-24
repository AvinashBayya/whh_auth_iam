// Stage 1 audit, M-4: every failed login runs exactly one Argon2id verification, whatever the
// reason it failed, so that the time a refusal takes says nothing about why it was refused.
//
// Stage 1 acceptance test 9 checks that the answers are identical but could only say "it took at
// least 3 ms" about the verification, and it has no inactive organisation among its cases. Here
// the verifications are counted, directly, at the password library.
//
// To count them, the library's verify() is wrapped BEFORE anything else in this process loads
// it. Static imports are hoisted above all other code, so everything that imports the library,
// directly or not, is imported dynamically below the wrapper.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import type { ApiError } from "./helpers.ts";

const argon2 = createRequire(import.meta.url)("@node-rs/argon2") as { verify: (...args: unknown[]) => Promise<boolean> };
const nativeVerify = argon2.verify;
let verifications = 0;
argon2.verify = (...args: unknown[]) => {
  verifications++;
  return nativeVerify(...args);
};

const { pool } = await import("../src/db/tenant-db.ts");
const { runRecoverOwner } = await import("../src/cli/recover-owner.ts");
const { createDummyHash, hashPassword, loadBlocklist, verifyPassword } = await import("../src/security/passwords.ts");
const { addUser, ALT_PW, createOrg, json, login, loginSession, testConfig } = await import("./helpers.ts");
const { clock, closeApps, enroll, makeApp, passwordStep, rows, userIdByEmail } = await import("./stage2.helpers.ts");

type Shared = import("./stage2.helpers.ts").Shared;
type Res = import("./stage2.helpers.ts").Res;

const WRONG_PW = "wrong-password-never-right-83521";
let shared: Shared;

before(async () => {
  shared = { blocklist: loadBlocklist(), dummyHash: await createDummyHash(testConfig().argon2) };
});

after(async () => {
  await closeApps();
  await pool.end();
});

test("M-4 (the counter counts): one call of verifyPassword is one Argon2id verification", async () => {
  const hash = await hashPassword(ALT_PW, testConfig().argon2);
  const start = verifications;
  assert.equal(await verifyPassword(hash, ALT_PW), true);
  assert.equal(verifications - start, 1);
  assert.equal(await verifyPassword(hash, WRONG_PW), false);
  assert.equal(verifications - start, 2);
});

test("M-4: every kind of failed login runs exactly one Argon2id verification and gets the identical answer, an inactive organisation included", { timeout: 120_000 }, async () => {
  const { app: L, sent } = await makeApp(shared, { RL_LOGIN_FAILS_PER_ACCOUNT: "3" });
  const org = await createOrg(L, sent, { slug: "m4-org", mfaRequired: false });
  const owner = await loginSession(L, org.slug, org.ownerEmail, org.ownerPassword);
  for (const email of ["disabled@m4-org.test", "locked@m4-org.test", "flagged@m4-org.test", "pending@m4-org.test"]) {
    await addUser(L, sent, owner, org.slug, email, "member");
  }
  const set = (email: string, sql: string) => rows(org.tenantId, `UPDATE users SET ${sql} WHERE tenant_id = $1 AND email = $2`, [org.tenantId, email]);
  await set("disabled@m4-org.test", "status = 'disabled'");
  await set("locked@m4-org.test", "locked_until = now() + interval '10 minutes'");
  await set("flagged@m4-org.test", "password_reset_required_at = now()"); // ten wrong codes in a row (review finding 2)
  await set("pending@m4-org.test", "status = 'invited'");

  const dormant = await createOrg(L, sent, { slug: "m4-dormant", mfaRequired: false });
  await pool.query("UPDATE tenants SET status = 'suspended' WHERE id = $1", [dormant.tenantId]);

  // An owner whose password was cleared by `iam recover-owner` (review finding 8).
  const lost = await createOrg(L, sent, { slug: "m4-lost" });
  await enroll(L, await loginSession(L, lost.slug, lost.ownerEmail, lost.ownerPassword));
  await runRecoverOwner({ slug: lost.slug }, testConfig({ DEPLOYMENT_MODE: "local" }), clock);

  const cases: Array<[what: string, slug: string, email: string, password: string]> = [
    ["an organisation that does not exist", "no-such-org", "someone@nowhere.test", WRONG_PW],
    ["an inactive organisation, with the right password", dormant.slug, dormant.ownerEmail, dormant.ownerPassword],
    ["an unknown user", org.slug, "nobody@m4-org.test", WRONG_PW],
    ["a disabled user, with the right password", org.slug, "disabled@m4-org.test", ALT_PW],
    ["a user who has not finished setting up, with the right password", org.slug, "pending@m4-org.test", ALT_PW],
    ["a locked account, with the right password", org.slug, "locked@m4-org.test", ALT_PW],
    ["a password that is being treated as compromised, and is right", org.slug, "flagged@m4-org.test", ALT_PW],
    ["an account whose password was cleared by owner recovery", lost.slug, lost.ownerEmail, lost.ownerPassword],
    ["a wrong password", org.slug, org.ownerEmail, WRONG_PW],
  ];

  const answers: Array<{ what: string; status: number; body: string; headers: Record<string, unknown> }> = [];
  for (const [what, slug, email, password] of cases) {
    const start = verifications;
    const res: Res = await L.inject({
      method: "POST", url: `/t/${slug}/auth/login`, remoteAddress: "203.0.113.50", headers: json, payload: { email, password },
    });
    assert.equal(verifications - start, 1, `${what}: ${String(verifications - start)} Argon2id verifications, expected exactly 1`);
    const headers: Record<string, unknown> = { ...res.headers };
    delete headers.date;
    answers.push({ what, status: res.statusCode, body: res.body, headers });
  }
  for (const a of answers) {
    assert.equal(a.status, 401, a.what);
    assert.equal(a.body, answers[0].body, a.what);
    assert.deepEqual(a.headers, answers[0].headers, a.what);
  }
  assert.equal((JSON.parse(answers[0].body) as ApiError).error.code, "invalid_credentials");

  // The third wrong password in a row is the one that locks the account. Still exactly one.
  for (const nth of ["second", "third"]) {
    const start = verifications;
    assert.equal((await login(L, org.slug, org.ownerEmail, WRONG_PW)).statusCode, 401);
    assert.equal(verifications - start, 1, `the ${nth} wrong password`);
  }
  assert.ok((await rows<{ locked_until: Date | null }>(org.tenantId, "SELECT locked_until FROM users WHERE id = $1 AND tenant_id = $2", [owner.userId, org.tenantId]))[0].locked_until);

  // For comparison, the logins that are not refused also verify once: the right password with no
  // second factor, and the right password that still needs a second factor.
  const mateId = await userIdByEmail(org.tenantId, "locked@m4-org.test");
  await rows(org.tenantId, "UPDATE users SET locked_until = NULL WHERE id = $1 AND tenant_id = $2", [mateId, org.tenantId]);
  let start = verifications;
  assert.equal((await login(L, org.slug, "locked@m4-org.test", ALT_PW)).statusCode, 200);
  assert.equal(verifications - start, 1, "a successful login");
  const second = await createOrg(L, sent, { slug: "m4-second" });
  await enroll(L, await loginSession(L, second.slug, second.ownerEmail, second.ownerPassword));
  start = verifications;
  await passwordStep(L, second.slug, second.ownerEmail, second.ownerPassword);
  assert.equal(verifications - start, 1, "a password step that goes on to the second factor");
});
