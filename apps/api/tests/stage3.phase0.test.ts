// Stage 3, phase 0: the fixes carried over from the fourth review of stage 2 (R4-1 to R4-3) and
// from the stage 1 audit (M-5, trusted proxies). Real PostgreSQL, runtime role iam_app.
//
// Each test was written before the change it checks and was run against the code as it was.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { ORIGIN, testConfig, type App, type SentMail } from "./helpers.ts";
import {
  auditOf, closeApps, countAudit, expectError, makeApp, orgWithEnrolledOwner, passwordStep, rows, verify, wrongCode,
  type Shared,
} from "./stage2.helpers.ts";

let shared: Shared;

before(async () => {
  shared = { blocklist: loadBlocklist(), dummyHash: await createDummyHash(testConfig().argon2) };
});

after(async () => {
  await closeApps();
  await pool.end();
});

const mailsTo = (sent: SentMail[], kind: string, to: string): SentMail[] => sent.filter((m) => m.kind === kind && m.to === to);

/** Ask the database until `done` says yes. It does not sleep; it gives up after `tries` questions. */
async function until<T>(ask: () => Promise<T>, done: (v: T) => boolean, tries = 2000): Promise<T> {
  let last = await ask();
  for (let i = 0; i < tries && !done(last); i++) {
    await new Promise<void>((resolve) => setImmediate(resolve));
    last = await ask();
  }
  return last;
}

// ---------- R4-1: the warning email does not depend on the client staying connected ----------

test("r4-1: a client that closes the connection before the answer still causes the warning email, and does not silence the next one", async () => {
  const { app: M, sent } = await makeApp(shared);
  const { org, owner } = await orgWithEnrolledOwner(M, sent, "abort-notice-org");
  const address = await M.listen({ port: 0, host: "127.0.0.1" });
  const port = Number(new URL(address).port);
  const state = async () => (await rows<{ failures: number; at: Date | null; claimed: Date | null }>(org.tenantId,
    `SELECT second_factor_failures AS failures, password_known_notice_at AS at, password_known_notice_claimed_at AS claimed
       FROM users WHERE tenant_id = $1 AND id = $2`, [org.tenantId, owner.userId]))[0];

  // Someone who has only the password: the password step, then one wrong code sent over a real
  // connection that is closed as soon as the request has been written.
  const ch = await passwordStep(M, org.slug, owner.email, owner.password);
  const body = JSON.stringify({ code: wrongCode(owner.secret) });
  await new Promise<void>((resolve, reject) => {
    const sock = net.connect(port, "127.0.0.1", () => {
      sock.write(
        `POST /t/${org.slug}/auth/mfa/verify HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nOrigin: ${ORIGIN}\r\n` +
        `Content-Type: application/json\r\nCookie: mfa=${ch}\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`,
        () => { sock.destroy(); },
      );
    });
    sock.on("close", () => resolve());
    sock.on("error", reject);
  });

  // The wrong code is counted whether or not anyone is there to read the answer...
  assert.equal((await until(state, (s) => s.failures === 1)).failures, 1, "the wrong code was compared and counted");
  // ...and so the account holder is told.
  const settled = await until(state, (s) => s.at !== null);
  await M.backgroundIdle();
  assert.equal(mailsTo(sent, "password_known", owner.email).length, 1, "the email is sent although the client had gone");
  assert.notEqual(settled.at, null, "and the 24-hour slot is marked by it");
  assert.equal((await state()).claimed, null, "no claim is left behind");
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.password.exposed", "failure"), 1);

  // An ordinary wrong code straight afterwards is answered as usual and sends no second email.
  expectError(await verify(M, org.slug, ch, { code: wrongCode(owner.secret) }), 401, "mfa_verification_failed");
  await M.backgroundIdle();
  assert.equal(mailsTo(sent, "password_known", owner.email).length, 1);
});
