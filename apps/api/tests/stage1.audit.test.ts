// Regression tests for the findings fixed during the Stage 1 audit (docs/STAGE-1-AUDIT.md).
// Real PostgreSQL, runtime role iam_app, no database mocks.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { authed, build, createOrg, loginSession, testConfig } from "./helpers.ts";

let blocklist: ReadonlySet<string>;
let dummyHash: string;

before(async () => {
  blocklist = loadBlocklist();
  dummyHash = await createDummyHash(testConfig().argon2);
});
after(async () => { await pool.end(); });

// H-1. POST /invitations took a second pooled connection (the rate-limit hit) while still holding
// its request transaction. With as many concurrent requests as the pool has connections, every
// request held one connection and waited for another: the whole service stopped answering.
test("H-1: more concurrent POST /invitations than pool connections all complete", { timeout: 60_000 }, async () => {
  const { app, sent } = await build({ blocklist, dummyHash });
  try {
    const org = await createOrg(app, sent, { slug: "pool-org", mfaRequired: false });
    const owner = await loginSession(app, org.slug, org.ownerEmail, org.ownerPassword);
    const n = pool.options.max * 3;
    const all = Promise.all(Array.from({ length: n }, (_, i) =>
      app.inject({ method: "POST", url: "/invitations", headers: authed(owner), payload: { email: `u${i}@pool.test`, role: "member" } })));
    let timer: NodeJS.Timeout | undefined;
    const timedOut = new Promise<"timeout">((resolve) => { timer = setTimeout(() => resolve("timeout"), 20_000); });
    const res = await Promise.race([all, timedOut]);
    clearTimeout(timer);
    if (res === "timeout") {
      // The pool is exhausted for good; nothing else in this process can finish.
      console.error("H-1 regression: connection pool deadlock in POST /invitations");
      setTimeout(() => process.exit(1), 50);
      assert.fail("connection pool deadlock");
    }
    assert.deepEqual([...new Set(res.map((r) => r.statusCode))], [201]);
    const ready = await app.inject({ method: "GET", url: "/readyz" });
    assert.equal(ready.statusCode, 200);
  } finally {
    await app.close();
  }
});
