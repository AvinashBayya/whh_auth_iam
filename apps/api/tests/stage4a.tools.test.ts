// Stage 4a, Phase 0: findings of the new CI tools that the service's behaviour answers
// (decision 124). Real PostgreSQL, runtime role iam_app.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { build, ORIGIN, testConfig } from "./helpers.ts";

let blocklist: ReadonlySet<string>;
let dummyHash: string;

before(async () => {
  blocklist = loadBlocklist();
  dummyHash = await createDummyHash(testConfig().argon2);
});
after(async () => { await pool.end(); });

// Semgrep's first run read the CORS header as set by the request (javascript.express.security.
// cors-misconfiguration). It is sent only when the request's origin equals a configured one.
test("Semgrep, CORS: the service's own routes allow exactly the configured origins; an origin that is close but not equal gets no CORS header", async () => {
  const { app } = await build({ blocklist, dummyHash });
  try {
    const preflight = (origin: string) =>
      app.inject({ method: "OPTIONS", url: "/me", headers: { origin, "access-control-request-method": "GET" } });
    for (const origin of [`${ORIGIN}.attacker.test`, "http://localhost:5174", "https://localhost:5173", "http://LOCALHOST:5173", `${ORIGIN}/`, "null"]) {
      const res = await preflight(origin);
      assert.equal(res.headers["access-control-allow-origin"], undefined, origin);
      assert.equal(res.headers["access-control-allow-credentials"], undefined, origin);
    }
    const allowed = await preflight(ORIGIN);
    assert.equal(allowed.statusCode, 204);
    assert.equal(allowed.headers["access-control-allow-origin"], ORIGIN);
    assert.equal(allowed.headers["access-control-allow-credentials"], "true");
  } finally {
    await app.close();
  }
});
