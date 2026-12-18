// The audit export format and its offline check (apps/api/src/audit/export-format.ts;
// docs/events.md "Export format"; contract section 7). No database.
//
// GOLDEN holds three lines that PostgreSQL wrote and hashed (exported from a test database, seq
// 40 to 42 of one organisation's chain). The middle one has metadata that checks only if the
// verifier writes PostgreSQL's jsonb text exactly: keys of different byte lengths, nesting,
// escapes, characters beyond ASCII, and numbers kept as the database wrote them (1.50, a number
// beyond 2^64, 0.000001) or rewrote them (1e2 became 100, -0.0 became 0.0).
import assert from "node:assert/strict";
import { verifyExport, verifyMessage } from "../../src/audit/export-format.ts";

const GOLDEN: string[] = [
  "{\"schema_version\":1,\"org_id\":\"34869c5e-cf81-4bd8-bba5-2cd315432afa\",\"seq\":40,\"time\":\"2026-12-18T06:46:42.855297Z\",\"action\":\"oidc.token.issue\",\"outcome\":\"success\",\"reason\":null,\"actor_user_id\":\"37d04b90-0958-4827-9bc4-9dcac75a0ab6\",\"resource_type\":\"session\",\"resource_id\":\"ed72f136-e2e2-4ee4-b378-66d568b452fc\",\"metadata\":{\"roles\": [\"editor\", \"viewer\"], \"scopes\": [\"openid\"], \"application\": \"demo-product\", \"refresh_token\": false},\"prev_hash\":\"c8d035f8651405eadf2d984c27fff3d024671dbe7f02073a8645d660ba3c24b3\",\"hash\":\"a9c0108c50ebce8800b4c9c224617ce948f7cea14924bbc4ab4b0a2643c1a53e\"}",
  "{\"schema_version\":1,\"org_id\":\"34869c5e-cf81-4bd8-bba5-2cd315432afa\",\"seq\":41,\"time\":\"2026-12-18T06:47:24.279319Z\",\"action\":\"auth.logout\",\"outcome\":\"success\",\"reason\":\"probe\",\"actor_user_id\":null,\"resource_type\":\"session\",\"resource_id\":null,\"metadata\":{\"a\": \"x\", \"bb\": [1.50, 100, 0.0, 12345678901234567890123, 0.000001, -7, true, null], \"zz\": 1, \"nested\": {\"a\": null, \"b\": true, \"aa\": [], \"ä\": {}, \"é\": \"ü\"}, \"reason\": \"probe\", \"quote\\\"d\": \"tab\\tnew\\nline \\u0001 \\u001f é 😀 \\\\ / <&>\"},\"prev_hash\":\"a9c0108c50ebce8800b4c9c224617ce948f7cea14924bbc4ab4b0a2643c1a53e\",\"hash\":\"a829e6a9c1de314c4e082c282f9065d31305fee335de01f1c3304fd84c37d2be\"}",
  "{\"schema_version\":1,\"org_id\":\"34869c5e-cf81-4bd8-bba5-2cd315432afa\",\"seq\":42,\"time\":\"2026-12-18T06:47:24.289872Z\",\"action\":\"auth.login.failure\",\"outcome\":\"failure\",\"reason\":\"bad_password\",\"actor_user_id\":\"37d04b90-0958-4827-9bc4-9dcac75a0ab6\",\"resource_type\":\"user\",\"resource_id\":\"37d04b90-0958-4827-9bc4-9dcac75a0ab6\",\"metadata\":{\"reason\": \"bad_password\"},\"prev_hash\":\"a829e6a9c1de314c4e082c282f9065d31305fee335de01f1c3304fd84c37d2be\",\"hash\":\"6e3c2d889d195d218a0df456e4b102adbd1f43d944266f8866a2ddc0eadbcbc7\"}",
];
const file = (lines: string[]) => `${lines.join("\n")}\n`;
const check = (lines: string[]) => verifyMessage(verifyExport(file(lines)));
const [a, b, c] = GOLDEN as [string, string, string];

// Intact: a partial export, its first line trusted as the start.
assert.equal(check(GOLDEN), "intact: 3 events, seq 40 to 42");
assert.equal(verifyMessage(verifyExport("")), "intact: 0 events");
assert.equal(verifyMessage(verifyExport(GOLDEN.map((l) => `${l}\r\n`).join(""))), "intact: 3 events, seq 40 to 42", "CRLF line endings");

// The middle line is the database's own text.
assert.ok(b.includes('"bb": [1.50, 100, 0.0, 12345678901234567890123, 0.000001, -7, true, null]'), b);
assert.ok(b.includes('"metadata":{"a": "x", "bb": '), "jsonb key order: by length, then bytes");
assert.ok(b.includes(String.raw`\u0001 \u001f`), "control characters as lowercase \\u00xx");

// A line rewritten by another JSON tool: spacing and key order do not matter, numbers do.
const rewritten = (l: string) => JSON.stringify(JSON.parse(l));
assert.equal(check([a, b, rewritten(c)]), "intact: 3 events, seq 40 to 42", "spacing and key order of a line");
assert.equal(check([a, rewritten(b), c]), "broken at seq 41: hash", "1.50 became 1.5 and the big number lost digits");

// Changed, removed, swapped and unreadable lines: the first line that fails, with its own seq.
assert.equal(check([a, b.replace("[1.50, ", "[1.5, "), c]), "broken at seq 41: hash");
assert.equal(check([a, b.replace('"ä": {}', '"ä": {"x": 1}'), c]), "broken at seq 41: hash", "a nested value");
assert.equal(check([a, c]), "broken at seq 42: sequence", "a removed line");
assert.equal(check([b, a, c]), "broken at seq 40: sequence", "two lines swapped");
assert.equal(check([a, "{not json", c]), "broken at seq 41: unreadable line");
assert.equal(check([a, b.replace('"reason":"probe"', '"reason":null'), c]), "broken at seq 41: unreadable line", "reason disagrees with metadata");
assert.equal(check([a, b, c.replace(/"prev_hash":"[0-9a-f]{64}"/, `"prev_hash":"${"0".repeat(64)}"`)]), "broken at seq 42: prev_hash");
assert.equal(check(["[]", b, c]), "broken at line 1: unreadable line");

console.log("EXPORT FORMAT TESTS PASS");
