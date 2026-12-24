// Redirect-address validation (docs/api/stage-3-contract.md section 3.2, decision D-1).
import assert from "node:assert/strict";
import { httpLoopbackAllowed, redirectUriProblem } from "../src/redirect-uri.ts";

const strict = { allowHttpLoopback: false };
const loose = { allowHttpLoopback: true };

// Accepted, under both rules, exactly as given.
for (const ok of [
  "https://crm.example.org/callback",
  "https://crm.example.org/oidc/cb?tenant=x",
  "https://crm.example.org:8443/cb",
  "https://crm.example.org",
  "https://CRM.Example.org/Callback",
  "https://localhost/cb",
]) {
  assert.equal(redirectUriProblem(ok, strict), null, ok);
  assert.equal(redirectUriProblem(ok, loose), null, ok);
}

// Plain http: loopback with a port, only when allowed.
for (const loopback of ["http://localhost:3001/callback", "http://127.0.0.1:8080/cb", "http://localhost:3001", "http://localhost:3001?x=1"]) {
  assert.equal(redirectUriProblem(loopback, loose), null, loopback);
  assert.match(redirectUriProblem(loopback, strict) as string, /https/, loopback);
}
for (const notLoopback of [
  "http://localhost/cb",                  // no port
  "http://example.org:3001/cb",
  "http://localhost.example.org:3001/cb",
  "http://127.0.0.2:3001/cb",
  "http://[::1]:3001/cb",
  "http://LOCALHOST:3001/cb",
  "http://localhost:3001.evil.test/cb",
]) {
  assert.notEqual(redirectUriProblem(notLoopback, loose), null, notLoopback);
}

// Refused under every rule.
const refused: Array<[string, RegExp]> = [
  ["", /empty/],
  ["/callback", /absolute/],
  ["crm.example.org/cb", /absolute/],
  ["https://crm.example.org/cb#frag", /fragment/],
  ["https://crm.example.org/cb#", /fragment/],
  ["https://*.example.org/cb", /\*/],
  ["https://crm.example.org/*", /\*/],
  ["https://user@crm.example.org/cb", /user name/],
  ["https://user:pw@crm.example.org/cb", /user name/],
  ["https://@crm.example.org/cb", /user name/],
  ["https://crm.example.org@evil.test/cb", /user name/],
  ["https://crm.example.org /cb", /white space/],
  ["https://crm.example.org/cb\n", /white space/],
  ["https://crm.example.org\\@evil.test/cb", /backslash/],
  ["javascript:alert(1)", /absolute/],
  ["data:text/html,hi", /absolute/],
  ["ftp://crm.example.org/cb", /https/],
  ["com.example.app://cb", /https/],
  ["https:///cb", /host|absolute/],
  [`https://crm.example.org/${"a".repeat(2000)}`, /longer/],
];
for (const [uri, why] of refused) {
  assert.match(redirectUriProblem(uri, strict) ?? "accepted", why, `strict: ${JSON.stringify(uri)}`);
  assert.match(redirectUriProblem(uri, loose) ?? "accepted", why, `loose: ${JSON.stringify(uri)}`);
}
assert.notEqual(redirectUriProblem(undefined, loose), null);
assert.notEqual(redirectUriProblem(42, loose), null);

// D-1: loopback http in local mode, development and test; never in staging or production in hosted mode.
assert.equal(httpLoopbackAllowed("development", "hosted"), true);
assert.equal(httpLoopbackAllowed("test", "hosted"), true);
assert.equal(httpLoopbackAllowed("production", "local"), true);
assert.equal(httpLoopbackAllowed("staging", "hosted"), false);
assert.equal(httpLoopbackAllowed("production", "hosted"), false);

console.log("REDIRECT URI TESTS PASS");
