// TRUSTED_PROXIES (stage 1 audit M-5; stage 3 phase 0). Written before the setting existed.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { loadConfig, summarize, ConfigError } from "../src/config.ts";

const k = () => randomBytes(32).toString("base64");
const dev = (proxies?: string) => ({
  NODE_ENV: "development", PORT: "3000",
  APP_ORIGIN: "http://localhost:3000", WEB_ORIGIN: "http://localhost:5173",
  CORS_ALLOWED_ORIGINS: "http://localhost:5173",
  DATABASE_URL: "postgres://iam_app:s3cretpw@localhost:5432/iam_dev",
  MIGRATION_DATABASE_URL: "postgres://iam_owner:ownerpw@localhost:5432/iam_dev",
  MASTER_KEY_V1: k(), ACTIVE_KEY_VERSION: "1", RECOVERY_PEPPER: k(), CSRF_SECRET: k(),
  EMAIL_PROVIDER: "console", EMAIL_FROM: "no-reply@localhost",
  TRUSTED_PROXIES: proxies,
});
const refused = (proxies: string, needle: string) => {
  try {
    loadConfig(dev(proxies));
  } catch (e) {
    assert.ok(e instanceof ConfigError, "expected ConfigError, got " + String(e));
    assert.ok(e.problems.some((p) => p.startsWith("TRUSTED_PROXIES ") && p.includes(needle)),
      `"${proxies}": expected a TRUSTED_PROXIES problem containing "${needle}", got:\n${e.message}`);
    return;
  }
  assert.fail(`"${proxies}" must be refused`);
};

// Empty by default: no peer is trusted.
assert.deepEqual(loadConfig(dev()).trustedProxies, []);
assert.deepEqual(loadConfig(dev("")).trustedProxies, []);
assert.deepEqual(loadConfig(dev(" , ")).trustedProxies, []);

// Addresses and ranges, IPv4 and IPv6.
assert.deepEqual(loadConfig(dev("10.0.0.5, 192.168.10.0/24,fd00:1234::/48 , ::1,127.0.0.1")).trustedProxies,
  ["10.0.0.5", "192.168.10.0/24", "fd00:1234::/48", "::1", "127.0.0.1"]);
assert.deepEqual(loadConfig(dev("10.0.0.0/8")).trustedProxies, ["10.0.0.0/8"]);
assert.deepEqual(loadConfig(dev("2001:db8::/32")).trustedProxies, ["2001:db8::/32"]);
assert.deepEqual(summarize(loadConfig(dev("10.0.0.5"))).trustedProxies, ["10.0.0.5"]);
assert.ok(Object.isFrozen(loadConfig(dev("10.0.0.5")).trustedProxies));

// It is never possible to trust every peer, or a very large part of the internet.
for (const all of ["0.0.0.0/0", "::/0", "10.0.0.5,0.0.0.0/0", "0.0.0.0/1,128.0.0.0/1", "::/1", "0.0.0.0/7", "2000::/3", "2001::/31"]) {
  refused(all, "too wide");
}
// IPv4 peers must be written as IPv4: an IPv4-mapped IPv6 range could cover all of them.
for (const mapped of ["::ffff:0:0/96", "::ffff:10.0.0.1", "::ffff:0.0.0.0/104"]) refused(mapped, "IPv4-mapped");
// No switch, no wildcard, no hop count, no named range, no host name: only literal addresses.
for (const word of ["*", "true", "1", "all", "loopback", "linklocal", "uniquelocal", "proxy.internal", "10.0.0.*"]) {
  refused(word, "is not an IP address or a CIDR range");
}
// Malformed addresses and ranges.
for (const bad of ["10.0.0.256", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/8/8", "fd00::/129", "10.0.0.0/-1", "10.0.0.0/08", "10.0.0.0/8x", "fe80::1%eth0", "10.0.0.1:8080"]) {
  refused(bad, "is not an IP address or a CIDR range");
}
// A bounded list.
refused(Array.from({ length: 33 }, (_, i) => `10.0.0.${String(i)}`).join(","), "at most 32");
// A problem names the setting, never the value.
try { loadConfig(dev("secret-host.internal")); assert.fail("refused expected"); } catch (e) {
  assert.ok(!(e as Error).message.includes("secret-host"));
}

console.log("TRUSTED PROXIES TESTS PASS");
