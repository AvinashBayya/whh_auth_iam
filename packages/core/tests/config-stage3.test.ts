// Stage 3 settings: the issuer rule and test-mode guard (decision D-1) and the sign-in rate limits
// (contract section 2.10).
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { loadConfig, ConfigError } from "../src/config.ts";

const k = () => randomBytes(32).toString("base64");
const base = (over: Record<string, string | undefined> = {}): Record<string, string | undefined> => ({
  NODE_ENV: "development", PORT: "3000",
  APP_ORIGIN: "http://localhost:3000", WEB_ORIGIN: "http://localhost:5173",
  CORS_ALLOWED_ORIGINS: "http://localhost:5173",
  DATABASE_URL: "postgres://iam_app:s3cretpw@localhost:5432/iam_dev",
  MIGRATION_DATABASE_URL: "postgres://iam_owner:ownerpw@localhost:5432/iam_dev",
  MASTER_KEY_V1: k(), ACTIVE_KEY_VERSION: "1", RECOVERY_PEPPER: k(), CSRF_SECRET: k(),
  EMAIL_PROVIDER: "console", EMAIL_FROM: "no-reply@localhost",
  ...over,
});
const testEnv = (over: Record<string, string | undefined> = {}) => base({
  NODE_ENV: "test",
  DATABASE_URL: "postgres://iam_app:pw@localhost:5432/iam_test",
  TEST_DATABASE_URL: "postgres://iam_owner:pw@localhost:5432/iam_test",
  ...over,
});
const prodEnv = (over: Record<string, string | undefined> = {}) => base({
  NODE_ENV: "production",
  APP_ORIGIN: "https://id.example.org", WEB_ORIGIN: "https://admin.example.org", CORS_ALLOWED_ORIGINS: "https://admin.example.org",
  DATABASE_URL: "postgres://iam_app:Zq81hd7sL0pxVw@db.internal:5432/iam?sslmode=require",
  SESSION_COOKIE_NAME: "__Host-sid", EMAIL_PROVIDER: "smtp", EMAIL_FROM: "no-reply@mail.example.org",
  SMTP_HOST: "smtp.mail.example.org", SMTP_PORT: "587", SMTP_USER: "u", SMTP_PASS: "p",
  ...over,
});
const problems = (env: Record<string, string | undefined>): string[] => {
  try {
    loadConfig(env);
    return [];
  } catch (e) {
    assert.ok(e instanceof ConfigError, String(e));
    return e.problems;
  }
};
const refuses = (env: Record<string, string | undefined>, needle: string): void => {
  const p = problems(env);
  assert.ok(p.some((x) => x.includes(needle)), `expected a problem containing "${needle}", got: ${JSON.stringify(p)}`);
};
const accepts = (env: Record<string, string | undefined>): void => { assert.deepEqual(problems(env), []); };

// ---- D-1: http for the issuer only on this machine, only in development and test (hosted mode)
for (const nodeEnv of ["development", "test"] as const) {
  const env = nodeEnv === "test" ? testEnv : base;
  accepts(env({ NODE_ENV: nodeEnv, APP_ORIGIN: "http://localhost:3000" }));
  accepts(env({ NODE_ENV: nodeEnv, APP_ORIGIN: "http://127.0.0.1:3000" }));
  refuses(env({ NODE_ENV: nodeEnv, APP_ORIGIN: "http://id.example.org" }), "APP_ORIGIN must use https in hosted mode");
  refuses(env({ NODE_ENV: nodeEnv, APP_ORIGIN: "http://10.0.0.5:3000" }), "APP_ORIGIN must use https in hosted mode");
  // A host that merely starts with a loopback name is not this machine.
  refuses(env({ NODE_ENV: nodeEnv, APP_ORIGIN: "http://localhost.example.org" }), "APP_ORIGIN must use https in hosted mode");
  refuses(env({ NODE_ENV: nodeEnv, APP_ORIGIN: "http://127.0.0.1.example.org" }), "APP_ORIGIN must use https in hosted mode");
}
// Development may use https on any host; local mode keeps its stage 1 rule.
accepts(base({ APP_ORIGIN: "https://id.example.org" }));
accepts(base({ DEPLOYMENT_MODE: "local", APP_ORIGIN: "http://iam.office.internal:3000" }));
// Staging and production keep requiring https, in both modes, loopback included.
for (const mode of ["hosted", "local"]) {
  accepts(prodEnv({ DEPLOYMENT_MODE: mode }));
  refuses(prodEnv({ DEPLOYMENT_MODE: mode, APP_ORIGIN: "http://localhost:3000" }), "APP_ORIGIN must use https in production");
  refuses(prodEnv({ DEPLOYMENT_MODE: mode, NODE_ENV: "staging", APP_ORIGIN: "http://127.0.0.1:3000" }), "APP_ORIGIN must use https in staging");
}

// ---- D-1 start-up guard: with NODE_ENV=test the service refuses any issuer host but this machine,
// whatever the scheme and the mode.
refuses(testEnv({ APP_ORIGIN: "https://id.example.org" }), "APP_ORIGIN must be on localhost or 127.0.0.1 when NODE_ENV is test");
refuses(testEnv({ DEPLOYMENT_MODE: "local", APP_ORIGIN: "http://iam.office.internal:3000" }), "APP_ORIGIN must be on localhost or 127.0.0.1 when NODE_ENV is test");
refuses(testEnv({ APP_ORIGIN: "https://[::1]:3000" }), "APP_ORIGIN must be on localhost or 127.0.0.1 when NODE_ENV is test");
accepts(testEnv({ APP_ORIGIN: "https://localhost:3443" }));
accepts(testEnv({ DEPLOYMENT_MODE: "local", APP_ORIGIN: "http://127.0.0.1:3000" }));
// The guard is for test only: development may serve another host over https.
accepts(base({ APP_ORIGIN: "https://dev.example.org" }));

// ---- rate limits (section 2.10): defaults and bounds
const rl = loadConfig(base()).rateLimits;
assert.equal(rl.oidcAuthorizePerIpPerMin, 60);
assert.equal(rl.oidcTokenPerIpPerMin, 600);
assert.equal(rl.oidcTokenPerClientPerMin, 1200);
assert.equal(rl.oidcClientAuthFailsPerIp, 10);
assert.equal(loadConfig(base({ RL_OIDC_TOKEN_PER_IP_PER_MIN: "900" })).rateLimits.oidcTokenPerIpPerMin, 900);
for (const name of ["RL_OIDC_AUTHORIZE_PER_IP_PER_MIN", "RL_OIDC_TOKEN_PER_IP_PER_MIN",
  "RL_OIDC_TOKEN_PER_CLIENT_PER_MIN", "RL_OIDC_CLIENT_AUTH_FAILS_PER_IP"]) {
  refuses(base({ [name]: "0" }), name);
  refuses(base({ [name]: "ten" }), name);
}
// Stage 4a (F2): the per-product authorization limit is gone. A setting left in place, whatever
// its value, is named in one warning and not read.
assert.equal("oidcAuthorizePerClientPerMin" in rl, false);
const leftOver = (w: string): boolean => w.startsWith("RL_OIDC_AUTHORIZE_PER_CLIENT_PER_MIN ");
for (const value of ["600", "0", "ten"]) {
  accepts(base({ RL_OIDC_AUTHORIZE_PER_CLIENT_PER_MIN: value }));
  assert.equal(loadConfig(base({ RL_OIDC_AUTHORIZE_PER_CLIENT_PER_MIN: value })).warnings.filter(leftOver).length, 1, value);
}
assert.equal(loadConfig(base()).warnings.some(leftOver), false);

console.log("CONFIG STAGE 3 TESTS PASS");
