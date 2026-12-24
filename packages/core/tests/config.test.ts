import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { loadConfig, summarize, ConfigError } from "../src/config.ts";
import { seal, open } from "../src/secret-box.ts";

const k = () => randomBytes(32).toString("base64");
const dev = () => ({
  NODE_ENV: "development", PORT: "3000",
  APP_ORIGIN: "http://localhost:3000", WEB_ORIGIN: "http://localhost:5173", AUTHENTICATOR_ORIGIN: "http://localhost:5174",
  CORS_ALLOWED_ORIGINS: "http://localhost:5173,http://localhost:5174",
  DATABASE_URL: "postgres://iam_app:s3cretpw@localhost:5432/iam_dev",
  MIGRATION_DATABASE_URL: "postgres://iam_owner:ownerpw@localhost:5432/iam_dev",
  MASTER_KEY_V1: k(), ACTIVE_KEY_VERSION: "1", RECOVERY_PEPPER: k(), CSRF_SECRET: k(),
  EMAIL_PROVIDER: "console", EMAIL_FROM: "no-reply@localhost",
});
const prod = () => ({
  ...dev(), NODE_ENV: "production",
  APP_ORIGIN: "https://api.example.org", WEB_ORIGIN: "https://admin.example.org", AUTHENTICATOR_ORIGIN: "https://auth.example.org",
  CORS_ALLOWED_ORIGINS: "https://admin.example.org,https://auth.example.org",
  DATABASE_URL: "postgres://iam_app:Zq81hd7sL0pxVw@db.internal:5432/iam?sslmode=require",
  SESSION_COOKIE_NAME: "__Host-sid", EMAIL_PROVIDER: "smtp", EMAIL_FROM: "no-reply@mail.example.org",
  SMTP_HOST: "smtp.mail.example.org", SMTP_PORT: "587", SMTP_USER: "u", SMTP_PASS: "p",
});
const fails = (env: Record<string, string | undefined>, needle: string): ConfigError => {
  try {
    loadConfig(env);
  } catch (e) {
    assert.ok(e instanceof ConfigError, "expected ConfigError, got " + String(e));
    assert.ok(e.problems.some((p) => p.includes(needle)), `expected a problem containing "${needle}", got:\n${e.message}`);
    return e;
  }
  assert.fail(`expected failure containing "${needle}"`);
};

// valid dev + prod
const cfg = loadConfig(dev());
assert.equal(cfg.keys.byVersion[1].length, 32);
assert.equal(cfg.session.cookieName, "sid");
assert.equal(cfg.argon2.m, 19456);
assert.equal(loadConfig(prod()).session.cookieName, "__Host-sid");
assert.ok(Object.isFrozen(cfg));

// aggregates all problems; never echoes values
const leaky = "SUPERSECRETVALUE-do-not-print";
const e = fails({ NODE_ENV: "production", MASTER_KEY_V1: leaky, DATABASE_URL: "http://" + leaky }, "is required");
assert.ok(e.problems.length > 5);
assert.ok(!e.message.includes(leaky));

// keys
fails({ ...dev(), MASTER_KEY_V1: randomBytes(16).toString("base64") }, "exactly 32 bytes");
fails({ ...dev(), MASTER_KEY_V1: "not base64 !!!" }, "base64");
fails({ ...dev(), MASTER_KEY_V1: Buffer.alloc(32).toString("base64") }, "no entropy");
fails({ ...dev(), RECOVERY_PEPPER: "CHANGE_ME" }, "placeholder");
fails({ ...dev(), ACTIVE_KEY_VERSION: "2" }, "no matching MASTER_KEY");
const same = k();
fails({ ...dev(), MASTER_KEY_V1: same, RECOVERY_PEPPER: same }, "must all be different");
const rot = { ...dev(), MASTER_KEY_V2: k(), ACTIVE_KEY_VERSION: "2" };
assert.deepEqual(Object.keys(loadConfig(rot).keys.byVersion).map(Number), [1, 2]);

// argon2
fails({ ...dev(), ARGON2_M: "8192", ARGON2_T: "2" }, "OWASP minimum");
loadConfig({ ...dev(), ARGON2_M: "47104", ARGON2_T: "1" });
loadConfig({ ...dev(), ARGON2_M: "12288", ARGON2_T: "3" });

// sessions
fails({ ...dev(), SESSION_IDLE_SECONDS: "7200", SESSION_ABSOLUTE_SECONDS: "3600" }, "must not exceed");
assert.ok(loadConfig({ ...dev(), SESSION_IDLE_SECONDS: "7200" }).warnings.some((w) => w.includes("AAL2")));

// production strictness
fails({ ...prod(), APP_ORIGIN: "http://api.example.org" }, "https");
fails({ ...prod(), SESSION_COOKIE_NAME: "sid" }, "__Host-");
fails({ ...prod(), EMAIL_PROVIDER: "console" }, "console");
fails({ ...prod(), CORS_ALLOWED_ORIGINS: "*" }, "wildcard");
fails({ ...prod(), DATABASE_URL: "postgres://iam_app:CHANGE_ME@db:5432/iam" }, "placeholder");
fails({ ...prod(), SMTP_PASS: "" }, "SMTP_PASS");
assert.ok(loadConfig({ ...prod(), DATABASE_URL: "postgres://iam_app:Zq81hd7sL0pxVw@db:5432/iam" }).warnings.some((w) => w.includes("sslmode")));

// database safety
fails({ ...dev(), DATABASE_URL: "postgres://postgres:pw@localhost:5432/iam_dev" }, "least-privilege");
fails({ ...dev(), DATABASE_URL: "postgres://iam_owner:pw@localhost:5432/iam_dev" }, "least-privilege");
fails({ ...dev(), MIGRATION_DATABASE_URL: "postgres://iam_app:pw@localhost:5432/iam_dev" }, "different roles");
fails({ ...dev(), TEST_DATABASE_URL: "postgres://iam_owner:pw@localhost:5432/iam_dev" }, "must not point at the test database");
const t: Record<string, string | undefined> = {
  ...dev(),
  NODE_ENV: "test",
  DATABASE_URL: "postgres://iam_app:pw@localhost:5432/iam_test",
  TEST_DATABASE_URL: "postgres://iam_owner:pw@localhost:5432/iam_test",
};
loadConfig(t);
fails({ ...t, TEST_DATABASE_URL: "postgres://iam_owner:pw@localhost:5432/iam_dev", DATABASE_URL: "postgres://iam_app:pw@localhost:5432/iam_dev" }, "must contain 'test'");
fails({ ...t, TEST_DATABASE_URL: undefined }, "TEST_DATABASE_URL");

// optional groups
fails({ ...dev(), PASSWORD_BLOCKLIST_PATH: "/x", PASSWORD_BLOCKLIST_API_URL: "https://x.example" }, "only one");
// The passkeys' relying party comes from APP_ORIGIN alone (Stage 4a, B-5; the owner's approval 10).
// The WEBAUTHN_* settings are not read, whatever they say; one that is still set is named in a warning.
const webauthnWarnings = (env: Record<string, string>) =>
  loadConfig({ ...dev(), ...env }).warnings.filter((w) => w.startsWith("WEBAUTHN_")).map((w) => w.split(" ", 1)[0]);
assert.deepEqual(webauthnWarnings({}), []);
assert.deepEqual(webauthnWarnings({ WEBAUTHN_RP_ID: "example.org" }), ["WEBAUTHN_RP_ID"]);
assert.deepEqual(webauthnWarnings({ WEBAUTHN_RP_ID: "example.org", WEBAUTHN_RP_NAME: "IAM", WEBAUTHN_ORIGIN: "not an origin" }),
  ["WEBAUTHN_RP_ID", "WEBAUTHN_RP_NAME", "WEBAUTHN_ORIGIN"]);
assert.equal("webauthn" in loadConfig({ ...dev(), WEBAUTHN_RP_ID: "localhost", WEBAUTHN_RP_NAME: "IAM", WEBAUTHN_ORIGIN: "http://localhost:5173" }), false);

// a valid random key that happens to contain "xxx" or "todo" must be accepted
const withText = (txt: string) => {
  const b = randomBytes(32).toString("base64");
  return txt + b.slice(txt.length);
};
for (const txt of ["xxxx", "TODO", "Xxx/"]) assert.equal(loadConfig({ ...dev(), MASTER_KEY_V1: withText(txt) }).keys.byVersion[1].length, 32);

// deployment mode
assert.equal(loadConfig(dev()).deploymentMode, "hosted");
assert.equal(loadConfig({ ...dev(), DEPLOYMENT_MODE: "local" }).deploymentMode, "local");
fails({ ...dev(), DEPLOYMENT_MODE: "cloud" }, "DEPLOYMENT_MODE");
fails({ ...dev(), DEPLOYMENT_MODE: "local", PASSWORD_BLOCKLIST_API_URL: "https://x.example" }, "not allowed");

// stage 2: second-factor settings
assert.equal(cfg.session.stepUpSeconds, 300);
assert.equal(cfg.session.mfaChallengeTtlSeconds, 300);
assert.equal(cfg.session.mfaChallengeMaxAttempts, 5);
assert.equal(cfg.session.mfaCookieName, "mfa");
assert.equal(loadConfig(prod()).session.mfaCookieName, "__Host-mfa");
assert.equal(cfg.rateLimits.mfaPerIpPerMin, 20);
assert.equal(cfg.rateLimits.mfaPerAccount, 10);
assert.equal(cfg.rateLimits.resetPerIpPerHour, 10);
fails({ ...prod(), MFA_COOKIE_NAME: "mfa" }, "MFA_COOKIE_NAME must start with __Host-");
fails({ ...dev(), MFA_COOKIE_NAME: "sid" }, "must differ from SESSION_COOKIE_NAME");
fails({ ...dev(), STEP_UP_SECONDS: "30" }, "STEP_UP_SECONDS");
fails({ ...dev(), STEP_UP_SECONDS: "0" }, "STEP_UP_SECONDS");
fails({ ...dev(), MFA_CHALLENGE_MAX_ATTEMPTS: "0" }, "MFA_CHALLENGE_MAX_ATTEMPTS");
fails({ ...dev(), RL_MFA_PER_ACCOUNT: "100000" }, "RL_MFA_PER_ACCOUNT");

// stage 2 review, finding 9: email is sent over TLS with a verified certificate
assert.equal(loadConfig(prod()).email.smtp?.allowPlaintext, false);
assert.equal(loadConfig({ ...prod(), DEPLOYMENT_MODE: "local" }).email.smtp?.allowPlaintext, false);
fails({ ...prod(), SMTP_ALLOW_PLAINTEXT: "true" }, "SMTP_ALLOW_PLAINTEXT must not be true unless DEPLOYMENT_MODE is local");
fails({ ...dev(), SMTP_ALLOW_PLAINTEXT: "true" }, "SMTP_ALLOW_PLAINTEXT");
fails({ ...prod(), DEPLOYMENT_MODE: "local", SMTP_ALLOW_PLAINTEXT: "yes" }, "SMTP_ALLOW_PLAINTEXT must be one of");
const plainSmtp = loadConfig({ ...prod(), DEPLOYMENT_MODE: "local", SMTP_ALLOW_PLAINTEXT: "true" });
assert.equal(plainSmtp.email.smtp?.allowPlaintext, true);
assert.equal(plainSmtp.warnings.filter((w) => w.includes("SMTP_ALLOW_PLAINTEXT")).length, 1);
assert.equal(loadConfig(prod()).warnings.some((w) => w.includes("SMTP_ALLOW_PLAINTEXT")), false);

// summary leaks nothing
const dumped = JSON.stringify(summarize(loadConfig(dev())));
for (const secret of [dev().DATABASE_URL.split(":")[2].split("@")[0], cfg.keys.recoveryPepper.toString("base64"), cfg.keys.csrfSecret.toString("base64"), cfg.keys.byVersion[1].toString("base64")]) {
  assert.ok(!dumped.includes(secret), "summary leaked a secret");
}

// config keys plug straight into secret-box
const c = loadConfig(dev());
const ctx = { tenantId: "t", userId: "u", enrollmentId: "e" };
const s = seal({ masterKey: c.keys.byVersion[c.keys.activeVersion], keyVersion: c.keys.activeVersion, ...ctx, plaintext: Buffer.from("seed") });
assert.equal(open({ masterKeys: c.keys.byVersion, ...ctx, ...s }).toString(), "seed");

console.log("CONFIG TESTS PASS");
