// Startup configuration validation. Zero dependencies.
// - Collects ALL problems and throws once (fail fast at boot, nothing half-configured).
// - Error messages name variables and rules but NEVER include values.
// - Does not load .env files: run `node --env-file=.env server.mjs` (Node 20.6+) or inject real env vars.
import { Buffer } from "node:buffer";

export class ConfigError extends Error {
  constructor(problems) {
    super("Invalid configuration:\n" + problems.map((p) => ` - ${p}`).join("\n"));
    this.name = "ConfigError";
    this.problems = problems;
  }
}

const ENVS = ["development", "test", "staging", "production"];
const PLACEHOLDER = /change[_-]?me|example|placeholder|your[_-]|todo|xxx/i;
const BAD_DB_USERS = new Set(["postgres", "root", "admin", "superuser", "iam_owner"]);
// OWASP Argon2id minimum equivalent configurations (m in KiB, t iterations, p parallelism)
const ARGON2_OK = [[47104, 1], [19456, 2], [12288, 3], [9216, 4], [7168, 5]];

function makeReader(env, problems) {
  const raw = (k) => (env[k] === undefined || env[k] === "" ? undefined : String(env[k]));
  const bad = (k, why) => { problems.push(`${k} ${why}`); return undefined; };
  return {
    has: (k) => raw(k) !== undefined,
    str(k, { def, required = true, pattern, max = 2048 } = {}) {
      const v = raw(k);
      if (v === undefined) return def !== undefined ? def : (required ? bad(k, "is required") : undefined);
      if (v.length > max) return bad(k, "is too long");
      if (pattern && !pattern.test(v)) return bad(k, "has an invalid format");
      return v;
    },
    int(k, { min, max, def, required = false } = {}) {
      const v = raw(k);
      if (v === undefined) return def !== undefined ? def : (required ? bad(k, "is required") : undefined);
      if (!/^-?\d+$/.test(v)) return bad(k, "must be an integer");
      const n = Number(v);
      if (!Number.isSafeInteger(n) || (min !== undefined && n < min) || (max !== undefined && n > max))
        return bad(k, `must be an integer between ${min} and ${max}`);
      return n;
    },
    oneOf(k, values, { def } = {}) {
      const v = raw(k);
      if (v === undefined) return def !== undefined ? def : bad(k, "is required");
      return values.includes(v) ? v : bad(k, `must be one of: ${values.join(", ")}`);
    },
    url(k, { protocols, required = true } = {}) {
      const v = raw(k);
      if (v === undefined) return required ? bad(k, "is required") : undefined;
      try {
        const u = new URL(v);
        if (protocols && !protocols.includes(u.protocol)) return bad(k, `must use ${protocols.join(" or ")}`);
        return u;
      } catch { return bad(k, "must be a valid URL"); }
    },
    origin(k, { required = true } = {}) {
      const u = this.url(k, { protocols: ["http:", "https:"], required });
      if (!u) return undefined;
      if (u.pathname !== "/" || u.search || u.hash || u.username) return bad(k, "must be an origin only (scheme://host[:port])");
      return u.origin;
    },
    originList(k) {
      const v = raw(k);
      if (v === undefined) return bad(k, "is required");
      const out = [];
      for (const part of v.split(",").map((s) => s.trim()).filter(Boolean)) {
        if (part === "*") { bad(k, "must not contain a wildcard"); continue; }
        try { const u = new URL(part); if (u.pathname !== "/" || u.search) throw 0; out.push(u.origin); }
        catch { bad(k, "contains an invalid origin"); }
      }
      return out;
    },
    // 32 random bytes, base64 / base64url
    key32(k, { required = true } = {}) {
      const v = raw(k);
      if (v === undefined) return required ? bad(k, "is required") : undefined;
      if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(v)) return bad(k, "must be base64 encoded");
      const b = Buffer.from(v.replace(/-/g, "+").replace(/_/g, "/"), "base64");
      // A real random key can contain "xxx" by chance, so the placeholder check applies only to
      // values that are not 32 bytes anyway; it just picks the more helpful message.
      if (b.length !== 32) return bad(k, PLACEHOLDER.test(v) ? "looks like a placeholder value" : "must decode to exactly 32 bytes");
      if (b.every((x) => x === b[0])) return bad(k, "has no entropy (all bytes identical)");
      return b;
    },
  };
}

export function loadConfig(env = process.env) {
  const problems = [], warnings = [];
  const r = makeReader(env, problems);

  const nodeEnv = r.oneOf("NODE_ENV", ENVS);
  const strict = nodeEnv === "staging" || nodeEnv === "production";
  // hosted: many organisations, public signup. local: one organisation installed on a client's own
  // server, no public signup, no outbound network calls.
  const deploymentMode = r.oneOf("DEPLOYMENT_MODE", ["hosted", "local"], { def: "hosted" });

  // ---- server / origins
  const port = r.int("PORT", { min: 1, max: 65535, def: 3000 });
  const appOrigin = r.origin("APP_ORIGIN");
  const webOrigin = r.origin("WEB_ORIGIN");
  const authenticatorOrigin = r.origin("AUTHENTICATOR_ORIGIN", { required: false });
  const corsOrigins = r.originList("CORS_ALLOWED_ORIGINS");
  const logLevel = r.oneOf("LOG_LEVEL", ["debug", "info", "warn", "error"], { def: "info" });
  if (strict) {
    for (const [k, v] of [["APP_ORIGIN", appOrigin], ["WEB_ORIGIN", webOrigin], ["AUTHENTICATOR_ORIGIN", authenticatorOrigin]])
      if (v && !v.startsWith("https://")) problems.push(`${k} must use https in ${nodeEnv}`);
    for (const o of corsOrigins ?? []) if (!o.startsWith("https://")) { problems.push(`CORS_ALLOWED_ORIGINS must use https in ${nodeEnv}`); break; }
  }

  // ---- database
  const dbUrl = r.url("DATABASE_URL", { protocols: ["postgres:", "postgresql:"] });
  const migUrl = r.url("MIGRATION_DATABASE_URL", { protocols: ["postgres:", "postgresql:"], required: nodeEnv !== "production" });
  const testUrl = r.url("TEST_DATABASE_URL", { protocols: ["postgres:", "postgresql:"], required: nodeEnv === "test" });
  const dbName = (u) => decodeURIComponent(u.pathname.replace(/^\//, ""));
  const dbUser = (u) => decodeURIComponent(u.username);
  if (dbUrl) {
    if (!dbUser(dbUrl)) problems.push("DATABASE_URL must include a username");
    if (BAD_DB_USERS.has(dbUser(dbUrl).toLowerCase())) problems.push("DATABASE_URL must use the least-privilege runtime role, not a superuser/owner role");
    if (migUrl && dbUser(dbUrl) === dbUser(migUrl)) problems.push("DATABASE_URL and MIGRATION_DATABASE_URL must use different roles");
    if (strict && PLACEHOLDER.test(decodeURIComponent(dbUrl.password))) problems.push("DATABASE_URL password looks like a placeholder");
    if (strict && !dbUrl.searchParams.get("sslmode") && !dbUrl.searchParams.get("ssl"))
      warnings.push("DATABASE_URL has no sslmode; require TLS to the database unless it is on a private network");
    if (nodeEnv !== "test" && testUrl && dbName(dbUrl) === dbName(testUrl)) problems.push("DATABASE_URL must not point at the test database");
  }
  if (nodeEnv === "test" && testUrl && !/test/i.test(dbName(testUrl))) problems.push("TEST_DATABASE_URL database name must contain 'test'");
  if (nodeEnv === "test" && dbUrl && testUrl && dbName(dbUrl) !== dbName(testUrl))
    problems.push("in test, DATABASE_URL must point at the TEST_DATABASE_URL database");
  const dbPoolMax = r.int("DB_POOL_MAX", { min: 1, max: 200, def: 10 });

  // ---- keys & secrets (all distinct, 32 bytes)
  const byVersion = {};
  for (const k of Object.keys(env)) {
    const m = /^MASTER_KEY_V(\d+)$/.exec(k);
    if (m && env[k] !== "") { const key = r.key32(k); if (key) byVersion[Number(m[1])] = key; }
  }
  const activeVersion = r.int("ACTIVE_KEY_VERSION", { min: 1, max: 100000, required: true });
  if (activeVersion !== undefined && !byVersion[activeVersion]) problems.push("ACTIVE_KEY_VERSION has no matching MASTER_KEY_V<n> variable");
  if (!Object.keys(byVersion).length && !problems.some((p) => p.startsWith("MASTER_KEY"))) problems.push("at least one MASTER_KEY_V<n> is required");
  const recoveryPepper = r.key32("RECOVERY_PEPPER");
  const csrfSecret = r.key32("CSRF_SECRET");
  const all = [...Object.values(byVersion), recoveryPepper, csrfSecret].filter(Boolean).map((b) => b.toString("hex"));
  if (new Set(all).size !== all.length) problems.push("MASTER_KEY_V*, RECOVERY_PEPPER and CSRF_SECRET must all be different values (never reuse a key)");

  // ---- passwords
  const argon = { m: r.int("ARGON2_M", { min: 7168, max: 4194304, def: 19456 }),
                  t: r.int("ARGON2_T", { min: 1, max: 20, def: 2 }),
                  p: r.int("ARGON2_P", { min: 1, max: 16, def: 1 }) };
  if (argon.m && argon.t && !ARGON2_OK.some(([m, t]) => argon.m >= m && argon.t >= t))
    problems.push("ARGON2_M/ARGON2_T are below the OWASP minimum Argon2id configurations (e.g. m=19456,t=2,p=1)");

  // ---- sessions
  const session = {
    cookieName: r.str("SESSION_COOKIE_NAME", { def: strict ? "__Host-sid" : "sid", pattern: /^[A-Za-z0-9_-]{1,64}$/ }),
    idleSeconds: r.int("SESSION_IDLE_SECONDS", { min: 300, max: 86400, def: 3600 }),
    absoluteSeconds: r.int("SESSION_ABSOLUTE_SECONDS", { min: 900, max: 2592000, def: 86400 }),
    stepUpSeconds: r.int("STEP_UP_SECONDS", { min: 60, max: 3600, def: 900 }),
    mfaChallengeTtlSeconds: r.int("MFA_CHALLENGE_TTL_SECONDS", { min: 60, max: 900, def: 300 }),
    mfaChallengeMaxAttempts: r.int("MFA_CHALLENGE_MAX_ATTEMPTS", { min: 1, max: 10, def: 5 }),
  };
  if (session.idleSeconds && session.absoluteSeconds && session.idleSeconds > session.absoluteSeconds)
    problems.push("SESSION_IDLE_SECONDS must not exceed SESSION_ABSOLUTE_SECONDS");
  if (strict && session.cookieName && !session.cookieName.startsWith("__Host-")) problems.push(`SESSION_COOKIE_NAME must start with __Host- in ${nodeEnv}`);
  if (session.idleSeconds > 3600) warnings.push("SESSION_IDLE_SECONDS > 3600 exceeds the NIST AAL2 recommendation (1 hour inactivity)");
  if (session.absoluteSeconds > 86400) warnings.push("SESSION_ABSOLUTE_SECONDS > 86400 exceeds the NIST AAL2 recommendation (24 hours overall)");

  // ---- rate limits
  const rateLimits = {
    loginFailsPerAccount: r.int("RL_LOGIN_FAILS_PER_ACCOUNT", { min: 3, max: 20, def: 5 }),
    loginWindowSeconds: r.int("RL_LOGIN_WINDOW_SECONDS", { min: 60, max: 86400, def: 900 }),
    loginPerIpPerMin: r.int("RL_LOGIN_PER_IP_PER_MIN", { min: 1, max: 600, def: 20 }),
    resetPerEmailPerHour: r.int("RL_RESET_PER_EMAIL_PER_HOUR", { min: 1, max: 20, def: 3 }),
    signupPerIpPerHour: r.int("RL_SIGNUP_PER_IP_PER_HOUR", { min: 1, max: 100, def: 5 }),
    invitesPerTenantPerHour: r.int("RL_INVITES_PER_TENANT_PER_HOUR", { min: 1, max: 500, def: 20 }),
  };

  // ---- email
  const emailProvider = r.oneOf("EMAIL_PROVIDER", ["console", "smtp"]);
  const emailFrom = r.str("EMAIL_FROM", { pattern: /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$|^[^\s@<>]+@localhost$/ });
  let smtp;
  if (emailProvider === "smtp") {
    smtp = { host: r.str("SMTP_HOST"), port: r.int("SMTP_PORT", { min: 1, max: 65535, required: true }),
             user: r.str("SMTP_USER"), pass: r.str("SMTP_PASS") };
  }
  if (strict && emailProvider === "console") problems.push(`EMAIL_PROVIDER must not be console in ${nodeEnv}`);

  // ---- optional groups (all-or-nothing)
  const wa = ["WEBAUTHN_RP_ID", "WEBAUTHN_RP_NAME", "WEBAUTHN_ORIGIN"];
  let webauthn;
  if (wa.some((k) => r.has(k))) {
    webauthn = { rpId: r.str("WEBAUTHN_RP_ID", { pattern: /^[a-z0-9.-]+$/i }), rpName: r.str("WEBAUTHN_RP_NAME"), origin: r.origin("WEBAUTHN_ORIGIN") };
    const waHost = webauthn.origin ? new URL(webauthn.origin).hostname.toLowerCase() : undefined;
    const rp = webauthn.rpId?.toLowerCase();
    if (rp && waHost && waHost !== rp && !waHost.endsWith("." + rp))
      problems.push("WEBAUTHN_RP_ID must equal or be a registrable suffix of the WEBAUTHN_ORIGIN host");
  }
  const blocklistPath = r.str("PASSWORD_BLOCKLIST_PATH", { required: false });
  const blocklistApi = r.url("PASSWORD_BLOCKLIST_API_URL", { protocols: ["https:"], required: false });
  if (blocklistPath && blocklistApi) problems.push("set only one of PASSWORD_BLOCKLIST_PATH or PASSWORD_BLOCKLIST_API_URL");
  if (deploymentMode === "local" && blocklistApi) problems.push("PASSWORD_BLOCKLIST_API_URL is not allowed when DEPLOYMENT_MODE is local (no outbound calls); use PASSWORD_BLOCKLIST_PATH");
  const quotas = { users: r.int("TENANT_QUOTA_USERS", { min: 1, max: 100000, def: 10 }),
                   oidcApps: r.int("TENANT_QUOTA_OIDC_APPS", { min: 0, max: 1000, def: 2 }) };

  if (problems.length) throw new ConfigError(problems);

  return Object.freeze({
    nodeEnv, strict, deploymentMode, port, logLevel, origins: { app: appOrigin, web: webOrigin, authenticator: authenticatorOrigin, cors: corsOrigins },
    db: { appUrl: dbUrl.toString(), migrationUrl: migUrl?.toString(), testUrl: testUrl?.toString(), poolMax: dbPoolMax },
    keys: { activeVersion, byVersion, recoveryPepper, csrfSecret },
    argon2: argon, session, rateLimits, quotas,
    email: { provider: emailProvider, from: emailFrom, smtp }, webauthn,
    passwordBlocklist: { path: blocklistPath, apiUrl: blocklistApi?.toString() },
    warnings,
  });
}

// Safe to log at startup: no secrets, no URLs with credentials.
export function summarize(cfg) {
  return {
    nodeEnv: cfg.nodeEnv, deploymentMode: cfg.deploymentMode, port: cfg.port, origins: cfg.origins,
    db: { host: new URL(cfg.db.appUrl).host, name: new URL(cfg.db.appUrl).pathname.slice(1), user: decodeURIComponent(new URL(cfg.db.appUrl).username), poolMax: cfg.db.poolMax },
    keys: { activeVersion: cfg.keys.activeVersion, versionsLoaded: Object.keys(cfg.keys.byVersion).map(Number), secrets: "[redacted]" },
    argon2: cfg.argon2, session: cfg.session, rateLimits: cfg.rateLimits, quotas: cfg.quotas,
    email: { provider: cfg.email.provider, from: cfg.email.from }, webauthn: cfg.webauthn ? { rpId: cfg.webauthn.rpId } : null,
    warnings: cfg.warnings,
  };
}
