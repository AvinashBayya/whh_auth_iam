import { BlockList, isIP } from "node:net"; // egress-ok: address parsing only (isIP, BlockList); no socket is opened
// Startup configuration validation. Zero dependencies.
// - Collects ALL problems and throws once (fail fast at boot, nothing half-configured).
// - Error messages name variables and rules but NEVER include values.
// - Does not load .env files: run `node --env-file=.env server.mjs` (Node 20.6+) or inject real env vars.
import { Buffer } from "node:buffer";

export class ConfigError extends Error {
  problems: string[];

  constructor(problems: string[]) {
    super("Invalid configuration:\n" + problems.map((p) => ` - ${p}`).join("\n"));
    this.name = "ConfigError";
    this.problems = problems;
  }
}

const ENVS = ["development", "test", "staging", "production"] as const;
const MODES = ["hosted", "local"] as const;
const LOG_LEVELS = ["debug", "info", "warn", "error"] as const;
const EMAIL_PROVIDERS = ["console", "smtp"] as const;

export type NodeEnv = (typeof ENVS)[number];
export type DeploymentMode = (typeof MODES)[number];
export type LogLevel = (typeof LOG_LEVELS)[number];
export type EmailProvider = (typeof EMAIL_PROVIDERS)[number];

export type AppConfig = Readonly<{
  nodeEnv: NodeEnv;
  strict: boolean;
  deploymentMode: DeploymentMode;
  port: number;
  logLevel: LogLevel;
  origins: {
    app: string;
    web: string;
    authenticator: string | undefined;
    cors: string[];
  };
  /**
   * The reverse proxies in front of this service: literal addresses and CIDR ranges. Forwarded
   * headers (client address, scheme, host) are believed only on a connection from one of them.
   * Empty: no forwarded header is believed.
   */
  trustedProxies: readonly string[];
  db: {
    appUrl: string;
    migrationUrl: string | undefined;
    testUrl: string | undefined;
    poolMax: number;
  };
  keys: {
    activeVersion: number;
    byVersion: Record<number, Buffer>;
    recoveryPepper: Buffer;
    csrfSecret: Buffer;
  };
  argon2: { m: number; t: number; p: number };
  session: {
    cookieName: string;
    mfaCookieName: string;
    idleSeconds: number;
    absoluteSeconds: number;
    stepUpSeconds: number;
    mfaChallengeTtlSeconds: number;
    mfaChallengeMaxAttempts: number;
  };
  rateLimits: {
    loginFailsPerAccount: number;
    loginWindowSeconds: number;
    loginPerIpPerMin: number;
    resetPerEmailPerHour: number;
    resetPerIpPerHour: number;
    mfaPerIpPerMin: number;
    mfaPerAccount: number;
    signupPerIpPerHour: number;
    invitesPerTenantPerHour: number;
    oidcAuthorizePerIpPerMin: number;
    oidcAuthorizePerClientPerMin: number;
    oidcTokenPerIpPerMin: number;
    oidcTokenPerClientPerMin: number;
    oidcClientAuthFailsPerIp: number;
  };
  quotas: { users: number; oidcApps: number };
  email: {
    provider: EmailProvider;
    from: string;
    /**
     * `allowPlaintext` is false unless SMTP_ALLOW_PLAINTEXT=true, which is accepted in local mode
     * only. When false the connection must be TLS with a verified certificate before anything
     * is sent.
     */
    smtp: { host: string; port: number; user: string; pass: string; allowPlaintext: boolean } | undefined;
  };
  webauthn: { rpId: string; rpName: string; origin: string } | undefined;
  passwordBlocklist: { path: string | undefined; apiUrl: string | undefined };
  warnings: string[];
}>;

const PLACEHOLDER = /change[_-]?me|example|placeholder|your[_-]|todo|xxx/i;
const BAD_DB_USERS = new Set(["postgres", "root", "admin", "superuser", "iam_owner"]);
// OWASP Argon2id minimum equivalent configurations (m in KiB, t iterations, p parallelism)
const ARGON2_OK: ReadonlyArray<readonly [number, number]> = [[47104, 1], [19456, 2], [12288, 3], [9216, 4], [7168, 5]];

// TRUSTED_PROXIES: it must never be possible to trust every peer (stage 3 brief, phase 0).
const MAX_TRUSTED_PROXIES = 32;
const MIN_PROXY_PREFIX = { 4: 8, 6: 32 } as const; // nothing wider than 10.0.0.0/8 or a /32 of IPv6
const IPV4_MAPPED = new BlockList();
IPV4_MAPPED.addSubnet("::ffff:0:0", 96, "ipv6");

/** Why `entry` is not acceptable in TRUSTED_PROXIES, or null. */
function trustedProxyProblem(entry: string): string | null {
  const notAddress = "contains an entry that is not an IP address or a CIDR range";
  const m = /^([0-9A-Fa-f:.]+)(?:\/(0|[1-9][0-9]{0,2}))?$/.exec(entry);
  if (!m) return notAddress;
  const family = isIP(m[1]!);
  if (family !== 4 && family !== 6) return notAddress;
  const bits = family === 4 ? 32 : 128;
  const prefix = m[2] === undefined ? bits : Number(m[2]);
  if (prefix > bits) return notAddress;
  if (family === 6 && IPV4_MAPPED.check(m[1]!, "ipv6")) return "must give IPv4 proxies as IPv4, not as IPv4-mapped IPv6";
  if (prefix < MIN_PROXY_PREFIX[family]) return `contains a range that is too wide (the shortest prefix allowed is /${MIN_PROXY_PREFIX[4]} for IPv4 and /${MIN_PROXY_PREFIX[6]} for IPv6)`;
  return null;
}

function makeReader(env: Record<string, string | undefined>, problems: string[]) {
  const raw = (k: string): string | undefined => (env[k] === undefined || env[k] === "" ? undefined : String(env[k]));
  const bad = (k: string, why: string): undefined => {
    problems.push(`${k} ${why}`);
    return undefined;
  };
  return {
    has: (k: string): boolean => raw(k) !== undefined,
    str(k: string, { def, required = true, pattern, max = 2048 }: { def?: string; required?: boolean; pattern?: RegExp; max?: number } = {}): string | undefined {
      const v = raw(k);
      if (v === undefined) return def !== undefined ? def : (required ? bad(k, "is required") : undefined);
      if (v.length > max) return bad(k, "is too long");
      if (pattern && !pattern.test(v)) return bad(k, "has an invalid format");
      return v;
    },
    int(k: string, { min, max, def, required = false }: { min?: number; max?: number; def?: number; required?: boolean } = {}): number | undefined {
      const v = raw(k);
      if (v === undefined) return def !== undefined ? def : (required ? bad(k, "is required") : undefined);
      if (!/^-?\d+$/.test(v)) return bad(k, "must be an integer");
      const n = Number(v);
      if (!Number.isSafeInteger(n) || (min !== undefined && n < min) || (max !== undefined && n > max)) {
        return bad(k, `must be an integer between ${min} and ${max}`);
      }
      return n;
    },
    oneOf<const T extends readonly string[]>(k: string, values: T, { def }: { def?: T[number] } = {}): T[number] | undefined {
      const v = raw(k);
      if (v === undefined) return def !== undefined ? def : bad(k, "is required");
      return (values as readonly string[]).includes(v) ? (v as T[number]) : bad(k, `must be one of: ${values.join(", ")}`);
    },
    url(k: string, { protocols, required = true }: { protocols?: string[]; required?: boolean } = {}): URL | undefined {
      const v = raw(k);
      if (v === undefined) return required ? bad(k, "is required") : undefined;
      try {
        const u = new URL(v);
        if (protocols && !protocols.includes(u.protocol)) return bad(k, `must use ${protocols.join(" or ")}`);
        return u;
      } catch {
        return bad(k, "must be a valid URL");
      }
    },
    origin(k: string, { required = true }: { required?: boolean } = {}): string | undefined {
      const u = this.url(k, { protocols: ["http:", "https:"], required });
      if (!u) return undefined;
      if (u.pathname !== "/" || u.search || u.hash || u.username) return bad(k, "must be an origin only (scheme://host[:port])");
      return u.origin;
    },
    originList(k: string): string[] | undefined {
      const v = raw(k);
      if (v === undefined) return bad(k, "is required");
      const out: string[] = [];
      for (const part of v.split(",").map((s) => s.trim()).filter(Boolean)) {
        if (part === "*") {
          bad(k, "must not contain a wildcard");
          continue;
        }
        try {
          const u = new URL(part);
          if (u.pathname !== "/" || u.search) throw 0;
          out.push(u.origin);
        } catch {
          bad(k, "contains an invalid origin");
        }
      }
      return out;
    },
    /** A comma-separated list of literal IP addresses and CIDR ranges. Empty when not set. */
    proxyList(k: string): string[] {
      const parts = (raw(k) ?? "").split(",").map((s) => s.trim()).filter(Boolean);
      if (parts.length > MAX_TRUSTED_PROXIES) {
        bad(k, `must list at most ${MAX_TRUSTED_PROXIES} addresses or ranges`);
        return [];
      }
      const whys = new Set(parts.map(trustedProxyProblem).filter((w): w is string => w !== null));
      for (const why of whys) bad(k, why);
      return whys.size ? [] : parts;
    },
    // 32 random bytes, base64 / base64url
    key32(k: string, { required = true }: { required?: boolean } = {}): Buffer | undefined {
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

export function loadConfig(env: Record<string, string | undefined> = process.env): AppConfig {
  const problems: string[] = [];
  const warnings: string[] = [];
  const r = makeReader(env, problems);

  const nodeEnv = r.oneOf("NODE_ENV", ENVS);
  const strict = nodeEnv === "staging" || nodeEnv === "production";
  // hosted: many organisations, public signup. local: one organisation installed on a client's own
  // server, no public signup, no outbound network calls.
  const deploymentMode = r.oneOf("DEPLOYMENT_MODE", MODES, { def: "hosted" });

  // ---- server / origins
  const port = r.int("PORT", { min: 1, max: 65535, def: 3000 });
  const appOrigin = r.origin("APP_ORIGIN");
  const webOrigin = r.origin("WEB_ORIGIN");
  const authenticatorOrigin = r.origin("AUTHENTICATOR_ORIGIN", { required: false });
  const corsOrigins = r.originList("CORS_ALLOWED_ORIGINS");
  const trustedProxies = r.proxyList("TRUSTED_PROXIES");
  const logLevel = r.oneOf("LOG_LEVEL", LOG_LEVELS, { def: "info" });
  if (strict) {
    for (const [k, v] of [["APP_ORIGIN", appOrigin], ["WEB_ORIGIN", webOrigin], ["AUTHENTICATOR_ORIGIN", authenticatorOrigin]] as const) {
      if (v && !v.startsWith("https://")) problems.push(`${k} must use https in ${nodeEnv}`);
    }
    for (const o of corsOrigins ?? []) {
      if (!o.startsWith("https://")) {
        problems.push(`CORS_ALLOWED_ORIGINS must use https in ${nodeEnv}`);
        break;
      }
    }
  }
  // Stage 3, decision D-1. APP_ORIGIN is the issuer of the sign-in service. In hosted mode it is
  // https, except on this machine (localhost or 127.0.0.1) with NODE_ENV development or test.
  // With NODE_ENV=test the service never starts on any other host, so a test setting cannot
  // serve real users over http.
  if (appOrigin) {
    const host = new URL(appOrigin).hostname;
    const loopback = host === "localhost" || host === "127.0.0.1";
    if (!strict && deploymentMode === "hosted" && !appOrigin.startsWith("https://") && !loopback) {
      problems.push("APP_ORIGIN must use https in hosted mode unless its host is localhost or 127.0.0.1");
    }
    if (nodeEnv === "test" && !loopback) problems.push("APP_ORIGIN must be on localhost or 127.0.0.1 when NODE_ENV is test");
  }

  // ---- database
  const dbUrl = r.url("DATABASE_URL", { protocols: ["postgres:", "postgresql:"] });
  const migUrl = r.url("MIGRATION_DATABASE_URL", { protocols: ["postgres:", "postgresql:"], required: nodeEnv !== "production" });
  const testUrl = r.url("TEST_DATABASE_URL", { protocols: ["postgres:", "postgresql:"], required: nodeEnv === "test" });
  const dbName = (u: URL): string => decodeURIComponent(u.pathname.replace(/^\//, ""));
  const dbUser = (u: URL): string => decodeURIComponent(u.username);
  if (dbUrl) {
    if (!dbUser(dbUrl)) problems.push("DATABASE_URL must include a username");
    if (BAD_DB_USERS.has(dbUser(dbUrl).toLowerCase())) {
      problems.push("DATABASE_URL must use the least-privilege runtime role, not a superuser/owner role");
    }
    if (migUrl && dbUser(dbUrl) === dbUser(migUrl)) problems.push("DATABASE_URL and MIGRATION_DATABASE_URL must use different roles");
    if (strict && PLACEHOLDER.test(decodeURIComponent(dbUrl.password))) problems.push("DATABASE_URL password looks like a placeholder");
    if (strict && !dbUrl.searchParams.get("sslmode") && !dbUrl.searchParams.get("ssl")) {
      warnings.push("DATABASE_URL has no sslmode; require TLS to the database unless it is on a private network");
    }
    if (nodeEnv !== "test" && testUrl && dbName(dbUrl) === dbName(testUrl)) {
      problems.push("DATABASE_URL must not point at the test database");
    }
  }
  if (nodeEnv === "test" && testUrl && !/test/i.test(dbName(testUrl))) problems.push("TEST_DATABASE_URL database name must contain 'test'");
  if (nodeEnv === "test" && dbUrl && testUrl && dbName(dbUrl) !== dbName(testUrl)) {
    problems.push("in test, DATABASE_URL must point at the TEST_DATABASE_URL database");
  }
  const dbPoolMax = r.int("DB_POOL_MAX", { min: 1, max: 200, def: 10 });

  // ---- keys & secrets (all distinct, 32 bytes)
  const byVersion: Record<number, Buffer> = {};
  for (const k of Object.keys(env)) {
    const m = /^MASTER_KEY_V(\d+)$/.exec(k);
    if (m && env[k] !== "") {
      const key = r.key32(k);
      if (key) byVersion[Number(m[1])] = key;
    }
  }
  const activeVersion = r.int("ACTIVE_KEY_VERSION", { min: 1, max: 100000, required: true });
  if (activeVersion !== undefined && !byVersion[activeVersion]) problems.push("ACTIVE_KEY_VERSION has no matching MASTER_KEY_V<n> variable");
  if (!Object.keys(byVersion).length && !problems.some((p) => p.startsWith("MASTER_KEY"))) {
    problems.push("at least one MASTER_KEY_V<n> is required");
  }
  const recoveryPepper = r.key32("RECOVERY_PEPPER");
  const csrfSecret = r.key32("CSRF_SECRET");
  const all = [...Object.values(byVersion), recoveryPepper, csrfSecret].filter((b): b is Buffer => Boolean(b)).map((b) => b.toString("hex"));
  if (new Set(all).size !== all.length) problems.push("MASTER_KEY_V*, RECOVERY_PEPPER and CSRF_SECRET must all be different values (never reuse a key)");

  // ---- passwords
  const argon = {
    m: r.int("ARGON2_M", { min: 7168, max: 4194304, def: 19456 }),
    t: r.int("ARGON2_T", { min: 1, max: 20, def: 2 }),
    p: r.int("ARGON2_P", { min: 1, max: 16, def: 1 }),
  };
  if (argon.m && argon.t && !ARGON2_OK.some(([m, t]) => argon.m! >= m && argon.t! >= t)) {
    problems.push("ARGON2_M/ARGON2_T are below the OWASP minimum Argon2id configurations (e.g. m=19456,t=2,p=1)");
  }

  // ---- sessions
  const session = {
    cookieName: r.str("SESSION_COOKIE_NAME", { def: strict ? "__Host-sid" : "sid", pattern: /^[A-Za-z0-9_-]{1,64}$/ }),
    // Holds the MFA challenge token between the password step and the second factor.
    mfaCookieName: r.str("MFA_COOKIE_NAME", { def: strict ? "__Host-mfa" : "mfa", pattern: /^[A-Za-z0-9_-]{1,64}$/ }),
    idleSeconds: r.int("SESSION_IDLE_SECONDS", { min: 300, max: 86400, def: 3600 }),
    absoluteSeconds: r.int("SESSION_ABSOLUTE_SECONDS", { min: 900, max: 2592000, def: 86400 }),
    // How long a second-factor check counts as fresh for a sensitive action (stage 2: 5 minutes).
    stepUpSeconds: r.int("STEP_UP_SECONDS", { min: 60, max: 3600, def: 300 }),
    mfaChallengeTtlSeconds: r.int("MFA_CHALLENGE_TTL_SECONDS", { min: 60, max: 900, def: 300 }),
    mfaChallengeMaxAttempts: r.int("MFA_CHALLENGE_MAX_ATTEMPTS", { min: 1, max: 10, def: 5 }),
  };
  if (session.idleSeconds && session.absoluteSeconds && session.idleSeconds > session.absoluteSeconds) {
    problems.push("SESSION_IDLE_SECONDS must not exceed SESSION_ABSOLUTE_SECONDS");
  }
  if (strict && session.cookieName && !session.cookieName.startsWith("__Host-")) {
    problems.push(`SESSION_COOKIE_NAME must start with __Host- in ${nodeEnv}`);
  }
  if (strict && session.mfaCookieName && !session.mfaCookieName.startsWith("__Host-")) {
    problems.push(`MFA_COOKIE_NAME must start with __Host- in ${nodeEnv}`);
  }
  if (session.cookieName && session.mfaCookieName && session.cookieName === session.mfaCookieName) {
    problems.push("MFA_COOKIE_NAME must differ from SESSION_COOKIE_NAME");
  }
  if (session.idleSeconds && session.idleSeconds > 3600) {
    warnings.push("SESSION_IDLE_SECONDS > 3600 exceeds the NIST AAL2 recommendation (1 hour inactivity)");
  }
  if (session.absoluteSeconds && session.absoluteSeconds > 86400) {
    warnings.push("SESSION_ABSOLUTE_SECONDS > 86400 exceeds the NIST AAL2 recommendation (24 hours overall)");
  }

  // ---- rate limits
  const rateLimits = {
    loginFailsPerAccount: r.int("RL_LOGIN_FAILS_PER_ACCOUNT", { min: 3, max: 20, def: 5 }),
    loginWindowSeconds: r.int("RL_LOGIN_WINDOW_SECONDS", { min: 60, max: 86400, def: 900 }),
    loginPerIpPerMin: r.int("RL_LOGIN_PER_IP_PER_MIN", { min: 1, max: 600, def: 20 }),
    resetPerEmailPerHour: r.int("RL_RESET_PER_EMAIL_PER_HOUR", { min: 1, max: 20, def: 3 }),
    resetPerIpPerHour: r.int("RL_RESET_PER_IP_PER_HOUR", { min: 1, max: 1000, def: 10 }),
    mfaPerIpPerMin: r.int("RL_MFA_PER_IP_PER_MIN", { min: 1, max: 600, def: 20 }),
    // Second-factor attempts per account in one RL_LOGIN_WINDOW_SECONDS window, whatever the outcome.
    mfaPerAccount: r.int("RL_MFA_PER_ACCOUNT", { min: 3, max: 100, def: 10 }),
    signupPerIpPerHour: r.int("RL_SIGNUP_PER_IP_PER_HOUR", { min: 1, max: 100, def: 5 }),
    invitesPerTenantPerHour: r.int("RL_INVITES_PER_TENANT_PER_HOUR", { min: 1, max: 500, def: 20 }),
    // Stage 3 contract section 2.10. The token endpoint's limits are high because a product
    // server sends every user's refreshes from one address.
    oidcAuthorizePerIpPerMin: r.int("RL_OIDC_AUTHORIZE_PER_IP_PER_MIN", { min: 1, max: 6000, def: 60 }),
    oidcAuthorizePerClientPerMin: r.int("RL_OIDC_AUTHORIZE_PER_CLIENT_PER_MIN", { min: 1, max: 60000, def: 600 }),
    oidcTokenPerIpPerMin: r.int("RL_OIDC_TOKEN_PER_IP_PER_MIN", { min: 1, max: 60000, def: 600 }),
    oidcTokenPerClientPerMin: r.int("RL_OIDC_TOKEN_PER_CLIENT_PER_MIN", { min: 1, max: 60000, def: 1200 }),
    // Failed client authentication per address, in a 15-minute window.
    oidcClientAuthFailsPerIp: r.int("RL_OIDC_CLIENT_AUTH_FAILS_PER_IP", { min: 1, max: 1000, def: 10 }),
  };

  // ---- email
  const emailProvider = r.oneOf("EMAIL_PROVIDER", EMAIL_PROVIDERS);
  const emailFrom = r.str("EMAIL_FROM", { pattern: /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$|^[^\s@<>]+@localhost$/ });
  // Email carries password reset links, and the connection carries the SMTP password. It is sent
  // over TLS with a verified certificate. Hosted mode has no way round that: asking for one is a
  // configuration error, so the service does not start. A local installation whose mail relay
  // has no TLS can say so explicitly, and is warned at startup.
  const allowPlainSmtp = r.oneOf("SMTP_ALLOW_PLAINTEXT", ["false", "true"] as const, { def: "false" }) === "true";
  if (allowPlainSmtp && deploymentMode !== "local") {
    problems.push("SMTP_ALLOW_PLAINTEXT must not be true unless DEPLOYMENT_MODE is local: email is sent over TLS with a verified certificate");
  }
  let smtp: { host: string; port: number; user: string; pass: string; allowPlaintext: boolean } | undefined;
  if (emailProvider === "smtp") {
    const host = r.str("SMTP_HOST");
    const smtpPort = r.int("SMTP_PORT", { min: 1, max: 65535, required: true });
    const user = r.str("SMTP_USER");
    const pass = r.str("SMTP_PASS");
    if (host && smtpPort !== undefined && user && pass) {
      smtp = { host, port: smtpPort, user, pass, allowPlaintext: allowPlainSmtp };
    }
    if (allowPlainSmtp && deploymentMode === "local") {
      warnings.push(
        "SMTP_ALLOW_PLAINTEXT is true: email, including password reset links, and the SMTP password may cross the network " +
        "to SMTP_HOST without encryption, where they can be read or changed. Use it only for a mail relay on the same private network",
      );
    }
  }
  if (strict && emailProvider === "console") problems.push(`EMAIL_PROVIDER must not be console in ${nodeEnv}`);

  // ---- optional groups (all-or-nothing)
  const wa = ["WEBAUTHN_RP_ID", "WEBAUTHN_RP_NAME", "WEBAUTHN_ORIGIN"];
  let webauthn: { rpId: string; rpName: string; origin: string } | undefined;
  if (wa.some((k) => r.has(k))) {
    const rpId = r.str("WEBAUTHN_RP_ID", { pattern: /^[a-z0-9.-]+$/i });
    const rpName = r.str("WEBAUTHN_RP_NAME");
    const origin = r.origin("WEBAUTHN_ORIGIN");
    const waHost = origin ? new URL(origin).hostname.toLowerCase() : undefined;
    const rp = rpId?.toLowerCase();
    if (rp && waHost && waHost !== rp && !waHost.endsWith("." + rp)) {
      problems.push("WEBAUTHN_RP_ID must equal or be a registrable suffix of the WEBAUTHN_ORIGIN host");
    }
    if (rpId && rpName && origin) {
      webauthn = { rpId, rpName, origin };
    }
  }
  const blocklistPath = r.str("PASSWORD_BLOCKLIST_PATH", { required: false });
  const blocklistApi = r.url("PASSWORD_BLOCKLIST_API_URL", { protocols: ["https:"], required: false });
  if (blocklistPath && blocklistApi) problems.push("set only one of PASSWORD_BLOCKLIST_PATH or PASSWORD_BLOCKLIST_API_URL");
  if (deploymentMode === "local" && blocklistApi) {
    problems.push("PASSWORD_BLOCKLIST_API_URL is not allowed when DEPLOYMENT_MODE is local (no outbound calls); use PASSWORD_BLOCKLIST_PATH");
  }
  const quotas = {
    users: r.int("TENANT_QUOTA_USERS", { min: 1, max: 100000, def: 10 }),
    oidcApps: r.int("TENANT_QUOTA_OIDC_APPS", { min: 0, max: 1000, def: 2 }),
  };

  if (problems.length) throw new ConfigError(problems);

  return Object.freeze({
    nodeEnv: nodeEnv!,
    strict,
    deploymentMode: deploymentMode!,
    port: port!,
    logLevel: logLevel!,
    origins: { app: appOrigin!, web: webOrigin!, authenticator: authenticatorOrigin, cors: corsOrigins! },
    trustedProxies: Object.freeze(trustedProxies),
    db: { appUrl: dbUrl!.toString(), migrationUrl: migUrl?.toString(), testUrl: testUrl?.toString(), poolMax: dbPoolMax! },
    keys: { activeVersion: activeVersion!, byVersion, recoveryPepper: recoveryPepper!, csrfSecret: csrfSecret! },
    argon2: { m: argon.m!, t: argon.t!, p: argon.p! },
    session: {
      cookieName: session.cookieName!,
      mfaCookieName: session.mfaCookieName!,
      idleSeconds: session.idleSeconds!,
      absoluteSeconds: session.absoluteSeconds!,
      stepUpSeconds: session.stepUpSeconds!,
      mfaChallengeTtlSeconds: session.mfaChallengeTtlSeconds!,
      mfaChallengeMaxAttempts: session.mfaChallengeMaxAttempts!,
    },
    rateLimits: {
      loginFailsPerAccount: rateLimits.loginFailsPerAccount!,
      loginWindowSeconds: rateLimits.loginWindowSeconds!,
      loginPerIpPerMin: rateLimits.loginPerIpPerMin!,
      resetPerEmailPerHour: rateLimits.resetPerEmailPerHour!,
      resetPerIpPerHour: rateLimits.resetPerIpPerHour!,
      mfaPerIpPerMin: rateLimits.mfaPerIpPerMin!,
      mfaPerAccount: rateLimits.mfaPerAccount!,
      signupPerIpPerHour: rateLimits.signupPerIpPerHour!,
      invitesPerTenantPerHour: rateLimits.invitesPerTenantPerHour!,
      oidcAuthorizePerIpPerMin: rateLimits.oidcAuthorizePerIpPerMin!,
      oidcAuthorizePerClientPerMin: rateLimits.oidcAuthorizePerClientPerMin!,
      oidcTokenPerIpPerMin: rateLimits.oidcTokenPerIpPerMin!,
      oidcTokenPerClientPerMin: rateLimits.oidcTokenPerClientPerMin!,
      oidcClientAuthFailsPerIp: rateLimits.oidcClientAuthFailsPerIp!,
    },
    quotas: { users: quotas.users!, oidcApps: quotas.oidcApps! },
    email: { provider: emailProvider!, from: emailFrom!, smtp },
    webauthn,
    passwordBlocklist: { path: blocklistPath, apiUrl: blocklistApi?.toString() },
    warnings,
  });
}

// Safe to log at startup: no secrets, no URLs with credentials.
export function summarize(cfg: AppConfig) {
  const db = new URL(cfg.db.appUrl);
  return {
    nodeEnv: cfg.nodeEnv,
    deploymentMode: cfg.deploymentMode,
    port: cfg.port,
    origins: cfg.origins,
    trustedProxies: cfg.trustedProxies,
    db: { host: db.host, name: db.pathname.slice(1), user: decodeURIComponent(db.username), poolMax: cfg.db.poolMax },
    keys: { activeVersion: cfg.keys.activeVersion, versionsLoaded: Object.keys(cfg.keys.byVersion).map(Number), secrets: "[redacted]" },
    argon2: cfg.argon2,
    session: cfg.session,
    rateLimits: cfg.rateLimits,
    quotas: cfg.quotas,
    email: { provider: cfg.email.provider, from: cfg.email.from },
    webauthn: cfg.webauthn ? { rpId: cfg.webauthn.rpId } : null,
    warnings: cfg.warnings,
  };
}
