import Fastify from "fastify";
import { serializerCompiler, validatorCompiler } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../packages/core/src/config.ts";
import { completeMailer, createMailer, type Mailer, type SecurityMailer } from "./email/mailer.ts";
import { errorHandler } from "./http/errors.ts";
import type { AfterResponseTask, Timeout } from "./http/guards.ts";
import { authRoutes } from "./routes/auth.ts";
import { healthRoutes } from "./routes/health.ts";
import { invitationRoutes } from "./routes/invitations.ts";
import { meRoutes } from "./routes/me.ts";
import { accountRoutes } from "./routes/account.ts";
import { mfaAuthRoutes } from "./routes/mfa-auth.ts";
import { mfaRoutes } from "./routes/mfa.ts";
import { isOidcPath, oidcRoutes } from "./routes/oidc.ts";
import { signinRoutes } from "./routes/signin.ts";
import { applicationRoutes } from "./routes/applications.ts";
import { auditRoutes } from "./routes/audit.ts";
import { loadSigningKeys } from "./db/oidc-records.ts";
import { createProvider, openSigningKeys } from "./oidc/provider.ts";
import { passkeyRoutes } from "./routes/passkeys.ts";
import { passwordRoutes } from "./routes/password.ts";
import { signupRoutes } from "./routes/signup.ts";
import { userRoutes } from "./routes/users.ts";
import { systemClock, type Clock } from "./security/clock.ts";
import { createDummyHash, loadBlocklist } from "./security/passwords.ts";

export type BuildAppOptions = {
  config: AppConfig;
  /** A mailer that implements only the stage 1 emails is accepted; see completeMailer(). */
  mailer?: Mailer & Partial<SecurityMailer>;
  blocklist?: ReadonlySet<string>;
  dummyHash?: string;
  /** Source of time for security decisions. Defaults to the system clock; tests inject their own. */
  clock?: Clock;
  /**
   * Where to write the request log, for tests that scan it. Request logging is otherwise off
   * when NODE_ENV=test. This only adds a log destination; it changes no behaviour.
   */
  logStream?: NodeJS.WritableStream;
  /** The timer behind the send timeout of after-response email. Defaults to setTimeout; tests inject their own. */
  timeout?: Timeout;
};

const systemTimeout: Timeout = (ms) => {
  let handle: NodeJS.Timeout | undefined;
  const promise = new Promise<void>((resolve) => { handle = setTimeout(resolve, ms); handle.unref(); });
  return { promise, cancel: () => { clearTimeout(handle); } };
};

export async function buildApp(opts: BuildAppOptions) {
  const cfg = opts.config;
  const blocklist = opts.blocklist ?? loadBlocklist(cfg.passwordBlocklist.path);
  const dummyHash = opts.dummyHash ?? (await createDummyHash(cfg.argon2));
  const clock = opts.clock ?? systemClock;

  const redact = {
    paths: [
      "req.headers.cookie",
      "req.headers.authorization",
      "req.headers['x-csrf-token']",
      "res.headers['set-cookie']",
    ],
    censor: "[REDACTED]",
  };
  // Decision A-3: a request is logged with its path only, never its query string, on every route.
  // (The sign-in protocol carries state, nonce and PKCE values in the query.)
  const serializers = {
    req: (req: { method?: string; url?: string; ip?: string; socket?: { remotePort?: number } }) => ({
      method: req.method,
      url: typeof req.url === "string" ? req.url.split("?", 1)[0] : undefined,
      remoteAddress: req.ip,
      remotePort: req.socket?.remotePort,
    }),
  };
  const app = Fastify({
    bodyLimit: 16 * 1024,
    // Stage 1 audit, M-5. X-Forwarded-For, -Proto and -Host are believed only on a connection
    // from a listed proxy; req.ip is then the last address in the chain that is not such a
    // proxy. With no proxy listed (the default) they are never read. The list holds literal
    // addresses and ranges only and can never cover every peer (config.ts, TRUSTED_PROXIES).
    trustProxy: cfg.trustedProxies.length > 0 ? [...cfg.trustedProxies] : false,
    logger: opts.logStream
      ? { level: "trace", stream: opts.logStream, redact, serializers }
      : cfg.nodeEnv === "test"
        ? false
        : { level: cfg.logLevel, redact, serializers },
  });

  // Each configuration warning is logged once, at startup, at warn level. None contains a secret.
  for (const warning of cfg.warnings) app.log.warn({ event: "config.warning" }, warning);

  const mailer = opts.mailer
    ? completeMailer(opts.mailer, (method) => { app.log.warn({ event: "mail.not_implemented", method }, "injected mailer cannot send this email"); })
    : createMailer(cfg);

  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  app.removeContentTypeParser("text/plain");
  app.setErrorHandler(errorHandler);
  app.setNotFoundHandler((_req, reply) => {
    return reply.status(404).send({
      error: { code: "not_found", message: "Route not found." },
    });
  });

  // The timer and the register of after-response work.
  const timeout = opts.timeout ?? systemTimeout;
  const background = new Set<Promise<void>>();

  // The first hook of all, so that every request has its queue (see "Work that must not delay
  // an answer" below). `close` on the response is emitted when it has been sent and also when
  // the connection goes away before that.
  app.addHook("onRequest", (req, reply, done) => {
    const waiting: AfterResponseTask[] = [];
    let ended = false;
    const start = (task: AfterResponseTask) => {
      const running: Promise<void> = (async () => task({ timeout }))()
        .catch((err: unknown) => { req.log.error({ event: "background.failed", err: { name: (err as { name?: unknown } | null | undefined)?.name } }, "after-response work failed"); })
        .finally(() => { background.delete(running); });
      background.add(running);
    };
    req.afterResponse = {
      push: (task) => { if (ended) start(task); else waiting.push(task); },
      end: () => { ended = true; for (const task of waiting.splice(0)) start(task); },
    };
    reply.raw.once("close", () => req.afterResponse?.end());
    done();
  });

  // Security headers and CORS preflight/response headers on allowed origins.
  const allowedOrigins = new Set([cfg.origins.app, ...cfg.origins.cors]);
  app.addHook("onRequest", async (req, reply) => {
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Referrer-Policy", "strict-origin-when-cross-origin");
    reply.header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'");
    // Responses carry session state, CSRF tokens and, in stage 2, secrets that are shown once.
    reply.header("Cache-Control", "no-store");
    const origin = req.headers.origin;
    // The library answers cross-origin requests to its own addresses itself (stage 3 contract
    // section 4): any origin for discovery and keys, a public application's own origins for token
    // and userinfo.
    if (isOidcPath(req.url)) return;
    if (typeof origin === "string" && allowedOrigins.has(origin)) {
      // Semgrep reads this as the request choosing the allowed origin. It is not: the header is
      // sent only when the origin equals a configured one, so it names one of those (decision 124).
      reply.header("Access-Control-Allow-Origin", origin); // nosemgrep: javascript.express.security.cors-misconfiguration.cors-misconfiguration
      reply.header("Access-Control-Allow-Credentials", "true");
      reply.header("Vary", "Origin");
      if (req.method === "OPTIONS") {
        reply.header("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS");
        reply.header("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token");
        return reply.status(204).send();
      }
    }
  });

  // Work that must not delay an answer (guards.ts, announcePasswordKnown) is queued on the
  // request and started when the request has ENDED, for whatever reason: the response was
  // sent, or the client closed the connection first (fourth review of stage 2, R4-1). If the
  // request has ended already when the work is queued, it starts at once. Each task catches its
  // own errors.
  app.decorateRequest("afterResponse", null);
  app.addHook("onResponse", (req, _reply, done) => { req.afterResponse?.end(); done(); });
  app.decorate("backgroundIdle", async () => {
    while (background.size > 0) await Promise.allSettled([...background]);
  });
  // The process does not go away underneath an email that is being sent.
  app.addHook("onClose", async () => { await app.backgroundIdle(); });

  await app.register(healthRoutes);
  await app.register(signupRoutes({ config: cfg, mailer, blocklist }));
  await app.register(authRoutes({ config: cfg, dummyHash, clock }));
  await app.register(mfaAuthRoutes({ config: cfg, mailer, clock }));
  await app.register(meRoutes(cfg));
  await app.register(mfaRoutes({ config: cfg, mailer, dummyHash, clock }));
  await app.register(passkeyRoutes({ config: cfg, mailer, dummyHash, clock }));
  await app.register(passwordRoutes({ config: cfg, mailer, blocklist, dummyHash, clock }));
  await app.register(invitationRoutes({ config: cfg, mailer, blocklist, dummyHash, clock }));
  await app.register(userRoutes({ config: cfg, mailer, clock }));
  await app.register(applicationRoutes({ config: cfg, mailer, dummyHash, clock }));
  await app.register(auditRoutes({ config: cfg }));

  // Product sign-in (stage 3). The signing keys are read once, here (contract section 2.7). Without
  // an active key the library's routes answer 503, and server.ts refuses to start.
  const signingKeys = await loadSigningKeys();
  const provider = signingKeys.some((k) => k.state === "active")
    ? createProvider({ config: cfg, signingKeys: openSigningKeys(signingKeys, cfg.keys) })
    : undefined;
  app.decorate("oidcReady", provider !== undefined);
  await app.register(oidcRoutes({ config: cfg, provider, clock }));
  await app.register(signinRoutes({ config: cfg, provider, mailer, dummyHash, clock }));
  await app.register(accountRoutes({ config: cfg, mailer, dummyHash, clock }));

  return app;
}
