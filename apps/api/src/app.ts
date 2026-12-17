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
import { mfaAuthRoutes } from "./routes/mfa-auth.ts";
import { mfaRoutes } from "./routes/mfa.ts";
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
  return { promise, cancel: () => clearTimeout(handle) };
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
  const app = Fastify({
    bodyLimit: 16 * 1024,
    logger: opts.logStream
      ? { level: "trace", stream: opts.logStream, redact }
      : cfg.nodeEnv === "test"
        ? false
        : { level: cfg.logLevel, redact },
  });

  // Each configuration warning is logged once, at startup, at warn level. None contains a secret.
  for (const warning of cfg.warnings) app.log.warn({ event: "config.warning" }, warning);

  const mailer = opts.mailer
    ? completeMailer(opts.mailer, (method) => app.log.warn({ event: "mail.not_implemented", method }, "injected mailer cannot send this email"))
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

  // Security headers and CORS preflight/response headers on allowed origins.
  const allowedOrigins = new Set([cfg.origins.app, ...cfg.origins.cors]);
  app.addHook("onRequest", async (req, reply) => {
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Referrer-Policy", "strict-origin-when-cross-origin");
    reply.header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'");
    // Responses carry session state, CSRF tokens and, in stage 2, secrets that are shown once.
    reply.header("Cache-Control", "no-store");
    const origin = req.headers.origin;
    if (typeof origin === "string" && allowedOrigins.has(origin)) {
      reply.header("Access-Control-Allow-Origin", origin);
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
  // request and started here, once the response has been sent. Each task catches its own errors.
  const timeout = opts.timeout ?? systemTimeout;
  const background = new Set<Promise<void>>();
  app.decorateRequest("afterResponse", null);
  app.addHook("onResponse", (req, _reply, done) => {
    for (const task of req.afterResponse ?? []) {
      const running: Promise<void> = (async (t: AfterResponseTask) => t({ timeout }))(task)
        .catch((err: unknown) => { req.log.error({ event: "background.failed", err: { name: (err as Error)?.name } }, "after-response work failed"); })
        .finally(() => { background.delete(running); });
      background.add(running);
    }
    done();
  });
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
  await app.register(passwordRoutes({ config: cfg, mailer, blocklist, dummyHash, clock }));
  await app.register(invitationRoutes({ config: cfg, mailer, blocklist, dummyHash, clock }));
  await app.register(userRoutes({ config: cfg, mailer, clock }));

  return app;
}
