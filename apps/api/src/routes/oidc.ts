// The OpenID Connect library's addresses, mounted one by one (docs/api/stage-3-contract.md
// sections 2.1 and 4). Every other path under /oidc/ is the service's own 404.
//
// Before a request reaches the library:
// - the body is read here, within the service's 16 KB limit (413 above it), and handed on
//   unchanged;
// - the rate limits of section 2.10 are counted, on their own connection, outside any transaction;
// - the library is given the scheme, host and client address that Fastify decided under
//   TRUSTED_PROXIES (decision A-1). The library's own proxy switch is off, so a forwarded header
//   never reaches its decisions directly;
// - the service's response headers (no-store and the rest, set by the hook in app.ts) are put on
//   the response. The library's pages set their own (pages.ts).
import { Readable } from "node:stream";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type Provider from "oidc-provider";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { rateLimitHit, rateLimitReached } from "../db/tenant-db.ts";
import { sha256Hex } from "../http/guards.ts";
import { errorPage, PAGE_HEADERS } from "../oidc/pages.ts";
import { DISCOVERY_PATH, OIDC_PATHS } from "../oidc/provider.ts";
import { runWithOidcContext, type OidcRequestContext } from "../oidc/request-context.ts";
import { endServiceSession, productSession } from "../oidc/service-session.ts";
import { clearSessionCookieHeader, parseCookie } from "../http/cookies.ts";
import { slideIdleExpiry } from "../db/auth-context.ts";
import { oidcGrantOwner } from "../db/oidc-records.ts";
import { sha256 } from "../oidc/adapter.ts";
import type { Clock } from "../security/clock.ts";

/** The routes that reach the library, as "METHOD /path". */
export const OIDC_ROUTES: ReadonlyArray<readonly ["GET" | "POST" | "OPTIONS", string]> = [
  ["GET", DISCOVERY_PATH],
  ["GET", OIDC_PATHS.jwks],
  ["GET", OIDC_PATHS.authorization],
  ["GET", `${OIDC_PATHS.authorization}/:uid`],
  ["POST", OIDC_PATHS.token],
  ["OPTIONS", OIDC_PATHS.token],
  ["GET", OIDC_PATHS.userinfo],
  ["POST", OIDC_PATHS.userinfo],
  ["OPTIONS", OIDC_PATHS.userinfo],
  ["GET", OIDC_PATHS.end_session],
  ["POST", `${OIDC_PATHS.end_session}/confirm`],
  ["GET", `${OIDC_PATHS.end_session}/success`],
];

/** Paths whose cross-origin answers are the library's (section 4), not the service's CORS hook. */
export const isOidcPath = (url: string): boolean => {
  const path = url.split("?", 1)[0]!;
  return path === DISCOVERY_PATH || path === "/oidc" || path.startsWith("/oidc/");
};

const CLIENT_AUTH_WINDOW_SECONDS = 15 * 60;

/**
 * The request as the library sees it: the same method, address, headers and body bytes, with the
 * host Fastify decided, and a connection that says the scheme and client address Fastify decided.
 */
function libraryRequest(req: FastifyRequest): FastifyRequest["raw"] {
  const raw = req.raw;
  const body = Buffer.isBuffer(req.body) && req.body.length > 0 ? [req.body] : [];
  const connection = { encrypted: req.protocol === "https", remoteAddress: req.ip };
  return Object.assign(Readable.from(body), {
    method: raw.method,
    url: raw.url,
    headers: { ...raw.headers, host: req.host },
    rawHeaders: raw.rawHeaders,
    httpVersion: raw.httpVersion,
    httpVersionMajor: raw.httpVersionMajor,
    httpVersionMinor: raw.httpVersionMinor,
    socket: connection,
    connection,
    complete: true,
    aborted: false,
  }) as unknown as FastifyRequest["raw"];
}

/** The client a token request names: HTTP Basic (web applications) or the body (public ones). */
function tokenClientId(req: FastifyRequest): string | undefined {
  const auth = req.headers.authorization;
  if (typeof auth === "string" && /^basic /i.test(auth)) {
    const decoded = Buffer.from(auth.slice(6).trim(), "base64").toString("utf8");
    const colon = decoded.indexOf(":");
    if (colon > 0) {
      try {
        return decodeURIComponent(decoded.slice(0, colon).replace(/\+/g, " "));
      } catch {
        return decoded.slice(0, colon);
      }
    }
  }
  if (Buffer.isBuffer(req.body)) {
    const id = new URLSearchParams(req.body.toString("utf8")).get("client_id");
    if (id) return id;
  }
  return undefined;
}

const clientIdOfQuery = (req: FastifyRequest): string | undefined => {
  const id = (req.query as Record<string, unknown> | undefined)?.client_id;
  return typeof id === "string" && id ? id : undefined;
};

export type OidcRoutesOptions = {
  config: AppConfig;
  /** Undefined when the service has no active signing key: every route then answers 503. */
  provider: Provider | undefined;
  clock: Clock;
};

/** The routes at which the browser's service session matters to the library (section 2.4). */
const BROWSER_ROUTES = new Set([`GET ${OIDC_PATHS.authorization}`, `GET ${OIDC_PATHS.authorization}/:uid`]);

export function oidcRoutes({ config: cfg, provider, clock }: OidcRoutesOptions) {
  const rl = cfg.rateLimits;
  // A failed client authentication is counted once the library has decided it and before its
  // answer is sent: the token endpoint answers 401 for invalid_client only. The address is the
  // one Fastify decided (libraryRequest()).
  provider?.use(async (ctx, next) => {
    await next();
    if (ctx.method === "POST" && ctx.path === OIDC_PATHS.token && ctx.status === 401) {
      await rateLimitHit(`oidc:client_auth_fail:ip:${sha256Hex(ctx.ip || "unknown")}`, CLIENT_AUTH_WINDOW_SECONDS, rl.oidcClientAuthFailsPerIp);
    }
    // Section 2.4: a successful refresh counts as activity on the service session its grant
    // belongs to. The grant is the one the library loaded for this request.
    if (ctx.method === "POST" && ctx.path === OIDC_PATHS.token && ctx.status === 200 && ctx.oidc?.params?.grant_type === "refresh_token") {
      const grantId = ctx.oidc.entities.RefreshToken?.grantId;
      const owner = grantId ? await oidcGrantOwner(sha256(grantId)) : undefined;
      if (owner?.sessionId) await slideIdleExpiry(owner.tenantId, owner.sessionId);
    }
    // Section 4: a confirmed RP-initiated logout ends this browser's service session too, before
    // the browser is sent on. Confirmed means the library accepted the form (its own form token)
    // and ended its session: logout=yes and a redirect. Only a session of the person the library
    // signed out is ended (decision 103): when someone else has just signed in on the pages, the
    // library signs the earlier person out, and the new person's session stays.
    const accountId = ctx.oidc?.session?.accountId;
    if (ctx.method === "POST" && ctx.path === `${OIDC_PATHS.end_session}/confirm` && ctx.status === 303 && ctx.oidc?.params?.logout && accountId) {
      const ended = await endServiceSession(parseCookie(ctx.get("cookie") || undefined, cfg.session.cookieName), accountId, {
        application: ctx.oidc.client?.clientId ?? null,
        ip: ctx.ip || null,
        userAgent: ctx.get("user-agent").slice(0, 512) || null,
      });
      if (ended) ctx.append("Set-Cookie", clearSessionCookieHeader(cfg.session.cookieName));
    }
  });
  const callback = provider?.callback();

  /** 429 at the authorization endpoint: the plain error page; the request was not validated. */
  const pageTooMany = (reply: FastifyReply) =>
    reply.code(429).headers({ ...PAGE_HEADERS, "Retry-After": "60" }).type("text/html; charset=utf-8")
      .send(errorPage("Too many requests", "Too many requests. Please try again later."));
  const tokenTooMany = (reply: FastifyReply, retryAfter: number) =>
    reply.code(429).header("Retry-After", String(retryAfter))
      .send({ error: "rate_limited", error_description: "Too many requests." });

  /** Section 2.10. Returns true when the request was refused. */
  async function limited(req: FastifyRequest, reply: FastifyReply, route: string): Promise<boolean> {
    const ip = sha256Hex(req.ip ?? "unknown");
    if (route === `GET ${OIDC_PATHS.authorization}`) {
      if (!(await rateLimitHit(`oidc:authorize:ip:${ip}`, 60, rl.oidcAuthorizePerIpPerMin))) { pageTooMany(reply); return true; }
      const clientId = clientIdOfQuery(req);
      if (clientId && !(await rateLimitHit(`oidc:authorize:client:${sha256Hex(clientId)}`, 60, rl.oidcAuthorizePerClientPerMin))) {
        pageTooMany(reply);
        return true;
      }
    }
    if (route === `POST ${OIDC_PATHS.token}`) {
      if (await rateLimitReached(`oidc:client_auth_fail:ip:${ip}`, CLIENT_AUTH_WINDOW_SECONDS, rl.oidcClientAuthFailsPerIp)) {
        tokenTooMany(reply, CLIENT_AUTH_WINDOW_SECONDS);
        return true;
      }
      if (!(await rateLimitHit(`oidc:token:ip:${ip}`, 60, rl.oidcTokenPerIpPerMin))) { tokenTooMany(reply, 60); return true; }
      const clientId = tokenClientId(req);
      if (clientId && !(await rateLimitHit(`oidc:token:client:${sha256Hex(clientId)}`, 60, rl.oidcTokenPerClientPerMin))) {
        tokenTooMany(reply, 60);
        return true;
      }
    }
    return false;
  }

  return async function routes(app: FastifyInstance): Promise<void> {
    // The library reads form bodies itself. Here any body is read as bytes, within the service's
    // body limit, and handed on unchanged.
    app.removeAllContentTypeParsers();
    app.addContentTypeParser("*", { parseAs: "buffer" }, (_req, body, done) => done(null, body));

    for (const [method, url] of OIDC_ROUTES) {
      const route = `${method} ${url}`;
      app.route({
        method,
        url,
        handler: async (req, reply) => {
          if (!callback) {
            return reply.code(503).header("Retry-After", "60")
              .send({ error: "temporarily_unavailable", error_description: "Sign-in is not available." });
          }
          if (await limited(req, reply, route)) return reply;

          const raw = reply.raw;
          for (const [name, value] of Object.entries(reply.getHeaders())) {
            if (value !== undefined) raw.setHeader(name, value as string | number | readonly string[]);
          }
          // The service session named by the session cookie: the interaction policy checks it, and
          // a library session or grant saved in this request belongs to it while it is usable.
          const context: OidcRequestContext = {};
          if (BROWSER_ROUTES.has(route)) {
            const session = await productSession(parseCookie(req.headers.cookie, cfg.session.cookieName), clock);
            context.productSession = session;
            if (session?.usable) context.serviceSessionId = session.sessionId;
          }
          reply.hijack();
          await runWithOidcContext(context, () => callback(libraryRequest(req), raw));
          return reply;
        },
      });
    }
  };
}
