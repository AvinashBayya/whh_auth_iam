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
import type { KoaContextWithOIDC } from "oidc-provider";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { rateLimitHit, rateLimitReached } from "../db/tenant-db.ts";
import { addressBucket, requireAllowedOrigin, sha256Hex } from "../http/guards.ts";
import { errorPage, PAGE_HEADERS } from "../oidc/pages.ts";
import { DISCOVERY_PATH, OIDC_PATHS } from "../oidc/provider.ts";
import { currentOidcContext, runWithOidcContext, type OidcRequestContext } from "../oidc/request-context.ts";
import { endServiceSession, productSession } from "../oidc/service-session.ts";
import { clearCookieHeader, parseCookie } from "../http/cookies.ts";
import { oidcSessionOwner, oidcSourceOwner, type SourceOwner } from "../db/oidc-records.ts";
import { sha256 } from "../oidc/adapter.ts";
import { installProtocolAudit, protocolLog } from "../oidc/protocol-audit.ts";
import type { Clock } from "../security/clock.ts";

/** The routes that reach the library, as "METHOD /path". */
const OIDC_ROUTES: ReadonlyArray<readonly ["GET" | "POST" | "OPTIONS", string]> = [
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
  const path = url.split("?", 1)[0];
  return path === DISCOVERY_PATH || path === "/oidc" || path.startsWith("/oidc/");
};

const CLIENT_AUTH_WINDOW_SECONDS = 15 * 60;
/** A product's token limit (section 2.10): only requests that authenticated as it count. */
const productBucket = (clientId: string): string => `oidc:token:client:${sha256Hex(clientId)}`;
/**
 * The errors the library gives a token request only after it has checked the product's secret:
 * the request authenticated as the product. Every failure of that check is invalid_client or
 * invalid_request.
 */
const AFTER_CLIENT_AUTHENTICATION: ReadonlySet<unknown> = new Set(["invalid_grant", "invalid_scope", "unauthorized_client", "unsupported_grant_type"]);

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

/** One field of a form body, as the library will read it (the first value). */
function formField(req: FastifyRequest, name: string): string | undefined {
  if (!Buffer.isBuffer(req.body)) return undefined;
  const value = new URLSearchParams(req.body.toString("utf8")).get(name);
  return value ? value : undefined;
}

/**
 * Whose the code or refresh token of a token request is, for the audit of its outcome (decision
 * 104). Looked up before the library runs: a refused one may be gone afterwards (a reused refresh
 * token takes its grant with it). The value is hashed as the storage adapter hashes it; nothing
 * else is read from it.
 */
async function tokenSource(req: FastifyRequest): Promise<SourceOwner | null> {
  const grantType = formField(req, "grant_type");
  const value = formField(req, grantType === "refresh_token" ? "refresh_token" : "code");
  if (!value || (grantType !== "refresh_token" && grantType !== "authorization_code")) return null;
  return (await oidcSourceOwner(grantType === "refresh_token" ? "RefreshToken" : "AuthorizationCode", sha256(value))) ?? null;
}

/** The same for the access token of a userinfo request: the Bearer header, or the form body. */
async function accessTokenSource(req: FastifyRequest): Promise<SourceOwner | null> {
  const auth = req.headers.authorization;
  const value = typeof auth === "string" && /^bearer /i.test(auth) ? auth.slice(7).trim() : formField(req, "access_token");
  if (!value) return null;
  return (await oidcSourceOwner("AccessToken", sha256(value))) ?? null;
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
  provider?.use(async (ctx, next) => {
    // Section 4 (Stage 4a, F1): the service session behind the library session this browser names,
    // read before the library ends it, so that a confirmed sign-out ends that one too.
    const confirming = ctx.method === "POST" && ctx.path === `${OIDC_PATHS.end_session}/confirm`;
    const librarySession = confirming ? parseCookie(ctx.get("cookie") || undefined, provider.cookieName("session")) : undefined;
    const behind = librarySession ? await oidcSessionOwner(sha256(librarySession)) : undefined;
    await next();
    const oidc = ctx.oidc as KoaContextWithOIDC["oidc"] | undefined; // unset when the library failed before it made it
    // Section 2.10 (Stage 4a, F2), once the library has answered a token request and before the
    // answer is sent. A request that authenticated as a product counts towards that product's
    // limit; nothing else does. A failed authentication, a malformed secret included, counts
    // against the address (the one Fastify decided, libraryRequest()) and in the product's own
    // failure count, which no refusal reads.
    if (ctx.method === "POST" && ctx.path === OIDC_PATHS.token) {
      const client = oidc?.client;
      const error = (ctx.body as { error?: unknown } | undefined)?.error;
      if (client?.clientAuthMethod === "client_secret_basic" && (ctx.status === 200 || AFTER_CLIENT_AUTHENTICATION.has(error))) {
        await rateLimitHit(productBucket(client.clientId), 60, rl.oidcTokenPerClientPerMin);
      } else if (ctx.status === 401 || (error === "invalid_request" && !client && ctx.get("authorization") !== "")) {
        await rateLimitHit(`oidc:client_auth_fail:ip:${addressBucket(ctx.ip)}`, CLIENT_AUTH_WINDOW_SECONDS, rl.oidcClientAuthFailsPerIp);
        const named = client?.clientId ?? currentOidcContext()?.clientId;
        if (named) await rateLimitHit(`oidc:client_auth_fail:client:${sha256Hex(named)}`, CLIENT_AUTH_WINDOW_SECONDS, rl.oidcClientAuthFailsPerIp);
      }
    }
    // Section 4: a confirmed RP-initiated logout ends this browser's service session too, before
    // the browser is sent on. Confirmed means the library accepted the form (its own form token)
    // and ended its session: logout=yes and a redirect. Only a session of the person the library
    // signed out is ended (decision 103): when someone else has just signed in on the pages, the
    // library signs the earlier person out, and the new person's session stays.
    const accountId = oidc?.session?.accountId;
    if (confirming && ctx.status === 303 && oidc?.params?.logout) {
      const application = oidc.client?.clientId ?? null;
      // Only the library session the library signed out: the one this browser named.
      const signedOut = behind && oidc.session?.jti === librarySession ? behind : undefined;
      const ended = accountId !== undefined && await endServiceSession(parseCookie(ctx.get("cookie") || undefined, cfg.session.cookieName), accountId, signedOut, {
        application,
        ip: ctx.ip || null,
        userAgent: ctx.get("user-agent").slice(0, 512) || null,
      });
      if (ended && ended.cookie) ctx.append("Set-Cookie", clearCookieHeader(cfg.session.cookieName));
      // Section 4: logging out with no session of that person is written to the log only.
      if (!ended || !ended.any) protocolLog(currentOidcContext()?.log, "oidc.logout", "success", "no_session", application, ctx.ip || null);
    }
  });
  if (provider) installProtocolAudit(provider);
  const callback = provider?.callback();

  const originAllowed = (req: FastifyRequest): boolean => {
    try { requireAllowedOrigin(req, cfg); return true; } catch { return false; }
  };

  /** 429 at the authorization endpoint: the plain error page; the request was not validated. */
  const pageTooMany = (reply: FastifyReply) =>
    reply.code(429).headers({ ...PAGE_HEADERS, "Retry-After": "60" }).type("text/html; charset=utf-8")
      .send(errorPage("Too many requests", "Too many requests. Please try again later."));
  const tokenTooMany = (reply: FastifyReply, retryAfter: number) =>
    reply.code(429).header("Retry-After", String(retryAfter))
      .send({ error: "rate_limited", error_description: "Too many requests." });

  /** Section 2.10. Returns true when the request was refused (written to the log: no organisation is known yet). */
  async function limited(req: FastifyRequest, reply: FastifyReply, route: string): Promise<boolean> {
    const ip = addressBucket(req.ip);
    // An authorization request proves no product: it counts against its address only (F2).
    if (route === `GET ${OIDC_PATHS.authorization}` && !(await rateLimitHit(`oidc:authorize:ip:${ip}`, 60, rl.oidcAuthorizePerIpPerMin))) {
      protocolLog(req.log, "oidc.authorize", "failure", "rate_limited", clientIdOfQuery(req), req.ip);
      pageTooMany(reply);
      return true;
    }
    if (route === `POST ${OIDC_PATHS.token}`) {
      const clientId = tokenClientId(req);
      const action = formField(req, "grant_type") === "refresh_token" ? "oidc.token.refresh" : "oidc.token.issue";
      const refused = (retryAfter: number) => {
        protocolLog(req.log, action, "failure", "rate_limited", clientId, req.ip);
        tokenTooMany(reply, retryAfter);
        return true;
      };
      if (await rateLimitReached(`oidc:client_auth_fail:ip:${ip}`, CLIENT_AUTH_WINDOW_SECONDS, rl.oidcClientAuthFailsPerIp)) {
        return refused(CLIENT_AUTH_WINDOW_SECONDS);
      }
      if (!(await rateLimitHit(`oidc:token:ip:${ip}`, 60, rl.oidcTokenPerIpPerMin))) return refused(60);
      // A product over its limit is refused whoever names it: only the product fills that count.
      if (clientId && await rateLimitReached(productBucket(clientId), 60, rl.oidcTokenPerClientPerMin)) return refused(60);
    }
    return false;
  }

  // eslint-disable-next-line @typescript-eslint/require-await -- Fastify's async plugin form; it only registers routes
  return async function routes(app: FastifyInstance): Promise<void> {
    // The library reads form bodies itself. Here any body is read as bytes, within the service's
    // body limit, and handed on unchanged.
    app.removeAllContentTypeParsers();
    app.addContentTypeParser("*", { parseAs: "buffer" }, (_req, body, done) => { done(null, body); });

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
          // Section 5.1: every page post carries the service's Origin. The sign-out confirmation
          // (and the "someone else is signed in" question) posts its form to the library, which
          // checks only its own form token; this checks the Origin before the library runs.
          if (route === `POST ${OIDC_PATHS.end_session}/confirm` && !originAllowed(req)) {
            protocolLog(req.log, "oidc.logout", "failure", "bad_origin", null, req.ip);
            return reply.code(403).headers(PAGE_HEADERS).type("text/html; charset=utf-8")
              .send(errorPage("Sign-in error", "This form could not be accepted. Go back to the application and start again."));
          }

          const raw = reply.raw;
          for (const [name, value] of Object.entries(reply.getHeaders())) {
            if (value !== undefined) raw.setHeader(name, value);
          }
          // The service session named by the session cookie: the interaction policy checks it, and
          // a library session or grant saved in this request belongs to it while it is usable.
          const context: OidcRequestContext = { log: req.log };
          if (route === `GET ${OIDC_PATHS.authorization}`) context.clientId = clientIdOfQuery(req);
          if (route === `POST ${OIDC_PATHS.token}`) {
            context.clientId = tokenClientId(req);
            context.grantType = formField(req, "grant_type");
            context.source = await tokenSource(req);
          }
          if (route === `GET ${OIDC_PATHS.userinfo}` || route === `POST ${OIDC_PATHS.userinfo}`) context.source = await accessTokenSource(req);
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
