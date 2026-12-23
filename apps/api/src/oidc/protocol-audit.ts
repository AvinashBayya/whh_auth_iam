// The audit of the protocol (docs/api/stage-3-contract.md sections 2.12 and 4; decision 104).
//
// Every outcome of an authorization, a code exchange, a refresh and a userinfo call is written:
// to the organisation's chain when the person or the code or token can be attributed to one, and
// otherwise to the application log, with the action, the outcome, the reason, the client id and
// the address. The library's work is its own (rule 13): this code only reads what it decided,
// after it has answered, from its documented events and request state, and from what the request
// carried (looked up by routes/oidc.ts before the library ran, decision 104).
//
// An event is written in its own transaction after the library's work, which is done in the
// library's own statements: there is no request transaction for it to be the last statement of.
// A write that fails is logged as such (stage 1 audit, L-7) and the answer is not changed.
import type { FastifyBaseLogger } from "fastify";
import type Provider from "oidc-provider";
import type { KoaContextWithOIDC } from "oidc-provider";
import type { LogAction, OrganisationAction } from "../audit/catalogue.ts";
import { slideIdleExpiry } from "../db/auth-context.ts";
import { findApplicationByKey, oidcGrantOwner, type SourceOwner } from "../db/oidc-records.ts";
import { auditInTx, recordAudit, withTenant, type AuditEvent } from "../db/tenant-db.ts";
import { auditWriteFailed } from "../http/guards.ts";
import { applicationAccess } from "./account.ts";
import { sha256 } from "./adapter.ts";
import { OIDC_PATHS } from "./provider.ts";
import { currentOidcContext, type OidcRequestContext } from "./request-context.ts";

/** A protocol event that belongs to no organisation: one line in the application log. */
export function protocolLog(
  log: FastifyBaseLogger | undefined, action: LogAction, outcome: "success" | "failure", reason: string,
  clientId: string | null | undefined, ip: string | null | undefined,
): void {
  log?.info({
    event: action, outcome, reason, client_id: typeof clientId === "string" ? clientId.slice(0, 128) : null, ip: ip ?? null,
  }, "protocol event");
}

/** Write one event to an organisation's chain; a failed write is logged, never thrown. */
async function write(log: FastifyBaseLogger | undefined, tenantId: string, event: AuditEvent): Promise<void> {
  try {
    await recordAudit(tenantId, event);
  } catch (err) {
    if (log) auditWriteFailed(log, event.action, err);
  }
}

const scopesOf = (value: unknown): string[] => (typeof value === "string" ? value.split(" ").filter(Boolean) : []);
const sameKeys = (a: readonly string[], b: readonly string[]): boolean => a.length === b.length && a.every((k, i) => k === b[i]);

type Reason = string;

/**
 * Why a code exchange or a refresh was refused: from the library's own detail of the refusal (its
 * grant.error event; the client is told only "grant request is invalid") and whose the code or
 * token is.
 */
async function refusal(kind: "code" | "refresh", detail: string, source: SourceOwner, clientId: string): Promise<Reason> {
  if (detail === "client mismatch") return "wrong_client";
  if (kind === "code") {
    if (detail === "authorization code redirect_uri mismatch") return "wrong_redirect_uri";
    if (/^authorization code already (consumed|used)$/.test(detail)) return "code_reused";
    if (detail === "authorization code is expired") return "code_expired";
    // The library's PKCE check gives the message of its own check as the detail.
    if (/^code_verifier /.test(detail) || detail === "unsupported code_challenge_method") return "pkce_failed";
  } else if (detail === "refresh token is expired") {
    return "expired";
  }
  // Not found, its grant gone, or its account refused: from the record itself.
  if (source.expired) return kind === "code" ? "code_expired" : "expired";
  if (!source.live) return "session_ended";
  const access = await applicationAccess(source.tenantId, source.userId, source.clientId ?? clientId);
  return access.ok ? "session_ended" : access.reason;
}

/** The library's events, read into this request's context, and the middleware that writes the outcome. */
export function installProtocolAudit(provider: Provider): void {
  provider.on("authorization.success", () => {
    const c = currentOidcContext();
    if (c) c.authorization = { issued: true };
  });
  provider.on("authorization.error", (_ctx: unknown, err: { error?: unknown }) => {
    const c = currentOidcContext();
    if (c) c.authorization = { error: typeof err.error === "string" ? err.error : "server_error" };
  });
  provider.on("grant.error", (_ctx: unknown, err: { error_detail?: unknown }) => {
    const c = currentOidcContext();
    if (c && typeof err.error_detail === "string") c.grantErrorDetail = err.error_detail;
  });

  provider.use(async (koa, next) => {
    await next();
    const ctx = koa as unknown as KoaContextWithOIDC;
    const c = currentOidcContext();
    if (!c) return;
    const ip = ctx.ip || null;
    const userAgent = ctx.get("user-agent").slice(0, 512) || null;
    const path = ctx.path;
    if (ctx.method === "GET" && (path === OIDC_PATHS.authorization || path.startsWith(`${OIDC_PATHS.authorization}/`))) {
      await authorizationOutcome(ctx, c, ip, userAgent);
    } else if (ctx.method === "POST" && path === OIDC_PATHS.token) {
      await tokenOutcome(ctx, c, ip, userAgent);
    } else if ((ctx.method === "GET" || ctx.method === "POST") && path === OIDC_PATHS.userinfo) {
      await userinfoOutcome(ctx, c, ip, userAgent);
    }
  });
}

/** The library's request state. It is unset when the request failed before the library made it. */
const libraryContext = (ctx: KoaContextWithOIDC) => ctx.oidc as KoaContextWithOIDC["oidc"] | undefined;

async function authorizationOutcome(ctx: KoaContextWithOIDC, c: OidcRequestContext, ip: string | null, userAgent: string | null): Promise<void> {
  const oidc = libraryContext(ctx);
  const outcome = c.authorization;
  if (!outcome) return; // sent to the sign-in pages: not an outcome yet
  const clientId = oidc?.client?.clientId ?? c.clientId ?? null;
  const s = c.productSession;
  const accountId = oidc?.session?.accountId;
  const base = { actorUserId: s?.userId ?? null, resourceType: "application", ip, userAgent };

  if ("issued" in outcome) {
    if (!s || s.userId !== accountId || !clientId || !oidc) {
      protocolLog(c.log, "oidc.authorize", "success", "unattributed", clientId, ip);
      return;
    }
    const application = await findApplicationByKey(clientId);
    const grant = oidc.grant;
    const scopes = scopesOf(grant?.getOIDCScopeFiltered(oidc.requestParamOIDCScopes));
    // No password was asked in this flow: no interaction at all, or one the pages ended without a sign-in.
    const sso = ctx.path === OIDC_PATHS.authorization || (oidc.result as { sso?: unknown } | undefined)?.sso === true;
    await write(c.log, s.tenantId, {
      ...base, action: "oidc.authorize", resourceId: application?.id ?? null, outcome: "success",
      metadata: { application: clientId, scopes, acr: oidc.session?.acr ?? null, amr: oidc.session?.amr ?? null, sso },
    });
    return;
  }

  // Refused. Written to the organisation's chain when the person is known and the reason is one
  // of section 4's; to the log otherwise.
  let reason: Reason | undefined;
  if (s && clientId) {
    if (outcome.error === "access_denied") {
      const access = await applicationAccess(s.tenantId, s.userId, clientId);
      if (!access.ok) reason = access.reason;
    } else if (outcome.error === "login_required" && s.locked) {
      reason = "locked";
    } else if (outcome.error === "interaction_required") {
      reason = "interaction_required";
    }
  }
  if (!reason || !s || !clientId) {
    protocolLog(c.log, "oidc.authorize", "failure", outcome.error, clientId, ip);
    return;
  }
  const application = await findApplicationByKey(clientId);
  await write(c.log, s.tenantId, {
    ...base, action: "oidc.authorize", resourceId: application?.id ?? null, outcome: "failure",
    metadata: { application: clientId, reason },
  });
}

async function tokenOutcome(ctx: KoaContextWithOIDC, c: OidcRequestContext, ip: string | null, userAgent: string | null): Promise<void> {
  const oidc = libraryContext(ctx);
  const refresh = (oidc?.params?.grant_type ?? c.grantType) === "refresh_token";
  const action: OrganisationAction & LogAction = refresh ? "oidc.token.refresh" : "oidc.token.issue";
  const clientId = oidc?.client?.clientId ?? c.clientId ?? null;
  const body = (ctx.body && typeof ctx.body === "object" ? ctx.body : {}) as Record<string, unknown>;

  if (ctx.status === 401) {
    protocolLog(c.log, "oidc.client_auth", "failure", "invalid_client", clientId, ip);
    return;
  }

  if (ctx.status === 200 && clientId) {
    const grantId = (refresh ? oidc?.entities.RefreshToken : oidc?.entities.AuthorizationCode)?.grantId;
    const owner = grantId ? await oidcGrantOwner(sha256(grantId)) : undefined;
    if (!owner) {
      protocolLog(c.log, action, "success", "unattributed", clientId, ip);
      return;
    }
    const access = await applicationAccess(owner.tenantId, owner.userId, clientId);
    const roles = access.ok ? access.roles : [];
    const event = { actorUserId: owner.userId, resourceType: "session", resourceId: owner.sessionId, outcome: "success" as const, ip, userAgent };
    if (!refresh) {
      await write(c.log, owner.tenantId, {
        ...event, action, metadata: { application: clientId, scopes: scopesOf(body.scope), refresh_token: typeof body.refresh_token === "string", roles },
      });
      return;
    }
    // Section 2.4: a refresh counts as activity on the service session.
    await slideIdleExpiry(owner.tenantId, owner.sessionId);
    // Whether the role keys differ from the ones last issued to this application for this session.
    try {
      await withTenant(owner.tenantId, async (db) => {
        const last = (await db.query<{ roles: unknown }>(
          `SELECT metadata->'roles' AS roles FROM audit_events
            WHERE tenant_id = $1 AND resource_type = 'session' AND resource_id = $2 AND outcome = 'success'
              AND action IN ('oidc.token.issue', 'oidc.token.refresh') AND metadata->>'application' = $3
            ORDER BY chain_seq DESC LIMIT 1`,
          [owner.tenantId, owner.sessionId, clientId],
        )).rows.at(0)?.roles;
        const changed = Array.isArray(last) ? !sameKeys(last as string[], roles) : false;
        await auditInTx(db, owner.tenantId, { ...event, action, metadata: { application: clientId, roles, roles_changed: changed } });
      });
    } catch (err) {
      if (c.log) auditWriteFailed(c.log, action, err);
    }
    return;
  }

  const error = typeof body.error === "string" ? body.error : String(ctx.status);
  const source = c.source;
  if (error !== "invalid_grant" || !source) {
    protocolLog(c.log, action, "failure", error === "invalid_grant" ? (refresh ? "unknown_token" : "unknown_code") : error, clientId, ip);
    return;
  }
  const detail = c.grantErrorDetail ?? "";
  const event = { actorUserId: source.userId, resourceType: "session", resourceId: source.sessionId, outcome: "failure" as const, ip, userAgent };
  const application = source.clientId ?? clientId;
  if (refresh && detail === "refresh token already used") {
    // A used refresh token came back: the library (or, for two at once, the adapter) has revoked the grant.
    await write(c.log, source.tenantId, { ...event, action: "oidc.refresh.reuse", metadata: { application } });
    return;
  }
  const reason = await refusal(refresh ? "refresh" : "code", detail, source, clientId ?? "");
  await write(c.log, source.tenantId, { ...event, action, metadata: { application, reason } });
}

async function userinfoOutcome(ctx: KoaContextWithOIDC, c: OidcRequestContext, ip: string | null, userAgent: string | null): Promise<void> {
  const oidc = libraryContext(ctx);
  const source = c.source;
  if (ctx.status === 200 && source) {
    await write(c.log, source.tenantId, {
      actorUserId: source.userId, action: "oidc.userinfo", resourceType: "session", resourceId: source.sessionId,
      outcome: "success", ip, userAgent,
      metadata: { application: source.clientId, scopes: scopesOf(oidc?.entities.AccessToken?.scope) },
    });
    return;
  }
  if (ctx.status === 200) return;
  // Refused. A live token whose person may no longer use the application is the organisation's
  // event; an unknown, expired or ended one goes to the log.
  if (source && source.live && !source.expired && source.clientId) {
    const access = await applicationAccess(source.tenantId, source.userId, source.clientId);
    if (!access.ok) {
      await write(c.log, source.tenantId, {
        actorUserId: source.userId, action: "oidc.userinfo", resourceType: "session", resourceId: source.sessionId,
        outcome: "failure", ip, userAgent, metadata: { application: source.clientId, reason: access.reason },
      });
      return;
    }
  }
  const reason = !source ? "unknown_token" : source.expired ? "expired" : source.live ? "invalid_token" : "session_ended";
  protocolLog(c.log, "oidc.userinfo", "failure", reason, source?.clientId ?? null, ip);
}
