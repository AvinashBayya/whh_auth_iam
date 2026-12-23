// The OpenID Connect provider: the certified library (oidc-provider, pinned, decision 91),
// configured as docs/api/stage-3-contract.md section 2.2 says. Its token logic is used as it is:
// nothing here signs, parses or validates a token. Only the library's documented extension
// points are used.
//
// On: the authorization code flow with PKCE (S256, every client), client_secret_basic and none,
// the four scopes, refresh tokens rotated on every use, userinfo, RP-initiated logout, prompt,
// max_age and acr_values, and the extra parameter `org`. Everything else is off, explicitly where
// the library's default would be on.
import { createPrivateKey } from "node:crypto";
import Provider, { errors, interactionPolicy, type Configuration, type ErrorOut, type JWK, type KoaContextWithOIDC } from "oidc-provider";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { deriveKey, openFor } from "../../../../packages/core/src/secret-box.ts";
import { findApplicationByKey, type SigningKeyRecord } from "../db/oidc-records.ts";
import { applicationAccess, findAccount } from "./account.ts";
import { makeAdapter } from "./adapter.ts";
import { errorPage, escapeHtml, PAGE_HEADERS, renderPage } from "./pages.ts";
import { currentOidcContext } from "./request-context.ts";

/** The library's addresses (section 2.1). Discovery is at /.well-known/openid-configuration. */
export const OIDC_PATHS = Object.freeze({
  authorization: "/oidc/auth",
  token: "/oidc/token",
  userinfo: "/oidc/userinfo",
  jwks: "/oidc/jwks",
  end_session: "/oidc/session/end",
});
export const DISCOVERY_PATH = "/.well-known/openid-configuration";

const ACR_PWD = "urn:whh:acr:pwd";
const ACR_MFA = "urn:whh:acr:mfa";

/** Lifetimes in seconds (section 2.3). */
const OIDC_TTL = Object.freeze({
  AuthorizationCode: 60,
  AccessToken: 600,
  IdToken: 600,
  Interaction: 600,
  RefreshToken: 14 * 24 * 3600,
  Session: 14 * 24 * 3600,
  Grant: 14 * 24 * 3600,
});

/**
 * The signing keys, opened in memory (section 2.7). The active key comes first: when more than one
 * key fits, the library signs with the first, so the next and the retired keys are published and
 * never used to sign.
 */
export function openSigningKeys(records: readonly SigningKeyRecord[], keys: AppConfig["keys"]): JWK[] {
  const active = records.filter((r) => r.state === "active");
  if (active.length !== 1) throw new Error("exactly one active signing key is needed");
  const ordered = [...active, ...records.filter((r) => r.state === "next"), ...records.filter((r) => r.state === "retired")];
  return ordered.map((r) => {
    const der = openFor({
      masterKeys: keys.byVersion, keyVersion: r.key_version, purpose: "signing-key", id: r.id,
      ciphertext: r.private_ciphertext, nonce: r.private_nonce,
    });
    const jwk = createPrivateKey({ key: der, format: "der", type: "pkcs8" }).export({ format: "jwk" });
    return { ...jwk, kid: r.kid, alg: "RS256", use: "sig" };
  });
}

/**
 * The keys that sign the library's cookies, derived from the master keys (decision 93): the
 * active version first (it signs), the others accepted while a rotation is under way.
 */
function cookieKeys(keys: AppConfig["keys"]): Buffer[] {
  const versions = [keys.activeVersion, ...Object.keys(keys.byVersion).map(Number).filter((v) => v !== keys.activeVersion)];
  return versions.map((v) => deriveKey(keys.byVersion[v], "oidc-cookies|v1"));
}

const pageHeaders = (ctx: KoaContextWithOIDC): void => {
  for (const [name, value] of Object.entries(PAGE_HEADERS)) ctx.set(name, value);
};

/** The plain error page (section 5.6): a title and one sentence, no link built from the request. */
function renderError(ctx: KoaContextWithOIDC, out: ErrorOut): void {
  pageHeaders(ctx);
  ctx.type = "html";
  const sentence = typeof out.error_description === "string" && out.error_description ? out.error_description : "The request could not be completed.";
  ctx.body = errorPage("Sign-in error", sentence);
}

function logoutSource(ctx: KoaContextWithOIDC, form: string): void {
  pageHeaders(ctx);
  ctx.type = "html";
  const name = ctx.oidc.client?.clientName;
  const question = name ? `Sign out of ${escapeHtml(name)}?` : "Sign out?";
  ctx.body = renderPage("Sign out", `<p>${question}</p>\n${form}\n<button type="submit" form="op.logoutForm" name="logout" value="yes">Sign out</button>`);
}

function postLogoutSuccessSource(ctx: KoaContextWithOIDC): void {
  pageHeaders(ctx);
  ctx.type = "html";
  ctx.body = renderPage("Signed out", "<p>You are signed out.</p>");
}

/** The library may never fetch anything (rule 15). Nothing it could fetch is configured either. */
const refuseFetch = (): Promise<Response> => Promise.reject(new Error("outbound requests are refused"));

/**
 * Whether this authorization asks for a second factor (section 2.6): the application has
 * require_mfa, or the request asks for urn:whh:acr:mfa.
 */
export async function wantsSecondFactor(clientId: string, acrValues: unknown): Promise<boolean> {
  if (typeof acrValues === "string" && acrValues.split(" ").includes(ACR_MFA)) return true;
  return (await findApplicationByKey(clientId))?.require_mfa === true;
}

/** The product of an authorization request. */
function clientIdOf(ctx: KoaContextWithOIDC): string {
  // eslint-disable-next-line @typescript-eslint/no-non-null-assertion -- the library has found the product before its policy runs
  return ctx.oidc.client!.clientId;
}

/**
 * The interaction policy: the library's own (login, then consent) with two checks added to its
 * login prompt, so that a library session that exists already is used only while the service
 * session behind it allows it (section 2.4). Each makes the library send the browser to the
 * sign-in pages, or answer an error with prompt=none.
 */
function policy() {
  const { base, Check } = interactionPolicy;
  const p = base();
  // eslint-disable-next-line @typescript-eslint/no-non-null-assertion -- the library's base policy always has its login prompt
  const login = p.get("login")!;
  // Conditions 1 to 5: the session cookie names a usable service session of the same user, who is
  // not locked. An enroll_only session is left to the next check.
  login.checks.add(new Check("service_session", "End-User authentication is required", "login_required", (ctx) => {
    const accountId = ctx.oidc.session?.accountId;
    if (!accountId) return Check.NO_NEED_TO_PROMPT; // the library's own no_session check asks
    const s = currentOidcContext()?.productSession;
    if (!s || s.userId !== accountId || s.locked) return Check.REQUEST_PROMPT;
    return s.usable || s.scope === "enroll_only" ? Check.NO_NEED_TO_PROMPT : Check.REQUEST_PROMPT;
  }));
  // Condition 9 and section 2.6: an enroll_only session, or a second factor wanted and this
  // session has none (its user has none: a user who has one always signs in with it).
  login.checks.add(new Check("second_factor", "a second factor is required", "interaction_required", async (ctx) => {
    const s = currentOidcContext()?.productSession;
    const accountId = ctx.oidc.session?.accountId;
    if (!accountId || !s || s.userId !== accountId) return Check.NO_NEED_TO_PROMPT;
    if (s.scope === "enroll_only") return Check.REQUEST_PROMPT;
    if (!s.mfa && (await wantsSecondFactor(clientIdOf(ctx), ctx.oidc.params?.acr_values))) return Check.REQUEST_PROMPT;
    return Check.NO_NEED_TO_PROMPT;
  }));
  // Conditions 7 and 8: the organisation has the application and the user holds one of its role
  // keys. The sign-in pages end such an interaction with access_denied, without a page.
  login.checks.add(new Check("application_access", "the user may not use this application", "access_denied", async (ctx) => {
    const s = currentOidcContext()?.productSession;
    const accountId = ctx.oidc.session?.accountId;
    if (!accountId || !s || s.userId !== accountId) return Check.NO_NEED_TO_PROMPT;
    const access = await applicationAccess(s.tenantId, s.userId, clientIdOf(ctx));
    return access.ok ? Check.NO_NEED_TO_PROMPT : Check.REQUEST_PROMPT;
  }));
  return p;
}

export type CreateProviderOptions = {
  config: AppConfig;
  signingKeys: JWK[];
};

export function createProvider({ config, signingKeys }: CreateProviderOptions): Provider {
  const Adapter = makeAdapter({
    keys: config.keys,
    serviceSessionId: () => currentOidcContext()?.serviceSessionId,
    invalidGrant: (description) => new errors.InvalidGrant(description),
  });

  const off = { enabled: false } as const;
  const configuration: Configuration = {
    adapter: Adapter,
    clients: [],
    jwks: { keys: signingKeys },
    routes: { ...OIDC_PATHS },
    responseTypes: ["code"],
    pkce: { required: () => true },
    clientAuthMethods: ["client_secret_basic", "none"],
    scopes: ["openid", "profile", "email", "offline_access"],
    // acr, amr, auth_time and sid are listed under openid so they are in every ID token (section
    // 2.5); on their own the library adds them only when a request asks for them, or, for sid,
    // with back-channel logout, which is off. The account's claims for userinfo never hold them.
    claims: {
      openid: ["sub", "org_id", "org_slug", "roles", "acr", "amr", "auth_time", "sid"],
      profile: ["name"],
      email: ["email", "email_verified"],
    },
    acrValues: [ACR_PWD, ACR_MFA],
    subjectTypes: ["public"],
    enabledJWA: { idTokenSigningAlgValues: ["RS256"] },
    rotateRefreshToken: true,
    allowOmittingSingleRegisteredRedirectUri: false,
    conformIdTokenClaims: true,
    extraParams: ["org"],
    ttl: { ...OIDC_TTL },
    cookies: {
      keys: cookieKeys(config.keys),
      long: { signed: true, httpOnly: true, sameSite: "lax" },
      short: { signed: true, httpOnly: true, sameSite: "lax" },
    },
    // Token and userinfo answer a browser only for a public application, from the origin of one
    // of its own redirect addresses (section 4).
    clientBasedCORS: (_ctx, origin, client) =>
      client.tokenEndpointAuthMethod === "none" && (client.redirectUris ?? []).some((uri) => new URL(uri).origin === origin),
    fetch: refuseFetch,
    renderError,
    // Who is signed in, and the claims (account.ts).
    findAccount,
    interactions: { url: (_ctx, interaction) => `/interaction/${interaction.uid}`, policy: policy() },
    features: {
      userinfo: { enabled: true },
      rpInitiatedLogout: { enabled: true, logoutSource, postLogoutSuccessSource },
      // On by default in the library; off here.
      devInteractions: off,
      dPoP: off,
      pushedAuthorizationRequests: off,
      resourceIndicators: off,
      // Off by default; stated so that a change of default cannot turn one on.
      backchannelLogout: off,
      ciba: off,
      claimsParameter: off,
      clientCredentials: off,
      deviceFlow: off,
      encryption: off,
      fapi: off,
      introspection: off,
      jwtIntrospection: off,
      jwtResponseModes: off,
      jwtUserinfo: off,
      mTLS: off,
      registration: off,
      registrationManagement: off,
      requestObjects: off,
      revocation: off,
      richAuthorizationRequests: off,
      rpMetadataChoices: off,
      webMessageResponseMode: off,
      externalSigningSupport: off,
      attestClientAuth: off,
    },
  };

  const provider = new Provider(config.origins.app, configuration);
  // The library's own proxy switch stays off (decision A-1): routes/oidc.ts hands it the scheme,
  // host and address that Fastify decided under TRUSTED_PROXIES.
  provider.proxy = false;

  // Decision D-2: the library always lists form_post and fragment in the discovery document and
  // has no switch for it. Every application is registered with response_modes ["query"], so the
  // discovery route alone has that one field set to what is true.
  provider.use(async (ctx, next) => {
    await next();
    if (ctx.path === DISCOVERY_PATH && ctx.status === 200 && ctx.body && typeof ctx.body === "object") {
      (ctx.body as Record<string, unknown>).response_modes_supported = ["query"];
    }
  });

  // Decisions 102 and 103. In two cases the library answers with a page that posts its sign-out
  // form by an inline script, which the pages' policy blocks (section 5.1), so the browser would
  // stop on an empty page: logout with no library session, and the end of a sign-in on the pages
  // by someone other than the person the library session belongs to (it signs that person out
  // first, then comes back). Each gets a page with the library's own form, form token and address
  // and a button instead.
  provider.use(async (ctx, next) => {
    await next();
    if (ctx.method !== "GET" || ctx.status !== 200 || typeof ctx.body !== "string") return;
    const oidc = ctx.oidc as KoaContextWithOIDC["oidc"] | undefined;
    const logout = ctx.path === OIDC_PATHS.end_session && !oidc?.session?.accountId;
    const otherPerson = ctx.path.startsWith(`${OIDC_PATHS.authorization}/`);
    if (!logout && !otherPerson) return;
    const secret = (oidc?.session?.state as { secret?: unknown } | undefined)?.secret;
    // eslint-disable-next-line @typescript-eslint/no-non-null-assertion -- both paths are the library's own, which make ctx.oidc first
    const action = oidc!.urlFor("end_session_confirm");
    if (typeof secret !== "string" || !ctx.body.includes(`action="${action}"`)) return;
    const form = `<form id="op.logoutForm" method="post" action="${escapeHtml(action)}"><input type="hidden" name="xsrf" value="${escapeHtml(secret)}"/></form>`;
    if (logout) {
      logoutSource(ctx as KoaContextWithOIDC, form);
      return;
    }
    pageHeaders(ctx as KoaContextWithOIDC);
    ctx.type = "html";
    ctx.body = renderPage("Sign out", `<p>Someone else is signed in to this browser. Sign them out to go on?</p>\n${form}\n<button type="submit" form="op.logoutForm" name="logout" value="yes">Sign out</button>`);
  });
  return provider;
}
