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
import Provider, { errors, type Configuration, type ErrorOut, type JWK, type KoaContextWithOIDC } from "oidc-provider";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { deriveKey, openFor } from "../../../../packages/core/src/secret-box.ts";
import type { SigningKeyRecord } from "../db/oidc-records.ts";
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

export const ACR_PWD = "urn:whh:acr:pwd";
export const ACR_MFA = "urn:whh:acr:mfa";

/** Lifetimes in seconds (section 2.3). */
export const OIDC_TTL = Object.freeze({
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
    return { ...jwk, kid: r.kid, alg: "RS256", use: "sig" } as JWK;
  });
}

/**
 * The keys that sign the library's cookies, derived from the master keys (decision 93): the
 * active version first (it signs), the others accepted while a rotation is under way.
 */
export function cookieKeys(keys: AppConfig["keys"]): Buffer[] {
  const versions = [keys.activeVersion, ...Object.keys(keys.byVersion).map(Number).filter((v) => v !== keys.activeVersion)];
  return versions.map((v) => deriveKey(keys.byVersion[v]!, "oidc-cookies|v1"));
}

const pageHeaders = (ctx: KoaContextWithOIDC): void => {
  for (const [name, value] of Object.entries(PAGE_HEADERS)) ctx.set(name, value);
};

/** The plain error page (section 5.6): a title and one sentence, no link built from the request. */
async function renderError(ctx: KoaContextWithOIDC, out: ErrorOut): Promise<void> {
  pageHeaders(ctx);
  ctx.type = "html";
  const sentence = typeof out.error_description === "string" && out.error_description ? out.error_description : "The request could not be completed.";
  ctx.body = errorPage("Sign-in error", sentence);
}

async function logoutSource(ctx: KoaContextWithOIDC, form: string): Promise<void> {
  pageHeaders(ctx);
  ctx.type = "html";
  const name = ctx.oidc.client?.clientName;
  const question = name ? `Sign out of ${escapeHtml(name)}?` : "Sign out?";
  ctx.body = renderPage("Sign out", `<p>${question}</p>\n${form}\n<button type="submit" form="op.logoutForm" name="logout" value="yes">Sign out</button>`);
}

async function postLogoutSuccessSource(ctx: KoaContextWithOIDC): Promise<void> {
  pageHeaders(ctx);
  ctx.type = "html";
  ctx.body = renderPage("Signed out", "<p>You are signed out.</p>");
}

/** The library may never fetch anything (rule 15). Nothing it could fetch is configured either. */
const refuseFetch = async (): Promise<Response> => {
  throw new Error("outbound requests are refused");
};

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
    claims: {
      openid: ["sub", "org_id", "org_slug", "roles"],
      profile: ["name"],
      email: ["email", "email_verified"],
      acr: null,
      amr: null,
      auth_time: null,
      sid: null,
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
    // Who is signed in is decided from the service session (build item 6). Until then no account
    // is ever found.
    findAccount: async () => undefined,
    interactions: { url: (_ctx, interaction) => `/interaction/${interaction.uid}` },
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
    } as Configuration["features"],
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
  return provider;
}
