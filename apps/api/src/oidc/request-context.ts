// What the current request to the OpenID Connect library was made with, for code that the library
// calls back (the adapter, findAccount, the interaction policy). Set by routes/oidc.ts around each
// request it hands to the library, and by the sign-in pages around their calls into it.
import { AsyncLocalStorage } from "node:async_hooks";
import type { FastifyBaseLogger } from "fastify";
import type { SourceOwner } from "../db/oidc-records.ts";
import type { ProductSession } from "./service-session.ts";

export type OidcRequestContext = {
  /**
   * The service session (sessions.id) the library's session and grant saved in this request
   * belong to: the one named by the session cookie, when it is usable for products.
   */
  serviceSessionId?: string;
  /** The service session named by the session cookie, as the interaction policy sees it. */
  productSession?: ProductSession | null;
  /** The request's logger: protocol events that belong to no organisation go here (protocol-audit.ts). */
  log?: FastifyBaseLogger;
  /** The client the request names, before the library has checked it (for the log only). */
  clientId?: string;
  /** The grant type a token request names, before the library has read it. */
  grantType?: string;
  /** Whose the code, refresh token or access token the request carries is, looked up before the library ran (decision 104). */
  source?: SourceOwner | null;
  /** What the library decided at the authorization endpoint, from its events. */
  authorization?: { issued: true } | { error: string };
  /** Why the library refused a token request, from its grant.error event (never sent to the client). */
  grantErrorDetail?: string;
};

const storage = new AsyncLocalStorage<OidcRequestContext>();

export function runWithOidcContext<T>(context: OidcRequestContext, work: () => T): T {
  return storage.run(context, work);
}

export function currentOidcContext(): OidcRequestContext | undefined {
  return storage.getStore();
}
