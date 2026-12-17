// What the current request to the OpenID Connect library was made with, for code that the library
// calls back (the adapter, findAccount, the interaction policy). Set by routes/oidc.ts around each
// request it hands to the library, and by the sign-in pages around their calls into it.
import { AsyncLocalStorage } from "node:async_hooks";
import type { ProductSession } from "./service-session.ts";

export type OidcRequestContext = {
  /**
   * The service session (sessions.id) the library's session and grant saved in this request
   * belong to: the one named by the session cookie, when it is usable for products.
   */
  serviceSessionId?: string;
  /** The service session named by the session cookie, as the interaction policy sees it. */
  productSession?: ProductSession | null;
};

const storage = new AsyncLocalStorage<OidcRequestContext>();

export function runWithOidcContext<T>(context: OidcRequestContext, work: () => T): T {
  return storage.run(context, work);
}

export function currentOidcContext(): OidcRequestContext | undefined {
  return storage.getStore();
}
