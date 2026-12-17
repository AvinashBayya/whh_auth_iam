// What the current request to the OpenID Connect library was made with, for code that the library
// calls back (the adapter, findAccount, the interaction policy). Set by routes/oidc.ts around each
// request it hands to the library, and by the sign-in pages around their calls into it.
import { AsyncLocalStorage } from "node:async_hooks";

export type OidcRequestContext = {
  /** The service session (sessions.id) named by the session cookie, when it is usable for products. */
  serviceSessionId?: string;
};

const storage = new AsyncLocalStorage<OidcRequestContext>();

export function runWithOidcContext<T>(context: OidcRequestContext, work: () => T): T {
  return storage.run(context, work);
}

export function currentOidcContext(): OidcRequestContext | undefined {
  return storage.getStore();
}
