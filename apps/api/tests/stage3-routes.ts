// The routes added in stage 3, written out by hand: a test never takes this list from the code it
// tests. It is grown with each build item that adds a route.
//
// The owner's decision on M-3 (option A): stage1.followup.test.ts's tour leaves these routes out,
// and stage3.acceptance.test.ts makes the same two checks over its own run: every route here
// answers with success at least once, and its scan of the log, the audit metadata and the email
// covers every route here. A route that is added and put in neither file's tour makes one of the
// two fail.

export const STAGE3_ROUTES: readonly string[] = [
  // Build item 4: the library's addresses (contract section 2.1, CORS preflight of section 4).
  "GET /.well-known/openid-configuration",
  "GET /oidc/jwks",
  "GET /oidc/auth",
  "GET /oidc/auth/:uid",
  "POST /oidc/token",
  "OPTIONS /oidc/token",
  "GET /oidc/userinfo",
  "POST /oidc/userinfo",
  "OPTIONS /oidc/userinfo",
  "GET /oidc/session/end",
  "POST /oidc/session/end/confirm",
  "GET /oidc/session/end/success",
];

/** Every route an app serves, as "METHOD /path", from Fastify's own table. HEAD is left out: it is GET. */
export function routeTable(app: { printRoutes(opts: { commonPrefix: boolean }): string }): string[] {
  const out: string[] = [];
  const path: string[] = [];
  for (const line of app.printRoutes({ commonPrefix: false }).split("\n")) {
    const m = /^((?:[│ ] {3}|[├└]── )+)(\S+)(?: \(([A-Z, ]+)\))?$/.exec(line);
    if (!m) continue;
    path.length = m[1]!.length / 4 - 1;
    path.push(m[2]!);
    for (const method of (m[3] ?? "").split(", ")) if (method && method !== "HEAD") out.push(`${method} ${path.join("")}`);
  }
  return out.sort();
}
