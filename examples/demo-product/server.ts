// A small product that signs its users in through whh-auth-iam (OpenID Connect, the
// authorization code flow with PKCE), with the certified client library openid-client.
//
// It validates the ID token (signature, issuer, audience, expiry, nonce: all done by the library),
// shows who signed in (subject, organisation, roles, amr, acr), refreshes, and signs out. It keeps
// tokens on the server only: the browser holds nothing but an opaque session cookie.
//
// Run it (the operator gives you the client id and secret, and registers the two addresses):
//
//   DEMO_ISSUER=https://signin.example.com DEMO_CLIENT_ID=demo DEMO_CLIENT_SECRET=... \
//   DEMO_BASE_URL=http://127.0.0.1:4000 node examples/demo-product/server.ts
//
// Registered addresses: {DEMO_BASE_URL}/callback (sign in) and {DEMO_BASE_URL}/signed-out (sign out).
// Plain http is accepted only for an issuer on this machine (localhost or 127.0.0.1), for trying it out.
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { pathToFileURL } from "node:url";
import * as oidc from "openid-client";

export type DemoOptions = {
  /** The sign-in service, exactly as it publishes itself (its `issuer`). */
  issuer: string;
  clientId: string;
  clientSecret: string;
  /** This product's own address, without a trailing slash. With port 0 it is made from the port the server gets. */
  baseUrl?: string;
  host?: string;
  port?: number;
  /** Tests only: every request the library sends to the sign-in service goes through it. */
  fetch?: typeof fetch;
  /** Tests only: how many seconds this product's clock is ahead of the real one. */
  clockSkewSeconds?: number;
};

type Signed = {
  idToken: string;
  accessToken: string;
  refreshToken: string | undefined;
  claims: Record<string, unknown>;
  refreshedAt: number;
};
type Session = {
  csrf: string;
  /** Sign-ins in progress, by their state, so that two tabs do not overwrite each other. */
  pending: Map<string, { nonce: string; verifier: string }>;
  signed?: Signed;
  logoutState?: string;
};

const COOKIE = "demo_session";
const loopback = (u: URL) => u.hostname === "localhost" || u.hostname === "127.0.0.1";

const ESCAPES: Readonly<Record<string, string>> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const escape = (s: unknown): string => String(s).replace(/[&<>"']/g, (c) => ESCAPES[c]);

function page(res: ServerResponse, status: number, title: string, body: string): void {
  res.writeHead(status, {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "content-security-policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    "referrer-policy": "no-referrer",
  });
  res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escape(title)}</title></head>` +
    `<body><h1>${escape(title)}</h1>${body}</body></html>`);
}

function redirect(res: ServerResponse, location: string, cookie?: string): void {
  res.writeHead(303, { location, "cache-control": "no-store", ...(cookie ? { "set-cookie": cookie } : {}) });
  res.end();
}

async function formOf(req: IncomingMessage): Promise<URLSearchParams> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > 16_384) throw new Error("form too large");
    chunks.push(chunk as Buffer);
  }
  return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
}

const sameText = (a: string, b: string): boolean => {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

function home(s: Session | undefined): { title: string; body: string } {
  const signed = s?.signed;
  if (!signed) {
    return {
      title: "Demo product",
      body: `<p>You are not signed in.</p><p><a href="/login">Sign in</a></p>` +
        `<p><a href="/login?offline=1">Sign in and stay signed in</a> (asks for a refresh token)</p>`,
    };
  }
  const c = signed.claims;
  const row = (k: string, v: unknown) => `<tr><th>${escape(k)}</th><td id="${escape(k)}">${escape(v)}</td></tr>`;
  return {
    title: "Signed in",
    body: `<table>${row("sub", c.sub)}${row("org_slug", c.org_slug)}${row("org_id", c.org_id)}` +
      `${row("roles", Array.isArray(c.roles) ? c.roles.join(" ") : "")}${row("amr", Array.isArray(c.amr) ? c.amr.join(" ") : "")}` +
      `${row("acr", c.acr)}${row("refresh_token", signed.refreshToken ? "yes" : "no")}</table>` +
      // The validated claims, for the reader. Never the tokens themselves.
      `<pre id="claims">${escape(JSON.stringify(c, null, 2))}</pre>` +
      (signed.refreshToken
        ? `<form method="post" action="/refresh"><input type="hidden" name="csrf" value="${escape(s.csrf)}"><button>Refresh</button></form>`
        : "") +
      `<form method="post" action="/logout"><input type="hidden" name="csrf" value="${escape(s.csrf)}"><button>Sign out</button></form>`,
  };
}

export async function startDemo(opts: DemoOptions): Promise<{ url: string; close(): Promise<void> }> {
  const issuer = new URL(opts.issuer);
  const execute: Array<(c: oidc.Configuration) => void> = [
    // Check the ID token's signature against the service's published keys, not only the TLS
    // connection it came over.
    oidc.enableNonRepudiationChecks,
  ];
  if (issuer.protocol === "http:") {
    if (!loopback(issuer)) throw new Error("The issuer must use https (plain http only on this machine).");
    // eslint-disable-next-line @typescript-eslint/no-deprecated -- plain http only to a service on this machine (the tests); refused above otherwise
    execute.push(oidc.allowInsecureRequests);
  }
  // The library's clock is now + clockSkew seconds.
  const metadata = opts.clockSkewSeconds ? { [oidc.clockSkew]: opts.clockSkewSeconds } : undefined;
  const config = await oidc.discovery(issuer, opts.clientId, metadata, oidc.ClientSecretBasic(opts.clientSecret), {
    execute,
    ...(opts.fetch ? { [oidc.customFetch]: opts.fetch as oidc.CustomFetch } : {}),
  });

  const sessions = new Map<string, Session>();
  let base = opts.baseUrl ?? "";

  const sessionOf = (req: IncomingMessage): { id: string; s: Session } | undefined => {
    const m = new RegExp(`(?:^|;\\s*)${COOKIE}=([A-Za-z0-9_-]{43})(?:;|$)`).exec(req.headers.cookie ?? "");
    const s = m ? sessions.get(m[1]) : undefined;
    return m && s ? { id: m[1], s } : undefined;
  };
  const newSession = (): { id: string; s: Session; cookie: string } => {
    const id = randomBytes(32).toString("base64url");
    const s: Session = { csrf: randomBytes(32).toString("base64url"), pending: new Map() };
    sessions.set(id, s);
    const secure = base.startsWith("https:") ? "; Secure" : "";
    return { id, s, cookie: `${COOKIE}=${id}; Path=/; HttpOnly; SameSite=Lax${secure}` };
  };

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", base);
    const current = sessionOf(req);

    if (req.method === "GET" && url.pathname === "/") {
      const { title, body } = home(current?.s);
      page(res, 200, title, body);
      return;
    }

    if (req.method === "GET" && url.pathname === "/login") {
      const started = current ? { s: current.s, cookie: undefined } : newSession();
      const s = started.s;
      const state = oidc.randomState();
      const nonce = oidc.randomNonce();
      const verifier = oidc.randomPKCECodeVerifier();
      s.pending.set(state, { nonce, verifier });
      const offline = url.searchParams.get("offline") === "1";
      const to = oidc.buildAuthorizationUrl(config, {
        redirect_uri: `${base}/callback`,
        // A refresh token needs offline_access, and the service grants it only with prompt=consent.
        scope: offline ? "openid offline_access" : "openid",
        ...(offline ? { prompt: "consent" } : {}),
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        code_challenge_method: "S256",
        state,
        nonce,
      });
      redirect(res, to.href, started.cookie);
      return;
    }

    if (req.method === "GET" && url.pathname === "/callback") {
      const state = url.searchParams.get("state") ?? "";
      const pending = current?.s.pending.get(state);
      if (!current || !pending) { page(res, 400, "Sign-in failed", "<p>This sign-in was not started here, or it has already finished.</p><p><a href=\"/\">Back</a></p>"); return; }
      current.s.pending.delete(state);
      try {
        const tokens = await oidc.authorizationCodeGrant(config, url, {
          pkceCodeVerifier: pending.verifier, expectedState: state, expectedNonce: pending.nonce, idTokenExpected: true,
        });
        const claims = tokens.claims();
        // idTokenExpected: the library has refused a response without one already.
        if (!tokens.id_token || !claims) throw new Error("no ID token");
        current.s.signed = {
          idToken: tokens.id_token, accessToken: tokens.access_token, refreshToken: tokens.refresh_token,
          claims: { ...claims }, refreshedAt: Date.now(),
        };
        redirect(res, "/");
        return;
      } catch (err) {
        // What went wrong, as the library says it (never a token): for example access_denied, or
        // OAUTH_INVALID_RESPONSE: invalid response encountered (JWT signature verification failed).
        const cause = err instanceof Error && err.cause instanceof Error ? ` (${err.cause.message})` : "";
        const code = err instanceof oidc.AuthorizationResponseError ? err.error
          : err instanceof Error ? `${(err as { code?: string }).code ?? err.name}: ${err.message}${cause}` : "error";
        page(res, 400, "Sign-in failed", `<p id="error">${escape(code)}</p><p><a href="/">Back</a></p>`);
        return;
      }
    }

    if (req.method === "POST" && (url.pathname === "/refresh" || url.pathname === "/logout")) {
      const form = await formOf(req);
      if (!current || !sameText(form.get("csrf") ?? "", current.s.csrf)) { page(res, 403, "Refused", "<p>Reload the page and try again.</p>"); return; }
      const signed = current.s.signed;
      if (!signed) { redirect(res, "/"); return; }

      if (url.pathname === "/refresh") {
        if (!signed.refreshToken) { redirect(res, "/"); return; }
        try {
          const tokens = await oidc.refreshTokenGrant(config, signed.refreshToken);
          const claims = tokens.claims(); // present when the answer has an ID token
          current.s.signed = {
            idToken: tokens.id_token ?? signed.idToken, accessToken: tokens.access_token,
            refreshToken: tokens.refresh_token ?? signed.refreshToken,
            claims: claims ? { ...claims } : signed.claims, refreshedAt: Date.now(),
          };
          redirect(res, "/");
          return;
        } catch (err) {
          // The service said no (signed out elsewhere, access removed, token reused): this sign-in is over.
          delete current.s.signed;
          const code = err instanceof oidc.ResponseBodyError ? err.error : "error";
          page(res, 401, "Your sign-in has ended", `<p id="error">${escape(code)}</p><p><a href="/login">Sign in again</a></p>`);
          return;
        }
      }

      // Sign out: forget the tokens here, then ask the service to end the sign-in there.
      const logoutState = oidc.randomState();
      current.s.logoutState = logoutState;
      delete current.s.signed;
      const to = oidc.buildEndSessionUrl(config, {
        id_token_hint: signed.idToken, post_logout_redirect_uri: `${base}/signed-out`, state: logoutState,
      });
      redirect(res, to.href);
      return;
    }

    if (req.method === "GET" && url.pathname === "/signed-out") {
      const expected = current?.s.logoutState;
      if (current) delete current.s.logoutState;
      const ours = expected !== undefined && sameText(url.searchParams.get("state") ?? "", expected);
      page(res, 200, "Signed out", `<p>${ours ? "You are signed out." : "Signed out."}</p><p><a href="/">Home</a></p>`);
      return;
    }

    page(res, 404, "Not found", "<p><a href=\"/\">Home</a></p>");
  }

  const server = createServer((req, res) => {
    handle(req, res).catch(() => { if (!res.headersSent) page(res, 500, "Something went wrong", ""); else res.end(); });
  });
  await new Promise<void>((resolve) => server.listen(opts.port ?? 0, opts.host ?? "127.0.0.1", resolve));
  const address = server.address();
  if (!base && address && typeof address === "object") base = `http://${opts.host ?? "127.0.0.1"}:${String(address.port)}`;
  return {
    url: base,
    close: () => new Promise<void>((resolve, reject) => { server.closeAllConnections(); server.close((e) => { if (e) reject(e); else resolve(); }); }),
  };
}

// Run directly: the settings from the environment.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const need = (k: string): string => {
    const v = process.env[k];
    if (!v) throw new Error(`${k} is required.`);
    return v;
  };
  const baseUrl = (process.env.DEMO_BASE_URL ?? "http://127.0.0.1:4000").replace(/\/$/, "");
  const u = new URL(baseUrl);
  const demo = await startDemo({
    issuer: need("DEMO_ISSUER"), clientId: need("DEMO_CLIENT_ID"), clientSecret: need("DEMO_CLIENT_SECRET"),
    baseUrl, host: u.hostname, port: Number(u.port || (u.protocol === "https:" ? 443 : 80)),
  });
  console.log(`Demo product on ${demo.url}`);
}
