// A browser and a product for the stage 3 acceptance tests. Not a test file.
//
// The browser is a cookie jar that keeps each cookie's path: the library's interaction cookies are
// scoped to /interaction/{uid} and /oidc/auth/{uid}. The product redeems codes and reads ID
// tokens. Reading an ID token here checks its signature against the published keys with Node's
// own crypto: this is the test's view of a token, never the service's (rule 13). The demo product
// (test 2) uses a certified client library instead.
import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import type { LightMyRequestResponse } from "fastify";

export type Res = LightMyRequestResponse;
type App = { inject: (opts: never) => unknown };

export type Client = { key: string; redirect: string; secret?: string };
export type Person = { org: string; email: string; password: string };

export const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"; // RFC 7636 appendix B
export const CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
export const LOGIN_FAILED = "The organisation, email or password is not right.";
export const CODE_FAILED = "That code did not work.";
export const sha256 = (v: string): Buffer => createHash("sha256").update(v, "utf8").digest();

const call = (app: App, opts: Record<string, unknown>): Promise<Res> =>
  (app as unknown as { inject(o: Record<string, unknown>): Promise<Res> }).inject(opts);

export class Jar {
  private readonly cookies = new Map<string, { name: string; value: string; path: string }>();
  take(res: Res): void {
    const sc = res.headers["set-cookie"];
    for (const line of Array.isArray(sc) ? sc : sc ? [String(sc)] : []) {
      const [pair, ...attrs] = line.split(";").map((s) => s.trim());
      const name = pair!.slice(0, pair!.indexOf("="));
      const value = pair!.slice(pair!.indexOf("=") + 1);
      let path = "/";
      let gone = value === "";
      for (const a of attrs) {
        const [k, v = ""] = a.split("=");
        const key = k!.toLowerCase();
        if (key === "path") path = v;
        if (key === "max-age" && Number(v) <= 0) gone = true;
        if (key === "expires" && Date.parse(v) <= Date.now()) gone = true;
      }
      if (gone) this.cookies.delete(`${name} ${path}`);
      else this.cookies.set(`${name} ${path}`, { name, value, path });
    }
  }
  set(name: string, value: string): void { this.cookies.set(`${name} /`, { name, value, path: "/" }); }
  get(name: string): string | undefined { return [...this.cookies.values()].find((c) => c.name === name)?.value; }
  /** The cookies a browser sends to `path`. */
  header(path: string): string {
    return [...this.cookies.values()]
      .filter((c) => c.path === "/" || path === c.path || path.startsWith(`${c.path}/`))
      .map((c) => `${c.name}=${c.value}`).join("; ");
  }
}

export class Browser {
  readonly jar = new Jar();
  private readonly app: App;
  private readonly issuer: string;
  /** The Referrer-Policy of the page the browser is on: the last answer that was not a redirect. */
  private pagePolicy: string | undefined;
  constructor(app: App, issuer: string) {
    this.app = app;
    this.issuer = issuer;
  }

  /** A path on the service; anything else fails the test. */
  local(location: unknown): string {
    const u = new URL(String(location), this.issuer);
    assert.equal(u.origin, this.issuer, `stays on the service: ${String(location)}`);
    return u.pathname + u.search;
  }
  async get(url: string, headers: Record<string, string> = {}): Promise<Res> {
    const res = await call(this.app, {
      method: "GET", url, headers: { host: new URL(this.issuer).host, cookie: this.jar.header(new URL(url, this.issuer).pathname), ...headers },
    });
    this.seen(res);
    return res;
  }
  /**
   * A form posted from the page the browser is on. Its Origin header is what a browser sends
   * (Fetch standard, "append a request `Origin` header", as Chrome does): `null` when that page
   * said `Referrer-Policy: no-referrer`, the page's own origin otherwise (every form here posts
   * to the service itself, over the same scheme).
   */
  async post(url: string, form: Record<string, string>, headers: Record<string, string> = {}): Promise<Res> {
    const origin = this.pagePolicy?.split(",").map((p) => p.trim().toLowerCase()).at(-1) === "no-referrer" ? "null" : this.issuer;
    const res = await call(this.app, {
      method: "POST", url,
      headers: {
        host: new URL(this.issuer).host, origin, "content-type": "application/x-www-form-urlencoded",
        cookie: this.jar.header(url), ...headers,
      },
      payload: new URLSearchParams(form).toString(),
    });
    this.seen(res);
    return res;
  }
  private seen(res: Res): void {
    this.jar.take(res);
    if (res.statusCode < 300 || res.statusCode >= 400) {
      const policy = res.headers["referrer-policy"];
      this.pagePolicy = policy === undefined ? undefined : String(policy);
    }
  }

  authUrl(c: Client, over: Record<string, string> = {}): string {
    return `/oidc/auth?${new URLSearchParams({
      client_id: c.key, redirect_uri: c.redirect, response_type: "code", scope: "openid", code_challenge: CHALLENGE,
      code_challenge_method: "S256", state: "state-1", nonce: "nonce-1", ...over,
    })}`;
  }
  authorize(c: Client, over: Record<string, string> = {}): Promise<Res> {
    return this.get(this.authUrl(c, over));
  }
  /** An authorization that needs the pages: the library sends the browser to /interaction/{uid}. */
  async interaction(c: Client, over: Record<string, string> = {}): Promise<{ uid: string; page: Res }> {
    const res = await this.authorize(c, over);
    assert.equal(res.statusCode, 303, res.body);
    const m = /^\/interaction\/([A-Za-z0-9_-]+)$/.exec(this.local(res.headers.location));
    assert.ok(m, `sent to the pages: ${String(res.headers.location)}`);
    return { uid: m[1]!, page: await this.get(`/interaction/${m[1]}`) };
  }
  /** A page answer that ends the interaction: to the library, then back to the application. */
  async resume(res: Res): Promise<Res> {
    assert.equal(res.statusCode, 303, res.body);
    return this.get(this.local(res.headers.location));
  }
  /** A whole sign-in on the pages with a password only; the code. */
  async signIn(c: Client, who: Person, over: Record<string, string> = {}): Promise<string> {
    const { uid, page } = await this.interaction(c, over);
    assert.equal(titleOf(page), "Sign in", page.body);
    const res = await this.post(`/interaction/${uid}/login`, { csrf: csrfOf(page), org: who.org, email: who.email, password: who.password });
    return codeOf(await this.resume(res), c);
  }
  /** An authorization that goes through without a page (single sign-on); the code. */
  async silent(c: Client, over: Record<string, string> = {}): Promise<string> {
    let res = await this.authorize(c, over);
    if (res.statusCode === 303 && String(res.headers.location).startsWith("/interaction/")) {
      res = await this.resume(await this.get(this.local(res.headers.location)));
    }
    return codeOf(res, c);
  }
}

/** What a browser sends when it follows a link: the library shows its error page only to a request that accepts HTML. */
export const BROWSER_ACCEPT = { accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" };

export const titleOf = (res: Res): string => /<title>([^<]*)<\/title>/.exec(res.body)?.[1] ?? "";
export function csrfOf(res: Res): string {
  const m = /<input type="hidden" name="csrf" value="([^"]+)">/.exec(res.body);
  assert.ok(m, `the page has a form: ${res.body}`);
  return m[1]!;
}

/** The redirect to the application; its parameters. */
export function backTo(res: Res, c: Client): URLSearchParams {
  assert.equal(res.statusCode, 303, res.body);
  const location = String(res.headers.location);
  assert.ok(location.startsWith(`${c.redirect}?`), `back to the application: ${location}`);
  return new URLSearchParams(location.slice(c.redirect.length + 1));
}
export function codeOf(res: Res, c: Client): string {
  const p = backTo(res, c);
  assert.equal(p.get("error"), null, `no error: ${String(res.headers.location)}`);
  assert.equal(p.get("state"), "state-1");
  const code = p.get("code");
  assert.ok(code);
  return code;
}
export function errorOf(res: Res, c: Client): string {
  const p = backTo(res, c);
  assert.equal(p.get("code"), null, "no code");
  return p.get("error") ?? "";
}

// ---------- the product ----------

export const basic = (id: string, secret: string): string =>
  `Basic ${Buffer.from(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`).toString("base64")}`;

/** POST /oidc/token as the application `c` (HTTP Basic for a web application, client_id for a public one). */
export function tokenRequest(app: App, issuer: string, c: Client, form: Record<string, string>, auth?: string): Promise<Res> {
  const headers: Record<string, string> = { host: new URL(issuer).host, "content-type": "application/x-www-form-urlencoded" };
  const body = { ...form };
  const authorization = auth ?? (c.secret ? basic(c.key, c.secret) : undefined);
  if (authorization) headers.authorization = authorization;
  else body.client_id = c.key;
  return call(app, { method: "POST", url: "/oidc/token", headers, payload: new URLSearchParams(body).toString() });
}
export const redeem = (app: App, issuer: string, c: Client, code: string, verifier = VERIFIER, auth?: string): Promise<Res> =>
  tokenRequest(app, issuer, c, { grant_type: "authorization_code", code, redirect_uri: c.redirect, code_verifier: verifier }, auth);

export type Tokens = { access_token: string; id_token: string; refresh_token?: string; scope: string; expires_in: number };
export async function tokensFor(app: App, issuer: string, c: Client, code: string): Promise<Tokens> {
  const res = await redeem(app, issuer, c, code);
  assert.equal(res.statusCode, 200, res.body);
  return res.json() as Tokens;
}

export function userinfo(app: App, issuer: string, accessToken: string): Promise<Res> {
  return call(app, { method: "GET", url: "/oidc/userinfo", headers: { host: new URL(issuer).host, authorization: `Bearer ${accessToken}` } });
}

/** The ID token's header and claims, after checking its signature against the published keys. */
export async function readIdToken(app: App, issuer: string, idToken: string): Promise<{ kid: string; claims: Record<string, unknown> }> {
  const [h, p, s] = idToken.split(".");
  assert.ok(h && p && s, "three parts");
  const header = JSON.parse(Buffer.from(h, "base64url").toString("utf8")) as { alg: string; kid: string };
  assert.equal(header.alg, "RS256");
  const keys = ((await call(app, { method: "GET", url: "/oidc/jwks", headers: { host: new URL(issuer).host } })).json() as { keys: Array<Record<string, unknown>> }).keys;
  const jwk = keys.find((k) => k.kid === header.kid);
  assert.ok(jwk, "signed with a published key");
  const key = createPublicKey({ key: jwk as never, format: "jwk" });
  assert.ok(verify("RSA-SHA256", Buffer.from(`${h}.${p}`), key, Buffer.from(s, "base64url")), "the signature verifies");
  return { kid: header.kid, claims: JSON.parse(Buffer.from(p, "base64url").toString("utf8")) as Record<string, unknown> };
}
