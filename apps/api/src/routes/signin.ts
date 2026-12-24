// The sign-in pages (docs/api/stage-3-contract.md section 5). Products send the browser to the
// library, the library sends it here with an interaction, and these pages send it back only to
// the address the library gave (the interaction's returnTo), never to one taken from the request.
//
// Rule 19: the password step, the second factor and enrollment are the same functions as the
// JSON routes (flows/). Rule 20: a user without a password gets the generic failure, from
// those functions. Every page has the page headers, no script (but for the passkey pages, stage 4a
// contract section 2.9) and no outside resource. Every form post needs the library's _interaction
// cookie for this uid, an allowed Origin and the page's CSRF token (decision A-6).
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type Provider from "oidc-provider";
import { errors as oidcErrors } from "oidc-provider";
import { renderSVG } from "uqr";
import { z } from "zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { findApplicationByKey } from "../db/oidc-records.ts";
import { recordAudit } from "../db/tenant-db.ts";
import type { FullMailer } from "../email/mailer.ts";
import { confirmTotpEnrollment, startTotpEnrollment } from "../flows/enroll.ts";
import { passwordLogin } from "../flows/login.ts";
import { secondFactorLogin, secondFactorOptions, type SignedIn } from "../flows/mfa-login.ts";
import { finishPasskeyRegistration, startPasskeyRegistration } from "../flows/passkeys.ts";
import { passkeySignIn, startPasskeySignIn } from "../flows/passwordless.ts";
import { clearCookieHeader, computeCsrfToken, mfaCookieHeader, parseCookie, sessionCookieHeader, verifyCsrfToken } from "../http/cookies.ts";
import { HttpError } from "../http/errors.ts";
import { auditWriteFailed, clientIp, clientUserAgent, requireAllowedOrigin, type FormCsrf } from "../http/guards.ts";
import {
  authenticationResponseSchema, emailSchema, jsonText, mfaVerifyBodySchema, passkeyNameSchema, registrationResponseSchema, totpCodeSchema,
} from "../http/schemas.ts";
import {
  enrollCodePage, enrolledPage, enrollStartPage, errorPage, PAGE_HEADERS, PASSKEY_PAGE_HEADERS, PASSKEY_SCRIPT,
  passkeySignInPage, registerPasskeyPage, secondFactorPage, signInPage, STYLESHEET,
} from "../oidc/pages.ts";
import { applicationAccess } from "../oidc/account.ts";
import { OIDC_PATHS, wantsSecondFactor } from "../oidc/provider.ts";
import { runWithOidcContext } from "../oidc/request-context.ts";
import { methodsOf, productSession, type ProductSession } from "../oidc/service-session.ts";
import type { Clock } from "../security/clock.ts";

export type SigninDeps = {
  config: AppConfig;
  /** Undefined without an active signing key: the pages then answer 503. */
  provider: Provider | undefined;
  mailer: FullMailer;
  dummyHash: string;
  clock: Clock;
};

type Interaction = Awaited<ReturnType<Provider["interactionDetails"]>>;

const LOGIN_FAILED = "The organisation, email or password is not right.";
const CODE_FAILED = "That code did not work.";
const PASSKEY_FAILED = "That passkey did not work.";
const PASSKEY_SIGN_IN_FAILED = "That passkey could not sign you in.";
const PASSKEY_NOT_ADDED = "That passkey could not be added.";
const GONE = "This sign-in has expired. Go back to the application and start again.";
const SCOPES = new Set(["openid", "profile", "email", "offline_access"]);

/** Page fields: the first value of each, empty ones left out ("send exactly one of" stays exact). */
function fields(req: FastifyRequest): Partial<Record<string, string>> {
  const body = req.body;
  if (!body || typeof body !== "object") return {};
  return Object.fromEntries(Object.entries(body as Record<string, unknown>).filter((e): e is [string, string] => typeof e[1] === "string" && e[1] !== ""));
}

export function signinRoutes(deps: SigninDeps) {
  const { config: cfg, provider, clock } = deps;
  /** The library. Every route answers 503 before it gets here when there is none. */
  const lib = (): Provider => {
    if (!provider) throw new Error("the sign-in pages ran without the library");
    return provider;
  };
  const csrfFor = (uid: string): string => computeCsrfToken(cfg.keys.csrfSecret, `interaction:${uid}`);
  const formCsrf = (uid: string, submitted: unknown): FormCsrf => ({ bindTo: `interaction:${uid}`, submitted });

  const page = (reply: FastifyReply, status: number, html: string, cookies: string[] = [], headers = PAGE_HEADERS) => {
    if (cookies.length) reply.header("Set-Cookie", cookies);
    return reply.code(status).headers({ ...headers }).type("text/html; charset=utf-8").send(html);
  };
  const failPage = (reply: FastifyReply, status: number, title: string, sentence: string, headers: Record<string, string> = {}) =>
    reply.code(status).headers({ ...PAGE_HEADERS, ...headers }).type("text/html; charset=utf-8").send(errorPage(title, sentence));

  /** The interaction of this page: the library's _interaction cookie must name this uid. */
  async function interactionOf(req: FastifyRequest, reply: FastifyReply, uid: string): Promise<Interaction | null> {
    try {
      const interaction = await lib().interactionDetails(req.raw, reply.raw);
      return interaction.uid === uid ? interaction : null;
    } catch (err) {
      if (err instanceof oidcErrors.SessionNotFound) return null;
      throw err;
    }
  }

  /** The session marked as signed in during this interaction, by the pages below. */
  const signedInHere = (interaction: Interaction): string | undefined => {
    const v = interaction.result?.signedInSession;
    return typeof v === "string" ? v : undefined;
  };
  async function markSignedIn(req: FastifyRequest, reply: FastifyReply, sessionId: string): Promise<void> {
    await lib().interactionResult(req.raw, reply.raw, { signedInSession: sessionId }, { mergeWithLastSubmission: false });
  }

  /**
   * Section 5.2: from the interaction and the service session, the page to show, or the end of the
   * interaction (single sign-on, or the grant of a first-party application).
   */
  async function proceed(req: FastifyRequest, reply: FastifyReply, interaction: Interaction, session: ProductSession | null, cookies: string[] = []) {
    const uid = interaction.uid;
    const csrf = csrfFor(uid);
    const clientId = typeof interaction.params.client_id === "string" ? interaction.params.client_id : "";
    const application = await findApplicationByKey(clientId);
    if (!application || application.status !== "active") {
      return failPage(reply, 400, "Sign-in error", "This application is not available.");
    }
    const appName = application.name;
    const orgParam = typeof interaction.params.org === "string" ? interaction.params.org : "";
    const signIn = (status = 200, error?: string) =>
      page(reply, status, signInPage({ uid, csrf, appName, org: orgParam, email: "", ...(error ? { error } : {}) }), cookies);

    if (!session) return signIn();
    const fresh = signedInHere(interaction) === session.sessionId;
    if (session.scope === "enroll_only") {
      return page(reply, 200, enrollStartPage({ uid, csrf, appName, askPassword: !session.passwordFresh }), cookies);
    }
    if (!session.usable) return signIn();
    if (session.locked) {
      // Condition 5: the generic failure on the sign-in page, and the organisation's event
      // (section 4: oidc.authorize, reason locked).
      await recordAudit(session.tenantId, {
        actorUserId: session.userId, action: "oidc.authorize", resourceType: "application", resourceId: application.id,
        outcome: "failure", ip: clientIp(req), userAgent: clientUserAgent(req), metadata: { application: clientId, reason: "locked" },
      }).catch((err: unknown) => { auditWriteFailed(req.log, "oidc.authorize", err); });
      return signIn(401, LOGIN_FAILED);
    }

    // prompt=login, or max_age exceeded by the service session's sign-in (section 2.4: the
    // existing session is ignored). The library's own max_age reason is not used: it is also given
    // when the library has no session yet, whatever the age of the service session.
    const maxAge = interaction.params.max_age === undefined ? undefined : Number(interaction.params.max_age);
    const tooOld = maxAge !== undefined && Number.isFinite(maxAge) && clock().getTime() - session.authTime.getTime() > maxAge * 1000;
    if (!fresh && (interaction.prompt.reasons.includes("login_prompt") || tooOld)) return signIn();

    // Conditions 7 and 8: no page, the application is told access_denied.
    if (!(await applicationAccess(session.tenantId, session.userId, clientId)).ok) {
      return refuse(req, reply, "access_denied", "The user may not use this application.", cookies);
    }
    if (!session.mfa && (await wantsSecondFactor(clientId, interaction.params.acr_values))) {
      // The application or the request wants a second factor, and this user has none.
      return page(reply, 200, enrollStartPage({ uid, csrf, appName, askPassword: !session.passwordFresh }), cookies);
    }
    // No password was asked in this flow unless the person signed in on these pages for it.
    return finish(req, reply, interaction, session, cookies, !fresh);
  }

  /**
   * The same authorization request again, from the parameters the library kept. `withoutLogin`:
   * with `login` taken out of `prompt`, because the person has just signed in on these pages.
   */
  function authorizationAgain(params: Record<string, unknown>, withoutLogin: boolean): string {
    const again = new URL(OIDC_PATHS.authorization, cfg.origins.app);
    for (const [k, v] of Object.entries(params)) {
      if (typeof v !== "string") continue;
      if (!withoutLogin || k !== "prompt") { again.searchParams.set(k, v); continue; }
      const rest = v.split(" ").filter((p) => p !== "" && p !== "login").join(" ");
      if (rest) again.searchParams.set(k, rest);
    }
    return again.toString();
  }
  /**
   * Section 5.3 (Stage 4a, F1): another person's sign-in here ended the session this browser held,
   * and with it the library's sign-in in this browser, to which this interaction belongs, so the
   * library can no longer finish it. The same request is made again, once: it goes through with
   * the new session, and asks for no password again (no `login`); the browser that holds the new
   * session is the one that just signed in.
   */
  const afterAnotherPerson = (reply: FastifyReply, interaction: Interaction, cookies: string[]) =>
    reply.code(303).headers({ ...PAGE_HEADERS, "Set-Cookie": cookies, Location: authorizationAgain(interaction.params, true) }).send();

  /** Ends the interaction with an error, which the library sends to the application. */
  async function refuse(req: FastifyRequest, reply: FastifyReply, error: string, description: string, cookies: string[]) {
    const returnTo = await lib().interactionResult(req.raw, reply.raw, { error, error_description: description }, { mergeWithLastSubmission: false });
    if (cookies.length) reply.header("Set-Cookie", cookies);
    return reply.code(303).headers({ ...PAGE_HEADERS, Location: returnTo }).send();
  }

  /** Ends the interaction: the person is signed in, and a first-party application is granted at once. */
  async function finish(req: FastifyRequest, reply: FastifyReply, interaction: Interaction, session: ProductSession, cookies: string[], sso: boolean) {
    const clientId = String(interaction.params.client_id);
    const { Grant } = lib();
    const returnTo = await runWithOidcContext({ serviceSessionId: session.sessionId, productSession: session }, async () => {
      const existing = interaction.grantId ? await Grant.find(interaction.grantId) : undefined;
      const grant = existing && existing.accountId === session.userId && existing.clientId === clientId
        ? existing
        : new Grant({ accountId: session.userId, clientId });
      const scopes = (typeof interaction.params.scope === "string" ? interaction.params.scope : "").split(" ").filter((s) => SCOPES.has(s));
      grant.addOIDCScope(scopes.join(" "));
      const grantId = await grant.save();
      const { amr, acr } = methodsOf(session);
      return lib().interactionResult(req.raw, reply.raw, {
        login: { accountId: session.userId, ts: Math.floor(session.authTime.getTime() / 1000), amr, acr },
        consent: { grantId },
        // Read back by the audit of the authorization (protocol-audit.ts); the library ignores it.
        sso,
      }, { mergeWithLastSubmission: false });
    });
    if (cookies.length) reply.header("Set-Cookie", cookies);
    return reply.code(303).headers({ ...PAGE_HEADERS, Location: returnTo }).send();
  }

  // eslint-disable-next-line @typescript-eslint/require-await -- Fastify's async plugin form; it only registers routes
  return async function routes(app: FastifyInstance): Promise<void> {
    // Form posts on these routes only, within the service's 16 KB body limit. JSON is not taken here.
    app.removeAllContentTypeParsers();
    app.addContentTypeParser("application/x-www-form-urlencoded", { parseAs: "string" }, (_req, body, done) => {
      const out: Record<string, string> = {};
      for (const [k, v] of new URLSearchParams(String(body))) if (!Object.hasOwn(out, k)) out[k] = v;
      done(null, out);
    });

    // Every failure of a page is a page.
    app.setErrorHandler((caught, req, reply) => {
      const err = caught instanceof Error ? caught : new Error("non-error thrown");
      if (err instanceof HttpError) {
        if (err.statusCode === 429) return failPage(reply, 429, "Too many requests", "Too many requests. Please try again later.", err.headers ?? {});
        if (err.statusCode === 403) return failPage(reply, 403, "Sign-in error", "This form could not be accepted. Go back to the application and start again.");
        if (err.statusCode === 401) return failPage(reply, 401, "Sign-in error", GONE);
        return failPage(reply, err.statusCode, "Sign-in error", "The request could not be completed.", err.headers ?? {});
      }
      const code = (err as { code?: unknown }).code;
      if (code === "FST_ERR_CTP_BODY_TOO_LARGE") return failPage(reply, 413, "Sign-in error", "The form was too large.");
      if (code === "FST_ERR_CTP_INVALID_MEDIA_TYPE") return failPage(reply, 415, "Sign-in error", "The form could not be read.");
      if (code === "40P01") return failPage(reply, 503, "Sign-in error", "The service is busy. Please try again.", { "Retry-After": "1" });
      req.log.error({ event: "page.error", err: { name: typeof err.name === "string" ? err.name : "Error", ...(typeof code === "string" && /^[0-9A-Z]{5}$/.test(code) ? { code } : {}) } }, "unhandled request error");
      return failPage(reply, 500, "Sign-in error", "Something went wrong. Please try again.");
    });

    app.get("/signin/style.css", async (_req, reply) => reply.type("text/css; charset=utf-8").send(STYLESHEET));
    app.get("/signin/passkey.js", async (_req, reply) => reply.type("text/javascript; charset=utf-8").send(PASSKEY_SCRIPT));

    /** The checks of every form post (section 5.1). Returns the interaction, or answers and returns null. */
    async function formPost(req: FastifyRequest<{ Params: { uid: string } }>, reply: FastifyReply): Promise<Interaction | null> {
      if (!provider) { failPage(reply, 503, "Sign-in error", "Sign-in is not available."); return null; }
      const interaction = await interactionOf(req, reply, req.params.uid);
      if (!interaction) { failPage(reply, 400, "Sign-in error", GONE); return null; }
      requireAllowedOrigin(req, cfg);
      if (!verifyCsrfToken(cfg.keys.csrfSecret, `interaction:${req.params.uid}`, fields(req).csrf)) {
        failPage(reply, 403, "Sign-in error", "This form could not be accepted. Go back to the application and start again.");
        return null;
      }
      return interaction;
    }

    app.get<{ Params: { uid: string } }>("/interaction/:uid", async (req, reply) => {
      if (!provider) return failPage(reply, 503, "Sign-in error", "Sign-in is not available.");
      const interaction = await interactionOf(req, reply, req.params.uid);
      if (!interaction) return failPage(reply, 400, "Sign-in error", GONE);
      return proceed(req, reply, interaction, await productSession(parseCookie(req.headers.cookie, cfg.session.cookieName), clock));
    });

    /**
     * Section 5.4: the second-factor page, with what the account of this login challenge can use and a
     * new challenge for its passkeys. A login challenge that is over shows what every account may have.
     */
    async function askSecondFactor(
      req: FastifyRequest, reply: FastifyReply, v: { uid: string; appName: string; org: string; error?: string },
      challengeToken: string | undefined, status: number, cookies: string[] = [],
    ) {
      const usable: Partial<Awaited<ReturnType<typeof secondFactorOptions>>> = await secondFactorOptions(req, deps, { slug: v.org, challengeToken })
        .catch((err: unknown) => {
          if (err instanceof HttpError && err.statusCode === 401) return {};
          throw err;
        });
      const { methods = ["totp", "recovery_code"], passkey_options: passkeyOptions } = usable;
      return page(reply, status, secondFactorPage({ ...v, csrf: csrfFor(v.uid), methods, ...(passkeyOptions ? { passkeyOptions } : {}) }),
        cookies, passkeyOptions ? PASSKEY_PAGE_HEADERS : PAGE_HEADERS);
    }

    /** After a completed sign-in on these pages: this browser has the new session, and the interaction goes on. */
    async function signedIn(req: FastifyRequest, reply: FastifyReply, interaction: Interaction, done: SignedIn, more: string[] = []) {
      const cookies = [sessionCookieHeader(cfg.session.cookieName, done.session.rawToken), ...more];
      if (done.replaced === "other_person") return afterAnotherPerson(reply, interaction, cookies);
      const session = await productSession(done.session.rawToken, clock);
      if (session) await markSignedIn(req, reply, session.sessionId);
      return proceed(req, reply, await interactionOf(req, reply, interaction.uid) ?? interaction, session, cookies);
    }

    // Section 5.3.
    const loginFields = z.object({ org: z.string().min(1).max(64), email: emailSchema, password: z.string().min(1).max(1024) });
    app.post<{ Params: { uid: string } }>("/interaction/:uid/login", async (req, reply) => {
      const interaction = await formPost(req, reply);
      if (!interaction) return reply;
      const uid = interaction.uid;
      const f = fields(req);
      const appName = (await findApplicationByKey(String(interaction.params.client_id)))?.name ?? "";
      const again = (status: number) => page(reply, status, signInPage({ uid, csrf: csrfFor(uid), appName, org: f.org ?? "", email: f.email ?? "", error: LOGIN_FAILED }));
      const parsed = loginFields.safeParse(f);
      if (!parsed.success) return again(401);
      let outcome;
      try {
        outcome = await passwordLogin(req, deps, {
          slug: parsed.data.org, email: parsed.data.email, password: parsed.data.password,
          replaces: parseCookie(req.headers.cookie, cfg.session.cookieName),
        });
      } catch (err) {
        if (err instanceof HttpError && err.statusCode === 401) return again(401);
        throw err;
      }
      if (outcome.kind === "mfa_required") {
        return askSecondFactor(req, reply, { uid, appName, org: parsed.data.org }, outcome.challengeToken, 200,
          [mfaCookieHeader(cfg.session.mfaCookieName, outcome.challengeToken, cfg.session.mfaChallengeTtlSeconds)]);
      }
      return signedIn(req, reply, interaction, outcome);
    });

    // Section 5.4. The script sends an empty `passkey` when the browser gave none.
    app.post<{ Params: { uid: string } }>("/interaction/:uid/mfa", async (req, reply) => {
      const interaction = await formPost(req, reply);
      if (!interaction) return reply;
      const uid = interaction.uid;
      const { org = "", code, recovery_code, passkey } = fields(req);
      const byPasskey = Object.hasOwn(req.body as object, "passkey");
      const appName = (await findApplicationByKey(String(interaction.params.client_id)))?.name ?? "";
      const again = () => askSecondFactor(req, reply, { uid, appName, org, error: byPasskey ? PASSKEY_FAILED : CODE_FAILED },
        parseCookie(req.headers.cookie, cfg.session.mfaCookieName), 401);
      const parsed = mfaVerifyBodySchema.safeParse({ code, recovery_code, passkey: jsonText(authenticationResponseSchema).safeParse(passkey).data });
      if (!parsed.success || !org) return again();
      let done;
      try {
        done = await secondFactorLogin(req, deps, { slug: org, ...parsed.data, replaces: parseCookie(req.headers.cookie, cfg.session.cookieName) });
      } catch (err) {
        if (err instanceof HttpError && err.statusCode === 401) return again();
        throw err;
      }
      return signedIn(req, reply, interaction, done, [clearCookieHeader(cfg.session.mfaCookieName)]);
    });

    // Stage 4a contract section 6.2.
    app.post<{ Params: { uid: string } }>("/interaction/:uid/passkey/start", async (req, reply) => {
      const interaction = await formPost(req, reply);
      if (!interaction) return reply;
      const uid = interaction.uid;
      const { org = "" } = fields(req);
      const appName = (await findApplicationByKey(String(interaction.params.client_id)))?.name ?? "";
      const options = await startPasskeySignIn(req, deps, { uid, slug: org });
      return page(reply, 200, passkeySignInPage({ uid, csrf: csrfFor(uid), appName, org, options }), [], PASSKEY_PAGE_HEADERS);
    });
    app.post<{ Params: { uid: string } }>("/interaction/:uid/passkey", async (req, reply) => {
      const interaction = await formPost(req, reply);
      if (!interaction) return reply;
      const uid = interaction.uid;
      const { org = "", passkey } = fields(req);
      const appName = (await findApplicationByKey(String(interaction.params.client_id)))?.name ?? "";
      const again = () => page(reply, 401, signInPage({ uid, csrf: csrfFor(uid), appName, org, email: "", error: PASSKEY_SIGN_IN_FAILED }));
      const parsed = jsonText(authenticationResponseSchema).safeParse(passkey);
      if (!parsed.success) return again();
      let done;
      try {
        done = await passkeySignIn(req, deps, { uid, slug: org, passkey: parsed.data, replaces: parseCookie(req.headers.cookie, cfg.session.cookieName) });
      } catch (err) {
        if (err instanceof HttpError && err.statusCode === 401) return again();
        throw err;
      }
      return signedIn(req, reply, interaction, done);
    });

    /** A password that adding a factor needs: the enrollment page again, asking for it. Null for any other error. */
    const askPasswordAgain = (reply: FastifyReply, uid: string, appName: string, err: unknown) => {
      if (!(err instanceof HttpError) || (err.code !== "password_required" && err.code !== "invalid_credentials")) return null;
      const error = err.code === "invalid_credentials" ? "That password is not right." : "Enter your password to continue.";
      return page(reply, err.statusCode, enrollStartPage({ uid, csrf: csrfFor(uid), appName, askPassword: true, error }));
    };
    /** The enrollment page again, with what went wrong. */
    const enrollAgain = async (req: FastifyRequest, reply: FastifyReply, uid: string, appName: string, status: number, error: string) => {
      const session = await productSession(parseCookie(req.headers.cookie, cfg.session.cookieName), clock);
      return page(reply, status, enrollStartPage({ uid, csrf: csrfFor(uid), appName, askPassword: !session?.passwordFresh, error }));
    };
    /** The session after a confirmed factor took over from one signed in during this sign-in: it is signed in here too. */
    async function keepSignedIn(req: FastifyRequest, reply: FastifyReply, interaction: Interaction, before: ProductSession | null, rawToken: string) {
      const after = await productSession(rawToken, clock);
      if (after && before && signedInHere(interaction) === before.sessionId) await markSignedIn(req, reply, after.sessionId);
    }

    // Section 5.5.
    app.post<{ Params: { uid: string } }>("/interaction/:uid/enroll/start", async (req, reply) => {
      const interaction = await formPost(req, reply);
      if (!interaction) return reply;
      const uid = interaction.uid;
      const f = fields(req);
      const appName = (await findApplicationByKey(String(interaction.params.client_id)))?.name ?? "";
      let started;
      try {
        started = await startTotpEnrollment(req, deps, { ...(f.password !== undefined ? { currentPassword: f.password } : {}), csrf: formCsrf(uid, f.csrf) });
      } catch (err) {
        const asked = askPasswordAgain(reply, uid, appName, err);
        if (asked) return asked;
        throw err;
      }
      return page(reply, 200, enrollCodePage({ uid, csrf: csrfFor(uid), appName, secret: started.secret, qrSvg: renderSVG(started.otpauth_uri) }));
    });

    app.post<{ Params: { uid: string } }>("/interaction/:uid/enroll/confirm", async (req, reply) => {
      const interaction = await formPost(req, reply);
      if (!interaction) return reply;
      const uid = interaction.uid;
      const f = fields(req);
      const appName = (await findApplicationByKey(String(interaction.params.client_id)))?.name ?? "";
      const before = await productSession(parseCookie(req.headers.cookie, cfg.session.cookieName), clock);
      const wrong = () => page(reply, 401, enrollCodePage({ uid, csrf: csrfFor(uid), appName, error: CODE_FAILED }));
      const code = totpCodeSchema.safeParse(f.code);
      if (!code.success) return wrong();
      let done;
      try {
        done = await confirmTotpEnrollment(req, deps, { code: code.data, csrf: formCsrf(uid, f.csrf) });
      } catch (err) {
        if (err instanceof HttpError && err.code === "mfa_verification_failed") return wrong();
        if (err instanceof HttpError && err.code === "enrollment_not_pending") {
          return page(reply, 409, enrollStartPage({ uid, csrf: csrfFor(uid), appName, askPassword: true, error: "This setup has expired. Start again." }));
        }
        throw err;
      }
      await keepSignedIn(req, reply, interaction, before, done.session.rawToken);
      return page(reply, 200, enrolledPage({ uid, csrf: csrfFor(uid), appName, codes: done.recoveryCodes }),
        [sessionCookieHeader(cfg.session.cookieName, done.session.rawToken)]);
    });

    // Stage 4a contract section 6.1: a passkey in place of the app.
    app.post<{ Params: { uid: string } }>("/interaction/:uid/enroll/passkey/start", async (req, reply) => {
      const interaction = await formPost(req, reply);
      if (!interaction) return reply;
      const uid = interaction.uid;
      const f = fields(req);
      const appName = (await findApplicationByKey(String(interaction.params.client_id)))?.name ?? "";
      const name = passkeyNameSchema.safeParse(f.name);
      if (!name.success) return enrollAgain(req, reply, uid, appName, 400, "Give the passkey a name of 1 to 64 characters.");
      let started;
      try {
        started = await startPasskeyRegistration(req, deps, { ...(f.password !== undefined ? { currentPassword: f.password } : {}), csrf: formCsrf(uid, f.csrf) });
      } catch (err) {
        const asked = askPasswordAgain(reply, uid, appName, err);
        if (asked) return asked;
        throw err;
      }
      return page(reply, 200, registerPasskeyPage({ action: `/interaction/${uid}/enroll/passkey`, csrf: csrfFor(uid), name: name.data, options: started.options }),
        [], PASSKEY_PAGE_HEADERS);
    });

    const passkeyFields = z.object({ name: passkeyNameSchema, passkey: jsonText(registrationResponseSchema) });
    app.post<{ Params: { uid: string } }>("/interaction/:uid/enroll/passkey", async (req, reply) => {
      const interaction = await formPost(req, reply);
      if (!interaction) return reply;
      const uid = interaction.uid;
      const f = fields(req);
      const appName = (await findApplicationByKey(String(interaction.params.client_id)))?.name ?? "";
      const before = await productSession(parseCookie(req.headers.cookie, cfg.session.cookieName), clock);
      const parsed = passkeyFields.safeParse(f);
      if (!parsed.success) return enrollAgain(req, reply, uid, appName, 401, PASSKEY_NOT_ADDED);
      let done;
      try {
        done = await finishPasskeyRegistration(req, deps, { ...parsed.data, csrf: formCsrf(uid, f.csrf) });
      } catch (err) {
        if (err instanceof HttpError && err.code === "mfa_verification_failed") return enrollAgain(req, reply, uid, appName, 401, PASSKEY_NOT_ADDED);
        throw err;
      }
      if (done.session) await keepSignedIn(req, reply, interaction, before, done.session.rawToken);
      return page(reply, 200, enrolledPage({ uid, csrf: csrfFor(uid), appName, codes: done.recoveryCodes }),
        done.session ? [sessionCookieHeader(cfg.session.cookieName, done.session.rawToken)] : []);
    });

    app.post<{ Params: { uid: string } }>("/interaction/:uid/continue", async (req, reply) => {
      const uid = req.params.uid;
      if (provider && !(await interactionOf(req, reply, uid))) {
        // Confirming the enrollment replaced the service session. When the library's sign-in in
        // this browser belonged to that session, it has ended with it (section 2.4), and the
        // library no longer finishes an interaction of that sign-in. The same authorization request
        // is then made again: it goes through with the new session, without a page. Only for the
        // browser that holds this interaction's cookie and its page's token.
        const stored = parseCookie(req.headers.cookie, provider.cookieName("interaction")) === uid
          ? await provider.Interaction.find(uid)
          : undefined;
        if (stored) {
          requireAllowedOrigin(req, cfg);
          if (!verifyCsrfToken(cfg.keys.csrfSecret, `interaction:${uid}`, fields(req).csrf)) {
            return failPage(reply, 403, "Sign-in error", "This form could not be accepted. Go back to the application and start again.");
          }
          return reply.code(303).headers({ ...PAGE_HEADERS, Location: authorizationAgain(stored.params, false) }).send();
        }
      }
      const interaction = await formPost(req, reply);
      if (!interaction) return reply;
      return proceed(req, reply, interaction, await productSession(parseCookie(req.headers.cookie, cfg.session.cookieName), clock));
    });
  };
}
