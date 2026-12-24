// The account pages: a signed-in person's own passkeys and password, outside any product sign-in
// (docs/api/stage-4a-contract.md sections 6.3 and 6.4). Every form calls the function of the JSON
// route that does the same (stage 3 rule 19), and shows the list again with what came of it.
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { NewSession } from "../db/sessions.ts";
import type { EnrollDeps } from "../flows/enroll.ts";
import { finishPasskeyRegistration, listOwnPasskeys, nameOwnPasskey, startPasskeyRegistration } from "../flows/passkeys.ts";
import { removePassword } from "../flows/password.ts";
import { removeSecondFactor } from "../flows/remove-factor.ts";
import { stepUp, stepUpOptions } from "../flows/step-up.ts";
import { clearCookieHeader, computeCsrfToken, sessionCookieHeader } from "../http/cookies.ts";
import { HttpError, notFound } from "../http/errors.ts";
import { runWithAuth, type FormCsrf } from "../http/guards.ts";
import { fields, sendPage, servePages } from "../http/page-routes.ts";
import {
  authenticationResponseSchema, jsonText, passkeyFormSchema, passkeyNameSchema, renamePasskeyBodySchema, stepUpBodySchema, uuidParamsSchema,
} from "../http/schemas.ts";
import { accountCodesPage, accountPage, ADDING, errorPage, PAGE_HEADERS, PASSKEY_PAGE_HEADERS, registerPasskeyPage, stepUpPage } from "../oidc/pages.ts";

const NOT_THEIRS = "That passkey is not on your account.";

export function accountRoutes(deps: EnrollDeps) {
  const { config: cfg } = deps;
  const form = (req: FastifyRequest): FormCsrf => ({ bindTo: "account", submitted: fields(req).csrf });

  /** The list, with what was done or what was wrong. `session`: the one that has just taken the place of the request's. */
  async function list(req: FastifyRequest, reply: FastifyReply, status = 200, said: { notice?: string; error?: string } = {}, session?: NewSession) {
    const { sessionId, ...own } = await listOwnPasskeys(req, deps, session ? { session } : {});
    return sendPage(reply, status, accountPage({ ...own, ...said, csrf: computeCsrfToken(cfg.keys.csrfSecret, `account:${sessionId}`) }),
      session ? [sessionCookieHeader(cfg.session.cookieName, session.rawToken)] : []);
  }

  /** Section 6.4. The form token that came with the request is this session's, and goes back into the page. */
  async function askStepUp(req: FastifyRequest, reply: FastifyReply, status: number, error?: string) {
    const { methods, passkey_options: passkeyOptions } = await stepUpOptions(req, deps, form(req));
    return sendPage(reply, status, stepUpPage({
      csrf: fields(req).csrf ?? "", methods, ...(passkeyOptions ? { passkeyOptions } : {}), ...(error ? { error } : {}),
    }), [], passkeyOptions ? PASSKEY_PAGE_HEADERS : PAGE_HEADERS);
  }

  /** What a refusal shows: the step-up page, or the list with the sentence for its code. Any other error is a page of its own. */
  const refusal = (req: FastifyRequest, reply: FastifyReply, sentences: Partial<Record<string, string>>) => (err: unknown) => {
    if (!(err instanceof HttpError)) throw err;
    if (err.code === "step_up_required") return askStepUp(req, reply, 403);
    const error = sentences[err.code];
    if (error === undefined) throw err;
    return list(req, reply, err.statusCode, { error });
  };

  const passkeyId = (req: FastifyRequest): string => {
    const params = uuidParamsSchema.safeParse(req.params);
    if (!params.success) throw notFound();
    return params.data.id;
  };

  // eslint-disable-next-line @typescript-eslint/require-await -- Fastify's async plugin form; it only registers routes
  return async function routes(app: FastifyInstance): Promise<void> {
    servePages(app, "Account", (err) => {
      if (err.statusCode === 401) return "You are not signed in.";
      if (err.code === "mfa_enrollment_required") return "Set up a second factor first.";
      return err.statusCode === 403 ? "This form could not be accepted. Open the page again." : undefined;
    });
    // The checks of every form, before a route reads anything else of it. Each function below makes them again.
    app.addHook("preHandler", async (req) => {
      if (req.method === "POST") await runWithAuth(req, cfg, { csrf: form(req) }, () => Promise.resolve());
    });

    app.get("/account/passkeys", (req, reply) => list(req, reply));

    app.post("/account/passkeys/add", async (req, reply) => {
      const { name, password, csrf = "" } = fields(req);
      const named = passkeyNameSchema.safeParse(name);
      if (!named.success) return list(req, reply, 400, { error: ADDING.name });
      return startPasskeyRegistration(req, deps, { ...(password !== undefined ? { currentPassword: password } : {}), csrf: form(req) }).then(
        ({ options }) => sendPage(reply, 200, registerPasskeyPage({ action: "/account/passkeys/register", csrf, name: named.data, options }), [], PASSKEY_PAGE_HEADERS),
        refusal(req, reply, ADDING));
    });

    app.post("/account/passkeys/register", async (req, reply) => {
      const made = passkeyFormSchema.safeParse(fields(req));
      if (!made.success) return list(req, reply, 401, { error: ADDING.mfa_verification_failed });
      return finishPasskeyRegistration(req, deps, { ...made.data, csrf: form(req) }).then(
        ({ recoveryCodes, session }) => recoveryCodes && session
          ? sendPage(reply, 200, accountCodesPage(recoveryCodes), [sessionCookieHeader(cfg.session.cookieName, session.rawToken)])
          : list(req, reply, 200, { notice: "Passkey added." }),
        refusal(req, reply, ADDING));
    });

    app.post("/account/passkeys/:id/rename", async (req, reply) => {
      const id = passkeyId(req);
      const named = renamePasskeyBodySchema.safeParse({ name: fields(req).name });
      if (!named.success) return list(req, reply, 400, { error: ADDING.name });
      return nameOwnPasskey(req, deps, { id, name: named.data.name, csrf: form(req) }).then(
        () => list(req, reply, 200, { notice: "Name changed." }), refusal(req, reply, { not_found: NOT_THEIRS }));
    });

    app.post("/account/passkeys/:id/remove", async (req, reply) =>
      removeSecondFactor(req, deps, { passkeyId: passkeyId(req) }, form(req)).then(
        () => list(req, reply, 200, { notice: "Passkey removed." }).catch((err: unknown) => {
          // Section 2.4: the sessions that used it have ended, and this one was one of them.
          if (!(err instanceof HttpError) || err.statusCode !== 401) throw err;
          return sendPage(reply, 200, errorPage("Signed out", "Passkey removed. You have been signed out, because this session was signed in with it."),
            [clearCookieHeader(cfg.session.cookieName)]);
        }),
        refusal(req, reply, {
          not_found: NOT_THEIRS,
          mfa_required_by_policy: "Your organisation requires a second factor, so you cannot remove your last one.",
          passkey_required: "Your account has no password, so it keeps at least one passkey.",
        })));

    app.post("/account/password/remove", async (req, reply) =>
      removePassword(req, deps, form(req)).then(
        (session) => list(req, reply, 200, { notice: "Your password has been removed." }, session),
        refusal(req, reply, {
          password_not_set: "Your account has no password.",
          passkey_required: "Add a passkey first. Without one you could not sign in.",
        })));

    app.post("/account/step-up", async (req, reply) => {
      const again = () => askStepUp(req, reply, 401, "That did not work.");
      const { code, passkey } = fields(req);
      const given = stepUpBodySchema.safeParse({ code, passkey: jsonText(authenticationResponseSchema).safeParse(passkey).data });
      if (!given.success) return again();
      return stepUp(req, deps, { ...given.data, csrf: form(req) }).then(
        () => list(req, reply, 200, { notice: "Confirmed. You can make the change now." }),
        (err: unknown) => {
          if (err instanceof HttpError && err.code === "mfa_verification_failed") return again();
          throw err;
        });
    });
  };
}
