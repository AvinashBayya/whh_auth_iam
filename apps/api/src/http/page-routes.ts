// What the routes that answer with pages share (docs/api/stage-3-contract.md section 5.1): forms,
// the page headers, and failures that are pages too.
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { errorPage, PAGE_HEADERS } from "../oidc/pages.ts";
import { HttpError } from "./errors.ts";

export function sendPage(reply: FastifyReply, status: number, html: string, cookies: string[] = [], headers = PAGE_HEADERS): FastifyReply {
  if (cookies.length) reply.header("Set-Cookie", cookies);
  return reply.code(status).headers({ ...headers }).type("text/html; charset=utf-8").send(html);
}
export const failPage = (reply: FastifyReply, status: number, title: string, sentence: string, headers: Record<string, string> = {}): FastifyReply =>
  sendPage(reply, status, errorPage(title, sentence), [], { ...PAGE_HEADERS, ...headers });

/** Page fields: the first value of each, empty ones left out ("send exactly one of" stays exact). */
export function fields(req: FastifyRequest): Partial<Record<string, string>> {
  const body = req.body;
  if (!body || typeof body !== "object") return {};
  return Object.fromEntries(Object.entries(body as Record<string, unknown>).filter((e): e is [string, string] => typeof e[1] === "string" && e[1] !== ""));
}

/**
 * Makes the routes of `app` page routes: they take form posts only, within the service's 16 KB body
 * limit, and every failure is a page called `title`. `says`: the sentence for a refusal, if it has one of its own.
 */
export function servePages(app: FastifyInstance, title: string, says: (err: HttpError) => string | undefined): void {
  app.removeAllContentTypeParsers();
  app.addContentTypeParser("application/x-www-form-urlencoded", { parseAs: "string" }, (_req, body, done) => {
    const out: Record<string, string> = {};
    for (const [k, v] of new URLSearchParams(String(body))) if (!Object.hasOwn(out, k)) out[k] = v;
    done(null, out);
  });

  app.setErrorHandler((caught, req, reply) => {
    const err = caught instanceof Error ? caught : new Error("non-error thrown");
    if (err instanceof HttpError) {
      if (err.statusCode === 429) return failPage(reply, 429, "Too many requests", "Too many requests. Please try again later.", err.headers ?? {});
      return failPage(reply, err.statusCode, title, says(err) ?? "The request could not be completed.", err.headers ?? {});
    }
    const code = (err as { code?: unknown }).code;
    if (code === "FST_ERR_CTP_BODY_TOO_LARGE") return failPage(reply, 413, title, "The form was too large.");
    if (code === "FST_ERR_CTP_INVALID_MEDIA_TYPE") return failPage(reply, 415, title, "The form could not be read.");
    if (code === "40P01") return failPage(reply, 503, title, "The service is busy. Please try again.", { "Retry-After": "1" });
    req.log.error({ event: "page.error", err: { name: typeof err.name === "string" ? err.name : "Error", ...(typeof code === "string" && /^[0-9A-Z]{5}$/.test(code) ? { code } : {}) } }, "unhandled request error");
    return failPage(reply, 500, title, "Something went wrong. Please try again.");
  });
}
