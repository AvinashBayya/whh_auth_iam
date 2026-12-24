import type { FastifyError, FastifyReply, FastifyRequest } from "fastify";
import { hasZodFastifySchemaValidationErrors } from "fastify-type-provider-zod";

export class HttpError extends Error {
  statusCode: number;
  code: string;
  fields?: Record<string, string>;
  headers?: Record<string, string>;

  constructor(
    statusCode: number,
    code: string,
    message: string,
    opts: { fields?: Record<string, string>; headers?: Record<string, string> } = {},
  ) {
    super(message);
    this.name = "HttpError";
    this.statusCode = statusCode;
    this.code = code;
    this.fields = opts.fields;
    this.headers = opts.headers;
  }
}

export const invalidRequest = (message: string, fields?: Record<string, string>) =>
  new HttpError(400, "invalid_request", message, { fields });

export const invalidToken = (message = "Token is invalid or has expired.") =>
  new HttpError(400, "invalid_token", message);

export const weakPassword = (message: string) =>
  new HttpError(400, "weak_password", message);

export const invalidCredentials = () =>
  new HttpError(401, "invalid_credentials", "Invalid credentials.");

export const unauthenticated = () =>
  new HttpError(401, "unauthenticated", "Authentication is required.");

export const forbidden = (message = "You do not have permission to perform this action.") =>
  new HttpError(403, "forbidden", message);

export const mfaEnrollmentRequired = () =>
  new HttpError(403, "mfa_enrollment_required", "MFA enrollment is required before continuing.");

// One answer for every way a second-factor check can fail (wrong, replayed, expired, exhausted...).
export const mfaVerificationFailed = () =>
  new HttpError(401, "mfa_verification_failed", "Verification failed.");

export const stepUpRequired = () =>
  new HttpError(403, "step_up_required", "Confirm your second factor to continue.");

// A first enrollment needs the password to have been verified on this session in the last 10
// minutes. Send the request again with the current password.
export const passwordRequired = () =>
  new HttpError(403, "password_required", "Enter your password to continue.");

export const mfaRequiredByPolicy = () =>
  new HttpError(403, "mfa_required_by_policy", "Your organisation requires a second factor, so it cannot be removed.");

export const mfaNotEnrolled = () =>
  new HttpError(409, "mfa_not_enrolled", "No second factor is set up for this account.");

export const enrollmentNotPending = () =>
  new HttpError(409, "enrollment_not_pending", "There is no pending enrollment to confirm. Start again.");

export const passkeyRequired = () => new HttpError(409, "passkey_required", "This account needs a passkey that works to stay without a password.");
export const passwordNotSet = () => new HttpError(409, "password_not_set", "This account has no password.");
export const passkeyLimit = () =>
  new HttpError(409, "passkey_limit", "You already have 10 passkeys.");

export const csrfFailed = (message = "CSRF verification failed.") =>
  new HttpError(403, "csrf_failed", message);

export const quotaExceeded = (message = "Organisation user quota has been reached.") =>
  new HttpError(403, "quota_exceeded", message);

export const notFound = (message = "Resource not found.") =>
  new HttpError(404, "not_found", message);

export const slugTaken = () =>
  new HttpError(409, "slug_taken", "That organisation address is already in use.");

export const alreadyMember = () =>
  new HttpError(409, "already_member", "That email already has an account in this organisation.");

export const cannotUnlock = (message: string) =>
  new HttpError(409, "cannot_unlock", message);

export const rateLimited = (retryAfterSeconds: number) =>
  new HttpError(429, "rate_limited", "Too many requests. Please try again later.", {
    headers: { "Retry-After": String(Math.max(1, Math.ceil(retryAfterSeconds))) },
  });

// A transaction was ended by PostgreSQL to break a deadlock, twice in a row (db/tenant-db.ts).
// Nothing was changed; the same request can simply be sent again.
const DEADLOCK_RETRY_AFTER_SECONDS = 1;
const serviceUnavailable = () =>
  new HttpError(503, "service_unavailable", "The request could not be completed right now. Nothing was changed. Please try again.", {
    headers: { "Retry-After": String(DEADLOCK_RETRY_AFTER_SECONDS) },
  });

function formatErrorBody(code: string, message: string, fields?: Record<string, string>) {
  const error: { code: string; message: string; fields?: Record<string, string> } = { code, message };
  if (code === "invalid_request" && fields && Object.keys(fields).length > 0) {
    error.fields = fields;
  }
  return { error };
}

export function errorHandler(err: FastifyError | Error, _req: FastifyRequest, reply: FastifyReply) {
  // SQLSTATE 40P01. withTenant() has already run the transaction a second time.
  if ((err as { code?: unknown }).code === "40P01") {
    reply.log.warn({ event: "db.deadlock" }, "a transaction was a deadlock victim twice in a row; answered 503");
    err = serviceUnavailable();
  }

  if (err instanceof HttpError) {
    if (err.headers) {
      for (const [k, v] of Object.entries(err.headers)) reply.header(k, v);
    }
    return reply.status(err.statusCode).send(formatErrorBody(err.code, err.message, err.fields));
  }

  if (hasZodFastifySchemaValidationErrors(err)) {
    const fields: Record<string, string> = {};
    for (const issue of err.validation) {
      const path = issue.instancePath.replace(/^\//, "").replaceAll("/", ".") || "_";
      if (!fields[path]) fields[path] = issue.message ?? "Invalid value";
    }
    return reply.status(400).send(formatErrorBody("invalid_request", "Request validation failed.", fields));
  }

  const fastifyErr = err as FastifyError;
  if (fastifyErr.code === "FST_ERR_CTP_BODY_TOO_LARGE") {
    return reply.status(413).send(formatErrorBody("payload_too_large", "Request body exceeds 16 KB limit."));
  }
  if (fastifyErr.code === "FST_ERR_CTP_INVALID_MEDIA_TYPE") {
    return reply.status(415).send(formatErrorBody("unsupported_media_type", "Content-Type must be application/json."));
  }
  if (
    fastifyErr.code === "FST_ERR_CTP_INVALID_JSON" ||
    fastifyErr.code === "FST_ERR_CTP_EMPTY_JSON_BODY" ||
    err instanceof SyntaxError
  ) {
    return reply.status(400).send(formatErrorBody("invalid_request", "Malformed JSON request body."));
  }

  // The class of the error and, for a database error, its five-character error class. Never the
  // message: it can quote a row, an email address or whatever a mail server answered
  // (decision 53; second review, R2-4).
  const code = (err as { code?: unknown }).code;
  reply.log.error({
    err: {
      name: typeof err.name === "string" ? err.name : "Error",
      ...(typeof code === "string" && /^[0-9A-Z]{5}$/.test(code) ? { code } : {}),
    },
  }, "unhandled request error");
  return reply.status(500).send(formatErrorBody("internal_error", "An unexpected error occurred."));
}
