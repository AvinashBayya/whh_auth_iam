import { z } from "zod";

const RESERVED_SLUGS = new Set(["www", "api", "admin", "t", "login", "signup", "static", "assets"]);

const SLUG_PATTERN = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;

export const slugSchema = z
  .string()
  .min(3, "must be 3 to 63 characters")
  .max(63, "must be 3 to 63 characters")
  .regex(SLUG_PATTERN, "must use lowercase letters, digits and hyphens, and not start or end with a hyphen")
  .refine((s) => !RESERVED_SLUGS.has(s), "is a reserved address");

export const pathSlugParamsSchema = z.strictObject({
  slug: z.string().min(1).max(64),
});

export const uuidParamsSchema = z.strictObject({
  id: z.string().check(z.uuid("must be a UUID")),
});

export const emailSchema = z
  .string()
  .trim()
  .min(1, "is required")
  .max(254, "must be at most 254 characters")
  .check(z.email("must be an email address"));

export const signupBodySchema = z.strictObject({
  org_name: z.string().trim().min(2, "must be 2 to 100 characters").max(100, "must be 2 to 100 characters"),
  slug: slugSchema,
  email: emailSchema,
});

export const verifyBodySchema = z.strictObject({
  token: z.string().min(1, "is required").max(512),
  password: z.string().min(1, "is required").max(1024),
});

export const loginBodySchema = z.strictObject({
  email: emailSchema,
  password: z.string().min(1, "is required").max(1024),
});

// The account's password, sent again because the service asked for it (403 password_required).
const currentPasswordAgain = z.string().min(1, "is required").max(1024).optional();

export const createInvitationBodySchema = z.strictObject({
  email: emailSchema,
  role: z.enum(["admin", "member", "auditor"]),
  current_password: currentPasswordAgain,
});

// Stage 3, contract section 6. The role keys themselves (the application's, no repeats) are
// checked by the route after the permission, freshness, target and role-rule checks.
export const userApplicationParamsSchema = z.strictObject({
  id: z.string().check(z.uuid("must be a UUID")),
  applicationId: z.string().check(z.uuid("must be a UUID")),
});

export const setApplicationRolesBodySchema = z.strictObject({
  roles: z.array(z.string().min(1).max(63)).max(50, "must have at most 50 keys"),
  current_password: currentPasswordAgain,
});

export const usersQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(50),
  after: z.string().check(z.uuid("must be a UUID")).optional(),
});

// Stage 3, section 7: GET /audit/events. Times are RFC 3339 with an offset (Z or +hh:mm).
const rfc3339 = z.iso.datetime({ offset: true, error: "must be an RFC 3339 time with an offset" });
export const auditEventsQuerySchema = z.object({
  after_seq: z.coerce.number().int().min(0).max(Number.MAX_SAFE_INTEGER).default(0),
  limit: z.coerce.number().int().min(1).max(500).default(100),
  action: z.string().min(1).max(100).optional(),
  actor: z.string().check(z.uuid("must be a UUID")).optional(),
  since: rfc3339.optional(),
  until: rfc3339.optional(),
});

// ---- stage 2

export const totpCodeSchema = z.string().regex(/^\d{6}$/, "must be 6 digits");

export const codeBodySchema = z.strictObject({ code: totpCodeSchema });

// POST /me/mfa/totp/start and POST /me/mfa/passkeys/options. No body at all is the usual case. The
// password is sent only when the service has asked for it (403 password_required).
// A request with no body reaches the validator as null, so null is accepted as "no body".
export const startEnrollmentBodySchema = z.strictObject({ current_password: currentPasswordAgain }).nullish();

// ---- stage 4a: what the browser's credential.toJSON() gives. Only the shape is checked here; the
// WebAuthn library verifies the content. Fields a browser adds are dropped.

const base64url = z.string().regex(/^[A-Za-z0-9_-]+$/, "must be base64url");

const registrationResponseSchema = z.object({
  id: base64url,
  rawId: base64url,
  type: z.literal("public-key"),
  response: z.object({
    clientDataJSON: base64url,
    attestationObject: base64url,
    transports: z.array(z.string().max(32)).max(10).optional(),
  }),
  clientExtensionResults: z.object({}),
});

export const authenticationResponseSchema = z.object({
  id: base64url,
  rawId: base64url,
  type: z.literal("public-key"),
  response: z.object({
    clientDataJSON: base64url,
    authenticatorData: base64url,
    signature: base64url,
    userHandle: base64url.optional(),
  }),
  clientExtensionResults: z.object({}),
});

// Exactly one of them. There is deliberately no way to send more than one.
const exactlyOne = (body: object): boolean => Object.values(body).filter((v) => v !== undefined).length === 1;
export const mfaVerifyBodySchema = z
  .strictObject({
    code: totpCodeSchema.optional(),
    recovery_code: z.string().min(1, "is required").max(64).optional(),
    passkey: authenticationResponseSchema.optional(),
  })
  .refine(exactlyOne, "send exactly one of code, recovery_code or passkey");
export const stepUpBodySchema = z
  .strictObject({ code: totpCodeSchema.optional(), passkey: authenticationResponseSchema.optional() })
  .refine(exactlyOne, "send exactly one of code or passkey");

const passkeyName = z.string().trim().min(1, "must be 1 to 64 characters").max(64, "must be 1 to 64 characters");
export const passkeyNameSchema = passkeyName.default("Passkey");
export const renamePasskeyBodySchema = z.strictObject({ name: passkeyName });

// Accepting an invitation: a password, or a passkey and its name.
export const invitationTokenBodySchema = z.strictObject({ token: z.string().min(1, "is required").max(512) });
export const acceptInvitationBodySchema = z
  .strictObject({
    token: z.string().min(1, "is required").max(512),
    password: z.string().min(1, "is required").max(1024).optional(),
    passkey: registrationResponseSchema.optional(),
    name: passkeyNameSchema,
  })
  .refine((b) => (b.password === undefined) !== (b.passkey === undefined), "send exactly one of password or passkey");

export const registerPasskeyBodySchema = z.strictObject({ name: passkeyNameSchema, passkey: registrationResponseSchema });

/** JSON text, in a page's form field. */
export const jsonText = <T extends z.ZodType>(schema: T) =>
  z.string().transform((text, ctx): unknown => {
    try { return JSON.parse(text); } catch { ctx.addIssue("must be JSON"); return z.NEVER; }
  }).pipe(schema);
/** A page's form with a new passkey. */
export const passkeyFormSchema = z.object({ name: passkeyNameSchema, passkey: jsonText(registrationResponseSchema) });

export const forgotPasswordBodySchema = z.strictObject({ email: emailSchema });

export const changePasswordBodySchema = z.strictObject({
  current_password: z.string().min(1, "is required").max(1024),
  new_password: z.string().min(1, "is required").max(1024),
});
