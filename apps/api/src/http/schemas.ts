import { z } from "zod";

export const RESERVED_SLUGS = new Set(["www", "api", "admin", "t", "login", "signup", "static", "assets"]);

export const SLUG_PATTERN = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;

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
  id: z.string().uuid("must be a UUID"),
});

export const emailSchema = z
  .string()
  .trim()
  .min(1, "is required")
  .max(254, "must be at most 254 characters")
  .email("must be an email address");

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

export const createInvitationBodySchema = z.strictObject({
  email: emailSchema,
  role: z.enum(["admin", "member", "auditor"]),
});

export const usersQuerySchema = z.strictObject({
  limit: z.coerce.number().int().min(1).max(100).default(50),
  after: z.string().uuid("must be a UUID").optional(),
});
