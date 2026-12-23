// iam unlock-user --slug <slug> --email <email>
//
// For a user who cannot get a password reset link by email: typically one whose password is
// being treated as compromised (ten wrong second-factor codes, security/lockout.ts) in an
// installation where email does not work. Local deployments only: whoever can run this already
// controls the server and the database. Contract: docs/api/stage-2-contract.md section 7.
//
// It stores and prints a one-time password reset link (30 minutes, single use) and does nothing
// else. The password, the second factor, the sessions and the block all stay as they are until
// the link is used; using it is an ordinary password reset, which never touches the second
// factor. Unlike a link the user asked for by email, this one also lifts a third block
// (security/lockout.ts). An account in owner recovery is refused: its link comes from
// `iam recover-owner`.
import { randomBytes } from "node:crypto";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { hashToken } from "../db/auth-context.ts";
import { auditInTx, findTenantBySlug, withTenant } from "../db/tenant-db.ts";
import { buildActionLink } from "../email/mailer.ts";
import { emailSchema, slugSchema } from "../http/schemas.ts";
import { systemClock, type Clock } from "../security/clock.ts";

/** Same lifetime as an emailed password reset link (contract 2.1). */
const RESET_LINK_TTL_SECONDS = 1800;

export type UnlockUserArgs = { slug: string; email: string };

export function parseUnlockUserArgs(argv: string[]): UnlockUserArgs {
  let slug: string | undefined;
  let email: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--slug" && i + 1 < argv.length) slug = argv[++i];
    else if (a === "--email" && i + 1 < argv.length) email = argv[++i];
    else throw new Error(`Unknown or incomplete argument: ${a}`);
  }
  const parsedSlug = slugSchema.safeParse(slug);
  if (!parsedSlug.success) throw new Error("--slug is required and must be a valid organisation slug.");
  const parsedEmail = emailSchema.safeParse(email);
  if (!parsedEmail.success) throw new Error("--email is required and must be a valid email address.");
  return { slug: parsedSlug.data, email: parsedEmail.data.toLowerCase() };
}

export type UnlockUserResult = { email: string; resetLink: string; expiresAt: Date };

export async function runUnlockUser(
  input: UnlockUserArgs, cfg: AppConfig, clock: Clock = systemClock,
): Promise<UnlockUserResult> {
  // Checked first, before the database is touched at all.
  if (cfg.deploymentMode !== "local") {
    throw new Error("Refusing to run: unlock-user works only when DEPLOYMENT_MODE is local.");
  }

  const tenant = await findTenantBySlug(input.slug);
  if (!tenant) throw new Error(`No organisation with the slug "${input.slug}".`);
  if (tenant.status !== "active") throw new Error(`The organisation "${input.slug}" is not active.`);

  const rawToken = randomBytes(32).toString("base64url");
  const now = clock();
  const expiresAt = new Date(now.getTime() + RESET_LINK_TTL_SECONDS * 1000);

  const user = await withTenant(tenant.id, async (db) => {
    // The one user row this transaction locks, and its first lock (tenant-db.ts rule 6).
    const u = (await db.query<{ id: string; email: string; in_recovery: boolean }>(
      `SELECT id, email, mfa_enrollment_required_at IS NOT NULL AS in_recovery
         FROM users WHERE tenant_id = $1 AND email = $2 AND status = 'active' FOR NO KEY UPDATE`,
      [tenant.id, input.email.toLowerCase()],
    )).rows.at(0);
    if (!u) throw new Error("No active user of this organisation has that email address.");
    if (u.in_recovery) {
      throw new Error("That account is in owner recovery. Its link comes from recover-owner: run `iam recover-owner` again.");
    }
    // One live link per user: this one replaces any other.
    await db.query(
      "DELETE FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL",
      [tenant.id, u.id],
    );
    await db.query(
      "INSERT INTO password_reset_tokens (tenant_id, user_id, token_hash, expires_at, issued_by) VALUES ($1, $2, $3, $4, 'operator')",
      [tenant.id, u.id, hashToken(rawToken), expiresAt],
    );
    // No actor: this was done by whoever operates the server, not by a signed-in user.
    await auditInTx(db, tenant.id, {
      actorUserId: null, action: "user.unlock", resourceType: "user", resourceId: u.id,
      outcome: "success", metadata: { via: "cli" },
    });
    return u;
  });

  return { email: user.email, resetLink: buildActionLink(cfg.origins.web, tenant.slug, "reset", rawToken), expiresAt };
}
