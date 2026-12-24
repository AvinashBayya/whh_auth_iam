// iam recover-owner --slug <slug> [--email <owner email>]
//
// For an organisation whose only owner has lost both the authenticator and the recovery codes.
// Local deployments only: whoever can run this already controls the server and the database.
// In hosted mode nothing is built; the manual procedure is docs/runbooks/owner-recovery.md.
// Contract: docs/api/stage-2-contract.md section 7.
//
// In one transaction the command removes the second factor, ends every session, makes the old
// password unusable and stores a one-time link (30 minutes, single use). From then on the link
// is the only way in: it sets a new password, and the account must then set up a second factor
// before it can do anything else, whatever the organisation's policy says.
import { randomBytes } from "node:crypto";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { hashToken } from "../db/auth-context.ts";
import { consumeUserChallenges, revokeUserSessions } from "../db/sessions.ts";
import { auditInTx, findTenantBySlug, withTenant } from "../db/tenant-db.ts";
import { buildActionLink } from "../email/mailer.ts";
import { emailSchema, slugSchema } from "../http/schemas.ts";
import { systemClock, type Clock } from "../security/clock.ts";
import { deleteEverySecondFactor } from "../security/mfa.ts";

/** Same lifetime as an emailed password reset link (contract 2.1). */
const RESET_LINK_TTL_SECONDS = 1800;

export type RecoverOwnerArgs = { slug: string; email?: string };

export function parseRecoverOwnerArgs(argv: string[]): RecoverOwnerArgs {
  const args = argv[0] === "recover-owner" ? argv.slice(1) : argv;
  let slug: string | undefined;
  let email: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--slug" && i + 1 < args.length) slug = args[++i];
    else if (a === "--email" && i + 1 < args.length) email = args[++i];
    else throw new Error(`Unknown or incomplete argument: ${a}`);
  }
  const parsedSlug = slugSchema.safeParse(slug);
  if (!parsedSlug.success) throw new Error("--slug is required and must be a valid organisation slug.");
  if (email === undefined) return { slug: parsedSlug.data };
  const parsedEmail = emailSchema.safeParse(email);
  if (!parsedEmail.success) throw new Error("--email must be a valid email address.");
  return { slug: parsedSlug.data, email: parsedEmail.data.toLowerCase() };
}

export type RecoverOwnerResult = { ownerEmail: string; resetLink: string; expiresAt: Date };

export async function runRecoverOwner(
  input: RecoverOwnerArgs, cfg: AppConfig, clock: Clock = systemClock,
): Promise<RecoverOwnerResult> {
  // Checked first, before the database is touched at all.
  if (cfg.deploymentMode !== "local") {
    throw new Error(
      "Refusing to run: recover-owner works only when DEPLOYMENT_MODE is local. " +
      "For a hosted deployment follow docs/runbooks/owner-recovery.md.",
    );
  }

  const tenant = await findTenantBySlug(input.slug);
  if (!tenant) throw new Error(`No organisation has the slug "${input.slug}".`);
  if (tenant.status !== "active") throw new Error(`The organisation "${input.slug}" is not active.`);

  const rawToken = randomBytes(32).toString("base64url");
  const now = clock();
  const expiresAt = new Date(now.getTime() + RESET_LINK_TTL_SECONDS * 1000);

  const owner = await withTenant(tenant.id, async (db) => {
    const owners = (await db.query<{ id: string; email: string }>(
      `SELECT id, email FROM users
        WHERE tenant_id = $1 AND role = 'owner' AND status = 'active'
        ORDER BY email`,
      [tenant.id],
    )).rows;

    let target: { id: string; email: string } | undefined;
    if (input.email !== undefined) {
      target = owners.find((o) => o.email === input.email);
      if (!target) throw new Error("No active owner of this organisation has that email address.");
    } else if (owners.length === 1) {
      target = owners[0];
    } else if (owners.length === 0) {
      throw new Error("This organisation has no active owner.");
    } else {
      throw new Error(`This organisation has ${String(owners.length)} active owners. Say which one with --email.`);
    }

    // The one user row this transaction locks, and its first lock (tenant-db.ts rule 6). Read
    // again under the lock: the account must still be an active owner.
    const locked = await db.query(
      "SELECT 1 FROM users WHERE id = $1 AND tenant_id = $2 AND role = 'owner' AND status = 'active' FOR NO KEY UPDATE",
      [target.id, tenant.id],
    );
    if (locked.rowCount !== 1) throw new Error("That account changed while this command was running. Run it again.");

    await deleteEverySecondFactor(db, { tenantId: tenant.id, userId: target.id });
    // The old password stops working here, not when the link is used: otherwise whoever knows
    // it could log in first and set up their own authenticator. NULL matches no password. A
    // login already in flight with the old password is refused when it re-reads the row.
    // The account must enroll again even where the organisation does not require it.
    await db.query(
      `UPDATE users SET password_hash = NULL, mfa_enrollment_required_at = $3, updated_at = now()
        WHERE id = $1 AND tenant_id = $2`,
      [target.id, tenant.id, now],
    );
    const revoked = await revokeUserSessions(db, tenant.id, target.id, "owner_recovery");
    await consumeUserChallenges(db, tenant.id, target.id, now);
    await db.query(
      "DELETE FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL",
      [tenant.id, target.id],
    );
    await db.query(
      "INSERT INTO password_reset_tokens (tenant_id, user_id, token_hash, expires_at, issued_by) VALUES ($1, $2, $3, $4, 'operator')",
      [tenant.id, target.id, hashToken(rawToken), expiresAt],
    );
    // No actor: this was done by whoever operates the server, not by a signed-in user.
    await auditInTx(db, tenant.id, {
      actorUserId: null, action: "owner.recover", resourceType: "user", resourceId: target.id,
      outcome: "success", metadata: { via: "cli", sessions_revoked: revoked, password_cleared: true },
    });
    return target;
  });

  return { ownerEmail: owner.email, resetLink: buildActionLink(cfg.origins.web, tenant.slug, "reset", rawToken), expiresAt };
}
