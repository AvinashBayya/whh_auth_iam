// iam prune (decision A-4, docs/api/stage-3-contract.md section 8.1). Owner role only (operator.ts).
//
// Deletes what can no longer be used, one hour after it stopped being usable (the hour covers
// clock differences between servers):
//
//   oidc_records             expired
//   sessions                 revoked, or past their idle or absolute expiry
//   mfa_challenges           expired or consumed
//   password_reset_tokens,
//   email_verification_tokens  used or expired
//   invitations              accepted or expired (a revoked invitation is deleted when it is revoked)
//   mfa_pending_enrollments  expired
//   webauthn_challenges      expired or used
//   rate_limits              whose window ended: started more than 25 hours ago (the longest window
//                            is 24 hours)
//
// Never audit_events, platform_audit_events or their chain heads. One platform.prune event with the
// number of rows per table, nothing else.
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { forEachTenant, parseFlags, runOperatorCommand, type OperatorDb } from "./operator.ts";

const GRACE = "interval '1 hour'";
const LONGEST_RATE_LIMIT_WINDOW = "interval '24 hours'";

/** Tables without forced row level security for the owner, or with the owner's own policy: one statement each. */
const GLOBAL: Array<[string, string]> = [
  ["oidc_records", `DELETE FROM oidc_records WHERE expires_at < now() - ${GRACE}`],
  ["sessions", `DELETE FROM sessions WHERE revoked_at < now() - ${GRACE}
                  OR idle_expires_at < now() - ${GRACE} OR absolute_expires_at < now() - ${GRACE}`],
  ["mfa_challenges", `DELETE FROM mfa_challenges WHERE expires_at < now() - ${GRACE} OR consumed_at < now() - ${GRACE}`],
  ["rate_limits", `DELETE FROM rate_limits WHERE window_start < now() - ${LONGEST_RATE_LIMIT_WINDOW} - ${GRACE}`],
];

/** Tables whose row level security is forced: once per organisation. */
const PER_TENANT: Array<[string, string]> = [
  ["password_reset_tokens", `DELETE FROM password_reset_tokens WHERE used_at < now() - ${GRACE} OR expires_at < now() - ${GRACE}`],
  ["email_verification_tokens", `DELETE FROM email_verification_tokens WHERE used_at < now() - ${GRACE} OR expires_at < now() - ${GRACE}`],
  ["invitations", `DELETE FROM invitations WHERE accepted_at < now() - ${GRACE} OR expires_at < now() - ${GRACE}`],
  ["mfa_pending_enrollments", `DELETE FROM mfa_pending_enrollments WHERE expires_at < now() - ${GRACE}`],
  ["webauthn_challenges", `DELETE FROM webauthn_challenges WHERE used_at < now() - ${GRACE} OR expires_at < now() - ${GRACE}`],
];

async function prune(db: OperatorDb): Promise<Record<string, number>> {
  const counts: Record<string, number> = {};
  for (const [table, sql] of GLOBAL) counts[table] = (await db.query(sql)).rowCount ?? 0;
  for (const [table] of PER_TENANT) counts[table] = 0;
  await forEachTenant(db, async () => {
    for (const [table, sql] of PER_TENANT) counts[table] += (await db.query(sql)).rowCount ?? 0;
  });
  return counts;
}

/** `iam prune`: returns the lines to print. */
export async function runPruneCommand(argv: string[], cfg: AppConfig): Promise<string[]> {
  return runOperatorCommand(cfg, { action: "platform.prune", resourceType: "database", chain: "platform" }, async (db) => {
    parseFlags(argv, {});
    const counts = await prune(db);
    const total = Object.values(counts).reduce((a, b) => a + b, 0);
    return {
      lines: [`Pruned ${String(total)} rows: ${Object.entries(counts).map(([t, n]) => `${t} ${String(n)}`).join(", ")}.`],
      event: { action: "platform.prune", resourceType: "database", metadata: { counts } },
    };
  });
}
