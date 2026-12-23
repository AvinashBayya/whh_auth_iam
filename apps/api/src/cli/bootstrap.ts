#!/usr/bin/env node
import { randomBytes, randomUUID } from "node:crypto";
import { pathToFileURL } from "node:url";
import { loadConfig } from "../../../../packages/core/src/config.ts";
import { hashToken } from "../db/auth-context.ts";
import { auditInTx, hasAnyTenant, pool, withTenant } from "../db/tenant-db.ts";
import { buildActionLink } from "../email/mailer.ts";
import { signupBodySchema } from "../http/schemas.ts";

export type BootstrapArgs = {
  orgName: string;
  slug: string;
  email: string;
};

export function parseBootstrapArgs(argv: string[]): BootstrapArgs {
  const args = argv[0] === "bootstrap" ? argv.slice(1) : argv;
  let orgName: string | undefined;
  let slug: string | undefined;
  let email: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--org-name" && i + 1 < args.length) orgName = args[++i];
    else if (a === "--slug" && i + 1 < args.length) slug = args[++i];
    else if (a === "--email" && i + 1 < args.length) email = args[++i];
    else throw new Error(`Unknown or incomplete argument: ${a}`);
  }

  const parsed = signupBodySchema.safeParse({ org_name: orgName, slug, email });
  if (!parsed.success) {
    throw new Error(parsed.error.issues.map((iss) => `${iss.path.join(".")}: ${iss.message}`).join("; "));
  }
  return { orgName: parsed.data.org_name, slug: parsed.data.slug, email: parsed.data.email.toLowerCase() };
}

export async function runBootstrap(input: BootstrapArgs, webOrigin: string): Promise<{ tenantId: string; setupLink: string }> {
  if (await hasAnyTenant()) {
    throw new Error("Refusing to bootstrap: an organisation already exists in the database.");
  }

  const tenantId = randomUUID();
  const ownerId = randomUUID();
  const rawToken = randomBytes(32).toString("base64url");
  const tokenHash = hashToken(rawToken);

  await withTenant(tenantId, async (db) => {
    await db.query(
      "INSERT INTO tenants (id, slug, name, status) VALUES ($1, $2, $3, 'active')",
      [tenantId, input.slug, input.orgName],
    );
    await db.query("INSERT INTO tenant_policies (tenant_id) VALUES ($1)", [tenantId]);
    await db.query(
      "INSERT INTO users (id, tenant_id, email, role, status) VALUES ($1, $2, $3, 'owner', 'invited')",
      [ownerId, tenantId, input.email],
    );
    await db.query(
      `INSERT INTO email_verification_tokens (tenant_id, user_id, token_hash, expires_at)
       VALUES ($1, $2, $3, now() + interval '24 hours')`,
      [tenantId, ownerId, tokenHash],
    );
    await auditInTx(db, tenantId, {
      actorUserId: ownerId,
      action: "tenant.created",
      resourceType: "tenant",
      resourceId: tenantId,
      outcome: "success",
      metadata: { slug: input.slug, bootstrap: true },
    });
  });

  return { tenantId, setupLink: buildActionLink(webOrigin, input.slug, "verify", rawToken) };
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  (async () => {
    try {
      const cfg = loadConfig(process.env);
      const parsed = parseBootstrapArgs(process.argv.slice(2));
      const res = await runBootstrap(parsed, cfg.origins.web);
      console.log(`Organisation created (${res.tenantId}). Setup link:\n${res.setupLink}`);
    } finally {
      await pool.end();
    }
  })().catch((err: unknown) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
