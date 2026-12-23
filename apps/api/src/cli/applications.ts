// iam app …: the products that sign their users in through this service
// (docs/api/stage-3-contract.md sections 3 and 8). Owner role only (operator.ts).
//
//   iam app create --key K --name N --type web|public --redirect-uri U [--redirect-uri U …]
//                  [--post-logout-uri U …] [--require-mfa]
//   iam app list
//   iam app show --app K
//   iam app update --app K [--name N] [--redirect-uri U …] [--post-logout-uri U …]
//                  [--require-mfa true|false] [--status active]
//   iam app disable --app K
//   iam app rotate-secret --app K
//   iam app role add --app K --role R
//   iam app role remove --app K --role R
//   iam app enable --slug S --app K
//   iam app revoke --slug S --app K
//
// An application secret is made here, printed once and stored sealed (sealFor, purpose
// "application-secret", bound to the application's id). It never goes into an event, a log line
// or an error message.
import { randomBytes } from "node:crypto";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { httpLoopbackAllowed, MAX_ADDRESSES_PER_KIND, redirectUriProblem } from "../../../../packages/core/src/redirect-uri.ts";
import { sealFor } from "../../../../packages/core/src/secret-box.ts";
import {
  forEachTenant, OperatorError, parseFlags, runOperatorCommand,
  type FailureContext, type Flags, type OperatorDb, type OperatorResult, type OperatorEventAction } from "./operator.ts";

const APP_KEY = /^[a-z][a-z0-9-]{2,62}$/;
const ROLE_KEY = /^[a-z][a-z0-9_-]{0,62}$/;
export const SLUG = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;

type AppRow = { id: string; key: string; name: string; type: "web" | "public"; require_mfa: boolean; status: "active" | "disabled" };

const one = (f: Flags, name: string): string | undefined => f[name] as string | undefined;
const many = (f: Flags, name: string): string[] | undefined => f[name] as string[] | undefined;

function need(value: string | undefined, name: string): string {
  if (value === undefined) throw new OperatorError("bad_arguments", `--${name} is required.`);
  return value;
}

function appKey(f: Flags, flag = "app"): string {
  const k = need(one(f, flag), flag);
  if (!APP_KEY.test(k)) throw new OperatorError("bad_arguments", `--${flag} must match ${APP_KEY.source}.`);
  return k;
}

function appName(n: string): string {
  const length = Array.from(n).length; // in Unicode code points, as PostgreSQL's char_length counts
  if (length < 1 || length > 100 || n.trim() === "" || /[\u0000-\u001f\u007f]/.test(n)) {
    throw new OperatorError("bad_arguments", "--name must be 1 to 100 characters, without control characters.");
  }
  return n;
}

function addresses(cfg: AppConfig, list: string[], flag: string): string[] {
  if (list.length > MAX_ADDRESSES_PER_KIND) throw new OperatorError("address_refused", `At most ${String(MAX_ADDRESSES_PER_KIND)} --${flag} values.`);
  if (new Set(list).size !== list.length) throw new OperatorError("address_refused", `A --${flag} value is given twice.`);
  const allowHttpLoopback = httpLoopbackAllowed(cfg.nodeEnv, cfg.deploymentMode);
  for (const u of list) {
    const problem = redirectUriProblem(u, { allowHttpLoopback });
    if (problem) throw new OperatorError("address_refused", `--${flag} ${JSON.stringify(u)} ${problem}.`);
  }
  return list;
}

async function findApp(db: OperatorDb, key: string, ctx: FailureContext): Promise<AppRow> {
  const a = (await db.query<AppRow>(
    "SELECT id, key, name, type, require_mfa, status FROM applications WHERE key = $1 FOR UPDATE", [key])).rows.at(0);
  if (!a) throw new OperatorError("unknown_application", `No application with the key "${key}".`);
  ctx.resourceId = a.id;
  return a;
}

export async function findTenant(db: OperatorDb, slug: string, ctx: FailureContext): Promise<{ id: string; slug: string }> {
  const t = (await db.query<{ id: string; slug: string; status: string }>(
    "SELECT id, slug, status FROM tenants WHERE slug = $1", [slug])).rows.at(0);
  if (!t || t.status === "deleted") throw new OperatorError("unknown_organisation", `No organisation with the slug "${slug}".`);
  ctx.tenantId = t.id;
  return t;
}

function newSecret(cfg: AppConfig, applicationId: string): { secret: string; sealed: ReturnType<typeof sealFor> } {
  const raw = randomBytes(32);
  const secret = raw.toString("base64url");
  const sealed = sealFor({
    masterKey: cfg.keys.byVersion[cfg.keys.activeVersion], keyVersion: cfg.keys.activeVersion,
    purpose: "application-secret", id: applicationId, plaintext: Buffer.from(secret, "utf8"),
  });
  raw.fill(0);
  return { secret, sealed };
}

async function storeAddresses(db: OperatorDb, applicationId: string, kind: "login" | "post_logout", list: string[]): Promise<void> {
  await db.query("DELETE FROM application_redirect_uris WHERE application_id = $1 AND kind = $2", [applicationId, kind]);
  for (const uri of list) {
    await db.query("INSERT INTO application_redirect_uris (application_id, kind, uri) VALUES ($1, $2, $3)", [applicationId, kind, uri]);
  }
}

/** Assignments of `applicationId` (optionally one role key), counted in every organisation. */
async function countAssignments(db: OperatorDb, applicationId: string, roleKey?: string): Promise<number> {
  let n = 0;
  // Each organisation's rows, named by tenant_id: row level security does not limit an owner role
  // that bypasses it (a superuser), and then every organisation would be counted every time.
  await forEachTenant(db, async (tenantId) => {
    const r = await db.query<{ n: number }>(
      `SELECT count(*)::int AS n FROM user_application_roles WHERE tenant_id = $1 AND application_id = $2 ${roleKey ? "AND role_key = $3" : ""}`,
      roleKey ? [tenantId, applicationId, roleKey] : [tenantId, applicationId]);
    n += r.rows[0].n;
  });
  return n;
}

// ---------- the commands ----------

type Command = {
  action: OperatorEventAction;
  chain?: "platform" | "organisation";
  flags: Record<string, "one" | "many" | "switch">;
  run: (db: OperatorDb, f: Flags, ctx: FailureContext, cfg: AppConfig) => Promise<OperatorResult>;
};

const COMMANDS: Record<string, Command> = {
  create: {
    action: "platform.application.create",
    flags: { key: "one", name: "one", type: "one", "redirect-uri": "many", "post-logout-uri": "many", "require-mfa": "switch" },
    async run(db, f, ctx, cfg) {
      const key = appKey(f, "key");
      ctx.metadata = { application: key };
      const name = appName(need(one(f, "name"), "name"));
      const type = need(one(f, "type"), "type");
      if (type !== "web" && type !== "public") throw new OperatorError("bad_arguments", "--type must be web or public.");
      const login = addresses(cfg, many(f, "redirect-uri") ?? [], "redirect-uri");
      if (login.length === 0) throw new OperatorError("bad_arguments", "At least one --redirect-uri is required.");
      const postLogout = addresses(cfg, many(f, "post-logout-uri") ?? [], "post-logout-uri");
      const requireMfa = f["require-mfa"] === true;
      if ((await db.query("SELECT 1 FROM applications WHERE key = $1", [key])).rowCount) {
        throw new OperatorError("exists", `An application with the key "${key}" exists already. Keys are never reused.`);
      }
      const a = (await db.query<{ id: string }>(
        "INSERT INTO applications (key, name, type, require_mfa) VALUES ($1, $2, $3, $4) RETURNING id",
        [key, name, type, requireMfa])).rows[0];
      ctx.resourceId = a.id;
      await storeAddresses(db, a.id, "login", login);
      await storeAddresses(db, a.id, "post_logout", postLogout);
      const lines = [`Application "${key}" created (${type}${requireMfa ? ", second factor required" : ""}).`];
      if (type === "web") {
        const { secret, sealed } = newSecret(cfg, a.id);
        await db.query(
          "INSERT INTO application_secrets (application_id, secret_ciphertext, secret_nonce, key_version) VALUES ($1, $2, $3, $4)",
          [a.id, sealed.ciphertext, sealed.nonce, sealed.keyVersion]);
        lines.push(`Client secret (shown once, store it in the product's secret store): ${secret}`);
      }
      return {
        lines,
        event: {
          action: "platform.application.create", resourceType: "application", resourceId: a.id,
          metadata: { application: key, type, require_mfa: requireMfa, redirect_uris: login.length, post_logout_uris: postLogout.length },
        },
      };
    },
  },

  list: {
    action: "platform.application.list",
    flags: {},
    async run(db) {
      const rows = (await db.query<AppRow>("SELECT id, key, name, type, require_mfa, status FROM applications ORDER BY key")).rows;
      const lines = rows.length === 0
        ? ["No applications."]
        : rows.map((a) => [a.key, a.type, a.status, a.require_mfa ? "second factor required" : "second factor per organisation", JSON.stringify(a.name)].join("\t"));
      return { lines, event: { action: "platform.application.list", resourceType: "application", metadata: { count: rows.length } } };
    },
  },

  show: {
    action: "platform.application.show",
    flags: { app: "one" },
    async run(db, f, ctx) {
      const key = appKey(f);
      ctx.metadata = { application: key };
      const a = await findApp(db, key, ctx);
      const uris = (await db.query<{ kind: string; uri: string }>(
        "SELECT kind, uri FROM application_redirect_uris WHERE application_id = $1 ORDER BY kind, uri", [a.id])).rows;
      const roles = (await db.query<{ role_key: string }>(
        "SELECT role_key FROM application_roles WHERE application_id = $1 ORDER BY role_key", [a.id])).rows.map((r) => r.role_key);
      const hasSecret = (await db.query("SELECT 1 FROM application_secrets WHERE application_id = $1", [a.id])).rowCount === 1;
      const lines = [
        `key: ${a.key}`, `name: ${JSON.stringify(a.name)}`, `type: ${a.type}`, `status: ${a.status}`,
        `require_mfa: ${String(a.require_mfa)}`, `secret: ${a.type === "web" ? (hasSecret ? "set (never shown again)" : "missing") : "none (public)"}`,
        ...uris.filter((u) => u.kind === "login").map((u) => `redirect_uri: ${u.uri}`),
        ...uris.filter((u) => u.kind === "post_logout").map((u) => `post_logout_redirect_uri: ${u.uri}`),
        `roles: ${roles.length ? roles.join(", ") : "(none)"}`,
      ];
      return { lines, event: { action: "platform.application.show", resourceType: "application", resourceId: a.id, metadata: { application: key } } };
    },
  },

  update: {
    action: "platform.application.update",
    flags: { app: "one", name: "one", "redirect-uri": "many", "post-logout-uri": "many", "require-mfa": "one", status: "one" },
    async run(db, f, ctx, cfg) {
      const key = appKey(f);
      ctx.metadata = { application: key };
      const changed: string[] = [];
      const [nameFlag, loginFlag, postLogoutFlag] = [one(f, "name"), many(f, "redirect-uri"), many(f, "post-logout-uri")];
      const name = nameFlag !== undefined ? appName(nameFlag) : undefined;
      const login = loginFlag ? addresses(cfg, loginFlag, "redirect-uri") : undefined;
      const postLogout = postLogoutFlag ? addresses(cfg, postLogoutFlag, "post-logout-uri") : undefined;
      const mfaFlag = one(f, "require-mfa");
      if (mfaFlag !== undefined && mfaFlag !== "true" && mfaFlag !== "false") throw new OperatorError("bad_arguments", "--require-mfa must be true or false.");
      const status = one(f, "status");
      if (status !== undefined && status !== "active") {
        throw new OperatorError("bad_arguments", "--status can only be set to active here. Use `iam app disable` to disable.");
      }
      if (name === undefined && !login && !postLogout && mfaFlag === undefined && status === undefined) {
        throw new OperatorError("bad_arguments", "Nothing to change: give --name, --redirect-uri, --post-logout-uri, --require-mfa or --status.");
      }
      const a = await findApp(db, key, ctx);
      if (name !== undefined) { await db.query("UPDATE applications SET name = $2 WHERE id = $1", [a.id, name]); changed.push("name"); }
      if (login) { await storeAddresses(db, a.id, "login", login); changed.push("redirect_uris"); }
      if (postLogout) { await storeAddresses(db, a.id, "post_logout", postLogout); changed.push("post_logout_redirect_uris"); }
      if (mfaFlag !== undefined) { await db.query("UPDATE applications SET require_mfa = $2 WHERE id = $1", [a.id, mfaFlag === "true"]); changed.push("require_mfa"); }
      if (status !== undefined) { await db.query("UPDATE applications SET status = 'active' WHERE id = $1", [a.id]); changed.push("status"); }
      await db.query("UPDATE applications SET updated_at = now() WHERE id = $1", [a.id]);
      return {
        lines: [`Application "${key}" updated: ${changed.join(", ")}.`],
        event: { action: "platform.application.update", resourceType: "application", resourceId: a.id, metadata: { application: key, changed } },
      };
    },
  },

  disable: {
    action: "platform.application.disable",
    flags: { app: "one" },
    async run(db, f, ctx) {
      const key = appKey(f);
      ctx.metadata = { application: key };
      const a = await findApp(db, key, ctx);
      await db.query("UPDATE applications SET status = 'disabled', updated_at = now() WHERE id = $1", [a.id]);
      // Every grant, code and token issued to it stops at once (contract section 8).
      const ended = (await db.query("DELETE FROM oidc_records WHERE payload->>'clientId' = $1", [key])).rowCount ?? 0;
      return {
        lines: [`Application "${key}" disabled. Its sign-ins, codes and tokens stopped working (${String(ended)} records removed).`],
        event: { action: "platform.application.disable", resourceType: "application", resourceId: a.id, metadata: { application: key, records_removed: ended } },
      };
    },
  },

  "rotate-secret": {
    action: "platform.application.secret_rotate",
    flags: { app: "one" },
    async run(db, f, ctx, cfg) {
      const key = appKey(f);
      ctx.metadata = { application: key };
      const a = await findApp(db, key, ctx);
      if (a.type !== "web") throw new OperatorError("public_application", `"${key}" is a public application: it has no secret.`);
      const { secret, sealed } = newSecret(cfg, a.id);
      await db.query(
        `INSERT INTO application_secrets (application_id, secret_ciphertext, secret_nonce, key_version) VALUES ($1, $2, $3, $4)
         ON CONFLICT (application_id) DO UPDATE SET secret_ciphertext = EXCLUDED.secret_ciphertext,
           secret_nonce = EXCLUDED.secret_nonce, key_version = EXCLUDED.key_version, created_at = now()`,
        [a.id, sealed.ciphertext, sealed.nonce, sealed.keyVersion]);
      return {
        lines: [`New client secret for "${key}" (shown once; the old one no longer works): ${secret}`],
        event: { action: "platform.application.secret_rotate", resourceType: "application", resourceId: a.id, metadata: { application: key } },
      };
    },
  },

  "role add": {
    action: "platform.application.role_add",
    flags: { app: "one", role: "one" },
    async run(db, f, ctx) {
      const key = appKey(f);
      const role = need(one(f, "role"), "role");
      ctx.metadata = { application: key, role };
      if (!ROLE_KEY.test(role)) throw new OperatorError("bad_arguments", `--role must match ${ROLE_KEY.source}.`);
      const a = await findApp(db, key, ctx);
      const added = (await db.query(
        "INSERT INTO application_roles (application_id, role_key) VALUES ($1, $2) ON CONFLICT DO NOTHING", [a.id, role])).rowCount === 1;
      if (!added) throw new OperatorError("role_exists", `"${key}" already has the role "${role}".`);
      return {
        lines: [`Role "${role}" added to "${key}".`],
        event: { action: "platform.application.role_add", resourceType: "application", resourceId: a.id, metadata: { application: key, role } },
      };
    },
  },

  "role remove": {
    action: "platform.application.role_remove",
    flags: { app: "one", role: "one" },
    async run(db, f, ctx) {
      const key = appKey(f);
      const role = need(one(f, "role"), "role");
      ctx.metadata = { application: key, role };
      const a = await findApp(db, key, ctx);
      if (!(await db.query("SELECT 1 FROM application_roles WHERE application_id = $1 AND role_key = $2", [a.id, role])).rowCount) {
        throw new OperatorError("unknown_role", `"${key}" has no role "${role}".`);
      }
      const removed = await countAssignments(db, a.id, role);
      // The foreign key removes every assignment of it, in every organisation.
      await db.query("DELETE FROM application_roles WHERE application_id = $1 AND role_key = $2", [a.id, role]);
      return {
        lines: [`Role "${role}" removed from "${key}", with ${String(removed)} assignment${removed === 1 ? "" : "s"}.`],
        event: {
          action: "platform.application.role_remove", resourceType: "application", resourceId: a.id,
          metadata: { application: key, role, assignments_removed: removed },
        },
      };
    },
  },

  enable: {
    action: "application.enable",
    chain: "organisation",
    flags: { slug: "one", app: "one" },
    async run(db, f, ctx) {
      const slug = need(one(f, "slug"), "slug");
      const key = appKey(f);
      ctx.metadata = { application: key };
      if (!SLUG.test(slug)) throw new OperatorError("bad_arguments", "--slug must be a valid organisation slug.");
      const t = await findTenant(db, slug, ctx);
      const a = await findApp(db, key, ctx);
      await db.query("SELECT set_config('app.tenant_id', $1, true)", [t.id]);
      const added = (await db.query(
        "INSERT INTO application_entitlements (tenant_id, application_id) VALUES ($1, $2) ON CONFLICT DO NOTHING", [t.id, a.id])).rowCount === 1;
      return {
        lines: [added ? `"${key}" enabled for "${slug}". Its users still need a role in it to sign in.` : `"${key}" was already enabled for "${slug}".`],
        tenantId: t.id,
        event: { action: "application.enable", resourceType: "application", resourceId: a.id, metadata: { application: key, already_enabled: !added } },
      };
    },
  },

  revoke: {
    action: "application.revoke",
    chain: "organisation",
    flags: { slug: "one", app: "one" },
    async run(db, f, ctx) {
      const slug = need(one(f, "slug"), "slug");
      const key = appKey(f);
      ctx.metadata = { application: key };
      if (!SLUG.test(slug)) throw new OperatorError("bad_arguments", "--slug must be a valid organisation slug.");
      const t = await findTenant(db, slug, ctx);
      const a = await findApp(db, key, ctx);
      await db.query("SELECT set_config('app.tenant_id', $1, true)", [t.id]);
      const removed = (await db.query<{ n: number }>(
        "SELECT count(*)::int AS n FROM user_application_roles WHERE tenant_id = $1 AND application_id = $2", [t.id, a.id])).rows[0].n;
      // The foreign key removes the organisation's assignments for it.
      const wasEnabled = (await db.query(
        "DELETE FROM application_entitlements WHERE tenant_id = $1 AND application_id = $2", [t.id, a.id])).rowCount === 1;
      return {
        lines: [wasEnabled
          ? `"${key}" revoked for "${slug}", with ${String(removed)} role assignment${removed === 1 ? "" : "s"}. Its users can no longer sign in to it.`
          : `"${key}" was not enabled for "${slug}".`],
        tenantId: t.id,
        event: { action: "application.revoke", resourceType: "application", resourceId: a.id, metadata: { application: key, assignments_removed: removed, was_enabled: wasEnabled } },
      };
    },
  },
};

export const APP_USAGE = `Usage:
  iam app create --key K --name N --type web|public --redirect-uri U [--redirect-uri U …] [--post-logout-uri U …] [--require-mfa]
  iam app list
  iam app show --app K
  iam app update --app K [--name N] [--redirect-uri U …] [--post-logout-uri U …] [--require-mfa true|false] [--status active]
  iam app disable --app K
  iam app rotate-secret --app K
  iam app role add --app K --role R
  iam app role remove --app K --role R
  iam app enable --slug S --app K
  iam app revoke --slug S --app K`;

/** `iam app …`: returns the lines to print. Throws (OperatorError) with a one-line message on failure. */
export async function runAppCommand(argv: string[], cfg: AppConfig): Promise<string[]> {
  const name = argv[0] === "role" ? `role ${argv[1] ?? ""}` : (argv[0] ?? "");
  const rest = argv.slice(argv[0] === "role" ? 2 : 1);
  const cmd = Object.hasOwn(COMMANDS, name) ? COMMANDS[name] : undefined;
  if (!cmd) throw new OperatorError("bad_arguments", APP_USAGE);
  return runOperatorCommand(cfg, { action: cmd.action, resourceType: "application", chain: cmd.chain ?? "platform" },
    async (db, ctx) => cmd.run(db, parseFlags(rest, cmd.flags), ctx, cfg));
}
