// Shared plumbing for the stage 3 operator commands (docs/api/stage-3-contract.md section 8).
//
// Applications, signing keys and prune change tables the runtime role may only read, so these
// commands connect with MIGRATION_DATABASE_URL (the owner role) and refuse to run without it
// (section 3.4). Each command is one transaction on its own connection:
//
//   the work -> its audit event, last -> COMMIT
//
// On any failure the transaction is rolled back and the failure is written afterwards, in a
// transaction of its own, with metadata.reason: in the operator chain (platform_audit_events),
// or in the organisation's chain when the command concerns an organisation that exists. Nothing
// secret ever goes into an event, a log line or an error message.
import type { Client } from "pg";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { connectAsOwner } from "../db/tenant-db.ts";
import type { OperatorAction, OrganisationAction } from "../audit/catalogue.ts";

/** A refusal the operator can act on. `reason` goes into the failure event's metadata. */
export class OperatorError extends Error {
  readonly reason: string;
  constructor(reason: string, message: string) {
    super(message);
    this.name = "OperatorError";
    this.reason = reason;
  }
}

export type OperatorDb = Client;

/** A catalogue name (audit/catalogue.ts) written to the operator chain or an organisation's. */
export type OperatorEventAction = OperatorAction | OrganisationAction;

export type OperatorEvent = {
  action: OperatorEventAction;
  resourceType: string;
  resourceId?: string | null;
  metadata?: Record<string, unknown>;
};

/** What a command's work tells the runner: the lines to print and the success event. */
export type OperatorResult = {
  lines: string[];
  event: OperatorEvent;
  /** Set when the event belongs in an organisation's chain. */
  tenantId?: string;
};

/** Filled in by the work as it learns things, so that a failure event can say what it was about. */
export type FailureContext = {
  tenantId?: string;
  resourceId?: string | null;
  metadata?: Record<string, unknown>;
};

export type CommandSpec = {
  action: OperatorEventAction;
  resourceType: string;
  /** "organisation": the event goes to the chain of the organisation the command names, if it exists. */
  chain: "platform" | "organisation";
};

const PLATFORM_AUDIT_SQL =
  "INSERT INTO platform_audit_events (action, resource_type, resource_id, outcome, metadata) VALUES ($1, $2, $3, $4, $5)";
const ORG_AUDIT_SQL =
  "INSERT INTO audit_events (tenant_id, actor_user_id, action, resource_type, resource_id, outcome, metadata) VALUES ($1, NULL, $2, $3, $4, $5, $6)";

async function writeEvent(db: OperatorDb, outcome: "success" | "failure", e: OperatorEvent, tenantId?: string): Promise<void> {
  const metadata = JSON.stringify(e.metadata ?? {});
  if (tenantId) {
    await db.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    await db.query(ORG_AUDIT_SQL, [tenantId, e.action, e.resourceType, e.resourceId ?? null, outcome, metadata]);
  } else {
    await db.query(PLATFORM_AUDIT_SQL, [e.action, e.resourceType, e.resourceId ?? null, outcome, metadata]);
  }
}

/** Connect as the owner role, or refuse. */
export async function connectOwner(cfg: AppConfig): Promise<OperatorDb> {
  if (!cfg.db.migrationUrl) {
    throw new OperatorError("no_owner_connection",
      "Refusing to run: this command needs MIGRATION_DATABASE_URL (the database owner role). The runtime role cannot change applications or keys.");
  }
  return connectAsOwner(cfg.db.migrationUrl);
}

/** Run `work` as one audited operator command. Returns the lines to print; throws on failure. */
export async function runOperatorCommand(
  cfg: AppConfig,
  spec: CommandSpec,
  work: (db: OperatorDb, ctx: FailureContext) => Promise<OperatorResult>,
): Promise<string[]> {
  const db = await connectOwner(cfg);
  const ctx: FailureContext = {};
  try {
    try {
      await db.query("BEGIN");
      const out = await work(db, ctx);
      await writeEvent(db, "success", { ...out.event, metadata: { ...(spec.chain === "organisation" ? { via: "operator" } : {}), ...out.event.metadata } },
        spec.chain === "organisation" ? out.tenantId : undefined);
      await db.query("COMMIT");
      return out.lines;
    } catch (err) {
      await db.query("ROLLBACK").catch(() => {});
      const reason = err instanceof OperatorError ? err.reason : "error";
      const tenantId = spec.chain === "organisation" ? ctx.tenantId : undefined;
      try {
        await db.query("BEGIN");
        await writeEvent(db, "failure", {
          action: spec.action, resourceType: spec.resourceType, resourceId: ctx.resourceId ?? null,
          metadata: { ...(spec.chain === "organisation" ? { via: "operator" } : {}), ...ctx.metadata, reason },
        }, tenantId);
        await db.query("COMMIT");
      } catch {
        await db.query("ROLLBACK").catch(() => {});
      }
      throw err;
    }
  } finally {
    await db.end();
  }
}

/** Run `fn` once for every organisation, with its context set (for tables whose row level security is forced). */
export async function forEachTenant(db: OperatorDb, fn: (tenantId: string) => Promise<void>): Promise<void> {
  const tenants = (await db.query<{ id: string }>("SELECT id FROM tenants ORDER BY id")).rows;
  for (const t of tenants) {
    await db.query("SELECT set_config('app.tenant_id', $1, true)", [t.id]);
    await fn(t.id);
  }
  await db.query("SELECT set_config('app.tenant_id', '', true)");
}

// ---------- argument parsing ----------

export type FlagSpec = Record<string, "one" | "many" | "switch">;
export type Flags = Record<string, string | string[] | boolean | undefined>;

/** Parse `--name value` pairs. Unknown, repeated (unless "many") or incomplete flags are refused. */
export function parseFlags(argv: string[], spec: FlagSpec): Flags {
  const out: Flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const name = a.startsWith("--") ? a.slice(2) : undefined;
    const kind = name !== undefined && Object.hasOwn(spec, name) ? spec[name] : undefined;
    if (!name || !kind) throw new OperatorError("bad_arguments", `Unknown argument: ${a}`);
    if (kind === "switch") {
      out[name] = true;
      continue;
    }
    if (i + 1 >= argv.length || argv[i + 1]!.startsWith("--")) throw new OperatorError("bad_arguments", `--${name} needs a value.`);
    const value = argv[++i]!;
    if (kind === "many") out[name] = [...((out[name] as string[] | undefined) ?? []), value];
    else if (out[name] !== undefined) throw new OperatorError("bad_arguments", `--${name} is given twice.`);
    else out[name] = value;
  }
  return out;
}
