// iam audit export | verify (docs/api/stage-3-contract.md section 7; decision 105).
//
//   iam audit export --slug <slug> [--since-seq N] --out <file>
//     The organisation's events with seq > N as JSON Lines (audit/export-format.ts). Owner role
//     (operator.ts), audited as audit.export in the organisation's chain. Reads up to the chain's
//     head as it was when the command started: the chain is append-only, so every row up to it is
//     committed and can no longer change.
//   iam audit verify --in <file>
//     Works offline: no database, no settings. Not audited.
import { open, readFile, unlink } from "node:fs/promises";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { exportLine, verifyExport, verifyMessage, type ExportRow } from "../audit/export-format.ts";
import { findTenant, SLUG } from "./applications.ts";
import { OperatorError, parseFlags, runOperatorCommand } from "./operator.ts";

export const AUDIT_USAGE = `Usage:
  iam audit export --slug <slug> [--since-seq N] --out <file>
  iam audit verify --in <file>`;

/** Rows read per query. */
const PAGE = 1000;

const ROWS_SQL = `
  SELECT chain_seq::text AS seq,
         to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS time,
         action, outcome,
         CASE WHEN jsonb_typeof(metadata->'reason') = 'string' THEN metadata->>'reason' END AS reason,
         actor_user_id, resource_type, resource_id, metadata::text AS metadata,
         encode(prev_hash, 'hex') AS prev_hash, encode(hash, 'hex') AS hash
    FROM audit_events
   WHERE tenant_id = $1 AND chain_seq > $2 AND chain_seq <= $3
   ORDER BY chain_seq
   LIMIT ${String(PAGE)}`;

/** `iam audit export …`: returns the lines to print. Throws (OperatorError) with a one-line message on failure. */
export async function runAuditExport(argv: string[], cfg: AppConfig): Promise<string[]> {
  return runOperatorCommand(cfg, { action: "audit.export", resourceType: "tenant", chain: "organisation" }, async (db, ctx) => {
    const f = parseFlags(argv, { slug: "one", "since-seq": "one", out: "one" });
    const slug = f.slug as string | undefined;
    const out = f.out as string | undefined;
    const sinceText = (f["since-seq"] as string | undefined) ?? "0";
    if (!slug || !SLUG.test(slug)) throw new OperatorError("bad_arguments", "--slug is required and must be a valid organisation slug.");
    if (!out) throw new OperatorError("bad_arguments", "--out is required.");
    if (!/^(0|[1-9][0-9]{0,17})$/.test(sinceText)) throw new OperatorError("bad_arguments", "--since-seq must be a whole number, 0 or more.");
    ctx.metadata = { since_seq: Number(sinceText) };
    const t = await findTenant(db, slug, ctx);
    ctx.resourceId = t.id;

    let file;
    try {
      file = await open(out, "wx"); // never replaces a file
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EEXIST") throw new OperatorError("exists", `The file "${out}" exists already. Choose another --out.`);
      throw new OperatorError("bad_arguments", `Cannot create "${out}".`);
    }
    let count = 0;
    let last = sinceText;
    try {
      await db.query("SELECT set_config('app.tenant_id', $1, true)", [t.id]);
      const head = (await db.query<{ last_seq: string }>(
        "SELECT last_seq::text AS last_seq FROM audit_chain_heads WHERE tenant_id = $1", [t.id])).rows.at(0)?.last_seq ?? "0";
      for (;;) {
        const rows = (await db.query<ExportRow>(ROWS_SQL, [t.id, last, head])).rows;
        if (rows.length === 0) break;
        await file.write(rows.map((r) => `${exportLine(t.id, r)}\n`).join(""));
        count += rows.length;
        last = rows[rows.length - 1].seq;
      }
      await file.close();
    } catch (err) {
      await file.close().catch(() => {});
      await unlink(out).catch(() => {}); // the file this command made, never another
      throw err;
    }
    return {
      lines: [count === 0
        ? `No events of "${slug}" after seq ${sinceText}. Wrote an empty file: ${out}`
        : `Exported ${String(count)} events of "${slug}" (seq ${String(BigInt(sinceText) + 1n)} to ${last}) to ${out}. Check it with: iam audit verify --in ${out}`],
      tenantId: t.id,
      event: {
        action: "audit.export", resourceType: "tenant", resourceId: t.id,
        metadata: { since_seq: Number(sinceText), last_seq: count === 0 ? null : Number(last), count },
      },
    };
  });
}

/** `iam audit verify …`: no database, no settings. `ok` false means the file is not intact (exit 1). */
export async function runAuditVerify(argv: string[]): Promise<{ ok: boolean; line: string }> {
  const f = parseFlags(argv, { in: "one" });
  const path = f.in as string | undefined;
  if (!path) throw new OperatorError("bad_arguments", AUDIT_USAGE);
  let content: string;
  try {
    content = await readFile(path, "utf8");
  } catch {
    throw new OperatorError("bad_arguments", `Cannot read "${path}".`);
  }
  const result = verifyExport(content);
  return { ok: result.intact, line: verifyMessage(result) };
}
