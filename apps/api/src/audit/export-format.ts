// The audit export format and its offline check (docs/api/stage-3-contract.md section 7,
// docs/events.md "Export format"; decision 105).
//
// No database, no settings: `iam audit verify` runs on any machine with Node and the file.
//
// The hash of an event is computed by audit_event_digest() in the database (001_init.sql):
//
//   sha256( prev_hash || utf8( jsonb_build_array(org_id, seq, actor_user_id, action,
//           resource_type, resource_id, outcome, metadata, created_at in integer microseconds)::text ) )
//
// so checking it means writing that array exactly as PostgreSQL's jsonb text output does: object
// keys ordered by byte length and then by bytes, ", " and ": " between items, strings escaped as
// escape_json() escapes them, and every number exactly as the database wrote it. The export
// writes the metadata as the database's own text, and the check reads numbers with their source
// text (JSON.parse's reviver context), so no number is ever re-formatted. SHA-256 is node:crypto's.
import { createHash } from "node:crypto";

const SCHEMA_VERSION = 1;

/** The fields of one exported line, in the order they are written. */
export const LINE_FIELDS = [
  "schema_version", "org_id", "seq", "time", "action", "outcome", "reason", "actor_user_id",
  "resource_type", "resource_id", "metadata", "prev_hash", "hash",
] as const;

/** One row as the export reads it: every value as the database's text. */
export type ExportRow = {
  seq: string; time: string; action: string; outcome: string; reason: string | null; actor_user_id: string | null;
  resource_type: string; resource_id: string | null; metadata: string; prev_hash: string | null; hash: string;
};

/** One line of the export. `metadata` is spliced in as the database wrote it. */
export function exportLine(orgId: string, r: ExportRow): string {
  const s = (v: string | null) => JSON.stringify(v);
  if (!/^[1-9][0-9]*$/.test(r.seq)) throw new Error("unexpected sequence number from the database");
  return `{"schema_version":${String(SCHEMA_VERSION)},"org_id":${s(orgId)},"seq":${r.seq},"time":${s(r.time)},"action":${s(r.action)},` +
    `"outcome":${s(r.outcome)},"reason":${s(r.reason)},"actor_user_id":${s(r.actor_user_id)},"resource_type":${s(r.resource_type)},` +
    `"resource_id":${s(r.resource_id)},"metadata":${r.metadata},"prev_hash":${s(r.prev_hash)},"hash":${s(r.hash)}}`;
}

// ---------- jsonb text ----------

/** A number as its source text. */
class Num {
  readonly text: string;
  constructor(text: string) { this.text = text; }
}
type Json = null | boolean | string | Num | Json[] | { [key: string]: Json };

/** JSON.parse, keeping every number's source text. */
function parseKeepingNumbers(text: string): Json {
  return JSON.parse(text, (_key, value: unknown, context?: { source?: string }) => {
    if (typeof value !== "number") return value;
    if (typeof context?.source !== "string") {
      throw new Error("This Node.js cannot read JSON numbers exactly (JSON.parse source text access). Use Node.js 22 or later.");
    }
    return new Num(context.source);
  }) as Json;
}

/** escape_json() of PostgreSQL (src/backend/utils/adt/json.c). */
function escapeString(s: string): string {
  let out = '"';
  for (const ch of s) {
    const c = ch.charCodeAt(0); // only compared with 0x20, so the first UTF-16 unit is enough
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\b") out += "\\b";
    else if (ch === "\f") out += "\\f";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (c < 0x20) out += `\\u${c.toString(16).padStart(4, "0")}`;
    else out += ch;
  }
  return `${out}"`;
}

/** jsonb's key order: shorter (in bytes) first, then byte order. */
function compareKeys(a: string, b: string): number {
  const x = Buffer.from(a, "utf8");
  const y = Buffer.from(b, "utf8");
  return x.length !== y.length ? x.length - y.length : Buffer.compare(x, y);
}

/** The text PostgreSQL's jsonb output gives for a value. */
function jsonbText(v: Json): string {
  if (v === null) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "string") return escapeString(v);
  if (v instanceof Num) return v.text;
  if (Array.isArray(v)) return `[${v.map(jsonbText).join(", ")}]`;
  const keys = Object.keys(v).sort(compareKeys);
  return `{${keys.map((k) => `${escapeString(k)}: ${jsonbText(v[k])}`).join(", ")}}`;
}

// ---------- the check ----------

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX_HASH = /^[0-9a-f]{64}$/;
const TIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{6})Z$/;

type Line = {
  orgId: string; seq: bigint; micros: bigint; action: string; outcome: string; actor: string | null;
  resourceType: string; resourceId: string | null; metadata: Json; prevHash: string | null; hash: string;
};

const isUuidOrNull = (v: Json | undefined): v is string | null => v === null || (typeof v === "string" && UUID.test(v));

/** Integer microseconds since the epoch, as the digest takes them, from the line's UTC time. */
function microsOf(time: string): bigint | undefined {
  const m = TIME.exec(time);
  if (!m) return undefined;
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  const ms = Date.UTC(y, mo - 1, d, h, mi, s);
  const back = new Date(ms);
  if (Number.isNaN(ms) || back.getUTCFullYear() !== y || back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d
    || back.getUTCHours() !== h || back.getUTCMinutes() !== mi || back.getUTCSeconds() !== s) return undefined;
  return BigInt(ms / 1000) * 1_000_000n + BigInt(m[7]);
}

/** The line as written, or undefined when it is not one. Exactly the documented fields, each of its type. */
function readLine(text: string): Line | undefined {
  let v: Json;
  try {
    v = parseKeepingNumbers(text);
  } catch (err) {
    if (err instanceof SyntaxError) return undefined;
    throw err;
  }
  if (v === null || typeof v !== "object" || Array.isArray(v) || v instanceof Num) return undefined;
  const keys = Object.keys(v);
  if (keys.length !== LINE_FIELDS.length || !LINE_FIELDS.every((f) => Object.hasOwn(v, f))) return undefined;
  const { schema_version, org_id, seq, time, action, outcome, reason, actor_user_id, resource_type, resource_id, metadata, prev_hash, hash } = v;
  if (!(schema_version instanceof Num) || schema_version.text !== String(SCHEMA_VERSION)) return undefined;
  if (!(seq instanceof Num) || !/^[1-9][0-9]{0,18}$/.test(seq.text)) return undefined;
  if (typeof org_id !== "string" || !UUID.test(org_id) || !isUuidOrNull(actor_user_id) || !isUuidOrNull(resource_id)) return undefined;
  if (typeof time !== "string" || typeof action !== "string" || typeof outcome !== "string" || typeof resource_type !== "string") return undefined;
  if (reason !== null && typeof reason !== "string") return undefined;
  if (typeof hash !== "string" || !HEX_HASH.test(hash)) return undefined;
  if (prev_hash !== null && (typeof prev_hash !== "string" || !HEX_HASH.test(prev_hash))) return undefined;
  const micros = microsOf(time);
  if (micros === undefined) return undefined;
  // `reason` is a copy of metadata.reason for the reader; it is not hashed, so it must agree.
  const inMetadata = metadata !== null && typeof metadata === "object" && !Array.isArray(metadata) && !(metadata instanceof Num)
    && typeof metadata.reason === "string" ? metadata.reason : null;
  if (reason !== inMetadata) return undefined;
  return {
    orgId: org_id, seq: BigInt(seq.text), micros, action, outcome, actor: actor_user_id, resourceType: resource_type,
    resourceId: resource_id, metadata, prevHash: prev_hash, hash,
  };
}

/** audit_event_digest() of a line, given the hash it follows. */
function digestOf(l: Line, prevHash: string | null): string {
  const text = jsonbText([
    l.orgId, new Num(l.seq.toString()), l.actor, l.action, l.resourceType, l.resourceId, l.outcome, l.metadata, new Num(l.micros.toString()),
  ]);
  return createHash("sha256")
    .update(prevHash === null ? Buffer.alloc(0) : Buffer.from(prevHash, "hex"))
    .update(text, "utf8")
    .digest("hex");
}

export type VerifyResult =
  | { intact: true; count: number; first: bigint | null; last: bigint | null }
  | { intact: false; seq: bigint | null; line: number; reason: "hash" | "prev_hash" | "sequence" | "unreadable line" };

/**
 * Check an export: every line readable, `seq` rising by one, each `prev_hash` the previous
 * line's `hash`, and each `hash` recomputed. The first line of a partial export is trusted as the
 * start; a line with `seq` 1 has no `prev_hash`. The first line that fails is reported.
 */
export function verifyExport(content: string): VerifyResult {
  const lines = content.split("\n");
  if (lines.at(-1) === "") lines.pop();
  let prev: Line | undefined;
  let first: bigint | null = null;
  for (const [i, raw] of lines.entries()) {
    const l = readLine(raw.endsWith("\r") ? raw.slice(0, -1) : raw);
    const expected = prev ? prev.seq + 1n : null;
    if (!l) return { intact: false, seq: expected, line: i + 1, reason: "unreadable line" };
    if (prev && l.seq !== expected) return { intact: false, seq: l.seq, line: i + 1, reason: "sequence" };
    if (prev ? l.prevHash !== prev.hash : l.seq === 1n && l.prevHash !== null) {
      return { intact: false, seq: l.seq, line: i + 1, reason: "prev_hash" };
    }
    if (digestOf(l, l.prevHash) !== l.hash) return { intact: false, seq: l.seq, line: i + 1, reason: "hash" };
    first ??= l.seq;
    prev = l;
  }
  return { intact: true, count: lines.length, first, last: prev?.seq ?? null };
}

/** The one line `iam audit verify` prints. */
export function verifyMessage(r: VerifyResult): string {
  if (r.intact) return r.count === 0 ? "intact: 0 events" : `intact: ${String(r.count)} events, seq ${String(r.first)} to ${String(r.last)}`;
  return r.seq === null ? `broken at line ${String(r.line)}: ${r.reason}` : `broken at seq ${String(r.seq)}: ${r.reason}`;
}
