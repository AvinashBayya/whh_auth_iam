// iam keys init | rotate | list: the keys that sign ID tokens (docs/api/stage-3-contract.md
// section 2.7). Owner role only (operator.ts).
//
// RS256, RSA 2048 bits, made with node:crypto. The private key is stored sealed (sealFor, purpose
// "signing-key", bound to the key's id) and is never printed, logged or audited. States:
//   next     published, not used yet
//   active   signs; exactly one
//   retired  published until published_until (24 hours after the rotation), then not
// The service reads the keys when it starts: a rotation reaches a running instance when it is
// restarted, and the command says so.
import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { sealFor } from "../../../../packages/core/src/secret-box.ts";
import { OperatorError, parseFlags, runOperatorCommand, type OperatorDb } from "./operator.ts";

const RETIRED_PUBLISHED_HOURS = 24;

type KeyRow = {
  id: string; kid: string; state: "next" | "active" | "retired"; created_at: Date;
  activated_at: Date | null; retired_at: Date | null; published_until: Date | null;
};

/** Make one key pair and store it in `state`. Returns its kid. */
async function makeKey(db: OperatorDb, cfg: AppConfig, state: "next" | "active"): Promise<string> {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 0x10001 });
  const id = randomUUID();
  const kid = randomBytes(16).toString("base64url");
  const jwk = publicKey.export({ format: "jwk" });
  const publicJwk = { kty: jwk.kty, n: jwk.n, e: jwk.e, kid, alg: "RS256", use: "sig" };
  const der = privateKey.export({ format: "der", type: "pkcs8" });
  const sealed = sealFor({
    masterKey: cfg.keys.byVersion[cfg.keys.activeVersion], keyVersion: cfg.keys.activeVersion,
    purpose: "signing-key", id, plaintext: der,
  });
  der.fill(0);
  await db.query(
    `INSERT INTO signing_keys (id, kid, public_jwk, private_ciphertext, private_nonce, key_version, state, activated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $7 = 'active' THEN now() END)`,
    [id, kid, JSON.stringify(publicJwk), sealed.ciphertext, sealed.nonce, sealed.keyVersion, state]);
  return kid;
}

/** Init and rotate wait for each other. */
const lockKeys = (db: OperatorDb) => db.query("LOCK TABLE signing_keys IN EXCLUSIVE MODE");

export const KEYS_USAGE = `Usage:
  iam keys init
  iam keys rotate
  iam keys list`;

/** `iam keys …`: returns the lines to print. Throws (OperatorError) with a one-line message on failure. */
export async function runKeysCommand(argv: string[], cfg: AppConfig): Promise<string[]> {
  const [sub, ...rest] = argv;

  if (sub === "init") {
    return runOperatorCommand(cfg, { action: "platform.key.init", resourceType: "signing_key", chain: "platform" }, async (db) => {
      parseFlags(rest, {});
      await lockKeys(db);
      if ((await db.query("SELECT 1 FROM signing_keys LIMIT 1")).rowCount) {
        throw new OperatorError("keys_present", 'Signing keys exist already. Use "iam keys rotate" to replace the active one.');
      }
      const active = await makeKey(db, cfg, "active");
      const next = await makeKey(db, cfg, "next");
      return {
        lines: [`Signing keys made: ${active} (active), ${next} (next). Start or restart the service to use them.`],
        event: { action: "platform.key.init", resourceType: "signing_key", metadata: { kids: [active, next] } },
      };
    });
  }

  if (sub === "rotate") {
    return runOperatorCommand(cfg, { action: "platform.key.rotate", resourceType: "signing_key", chain: "platform" }, async (db) => {
      parseFlags(rest, {});
      await lockKeys(db);
      const rows = (await db.query<KeyRow>("SELECT id, kid, state FROM signing_keys WHERE state IN ('active', 'next')")).rows;
      const active = rows.find((r) => r.state === "active");
      const next = rows.find((r) => r.state === "next");
      if (!active || !next) {
        throw new OperatorError("no_active_key", 'There is no active and next key to rotate. Run "iam keys init" (first installation).');
      }
      await db.query(
        `UPDATE signing_keys SET state = 'retired', retired_at = now(), published_until = now() + make_interval(hours => $2)
          WHERE id = $1`, [active.id, RETIRED_PUBLISHED_HOURS]);
      await db.query("UPDATE signing_keys SET state = 'active', activated_at = now() WHERE id = $1", [next.id]);
      const newNext = await makeKey(db, cfg, "next");
      return {
        lines: [
          `Rotated: ${next.kid} now signs; ${active.kid} is retired and published for ${String(RETIRED_PUBLISHED_HOURS)} hours; ${newNext} is next. ` +
          `Restart every running instance within ${String(RETIRED_PUBLISHED_HOURS - 1)} hours: until it is restarted, an instance keeps signing with ${active.kid}.`,
        ],
        event: { action: "platform.key.rotate", resourceType: "signing_key", metadata: { old: active.kid, new: next.kid, next: newNext } },
      };
    });
  }

  if (sub === "list") {
    return runOperatorCommand(cfg, { action: "platform.key.list", resourceType: "signing_key", chain: "platform" }, async (db) => {
      parseFlags(rest, {});
      const rows = (await db.query<KeyRow>(
        `SELECT id, kid, state, created_at, activated_at, retired_at, published_until FROM signing_keys
          ORDER BY CASE state WHEN 'active' THEN 0 WHEN 'next' THEN 1 ELSE 2 END, created_at DESC`)).rows;
      const iso = (d: Date | null) => (d ? d.toISOString() : "-");
      const lines = rows.length === 0
        ? ['No signing keys. Run "iam keys init".']
        : rows.map((r) => [r.kid, r.state, `created ${iso(r.created_at)}`, `activated ${iso(r.activated_at)}`,
            `retired ${iso(r.retired_at)}`, `published until ${r.state === "retired" ? iso(r.published_until) : "-"}`].join("\t"));
      return { lines, event: { action: "platform.key.list", resourceType: "signing_key", metadata: { count: rows.length } } };
    });
  }

  throw new OperatorError("bad_arguments", KEYS_USAGE);
}
