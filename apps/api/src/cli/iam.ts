#!/usr/bin/env node
// The `iam` command. Every sub-command runs on the server, with the service's environment set.
//
//   iam bootstrap --org-name <name> --slug <slug> --email <owner email>
//   iam recover-owner --slug <slug> [--email <owner email>]
//   iam unlock-user --slug <slug> --email <email>
//   iam app …, iam keys …, iam prune     stage 3 operator commands (owner role; see their files)
import { loadConfig } from "../../../../packages/core/src/config.ts";
import { pool } from "../db/tenant-db.ts";
import { parseBootstrapArgs, runBootstrap } from "./bootstrap.ts";
import { parseRecoverOwnerArgs, runRecoverOwner } from "./recover-owner.ts";
import { parseUnlockUserArgs, runUnlockUser } from "./unlock-user.ts";
import { APP_USAGE, runAppCommand } from "./applications.ts";
import { KEYS_USAGE, runKeysCommand } from "./keys.ts";
import { runPruneCommand } from "./prune.ts";

const USAGE = `Usage:
  iam bootstrap --org-name <name> --slug <slug> --email <owner email>
  iam recover-owner --slug <slug> [--email <owner email>]
  iam unlock-user --slug <slug> --email <email>
${APP_USAGE.replace("Usage:\n", "")}
${KEYS_USAGE.replace("Usage:\n", "")}
  iam prune`;

async function main(argv: string[]): Promise<void> {
  const [command, ...rest] = argv;
  if (command === "bootstrap") {
    const cfg = loadConfig(process.env);
    const res = await runBootstrap(parseBootstrapArgs(rest), cfg.origins.web);
    console.log(`Organisation created (${res.tenantId}). Setup link:\n${res.setupLink}`);
    return;
  }
  if (command === "recover-owner") {
    const cfg = loadConfig(process.env);
    const res = await runRecoverOwner(parseRecoverOwnerArgs(rest), cfg);
    // The link is the only place the token ever appears. It is printed once, here, and not logged.
    console.log(
      `Second factor removed, sessions ended and the old password made unusable for ${res.ownerEmail}.\n` +
      `One-time setup link (valid until ${res.expiresAt.toISOString()}, usable once):\n${res.resetLink}\n` +
      "The owner sets a new password with it, signs in, and must set up an authenticator app before doing anything else.\n" +
      "If the link runs out unused, run this command again.",
    );
    return;
  }
  if (command === "unlock-user") {
    const cfg = loadConfig(process.env);
    const res = await runUnlockUser(parseUnlockUserArgs(rest), cfg);
    // The link is the only place the token ever appears. It is printed once, here, and not logged.
    console.log(
      `One-time password reset link for ${res.email} (valid until ${res.expiresAt.toISOString()}, usable once):\n${res.resetLink}\n` +
      "Nothing else was changed. The user sets a new password with it and still needs their second sign-in step.",
    );
    return;
  }
  // Stage 3 operator commands: one line of result (or a short list), or one line of error.
  const operator: Record<string, (args: string[], cfg: ReturnType<typeof loadConfig>) => Promise<string[]>> = {
    app: runAppCommand, keys: runKeysCommand, prune: runPruneCommand,
  };
  if (command !== undefined && Object.hasOwn(operator, command)) {
    for (const line of await operator[command]!(rest, loadConfig(process.env))) console.log(line);
    return;
  }
  throw new Error(USAGE);
}

main(process.argv.slice(2))
  .catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  })
  .finally(() => pool.end());
