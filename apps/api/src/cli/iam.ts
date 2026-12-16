#!/usr/bin/env node
// The `iam` command. Every sub-command runs on the server, with the service's environment set.
//
//   iam bootstrap --org-name <name> --slug <slug> --email <owner email>
//   iam recover-owner --slug <slug> [--email <owner email>]
import { loadConfig } from "../../../../packages/core/src/config.ts";
import { pool } from "../db/tenant-db.ts";
import { parseBootstrapArgs, runBootstrap } from "./bootstrap.ts";
import { parseRecoverOwnerArgs, runRecoverOwner } from "./recover-owner.ts";

const USAGE = `Usage:
  iam bootstrap --org-name <name> --slug <slug> --email <owner email>
  iam recover-owner --slug <slug> [--email <owner email>]`;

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
      `Second factor removed and sessions ended for ${res.ownerEmail}.\n` +
      `One-time setup link (valid until ${res.expiresAt.toISOString()}):\n${res.resetLink}\n` +
      "The owner sets a new password with it, signs in, and is asked to set up an authenticator app again.",
    );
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
