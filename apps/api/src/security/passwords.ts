import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { hash, parseOptions, verify, type Algorithm } from "@node-rs/argon2";

// eslint-disable-next-line @typescript-eslint/no-unsafe-enum-assignment -- @node-rs/argon2 declares Algorithm a const enum, which type stripping cannot read; 2 is its Argon2id
const ARGON2ID: Algorithm = 2;
const DEFAULT_BLOCKLIST_PATH = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "data",
  "password-blocklist.txt",
);

export type Argon2Params = { m: number; t: number; p: number };

export function loadBlocklist(filePath = DEFAULT_BLOCKLIST_PATH): ReadonlySet<string> {
  const raw = readFileSync(filePath, "utf8");
  const set = new Set<string>();
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.length >= 15) set.add(trimmed.toLowerCase());
  }
  return set;
}

export function validatePasswordPolicy(
  password: string,
  ctx: { email: string; slug: string; orgName: string },
  blocklist: ReadonlySet<string>,
): string | null {
  if (password.length < 15) return "Password must be at least 15 characters long.";
  if (password.length > 128) return "Password must be at most 128 characters long.";

  const lower = password.toLowerCase();
  if (blocklist.has(lower)) {
    return "Password is too common and appears on the breached-password blocklist.";
  }

  const localPart = ctx.email.split("@")[0]?.trim().toLowerCase() ?? "";
  if (localPart.length >= 2 && lower.includes(localPart)) {
    return "Password must not contain your email username.";
  }

  const slug = ctx.slug.trim().toLowerCase();
  if (slug.length >= 3 && lower.includes(slug)) {
    return "Password must not contain the organisation address.";
  }

  const orgName = ctx.orgName.trim().toLowerCase();
  if (orgName.length >= 2 && lower.includes(orgName)) {
    return "Password must not contain the organisation name.";
  }

  return null;
}

export async function hashPassword(password: string, params: Argon2Params): Promise<string> {
  return hash(password, {
    algorithm: ARGON2ID,
    memoryCost: params.m,
    timeCost: params.t,
    parallelism: params.p,
  });
}

export async function verifyPassword(storedHash: string, password: string): Promise<boolean> {
  try {
    return await verify(storedHash, password);
  } catch {
    return false;
  }
}

export function needsRehash(storedHash: string, params: Argon2Params): boolean {
  try {
    const parsed = parseOptions(storedHash);
    return (
      parsed.algorithm !== ARGON2ID ||
      parsed.memoryCost !== params.m ||
      parsed.timeCost !== params.t ||
      parsed.parallelism !== params.p
    );
  } catch {
    return true;
  }
}

export async function createDummyHash(params: Argon2Params): Promise<string> {
  return hashPassword("dummy-password-for-constant-time-login", params);
}
