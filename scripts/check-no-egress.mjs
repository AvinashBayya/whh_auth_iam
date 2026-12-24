// "No outside calls" check. The service must run on a client's own server with no internet, so
// shipped source may not reach out to the network unless a line is explicitly approved.
//
// Scans apps/*/src and packages/*/src for network-capable imports, fetch() and absolute URLs, and
// checks runtime dependencies against an allowlist. To approve a line, end it with
//   // egress-ok: <reason>
// This is a static check. A runtime test (install with the network unplugged) comes with the
// offline installer.
import { readdir, readFile, stat } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
// Every runtime dependency is listed here with the reason it is allowed. Adding one is a decision.
const ALLOWED_DEPENDENCIES = {
  "@simplewebauthn/server": "WebAuthn verification for passkeys (stage 4a brief, rule 1; pinned 14.2.1, MIT). It can fetch in two places, and neither is reached: certificate revocation lists, only for an attestation with certificates, and every attestation format but `none` is refused before it verifies (apps/api/src/security/passkeys.ts); and the FIDO metadata service, only after MetadataService.initialize(), which nothing calls",
  "@node-rs/argon2": "Argon2id password hashing (native binding, offline-installable)",
  fastify: "HTTP server framework",
  "fastify-type-provider-zod": "Zod schema validation integration for Fastify",
  nodemailer: "Outbound email delivery over SMTP in hosted mode (or configured local SMTP)",
  "oidc-provider": "OpenID Connect protocol (stage 3, rule 13; pinned 9.16.1, MIT, OpenID Certified). It can fetch client-supplied addresses (jwks_uri, sector_identifier_uri, request_uri); its fetch setting is a function that refuses every call, and nothing it could fetch is ever configured (apps/api/src/oidc/provider.ts)",
  pg: "PostgreSQL driver; connects only to the configured database",
  uqr: "QR code of the authenticator secret on the enrollment page, made on the server as inline SVG (stage 3 brief: one small permissive dependency; pinned 0.1.3, MIT, no dependencies, no network code). The secret never leaves the service",
  zod: "Request and input schema validation",
};
const RULES = [
  [/\bfrom\s+["'](node:)?(http|https|http2|net|tls|dns|dgram)["']/, "imports a network module"],
  [/\b(require|import)\s*\(\s*["'](node:)?(http|https|http2|net|tls|dns|dgram)["']\s*\)/, "loads a network module"],
  [/\bfetch\s*\(/, "calls fetch()"],
  [/\b(XMLHttpRequest|WebSocket|EventSource)\b/, "uses a browser network API"],
  [/["'`](https?|wss?):\/\/[^"'`\s]+/, "contains an absolute URL"],
];

async function walk(dir, out = []) {
  for (const name of await readdir(dir).catch(() => [])) {
    if (name === "node_modules" || name.startsWith(".")) continue;
    const p = path.join(dir, name);
    if ((await stat(p)).isDirectory()) await walk(p, out);
    else if (/\.(mjs|cjs|js|ts|tsx|jsx|html|css)$/.test(name)) out.push(p);
  }
  return out;
}

const problems = [];
const files = [];
for (const group of ["apps", "packages"]) {
  for (const pkg of await readdir(path.join(root, group)).catch(() => [])) {
    await walk(path.join(root, group, pkg, "src"), files);
  }
}
for (const file of files) {
  const lines = (await readFile(file, "utf8")).split("\n");
  lines.forEach((line, i) => {
    if (/\/\/\s*egress-ok:\s*\S/.test(line)) return;
    for (const [re, why] of RULES) {
      if (re.test(line)) problems.push(`${path.relative(root, file)}:${i + 1} ${why}`);
    }
  });
}
const pkg = JSON.parse(await readFile(path.join(root, "package.json"), "utf8"));
for (const dep of Object.keys(pkg.dependencies ?? {})) {
  if (!ALLOWED_DEPENDENCIES[dep]) problems.push(`package.json: runtime dependency "${dep}" is not on the allowlist in scripts/check-no-egress.mjs`);
}

if (problems.length) {
  console.error("NO-OUTSIDE-CALLS CHECK FAILED\n" + problems.map((p) => ` - ${p}`).join("\n"));
  process.exit(1);
}
console.log(`NO-OUTSIDE-CALLS CHECK PASSED (${files.length} source files, ${Object.keys(pkg.dependencies ?? {}).length} runtime dependency)`);
