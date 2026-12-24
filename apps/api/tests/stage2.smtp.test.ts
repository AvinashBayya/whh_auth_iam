// Stage 2 review, finding 9: email leaves the service over TLS with a verified certificate.
//
//  - Hosted mode: always. A configuration that asks for anything else stops the service at startup.
//  - Local mode: the same, unless SMTP_ALLOW_PLAINTEXT=true is set, which is logged as a warning
//    at startup.
//
// The mail server here is a stub on the loopback interface that records every line it is sent.
// It can offer no STARTTLS at all (what a relay without TLS looks like, and also what someone on
// the network path makes a good server look like by removing the offer), or offer STARTTLS with a
// certificate nobody trusts. The certificate is made for each run; no key is stored in the
// repository. Nothing leaves the machine.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync, sign, X509Certificate } from "node:crypto";
import net from "node:net";
import path from "node:path";
import { Writable } from "node:stream";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import nodemailer from "nodemailer";
import { ConfigError, loadConfig } from "../../../packages/core/src/config.ts";
import { buildApp } from "../src/app.ts";
import { pool } from "../src/db/tenant-db.ts";
import * as mail from "../src/email/mailer.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { makeTestEnv, must, testConfig } from "./helpers.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const SMTP_USER = "mailer-user";
const SMTP_PASS = "smtp-pass-for-tests-only-4471";
const TOKEN = "one-time-token-that-must-not-travel-in-clear-9f3c";

let blocklist: ReadonlySet<string>;
let dummyHash: string;

before(async () => {
  blocklist = loadBlocklist();
  dummyHash = await createDummyHash(testConfig().argon2);
});

after(async () => {
  await pool.end();
});

// ---------- a certificate nobody trusts, made for this run ----------

/** One DER element: tag, length, contents. */
function der(tag: number, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  const len = body.length < 0x80 ? [body.length] : body.length < 0x100 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...len]), body]);
}

/** A self-signed certificate for CN=localhost. node:crypto makes the key and the signature; this only arranges the fields. */
function selfSignedCertificate(): { key: string; cert: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const oid = (hex: string) => der(0x06, Buffer.from(hex, "hex"));
  const ecdsaWithSha256 = der(0x30, oid("2a8648ce3d040302"));
  const name = der(0x30, der(0x31, der(0x30, oid("550403"), der(0x0c, Buffer.from("localhost")))));
  const utcTime = (d: Date) => der(0x17, Buffer.from(`${d.toISOString().replace(/[-:T]/g, "").slice(2, 14)}Z`));
  const now = Date.now();
  const tbs = der(0x30,
    der(0x02, Buffer.from([0x01])),
    ecdsaWithSha256,
    name,
    der(0x30, utcTime(new Date(now - 86_400_000)), utcTime(new Date(now + 86_400_000))),
    name,
    publicKey.export({ type: "spki", format: "der" }),
  );
  const certificate = der(0x30, tbs, ecdsaWithSha256, der(0x03, Buffer.from([0x00]), sign("sha256", tbs, privateKey)));
  const cert = `-----BEGIN CERTIFICATE-----\n${must(certificate.toString("base64").match(/.{1,64}/g)).join("\n")}\n-----END CERTIFICATE-----\n`;
  // It is a well-formed certificate, correctly signed with its own key. So when a client turns
  // it down, the reason is that nobody vouches for it, not that it is broken.
  assert.equal(new X509Certificate(cert).verify(publicKey), true);
  return { key: privateKey.export({ type: "pkcs8", format: "pem" }) as string, cert };
}

// ---------- the stub mail server ----------

type Stub = {
  port: number;
  /** Every line received, marked with how it arrived: "plain: ..." or "tls: ...". */
  lines: string[];
  close(): Promise<void>;
};

async function smtpStub(startTls?: { key: string; cert: string }): Promise<Stub> {
  const lines: string[] = [];
  const sockets = new Set<net.Socket>();
  const context = startTls ? tls.createSecureContext(startTls) : null;

  const speak = (sock: net.Socket, how: "plain" | "tls"): void => {
    let buffered = "";
    let inMessage = false;
    const onData = (chunk: Buffer): void => {
      buffered += chunk.toString("utf8");
      for (let at = buffered.indexOf("\r\n"); at >= 0; at = buffered.indexOf("\r\n")) {
        const line = buffered.slice(0, at);
        buffered = buffered.slice(at + 2);
        lines.push(`${how}: ${line}`);
        if (inMessage) {
          if (line === ".") { inMessage = false; sock.write("250 accepted\r\n"); }
          continue;
        }
        const verb = line.split(" ")[0].toUpperCase();
        if (verb === "EHLO") {
          sock.write(`250-stub\r\n${context && how === "plain" ? "250-STARTTLS\r\n" : ""}250 AUTH PLAIN\r\n`);
        } else if (verb === "STARTTLS" && context && how === "plain") {
          sock.write("220 ready\r\n");
          sock.off("data", onData);
          const secure = new tls.TLSSocket(sock, { isServer: true, secureContext: context });
          secure.on("error", () => { /* the client walked away: expected */ });
          speak(secure, "tls");
          return;
        } else if (verb === "AUTH") {
          sock.write("235 ok\r\n");
        } else if (verb === "MAIL" || verb === "RCPT") {
          sock.write("250 ok\r\n");
        } else if (verb === "DATA") {
          inMessage = true;
          sock.write("354 go on\r\n");
        } else if (verb === "QUIT") {
          sock.write("221 bye\r\n");
          sock.end();
        } else {
          sock.write("502 not implemented\r\n");
        }
      }
    };
    sock.on("data", onData);
    sock.on("error", () => { /* a client that hangs up is expected here */ });
  };

  const server = net.createServer((sock) => {
    sockets.add(sock);
    sock.on("close", () => sockets.delete(sock));
    sock.write("220 stub ESMTP\r\n");
    speak(sock, "plain");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: (server.address() as net.AddressInfo).port,
    lines,
    close: () => new Promise<void>((resolve) => {
      for (const s of sockets) s.destroy();
      server.close(() => { resolve(); });
    }),
  };
}

const smtpEnv = (port: number, more: Record<string, string> = {}) => makeTestEnv({
  EMAIL_PROVIDER: "smtp", SMTP_HOST: "127.0.0.1", SMTP_PORT: String(port), SMTP_USER, SMTP_PASS, ...more,
});

/**
 * Everything the stub received, as one text. A mail body is sent quoted-printable, which breaks
 * long lines with a trailing "="; those breaks are undone so that a search finds what was sent.
 */
const received = (stub: Stub, how?: "plain" | "tls"): string =>
  stub.lines.filter((l) => !how || l.startsWith(`${how}: `)).map((l) => l.slice(l.indexOf(": ") + 2)).join("\n").replace(/=\n/g, "");

/** What must never be seen on a connection that is not encrypted. */
function assertNothingSentInClear(stub: Stub): void {
  const clear = stub.lines.filter((l) => l.startsWith("plain: ")).map((l) => l.slice(7));
  for (const line of clear) {
    assert.match(line, /^(EHLO |STARTTLS$|QUIT$)/, `sent without encryption: ${line.slice(0, 20)}`);
  }
  const everything = received(stub);
  assert.equal(everything.includes(TOKEN), false, "the one-time link did not leave the service");
  assert.equal(everything.includes(Buffer.from(`\0${SMTP_USER}\0${SMTP_PASS}`).toString("base64")), false, "the SMTP password did not leave the service");
}

// ---------- the tests ----------

test("smtp 1: a mail server that offers no TLS gets nothing: no login, no message, no link", { timeout: 60_000 }, async () => {
  const stub = await smtpStub();
  try {
    for (const mode of ["hosted", "local"]) {
      const mailer = mail.createMailer(loadConfig(smtpEnv(stub.port, { DEPLOYMENT_MODE: mode })));
      await assert.rejects(mailer.sendPasswordReset("owner@example.test", "acme", TOKEN), `${mode}: the email must not be sent`);
      assertNothingSentInClear(stub);
    }
    assert.ok(stub.lines.some((l) => l.startsWith("plain: EHLO ")), "the stub was reached");
  } finally {
    await stub.close();
  }
});

test("smtp 2: a certificate nobody vouches for is refused, even if NODE_TLS_REJECT_UNAUTHORIZED=0 is set", { timeout: 60_000 }, async () => {
  const stub = await smtpStub(selfSignedCertificate());
  const before = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  try {
    // The fixture works: a client that does not verify gets through, over TLS.
    const careless = nodemailer.createTransport({
      host: "127.0.0.1", port: stub.port, secure: false, requireTLS: true, tls: { rejectUnauthorized: false },
      auth: { user: "control", pass: "control" },
    });
    await careless.sendMail({ from: "a@example.test", to: "b@example.test", subject: "control", text: "control" });
    assert.ok(stub.lines.some((l) => l.startsWith("tls: MAIL FROM")), "the stub's TLS works");
    stub.lines.length = 0;

    // The service's own mailer does verify, whatever the process environment says.
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
    const modes: Array<Record<string, string>> = [
      { DEPLOYMENT_MODE: "hosted" }, { DEPLOYMENT_MODE: "local" }, { DEPLOYMENT_MODE: "local", SMTP_ALLOW_PLAINTEXT: "true" },
    ];
    for (const env of modes) {
      const mailer = mail.createMailer(loadConfig(smtpEnv(stub.port, env)));
      await assert.rejects(
        mailer.sendPasswordReset("owner@example.test", "acme", TOKEN),
        (err: Error & { code?: string }) => /self[- ]signed/i.test(err.message) || err.code === "DEPTH_ZERO_SELF_SIGNED_CERT",
        `${JSON.stringify(env)}: an unverified certificate must end the attempt`,
      );
      assertNothingSentInClear(stub);
      assert.equal(stub.lines.some((l) => l.startsWith("tls: ")), false, "and nothing was sent inside the unverified TLS session");
    }
  } finally {
    if (before === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED; else process.env.NODE_TLS_REJECT_UNAUTHORIZED = before;
    await stub.close();
  }
});

test("smtp 3: hosted mode has no way to allow plain SMTP: the service refuses to start", { timeout: 90_000 }, () => {
  const env = smtpEnv(2525, { DEPLOYMENT_MODE: "hosted", SMTP_ALLOW_PLAINTEXT: "true", PORT: "39417" });
  assert.throws(() => loadConfig(env), (err: unknown) => err instanceof ConfigError && /SMTP_ALLOW_PLAINTEXT/.test(err.message));
  // Whatever the mail provider is set to.
  assert.throws(() => loadConfig({ ...env, EMAIL_PROVIDER: "console" }), /SMTP_ALLOW_PLAINTEXT/);
  // Only true and false are values. Anything else is a mistake, not a "no".
  assert.throws(() => loadConfig(smtpEnv(2525, { DEPLOYMENT_MODE: "local", SMTP_ALLOW_PLAINTEXT: "yes" })), /SMTP_ALLOW_PLAINTEXT/);
  assert.doesNotThrow(() => loadConfig(smtpEnv(2525, { DEPLOYMENT_MODE: "hosted", SMTP_ALLOW_PLAINTEXT: "false" })));

  // The real server process, as it would be started.
  const childEnv: Record<string, string> = {};
  for (const [k, v] of Object.entries({ ...process.env, ...env })) if (v !== undefined) childEnv[k] = v;
  const run = spawnSync(process.execPath, [path.join(ROOT, "apps", "api", "src", "server.ts")], { cwd: ROOT, env: childEnv, encoding: "utf8", timeout: 30_000 });
  assert.equal(run.status, 1, `the server must exit with an error, not run (status ${String(run.status)}, signal ${String(run.signal)})`);
  assert.match(run.stderr, /SMTP_ALLOW_PLAINTEXT/);
  assert.equal(run.stderr.includes(SMTP_PASS), false, "the refusal does not print the SMTP password");
  assert.equal(run.stdout.includes("listening"), false);
});

test("smtp 4: local mode sends over plain SMTP only with SMTP_ALLOW_PLAINTEXT=true, and says so in a warning at startup", { timeout: 60_000 }, async () => {
  const stub = await smtpStub();
  const startupLog = async (cfg: ReturnType<typeof loadConfig>): Promise<Array<Record<string, unknown>>> => {
    const chunks: string[] = [];
    const app = await buildApp({ config: cfg, blocklist, dummyHash, logStream: new Writable({ write(c, _e, cb) { chunks.push(String(c)); cb(); } }) });
    await app.ready();
    await app.close();
    return chunks.join("").split("\n").filter(Boolean).map((l) => JSON.parse(l) as Record<string, unknown>);
  };
  const aboutPlainSmtp = (l: Record<string, unknown>) => l.level === 40 && /SMTP_ALLOW_PLAINTEXT/.test(String(l.msg));
  try {
    // Without the setting: no warning, and nothing is sent (smtp 1 shows the refusal in full).
    const strict = loadConfig(smtpEnv(stub.port, { DEPLOYMENT_MODE: "local" }));
    assert.equal(strict.warnings.some((w) => /SMTP_ALLOW_PLAINTEXT/.test(w)), false);
    assert.equal((await startupLog(strict)).some(aboutPlainSmtp), false);

    // With it: one warning at warn level when the service starts, with no secret in it.
    const relaxed = loadConfig(smtpEnv(stub.port, { DEPLOYMENT_MODE: "local", SMTP_ALLOW_PLAINTEXT: "true" }));
    assert.equal(relaxed.warnings.filter((w) => /SMTP_ALLOW_PLAINTEXT/.test(w)).length, 1);
    const log = await startupLog(relaxed);
    assert.equal(log.filter(aboutPlainSmtp).length, 1, "one warning at startup");
    assert.equal(JSON.stringify(log).includes(SMTP_PASS), false);

    // And the email is delivered, in clear, as the operator asked.
    await mail.createMailer(relaxed).sendPasswordReset("owner@example.test", "acme", TOKEN);
    assert.ok(stub.lines.some((l) => l.startsWith("plain: MAIL FROM")));
    assert.ok(received(stub, "plain").includes(TOKEN), "the message arrived");
  } finally {
    await stub.close();
  }
});

test("smtp 5: port 465 is TLS from the first byte; every other port must upgrade first", () => {
  const options = (port: number, more: Record<string, string> = {}) => mail.smtpTransportOptions(loadConfig(smtpEnv(port, more)));
  for (const port of [25, 587, 2525]) {
    const o = options(port);
    assert.deepEqual([o.secure, o.requireTLS, o.tls.rejectUnauthorized], [false, true, true], `port ${String(port)}`);
  }
  assert.deepEqual([options(465).secure, options(465).tls.rejectUnauthorized], [true, true]);
  // Allowing plain SMTP never switches certificate checking off, and never downgrades port 465.
  const relaxed = { DEPLOYMENT_MODE: "local", SMTP_ALLOW_PLAINTEXT: "true" };
  assert.deepEqual([options(587, relaxed).requireTLS, options(587, relaxed).tls.rejectUnauthorized], [false, true]);
  assert.deepEqual([options(465, relaxed).secure, options(465, relaxed).tls.rejectUnauthorized], [true, true]);
});
