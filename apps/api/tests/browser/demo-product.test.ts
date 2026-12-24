// Real browsers (Stage 4a brief, "Real browsers"; decision 125): a person signs in to the demo
// product on the service's pages and signs out, in Chromium and in Firefox, through Playwright.
// The service and the demo product listen on free ports of 127.0.0.1, as in stage3.demo.test.ts.
// The browsers do what a person's browser does: they keep the cookies, send Origin with each form,
// follow the redirects and enforce each page's Content-Security-Policy. Run: npm run test:browser.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import { createServer, type AddressInfo } from "node:net";
import pg from "pg";
import { chromium, firefox, type BrowserType, type Page } from "playwright";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { startDemo } from "../../../../examples/demo-product/server.ts";
import { runAppCommand } from "../../src/cli/applications.ts";
import { runKeysCommand } from "../../src/cli/keys.ts";
import { pool } from "../../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../../src/security/passwords.ts";
import { createOrg, loginSession, must, testConfig, type Org } from "../helpers.ts";
import { closeApps, makeApp, sess } from "../stage2.helpers.ts";

const appUrl = new URL(process.env.DATABASE_URL ?? "postgres://iam_app:iam_app_dev@127.0.0.1:5433/iam_test");
const ownerUrl = new URL(process.env.IAM_TEST_OWNER_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${appUrl.port}/postgres`);
ownerUrl.pathname = appUrl.pathname;
const owner = new pg.Client({ connectionString: ownerUrl.toString() });

async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((resolve) => s.listen(0, "127.0.0.1", resolve));
  const { port } = s.address() as AddressInfo;
  await new Promise<void>((resolve) => s.close(() => { resolve(); }));
  return port;
}

const DEMO = "demo-product";
const PASSWORD = "lantern-orchard-ferry-52";
let ISSUER: string;
let cfg: AppConfig;
let service: Awaited<ReturnType<typeof makeApp>> | undefined;
let demo: Awaited<ReturnType<typeof startDemo>> | undefined;
let demoUrl: string;
let org: Org;
let ownerId: string;

before(async () => {
  await owner.connect();
  const S = await freePort();
  ISSUER = `http://127.0.0.1:${String(S)}`;
  const env = { APP_ORIGIN: ISSUER, PORT: String(S), MIGRATION_DATABASE_URL: ownerUrl.toString() };
  cfg = testConfig(env);
  await runKeysCommand(["init"], cfg);
  service = await makeApp({ blocklist: loadBlocklist(), dummyHash: await createDummyHash(cfg.argon2) }, env);
  await service.app.listen({ port: S, host: "127.0.0.1" });

  const D = await freePort();
  demoUrl = `http://127.0.0.1:${String(D)}`;
  const lines = await runAppCommand(["create", "--key", DEMO, "--name", "Demo product", "--type", "web",
    "--redirect-uri", `${demoUrl}/callback`, "--post-logout-uri", `${demoUrl}/signed-out`], cfg);
  const secret = /: ([A-Za-z0-9_-]{43})$/.exec(lines.find((l) => /secret/i.test(l)) ?? "")?.[1] ?? "";
  assert.ok(secret, "the secret was printed once");
  await runAppCommand(["role", "add", "--app", DEMO, "--role", "viewer"], cfg);
  demo = await startDemo({ issuer: ISSUER, clientId: DEMO, clientSecret: secret, baseUrl: demoUrl, port: D });

  // An organisation that has the product; its owner holds the role "viewer" in it.
  org = await createOrg(service.app, service.sent, { slug: "browser-org", password: PASSWORD, mfaRequired: false });
  await runAppCommand(["enable", "--slug", org.slug, "--app", DEMO], cfg);
  const s = await loginSession(service.app, org.slug, org.ownerEmail, PASSWORD);
  ownerId = s.userId;
  const appId = (await owner.query<{ id: string }>("SELECT id FROM applications WHERE key = $1", [DEMO])).rows[0].id;
  const res = await service.app.inject({
    method: "PUT", url: `/users/${s.userId}/applications/${appId}/roles`, headers: sess(s), payload: { roles: ["viewer"], current_password: PASSWORD },
  });
  assert.equal(res.statusCode, 200, res.body);
});

after(async () => {
  await demo?.close();
  await closeApps();
  await owner.end();
  await pool.end();
});

/** A click that loads a page of `origin`; resolves once that page has loaded. */
async function clickTo(page: Page, origin: string, click: () => Promise<void>): Promise<void> {
  await Promise.all([page.waitForURL((u) => u.origin === origin), click()]);
}

for (const [name, kind] of [["Chromium", chromium], ["Firefox", firefox]] as Array<[string, BrowserType]>) {
  test(`${name}: a person signs in to the demo product on the service's pages, then signs out, and the service's sign-in ends too`, async () => {
    const browser = await kind.launch();
    try {
      const context = await browser.newContext();
      const page = await context.newPage();
      // Anything a page's script or its Content-Security-Policy would complain about. Firefox also
      // asks for /favicon.ico by itself, which the pages' policy (default-src 'none') refuses, as
      // intended; that refusal of the browser's own request is left out.
      const complaints: string[] = [];
      const browserOwn = (text: string): boolean => text.includes("/favicon.ico") && text.includes("FaviconLoader.sys.mjs");
      page.on("pageerror", (e) => { complaints.push(e.message); });
      page.on("console", (m) => { if (m.type() === "error" && !browserOwn(m.text())) complaints.push(m.text()); });

      await page.goto(`${demoUrl}/`);
      assert.equal(await page.title(), "Demo product");
      await clickTo(page, ISSUER, () => page.getByRole("link", { name: "Sign in", exact: true }).click());
      assert.equal(await page.title(), "Sign in");
      await page.getByLabel("Organisation").fill(org.slug);
      await page.getByLabel("Email").fill(org.ownerEmail);
      await page.getByLabel("Password").fill(PASSWORD);
      await clickTo(page, new URL(demoUrl).origin, () => page.getByRole("button", { name: "Sign in" }).click());
      assert.equal(await page.title(), "Signed in");
      assert.deepEqual([await page.locator("#sub").textContent(), await page.locator("#org_slug").textContent(), await page.locator("#roles").textContent()],
        [ownerId, org.slug, "viewer"]);
      const sid = must((await context.cookies(ISSUER)).find((c) => c.name === cfg.session.cookieName)).value;
      assert.equal((await must(service).app.inject({ method: "GET", url: "/me", headers: { cookie: `${cfg.session.cookieName}=${sid}` } })).statusCode, 200);

      // Sign out: the product sends the browser to the service, which asks, ends its own sign-in
      // and sends the browser back.
      await clickTo(page, ISSUER, () => page.getByRole("button", { name: "Sign out" }).click());
      assert.equal(await page.title(), "Sign out");
      assert.equal(await page.getByText("Sign out of Demo product?").count(), 1);
      await clickTo(page, new URL(demoUrl).origin, () => page.getByRole("button", { name: "Sign out" }).click());
      assert.equal(await page.title(), "Signed out");
      assert.equal(await page.getByText("You are signed out.").count(), 1, "the state came back");
      assert.equal((await must(service).app.inject({ method: "GET", url: "/me", headers: { cookie: `${cfg.session.cookieName}=${sid}` } })).statusCode, 401);

      // Signing in again asks for the password again.
      await page.goto(`${demoUrl}/login`);
      assert.equal(new URL(page.url()).origin, ISSUER);
      assert.equal(await page.title(), "Sign in");
      assert.deepEqual(complaints, []);
    } finally {
      await browser.close();
    }
  });
}
