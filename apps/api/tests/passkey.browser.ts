// A person's real browser, for the passkey tests (Stage 4a, brief rule 2). Not a test file.
//
// Chromium through Playwright, with the browser's own virtual authenticator, set up through its
// DevTools protocol. The browser makes every WebAuthn response; nothing here, or in the tests,
// builds, edits or replays one by hand (CLAUDE.md rule 3). A test may ask the browser for other
// options than the service gave, and post what the browser made.
import assert from "node:assert/strict";
import type { Browser, BrowserContext, CDPSession, Page } from "playwright";
import { answered, seen } from "./stage2.helpers.ts";

export type Json = Record<string, unknown>;
/** What the browser's credential.toJSON() gives. */
export type Made = Json & { id: string; rawId: string; response: Json };

/** Every set of options and every response of the run, for the scan of the log and the audit trail. */
export const exchanged: Json[] = [];

/** Notes what a page posts and is answered, as makeApp() does for the JSON routes. */
function note(page: Page, cookies: Promise<void>[]): void {
  page.on("request", (r) => {
    if (r.method() !== "POST") return;
    for (const [name, value] of new URLSearchParams(r.postData() ?? "")) {
      if (name === "passkey" && value) exchanged.push(JSON.parse(value) as Json);
      if (name === "password") seen.passwords.add(value);
      if (name === "csrf") seen.tokens.add(value);
    }
  });
  page.on("response", (r) => {
    const { pathname, search } = new URL(r.url());
    answered.push({ method: r.request().method(), url: pathname + search, status: r.status() });
    cookies.push(r.headerValue("set-cookie").then((set) => {
      for (const line of set?.split("\n") ?? []) seen.cookies.add(line.split(";")[0].slice(line.indexOf("=") + 1));
    }));
  });
}

/** Runs in the page: what the service's own script does, and the browser's refusal by name. */
const IN_PAGE = `async ([kind, options]) => {
  const parse = kind === "create" ? "parseCreationOptionsFromJSON" : "parseRequestOptionsFromJSON";
  try {
    const credential = await navigator.credentials[kind]({ publicKey: PublicKeyCredential[parse](options) });
    return { made: credential.toJSON() };
  } catch (e) {
    return { refused: e.name };
  }
}`;

type Authenticator = { transport?: "internal" | "usb"; hasUserVerification?: boolean; isUserVerified?: boolean; defaultBackupEligibility?: boolean; defaultBackupState?: boolean };

/** One browser window with its own cookies and one virtual authenticator, on a page of the service. */
export class Device {
  readonly context: BrowserContext;
  readonly page: Page;
  readonly cdp: CDPSession;
  readonly authenticatorId: string;
  private readonly noted: Promise<void>[];
  private constructor(context: BrowserContext, page: Page, cdp: CDPSession, authenticatorId: string, noted: Promise<void>[]) {
    this.noted = noted;
    this.context = context;
    this.page = page;
    this.cdp = cdp;
    this.authenticatorId = authenticatorId;
  }

  static async open(browser: Browser, url: string, authenticator: Authenticator = {}): Promise<Device> {
    const context = await browser.newContext();
    const page = await context.newPage();
    const noted: Promise<void>[] = [];
    note(page, noted);
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true,
        automaticPresenceSimulation: true, ...authenticator,
      },
    });
    await page.goto(url);
    return new Device(context, page, cdp, authenticatorId, noted);
  }

  private async ask(kind: "create" | "get", options: Json): Promise<{ made?: Made; refused?: string }> {
    const answer = await this.page.evaluate<{ made?: Made; refused?: string }>(`(${IN_PAGE})(${JSON.stringify([kind, options])})`);
    exchanged.push(options, ...(answer.made ? [answer.made] : []));
    return answer;
  }
  /** The browser makes a new passkey from the service's options. */
  async create(options: Json): Promise<Made> {
    const { made, refused } = await this.ask("create", options);
    assert.ok(made, `the browser refused: ${String(refused)}`);
    return made;
  }
  /** The browser signs with a passkey it has, for the service's options. */
  async get(options: Json): Promise<Made> {
    const { made, refused } = await this.ask("get", options);
    assert.ok(made, `the browser refused: ${String(refused)}`);
    return made;
  }
  /** This device's one passkey, copied to `other` as its provider or a thief might, with a count of its own. */
  async copyTo(other: Device, signCount: number): Promise<void> {
    const { credentials: [credential] } = await this.cdp.send("WebAuthn.getCredentials", { authenticatorId: this.authenticatorId });
    await other.cdp.send("WebAuthn.addCredential", { authenticatorId: other.authenticatorId, credential: { ...credential, signCount } });
  }
  /** Whether the authenticator recognises its user from now on. */
  async verifiesUser(yes: boolean): Promise<void> {
    await this.cdp.send("WebAuthn.setUserVerified", { authenticatorId: this.authenticatorId, isUserVerified: yes });
  }
  /** The name of the browser's own refusal. */
  async refusal(kind: "create" | "get", options: Json): Promise<string> {
    const { refused } = await this.ask(kind, options);
    assert.ok(refused, "the browser did it");
    return refused;
  }
  async close(): Promise<void> {
    await Promise.all(this.noted);
    await this.context.close();
  }
}
