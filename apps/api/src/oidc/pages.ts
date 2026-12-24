// The HTML pages of product sign-in: the library's error page, its sign-out pages, and (build item
// 5) the sign-in pages. docs/api/stage-3-contract.md section 5.
//
// Server-rendered, no JavaScript and no outside resource. The one exception is the passkey pages,
// which load PASSKEY_SCRIPT (docs/api/stage-4a-contract.md section 2.9). Every value shown goes
// through escapeHtml(), the only escaping function of the pages.

/** The response headers of every page (section 5.1). */
export const PAGE_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  // Not no-referrer: under it a browser sends `Origin: null` with every form post (Fetch standard,
  // "append a request `Origin` header"), and every page post must carry the service's origin.
  // same-origin still sends nothing to any other site (decision 108).
  "Referrer-Policy": "same-origin",
});

/** The response headers of a passkey page: it may load this service's own script. */
export const PASSKEY_PAGE_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  ...PAGE_HEADERS,
  "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'",
});

const ESCAPES: Readonly<Record<string, string>> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" };

/** HTML-escapes a value for an element's text or a quoted attribute. */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => ESCAPES[c]);
}

/** A whole page. `title` is escaped here; `body` must already be safe HTML built with escapeHtml(). */
export function renderPage(title: string, body: string, head = ""): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<link rel="stylesheet" href="/signin/style.css">
${head}</head>
<body>
<main>
<h1>${escapeHtml(title)}</h1>
${body}
</main>
</body>
</html>
`;
}

/** The plain error page: a title and one escaped sentence, and no link built from the request (section 5.6). */
export function errorPage(title: string, sentence: string): string {
  return renderPage(title, `<p>${escapeHtml(sentence)}</p>`);
}

/** The one stylesheet of the pages (GET /signin/style.css). Plain; the console stage designs them. */
export const STYLESHEET = `body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#f5f6f8;color:#1f2328;margin:0}
main{max-width:26rem;margin:3rem auto;background:#fff;border:1px solid #d0d7de;border-radius:8px;padding:1.5rem 2rem}
h1{font-size:1.3rem;margin:0 0 1rem}
p{line-height:1.45}
label{display:block;margin:.8rem 0 .3rem;font-weight:600}
input[type=text],input[type=email],input[type=password]{width:100%;box-sizing:border-box;padding:.5rem;border:1px solid #d0d7de;border-radius:6px;font-size:1rem}
button{margin-top:1.2rem;padding:.55rem 1.2rem;border:0;border-radius:6px;background:#1f6feb;color:#fff;font-size:1rem;cursor:pointer}
.error{color:#cf222e;font-weight:600}
.secret,.codes{font-family:ui-monospace,monospace;font-size:1.05rem;word-break:break-all}
.codes{columns:2}
.qr svg{width:12rem;height:12rem}
.hint{color:#57606a;font-size:.9rem}
`;

/**
 * The one script (GET /signin/passkey.js). It asks the browser for a passkey, and posts what the
 * browser made in the form it was asked from. It decides nothing: the server verifies the result.
 */
export const PASSKEY_SCRIPT = `// Passkeys: give the form's options to the browser, and post the browser's answer with the form.
for (const form of document.querySelectorAll("form[data-passkey]")) {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const { options, passkey } = form.elements;
    form.querySelector("button").disabled = true;
    try {
      const asked = JSON.parse(options.value);
      const credential = form.dataset.passkey === "create"
        ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(asked) })
        : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(asked) });
      passkey.value = JSON.stringify(credential.toJSON());
    } catch {
      passkey.value = ""; // cancelled, or a browser without passkeys: the server shows the page's failure
    }
    form.submit();
  });
}
`;
const PASSKEY_SCRIPT_TAG = `<script src="/signin/passkey.js" defer></script>\n`;
/** The script's two fields. `options` has no name, so it is not sent back. */
const passkeyFields = (options: object): string =>
  `<input type="hidden" id="options" value="${escapeHtml(JSON.stringify(options))}">\n<input type="hidden" name="passkey">`;

const errorLine = (error: string | undefined): string => (error ? `<p class="error">${escapeHtml(error)}</p>\n` : "");
const csrfField = (csrf: string): string => `<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">`;
const intro = (appName: string): string => `<p>to continue to ${escapeHtml(appName)}</p>\n`;

/** Section 5.3. `org` is pre-filled from the request's org parameter, or kept from the last try. */
export function signInPage(v: { uid: string; csrf: string; appName: string; org: string; email: string; error?: string }): string {
  return renderPage("Sign in", `${intro(v.appName)}${errorLine(v.error)}<form method="post" action="/interaction/${escapeHtml(v.uid)}/login">
${csrfField(v.csrf)}
<label for="org">Organisation</label>
<input type="text" id="org" name="org" value="${escapeHtml(v.org)}" autocomplete="organization" required>
<label for="email">Email</label>
<input type="email" id="email" name="email" value="${escapeHtml(v.email)}" autocomplete="username" required>
<label for="password">Password</label>
<input type="password" id="password" name="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form>
<form method="post" action="/interaction/${escapeHtml(v.uid)}/passkey/start">
${csrfField(v.csrf)}
<p>Or without a password:</p>
<input type="text" name="org" value="${escapeHtml(v.org)}" title="Organisation" placeholder="Organisation" autocomplete="organization" required>
<button type="submit">Use a passkey</button>
</form>`);
}

/** Stage 4a contract section 6.2: a passkey page, where the browser signs in with a passkey the person picks. */
export function passkeySignInPage(v: { uid: string; csrf: string; appName: string; org: string; options: object }): string {
  return renderPage("Sign in with a passkey", `${intro(v.appName)}<p>Your browser will ask you for a passkey of ${escapeHtml(v.org)}.</p>
<form method="post" action="/interaction/${escapeHtml(v.uid)}/passkey" data-passkey="get">
${csrfField(v.csrf)}
<input type="hidden" name="org" value="${escapeHtml(v.org)}">
${passkeyFields(v.options)}
<button type="submit">Continue</button>
</form>`, PASSKEY_SCRIPT_TAG);
}

/**
 * Section 5.4, with what the account has (stage 4a contract section 6.1): a form for a passkey, which
 * makes it a passkey page, and a form for a one-time code or a recovery code.
 */
export function secondFactorPage(v: {
  uid: string; csrf: string; appName: string; org: string; methods: readonly string[]; passkeyOptions?: object; error?: string;
}): string {
  const form = (attribute: string, body: string) => `<form method="post" action="/interaction/${escapeHtml(v.uid)}/mfa"${attribute}>
${csrfField(v.csrf)}
<input type="hidden" name="org" value="${escapeHtml(v.org)}">
${body}
</form>`;
  const app = v.methods.includes("totp");
  const code = app ? `<label for="code">Code from your authenticator app</label>
<input type="text" id="code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}">
` : "";
  const recovery = v.methods.includes("recovery_code") ? `<label for="recovery_code">${app ? "Or a recovery code" : "Recovery code"}</label>
<input type="text" id="recovery_code" name="recovery_code" autocomplete="off">
` : "";
  const forms = [
    ...(v.passkeyOptions ? [form(` data-passkey="get"`, `${passkeyFields(v.passkeyOptions)}\n<button type="submit">Use a passkey</button>`)] : []),
    ...(code || recovery ? [form("", `${code}${recovery}<button type="submit">Continue</button>`)] : []),
  ];
  return renderPage("Second factor", `${intro(v.appName)}${errorLine(v.error)}${forms.join("\n")
    || "<p>None of your second factors can be used. Ask your organisation's administrator to reset them.</p>"}`,
  v.passkeyOptions ? PASSKEY_SCRIPT_TAG : "");
}

/**
 * Section 5.5, first step: the authenticator app, or a passkey (stage 4a contract section 6.1). The
 * password is asked for when this session's check is not fresh.
 */
export function enrollStartPage(v: { uid: string; csrf: string; appName: string; askPassword: boolean; error?: string }): string {
  const password = (id: string) => v.askPassword
    ? `<label for="${id}">Your password</label>\n<input type="password" id="${id}" name="password" autocomplete="current-password" required>\n`
    : "";
  return renderPage("Set up a second factor", `${intro(v.appName)}${errorLine(v.error)}<p>Your account needs a second factor: an authenticator app on your phone, or a passkey.</p>
<form method="post" action="/interaction/${escapeHtml(v.uid)}/enroll/start">
${csrfField(v.csrf)}
${password("password")}<button type="submit">Set up an authenticator app</button>
</form>
<form method="post" action="/interaction/${escapeHtml(v.uid)}/enroll/passkey/start">
${csrfField(v.csrf)}
<label for="name">Name for the passkey</label>
<input type="text" id="name" name="name" maxlength="64" placeholder="Passkey" autocomplete="off">
${password("passkey_password")}<button type="submit">Add a passkey</button>
</form>`);
}

/** Stage 4a contract section 6.1: a passkey page, where the browser makes the passkey. */
export function registerPasskeyPage(v: { action: string; csrf: string; name: string; options: object }): string {
  return renderPage("Add a passkey", `<p>Your browser will ask you to confirm with your fingerprint, face, PIN or security key.</p>
<form method="post" action="${escapeHtml(v.action)}" data-passkey="create">
${csrfField(v.csrf)}
<input type="hidden" name="name" value="${escapeHtml(v.name)}">
${passkeyFields(v.options)}
<button type="submit">Continue</button>
</form>`, PASSKEY_SCRIPT_TAG);
}

/** Section 5.5, second step: the secret as text and as a QR code (inline SVG made here), and the code. */
// `qrSvg` comes from the QR library (shapes only, no text from the request). After a wrong code the
// page is shown again without the secret: it was shown once, at the start.
export function enrollCodePage(v: { uid: string; csrf: string; appName: string; secret?: string; qrSvg?: string; error?: string }): string {
  const shown = v.secret !== undefined && v.qrSvg !== undefined
    ? `<p>Scan this code with your authenticator app, or type the key into it.</p>
<div class="qr">${v.qrSvg}</div>
<p class="secret">${escapeHtml(v.secret)}</p>
`
    : "";
  return renderPage("Set up a second factor", `${intro(v.appName)}${errorLine(v.error)}${shown}<form method="post" action="/interaction/${escapeHtml(v.uid)}/enroll/confirm">
${csrfField(v.csrf)}
<label for="code">The code the app shows</label>
<input type="text" id="code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required>
<button type="submit">Confirm</button>
</form>`);
}

/** The recovery codes, shown once. */
const recoveryCodes = (codes: readonly string[]): string =>
  `<p>Keep these codes somewhere safe. Each one works once, if you lose your phone. They are not shown again.</p>
<ul class="codes">${codes.map((c) => `<li>${escapeHtml(c)}</li>`).join("")}</ul>
`;

/** Section 5.5, last step: the recovery codes, or none when the user already had some (stage 4a contract section 2.8). */
export function enrolledPage(v: { uid: string; csrf: string; appName: string; codes: readonly string[] | null }): string {
  return renderPage(v.codes ? "Your recovery codes" : "Second factor added", `${intro(v.appName)}${v.codes ? recoveryCodes(v.codes) : "<p>The recovery codes you already have still work.</p>\n"}<form method="post" action="/interaction/${escapeHtml(v.uid)}/continue">
${csrfField(v.csrf)}
<button type="submit">Continue</button>
</form>`);
}
