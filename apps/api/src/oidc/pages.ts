// The HTML pages of product sign-in: the library's error page, its sign-out pages, and (build item
// 5) the sign-in pages. docs/api/stage-3-contract.md section 5.
//
// Server-rendered, no JavaScript and no outside resource. Every value shown goes through
// escapeHtml(), the only escaping function of the pages.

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

const ESCAPES: Readonly<Record<string, string>> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" };

/** HTML-escapes a value for an element's text or a quoted attribute. */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => ESCAPES[c]);
}

/** A whole page. `title` is escaped here; `body` must already be safe HTML built with escapeHtml(). */
export function renderPage(title: string, body: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<link rel="stylesheet" href="/signin/style.css">
</head>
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
</form>`);
}

/** Section 5.4. One form: a one-time code, or a recovery code. */
export function secondFactorPage(v: { uid: string; csrf: string; appName: string; org: string; error?: string }): string {
  return renderPage("Second factor", `${intro(v.appName)}${errorLine(v.error)}<form method="post" action="/interaction/${escapeHtml(v.uid)}/mfa">
${csrfField(v.csrf)}
<input type="hidden" name="org" value="${escapeHtml(v.org)}">
<label for="code">Code from your authenticator app</label>
<input type="text" id="code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}">
<label for="recovery_code">Or a recovery code</label>
<input type="text" id="recovery_code" name="recovery_code" autocomplete="off">
<button type="submit">Continue</button>
</form>`);
}

/** Section 5.5, first step. The password is asked for when this session's check is not fresh. */
export function enrollStartPage(v: { uid: string; csrf: string; appName: string; askPassword: boolean; error?: string }): string {
  const password = v.askPassword
    ? `<label for="password">Your password</label>\n<input type="password" id="password" name="password" autocomplete="current-password" required>\n`
    : "";
  return renderPage("Set up a second factor", `${intro(v.appName)}${errorLine(v.error)}<p>Your account needs a second factor: an authenticator app on your phone.</p>
<form method="post" action="/interaction/${escapeHtml(v.uid)}/enroll/start">
${csrfField(v.csrf)}
${password}<button type="submit">Set up</button>
</form>`);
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
