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
  "Referrer-Policy": "no-referrer",
});

const ESCAPES: Readonly<Record<string, string>> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" };

/** HTML-escapes a value for an element's text or a quoted attribute. */
export function escapeHtml(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ESCAPES[c]!);
}

/** A whole page. `title` is escaped here; `body` must already be safe HTML built with escapeHtml(). */
export function renderPage(title: string, body: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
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
