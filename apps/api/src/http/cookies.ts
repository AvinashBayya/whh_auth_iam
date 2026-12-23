import { createHmac, timingSafeEqual } from "node:crypto";

export function parseCookie(header: string | undefined, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) return part.slice(idx + 1).trim();
  }
  return undefined;
}

export function sessionCookieHeader(name: string, rawToken: string): string {
  return `${name}=${rawToken}; HttpOnly; Secure; SameSite=Lax; Path=/`;
}

/** Clears a cookie set by sessionCookieHeader() or mfaCookieHeader(): the session or the MFA cookie. */
export function clearCookieHeader(name: string): string {
  return `${name}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT`;
}

/** Holds the MFA challenge token between the password step and the second factor. */
export function mfaCookieHeader(name: string, rawToken: string, maxAgeSeconds: number): string {
  return `${name}=${rawToken}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${String(Math.max(1, Math.floor(maxAgeSeconds)))}`;
}

export function computeCsrfToken(csrfSecret: Buffer, sessionId: string): string {
  return createHmac("sha256", csrfSecret).update(sessionId).digest("base64url");
}

export function verifyCsrfToken(csrfSecret: Buffer, sessionId: string, submitted: unknown): boolean {
  if (typeof submitted !== "string" || !submitted.length) return false;
  const expected = Buffer.from(computeCsrfToken(csrfSecret, sessionId));
  const actual = Buffer.from(submitted);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}
