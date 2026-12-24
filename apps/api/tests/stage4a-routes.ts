// The routes added in stage 4a, written out by hand: a test never takes this list from the code it
// tests. It is grown with each build item that adds a route.
//
// They need a real browser, so stage1.followup.test.ts's tour leaves them out, and
// browser/passkeys.test.ts makes the same two checks over its own run: every route here answers
// with success at least once, and is in the log that its scan reads.

export const STAGE4A_ROUTES: readonly string[] = [
  // Adding a passkey (contract section 3), and on the enrollment page (section 6.1).
  "GET /me/mfa/passkeys",
  "POST /me/mfa/passkeys/options",
  "POST /me/mfa/passkeys",
  "GET /signin/passkey.js",
  "POST /interaction/:uid/enroll/passkey/start",
  "POST /interaction/:uid/enroll/passkey",
  // A passkey as the second factor, and at step-up (section 4).
  "POST /t/:slug/auth/mfa/options",
  "POST /auth/step-up/options",
  // Signing in with a passkey alone (section 6.2).
  "POST /interaction/:uid/passkey/start",
  "POST /interaction/:uid/passkey",
  // Accounts without a password (section 5).
  "DELETE /me/password",
  "POST /t/:slug/invitations/accept/options",
  // Managing passkeys, on the JSON API (section 3) and on the account pages (sections 6.3, 6.4).
  "PATCH /me/mfa/passkeys/:id",
  "DELETE /me/mfa/passkeys/:id",
  "GET /account/passkeys",
  "POST /account/passkeys/add",
  "POST /account/passkeys/register",
  "POST /account/passkeys/:id/rename",
  "POST /account/passkeys/:id/remove",
  "POST /account/password/remove",
  "POST /account/step-up",
];
