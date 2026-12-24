import nodemailer from "nodemailer";
import type { AppConfig } from "../../../../packages/core/src/config.ts";

/** Stage 1 emails: each carries a one-time link. */
export interface Mailer {
  sendVerification(to: string, slug: string, token: string): Promise<void>;
  sendInvitation(to: string, slug: string, orgName: string, role: string, token: string): Promise<void>;
}

/**
 * Stage 2 emails. Only sendPasswordReset carries a link (and so a token). The others are
 * notifications: they tell the account holder that something security-relevant happened and
 * contain no secrets and no codes.
 */
export interface SecurityMailer {
  sendPasswordReset(to: string, slug: string, token: string): Promise<void>;
  sendMfaEnrolled(to: string, slug: string): Promise<void>;
  sendMfaRemoved(to: string, slug: string): Promise<void>;
  sendMfaReset(to: string, slug: string): Promise<void>;
  sendRecoveryCodeUsed(to: string, slug: string, remaining: number): Promise<void>;
  sendPasswordChanged(to: string, slug: string): Promise<void>;
  sendPasswordResetDone(to: string, slug: string): Promise<void>;
  /** `unlockRequired`: a link asked for by email will not help; an owner or admin has to unlock the account. */
  sendPasswordResetRequired(to: string, slug: string, unlockRequired: boolean): Promise<void>;
  sendPasswordKnown(to: string, slug: string): Promise<void>;
  /** To the active people who may unlock that colleague (contract section 7), when a colleague's password has been blocked. */
  sendAccountBlocked(to: string, slug: string, blockedEmail: string, unlockRequired: boolean): Promise<void>;
  /** In place of sendPasswordResetRequired(…, true), when nobody in the organisation may unlock the account. */
  sendOperatorUnlockRequired(to: string, slug: string): Promise<void>;
  // Stage 4a, contract section 2.12.
  sendPasskeyAdded(to: string, slug: string): Promise<void>;
  sendPasskeyRemoved(to: string, slug: string): Promise<void>;
  sendPasskeyDisabled(to: string, slug: string): Promise<void>;
  sendPasswordRemoved(to: string, slug: string, blockLifted: boolean): Promise<void>;
}

export type FullMailer = Mailer & SecurityMailer;

type LinkAction = "verify" | "accept" | "reset";

export function buildActionLink(webOrigin: string, slug: string, action: LinkAction, token: string): string {
  return `${webOrigin}/t/${encodeURIComponent(slug)}/${action}#token=${encodeURIComponent(token)}`;
}

type Message = { subject: string; text: string };

const CONTACT = "If this was not you, contact your organisation's administrator straight away.";

/** The wording of every email, in one place. None of the notifications takes a secret as input. */
export const messages = {
  verification: (link: string): Message => ({
    subject: "Verify your email address",
    text: `Verify your organisation account and set your password:\n\n${link}\n\nThis link expires in 24 hours.`,
  }),
  invitation: (orgName: string, role: string, link: string): Message => ({
    subject: `Invitation to join ${orgName}`,
    text: `You have been invited to join ${orgName} as ${role}.\n\nAccept the invitation and set your password:\n\n${link}\n\nThis link expires in 7 days.`,
  }),
  passwordReset: (link: string): Message => ({
    subject: "Reset your password",
    text: `Someone asked to reset the password for this account. To choose a new password, open:\n\n${link}\n\nThis link works once and expires in 30 minutes. If you did not ask for it, ignore this email: your password has not changed. Resetting the password does not remove your second sign-in step.`,
  }),
  mfaEnrolled: (): Message => ({
    subject: "An authenticator app was set up on your account",
    text: `An authenticator app was set up as a second sign-in step for your account. An app you used before no longer works. Passkeys and recovery codes you already had still do.\n\n${CONTACT}`,
  }),
  mfaRemoved: (): Message => ({
    subject: "The authenticator app was removed from your account",
    text: `The authenticator app was removed from your account. If it was your only second sign-in step, your recovery codes were removed too, and your account is now protected by its password only.\n\n${CONTACT}`,
  }),
  mfaReset: (): Message => ({
    subject: "An administrator reset your second sign-in step",
    text: `An administrator of your organisation removed every second sign-in step from your account: the authenticator app, passkeys and recovery codes. You have been signed out everywhere. If your organisation requires a second sign-in step, you will be asked to set one up the next time you sign in.\n\nIf your account has no password, choose "Forgot password" on the sign-in page to set one.\n\n${CONTACT}`,
  }),
  recoveryCodeUsed: (remaining: number): Message => ({
    subject: "A recovery code was used to sign in to your account",
    text: `A recovery code was used to sign in to your account. You have ${String(remaining)} recovery code${remaining === 1 ? "" : "s"} left.\n\n${CONTACT}`,
  }),
  passwordChanged: (): Message => ({
    subject: "Your password was changed",
    text: `The password for your account was changed, and your other sessions were signed out.\n\n${CONTACT}`,
  }),
  passwordResetDone: (): Message => ({
    subject: "Your password was reset",
    text: `The password for your account was reset using an emailed link, and you have been signed out everywhere. Your second sign-in step is unchanged.\n\n${CONTACT}`,
  }),
  passwordKnown: (signInPage: string): Message => ({
    subject: "Someone entered your password and got the second sign-in step wrong",
    text: `Someone entered the correct password for your account and then got the second sign-in step wrong. Nobody got in: the second sign-in step held.\n\nIf that was you mistyping a code, you need do nothing. If it was not you, someone else knows your password. Change it now: go to the sign-in page and choose "Forgot password":\n\n${signInPage}\n\nYou will not get this message again for 24 hours, even if it happens again. After 10 wrong codes in a row your password stops working until you reset it.\n\n${CONTACT}`,
  }),
  passwordResetRequired: (signInPage: string): Message => ({
    subject: "Your password no longer works: reset it to sign in",
    text: `Someone entered the correct password for your account and then got the second sign-in step wrong 10 times in a row. That means your password may be known to someone else, so it has stopped working. Nobody got in: the second sign-in step held.\n\nTo sign in again, set a new password. Go to the sign-in page and choose "Forgot password":\n\n${signInPage}\n\nYour second sign-in step is unchanged, and you will still need it. If the wrong codes were your own, the same steps apply.\n\n${CONTACT}`,
  }),
  unlockRequired: (): Message => ({
    subject: "Your password no longer works: ask for your account to be unlocked",
    text: `Someone entered the correct password for your account and then got the second sign-in step wrong, again and again: your password has now been blocked three times or more without a completed sign-in in between. Nobody got in: the second sign-in step held.\n\nWhoever is doing this seems to learn each new password, so "Forgot password" will no longer unblock the account. Ask an owner of your organisation to unlock it (an administrator can also do this if you are a member or an auditor). The people who are allowed to unlock your account have been told. You will then be emailed a link to set a new password.\n\nYour second sign-in step is unchanged, and you will still need it. If the wrong codes were your own, the same steps apply.`,
  }),
  passkeyAdded: (): Message => ({
    subject: "A passkey was added to your account",
    text: `A passkey was added to your account. It can now be used to sign in.\n\n${CONTACT}`,
  }),
  passkeyRemoved: (): Message => ({
    subject: "A passkey was removed from your account",
    text: `A passkey was removed from your account. It no longer signs you in, and the sessions that used it have been ended.\n\n${CONTACT}`,
  }),
  passkeyDisabled: (): Message => ({
    subject: "A passkey on your account was switched off",
    text: `A passkey on your account was used in a way that suggests someone may have copied it. That attempt was refused, the passkey no longer works, and every session that was signed in with it has been ended.\n\nRemove that passkey from your account and add a new one.\n\n${CONTACT}`,
  }),
  passwordRemoved: (blockLifted: boolean): Message => ({
    subject: "The password of your account was removed",
    text: `The password of your account was removed. You now sign in with a passkey, and your other sessions have been ended.${blockLifted
      ? " That password was blocked, because someone had entered it and then got the second sign-in step wrong too often. Since you confirmed the removal with a passkey, the block has been lifted."
      : ""}\n\nYou can set a password again at any time with "Forgot password".\n\n${CONTACT}`,
  }),
  /** As unlockRequired, when nobody in the organisation is allowed to unlock this account. */
  operatorUnlockRequired: (): Message => ({
    subject: "Your password no longer works: the operator of this service has to unlock your account",
    text: `Someone entered the correct password for your account and then got the second sign-in step wrong, again and again: your password has now been blocked three times or more without a completed sign-in in between. Nobody got in: the second sign-in step held.\n\nWhoever is doing this seems to learn each new password, so "Forgot password" will no longer unblock the account. Nobody in your organisation is allowed to unlock your account: that takes another owner, and there is none. Contact the operator of this service, that is, the people who run it for your organisation. They can unlock the account after making sure it is really you.\n\nIf the wrong codes were your own, the same steps apply.`,
  }),
  accountBlocked: (blockedEmail: string, unlockRequired: boolean, signInPage: string): Message => ({
    subject: unlockRequired
      ? `An account in your organisation needs you to unlock it: ${blockedEmail}`
      : `The password of an account in your organisation was blocked: ${blockedEmail}`,
    text: `You are getting this because you are allowed to unlock this account.\n\nSomeone entered the correct password for ${blockedEmail} and then got the second sign-in step wrong 10 times in a row. Nobody got in. The password has stopped working because it may be known to someone else.\n\n${unlockRequired
      ? `This has now happened three times or more without a completed sign-in in between, so the account holder can no longer unblock the account by email. Someone who is allowed to has to unlock it: you, or another person who got this email. The account holder cannot do it themselves. First make sure, by some other means than email, that it is really them asking. Unlocking sends them a link to set a new password; it does not change their second sign-in step.`
      : `The account holder can unblock it with "Forgot password" on the sign-in page. You need do nothing, but you may want to ask them whether the wrong codes were theirs. If this keeps happening, the third time will need you, or another person who got this email, to unlock the account.`}\n\n${signInPage}`,
  }),
};

/**
 * How the connection to the mail server is made (stage 2 review, finding 9).
 *
 *  - Port 465 is TLS from the first byte.
 *  - Any other port starts in clear and MUST be upgraded with STARTTLS before anything else is
 *    sent. If the server does not offer it, or someone on the network path has removed the
 *    offer, the attempt ends there: no login, no message.
 *  - Whenever TLS is used the certificate is verified. That is stated here, not left to the
 *    default, so NODE_TLS_REJECT_UNAUTHORIZED cannot switch it off.
 *  - `allowPlaintext` (local mode only, SMTP_ALLOW_PLAINTEXT=true) lifts the "must upgrade" rule
 *    and nothing else.
 */
export function smtpTransportOptions(cfg: AppConfig) {
  // eslint-disable-next-line @typescript-eslint/no-non-null-assertion -- loadConfig refuses EMAIL_PROVIDER=smtp without the SMTP settings
  const smtp = cfg.email.smtp!;
  const implicitTls = smtp.port === 465;
  return {
    host: smtp.host,
    port: smtp.port,
    secure: implicitTls,
    requireTLS: !implicitTls && !smtp.allowPlaintext,
    tls: { rejectUnauthorized: true, minVersion: "TLSv1.2" as const },
    auth: { user: smtp.user, pass: smtp.pass },
  };
}

export function createMailer(cfg: AppConfig): FullMailer {
  const link = (slug: string, action: LinkAction, token: string) => buildActionLink(cfg.origins.web, slug, action, token);

  let deliver: (to: string, m: Message, kind: string, devLink?: string) => Promise<void>;
  if (cfg.email.provider === "smtp") {
    const transport = nodemailer.createTransport(smtpTransportOptions(cfg));
    deliver = async (to, m) => {
      await transport.sendMail({ from: cfg.email.from, to, subject: m.subject, text: m.text });
    };
  } else {
    // The console provider prints one-time links in development only, so a link never reaches
    // the logs of a test run, a staging server or production.
    const dev = cfg.nodeEnv === "development";
    deliver = (_to, m, kind, devLink) => {
      if (dev) console.log(`[mail:console] ${kind}: ${devLink ?? m.subject}`);
      return Promise.resolve();
    };
  }

  return {
    async sendVerification(to, slug, token) {
      const l = link(slug, "verify", token);
      await deliver(to, messages.verification(l), "verification link", l);
    },
    async sendInvitation(to, slug, orgName, role, token) {
      const l = link(slug, "accept", token);
      await deliver(to, messages.invitation(orgName, role, l), `invitation link (${orgName}, ${role})`, l);
    },
    async sendPasswordReset(to, slug, token) {
      const l = link(slug, "reset", token);
      await deliver(to, messages.passwordReset(l), "password reset link", l);
    },
    sendMfaEnrolled: (to) => deliver(to, messages.mfaEnrolled(), "mfa enrolled"),
    sendMfaRemoved: (to) => deliver(to, messages.mfaRemoved(), "mfa removed"),
    sendMfaReset: (to) => deliver(to, messages.mfaReset(), "mfa reset by administrator"),
    sendRecoveryCodeUsed: (to, _slug, remaining) => deliver(to, messages.recoveryCodeUsed(remaining), "recovery code used"),
    sendPasswordChanged: (to) => deliver(to, messages.passwordChanged(), "password changed"),
    sendPasswordResetDone: (to) => deliver(to, messages.passwordResetDone(), "password reset done"),
    // The address of the organisation's sign-in page. No token: the user asks for a reset link themselves.
    sendPasswordResetRequired: (to, slug, unlockRequired) =>
      deliver(to, unlockRequired
        ? messages.unlockRequired()
        : messages.passwordResetRequired(`${cfg.origins.web}/t/${encodeURIComponent(slug)}/login`), "password reset required"),
    sendAccountBlocked: (to, slug, blockedEmail, unlockRequired) =>
      deliver(to, messages.accountBlocked(blockedEmail, unlockRequired, `${cfg.origins.web}/t/${encodeURIComponent(slug)}/login`), "account blocked"),
    sendOperatorUnlockRequired: (to) => deliver(to, messages.operatorUnlockRequired(), "operator unlock required"),
    sendPasskeyAdded: (to) => deliver(to, messages.passkeyAdded(), "passkey added"),
    sendPasskeyRemoved: (to) => deliver(to, messages.passkeyRemoved(), "passkey removed"),
    sendPasskeyDisabled: (to) => deliver(to, messages.passkeyDisabled(), "passkey disabled"),
    sendPasswordRemoved: (to, _slug, blockLifted) => deliver(to, messages.passwordRemoved(blockLifted), "password removed"),
    sendPasswordKnown: (to, slug) =>
      deliver(to, messages.passwordKnown(`${cfg.origins.web}/t/${encodeURIComponent(slug)}/login`), "password known"),
  };
}

/**
 * A mailer injected by a caller may implement the stage 1 emails only. Fill in the stage 2 ones
 * so the routes never have to check; a missing one is reported, not silently skipped.
 */
export function completeMailer(m: Mailer & Partial<SecurityMailer>, onMissing: (method: string) => void): FullMailer {
  const names: (keyof SecurityMailer)[] = [
    "sendPasswordReset", "sendMfaEnrolled", "sendMfaRemoved", "sendMfaReset",
    "sendRecoveryCodeUsed", "sendPasswordChanged", "sendPasswordResetDone", "sendPasswordResetRequired",
    "sendPasswordKnown", "sendAccountBlocked", "sendOperatorUnlockRequired", "sendPasskeyAdded", "sendPasskeyRemoved", "sendPasskeyDisabled",
    "sendPasswordRemoved",
  ];
  const filled: Partial<SecurityMailer> = {};
  for (const name of names) {
    const own = m[name];
    (filled as Record<string, unknown>)[name] = typeof own === "function"
      ? (own as (...a: unknown[]) => Promise<void>).bind(m)
      : () => { onMissing(name); return Promise.resolve(); };
  }
  return {
    sendVerification: (...a) => m.sendVerification(...a),
    sendInvitation: (...a) => m.sendInvitation(...a),
    ...(filled as SecurityMailer),
  };
}

type ErrorLog = { error: (obj: object, msg: string) => void };

/**
 * Send an email after the transaction has committed, without making the request wait for the
 * mail server and without letting a mail failure change the answer. The failure is logged with
 * the kind of email only: no address, no content.
 */
export function notify(log: ErrorLog, kind: string, send: () => Promise<void>): void {
  const failed = (err: unknown) => {
    log.error({ event: "mail.send_failed", mail: kind, err: { name: (err as { name?: unknown } | null | undefined)?.name } }, "email could not be sent");
  };
  try {
    void send().catch(failed);
  } catch (err) {
    failed(err);
  }
}
