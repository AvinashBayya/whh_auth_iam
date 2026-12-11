import nodemailer from "nodemailer";
import type { AppConfig } from "../../../../packages/core/src/config.ts";

export interface Mailer {
  sendVerification(to: string, slug: string, token: string): Promise<void>;
  sendInvitation(to: string, slug: string, orgName: string, role: string, token: string): Promise<void>;
}

export function buildActionLink(webOrigin: string, slug: string, action: "verify" | "accept", token: string): string {
  return `${webOrigin}/t/${encodeURIComponent(slug)}/${action}#token=${encodeURIComponent(token)}`;
}

export function createMailer(cfg: AppConfig): Mailer {
  const logLinksInConsole = cfg.nodeEnv === "development";

  if (cfg.email.provider === "smtp") {
    const smtp = cfg.email.smtp!;
    const transport = nodemailer.createTransport({
      host: smtp.host,
      port: smtp.port,
      secure: smtp.port === 465,
      auth: { user: smtp.user, pass: smtp.pass },
    });
    return {
      async sendVerification(to, slug, token) {
        const link = buildActionLink(cfg.origins.web, slug, "verify", token);
        await transport.sendMail({
          from: cfg.email.from,
          to,
          subject: "Verify your email address",
          text: `Verify your organisation account and set your password:\n\n${link}\n\nThis link expires in 24 hours.`,
        });
      },
      async sendInvitation(to, slug, orgName, role, token) {
        const link = buildActionLink(cfg.origins.web, slug, "accept", token);
        await transport.sendMail({
          from: cfg.email.from,
          to,
          subject: `Invitation to join ${orgName}`,
          text: `You have been invited to join ${orgName} as ${role}.\n\nAccept the invitation and set your password:\n\n${link}\n\nThis link expires in 7 days.`,
        });
      },
    };
  }

  return {
    async sendVerification(_to, slug, token) {
      if (logLinksInConsole) {
        const link = buildActionLink(cfg.origins.web, slug, "verify", token);
        console.log(`[mail:console] verification link: ${link}`);
      }
    },
    async sendInvitation(_to, slug, orgName, role, token) {
      if (logLinksInConsole) {
        const link = buildActionLink(cfg.origins.web, slug, "accept", token);
        console.log(`[mail:console] invitation link (${orgName}, ${role}): ${link}`);
      }
    },
  };
}
