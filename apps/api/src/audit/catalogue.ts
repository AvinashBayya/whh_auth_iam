// The audit catalogue (docs/api/stage-3-contract.md section 9). Every audit action name the
// service writes, once, with the places it is written to. docs/events.md documents each one;
// acceptance test 28 fails if the two differ, or if a run writes a name that is not here.
//
// Names are frozen: a name may be added, never renamed, reused or given another meaning. New
// fields go in metadata, which the chain's digest already covers.
//
// The audit writers take only these names (AuditEvent in db/tenant-db.ts, the operator commands'
// events in cli/operator.ts, the protocol's log lines in oidc/protocol-audit.ts), so a name that
// is not here does not type-check.

/** Where an event is written: an organisation's chain, the operator chain, or the application log. */
export type Chain = "organisation" | "operator" | "log";

export const AUDIT_CATALOGUE = {
  // Stage 1
  "tenant.created": ["organisation"],
  "signup.verify": ["organisation"],
  "user.activated": ["organisation"],
  "auth.login.success": ["organisation"],
  "auth.login.failure": ["organisation", "log"],
  "auth.lockout": ["organisation"],
  "auth.logout": ["organisation"],
  "session.revoked": ["organisation"],
  "user.invited": ["organisation"],
  "user.invitation.cancelled": ["organisation"],
  // Stage 2
  "auth.step_up.required": ["organisation"],
  "auth.password.required": ["organisation"],
  "auth.password.confirm": ["organisation"],
  "mfa.totp.start": ["organisation"],
  "mfa.totp.confirm": ["organisation"],
  "mfa.totp.remove": ["organisation"],
  "auth.mfa.challenge": ["organisation"],
  "auth.mfa.verify": ["organisation", "log"],
  "mfa.recovery_code.used": ["organisation"],
  "auth.password.exposed": ["organisation"],
  "auth.password.reset_required": ["organisation"],
  "auth.step_up": ["organisation"],
  "mfa.recovery_codes.regenerate": ["organisation"],
  "auth.password.forgot": ["organisation", "log"],
  "auth.password.reset": ["organisation"],
  "auth.password.change": ["organisation"],
  "mfa.reset": ["organisation"],
  "user.unlock": ["organisation"],
  "owner.recover": ["organisation"],
  // Stage 3: the protocol
  "oidc.authorize": ["organisation", "log"],
  "oidc.token.issue": ["organisation", "log"],
  "oidc.token.refresh": ["organisation", "log"],
  "oidc.refresh.reuse": ["organisation"],
  "oidc.userinfo": ["organisation", "log"],
  "oidc.logout": ["organisation", "log"],
  "oidc.client_auth": ["log"],
  // Stage 3: products and roles
  "application.role.grant": ["organisation"],
  "application.role.revoke": ["organisation"],
  "application.roles.update": ["organisation"],
  "application.enable": ["organisation", "operator"],
  "application.revoke": ["organisation", "operator"],
  "audit.export": ["organisation", "operator"],
  // Stage 4a: passkeys
  "mfa.passkey.start": ["organisation"],
  "mfa.passkey.register": ["organisation"],
  "mfa.passkey.disable": ["organisation"],
  "mfa.passkey.rename": ["organisation"],
  "mfa.passkey.remove": ["organisation"],
  "auth.passkey.login": ["organisation", "log"],
  "auth.password.remove": ["organisation"],
  // Stage 3: the operator chain
  "platform.application.create": ["operator"],
  "platform.application.list": ["operator"],
  "platform.application.show": ["operator"],
  "platform.application.update": ["operator"],
  "platform.application.disable": ["operator"],
  "platform.application.secret_rotate": ["operator"],
  "platform.application.role_add": ["operator"],
  "platform.application.role_remove": ["operator"],
  "platform.key.init": ["operator"],
  "platform.key.rotate": ["operator"],
  "platform.key.list": ["operator"],
  "platform.prune": ["operator"],
} as const satisfies Record<string, readonly Chain[]>;

type AuditAction = keyof typeof AUDIT_CATALOGUE;

type ActionsOn<C extends Chain> = { [A in AuditAction]: C extends (typeof AUDIT_CATALOGUE)[A][number] ? A : never }[AuditAction];

/** Names written to an organisation's chain (audit_events). */
export type OrganisationAction = ActionsOn<"organisation">;
/** Names written to the operator chain (platform_audit_events). */
export type OperatorAction = ActionsOn<"operator">;
/** Names written to the application log. */
export type LogAction = ActionsOn<"log">;
