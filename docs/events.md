# Audit events

Every audit action the service writes is listed below, once, and in the typed constant
`apps/api/src/audit/catalogue.ts`. The audit writers accept only names from that constant (the
type checker refuses any other), and acceptance test 28 fails if this table and the constant
differ, or if any action written during its run is not in the catalogue.

Rules:

- Names are frozen. A name may be added; it is never renamed, reused or given another meaning.
- New fields go in `metadata`, which the chain's digest already covers. The digest is never changed.
- `metadata` never holds a password, code, token, cookie, secret, private key, PKCE verifier,
  `state`, `nonce` or recovery code.

## Where an event goes

| Chain | Table | What it holds |
|---|---|---|
| `organisation` | `audit_events` | One tamper-evident chain per organisation (`audit_verify_chain()`): actor, action, resource, outcome, address, user agent, `metadata`. Operator actions that concern one organisation go here with no actor and `metadata.via` `operator` or `cli`. |
| `operator` | `platform_audit_events` | One tamper-evident chain for operator actions that belong to no organisation (`platform_audit_verify_chain()`): action, resource, outcome, `metadata`; no organisation, actor, address or user agent. |
| `log` | the application log | An event that cannot be attributed to an organisation (an unknown organisation, client, challenge, code or token, a request refused before anyone is known). One line with `event` the action, `outcome`, `reason`, and for the protocol the `client_id` and the address. |

A name can be written to more than one place: an organisation event whose organisation is not
known in a particular case goes to the log instead, with the same name. A protocol success the
service cannot attribute to the signed-in person (it should not happen) is logged with reason
`unattributed` rather than dropped.

The log also carries the service's own operational events. They are not audit events, are not
in the catalogue, and test 28 accepts exactly these: `audit.write_failed` (an audit write
failed; the request's answer is unchanged), `background.failed`, `config.warning`,
`db.deadlock`, `mail.not_implemented`, `mail.send_failed`, `notice.settle_failed` and
`page.error`. Fastify's own request lines carry no `event`.

Every event has an `outcome`, `success` or `failure`. A failure names its cause in
`metadata.reason` (column "Reasons" below). Columns:

- **Action**: the name.
- **Chains**: where it is written.
- **Outcomes**: which outcomes it has.
- **Resource**: `resource_type` (the `resource_id` is that object's id).
- **Meaning**: when it is written.
- **Reasons**: the values of `metadata.reason` for a failure.
- **Metadata**: the other fields.

## Catalogue

| Action | Chains | Outcomes | Resource | Meaning | Reasons | Metadata |
|---|---|---|---|---|---|---|
| `tenant.created` | organisation | success | tenant | An organisation was created, by signup or `iam bootstrap` | | `slug`; `bootstrap` (true from the command) |
| `signup.verify` | organisation | failure | email_verification_token | A signup verification link of this organisation was expired or used | `used`, `expired` | |
| `user.activated` | organisation | success, failure | user; for a refusal invitation | An account became active: signup verified, or an invitation accepted | `already_member` | |
| `auth.login.success` | organisation | success | session | A session was created by a login | | `scope`; after a second factor `method` (`otp`, `recovery`) |
| `auth.login.failure` | organisation, log | failure | user; tenant when the organisation is not active | A login was refused | `unknown_user`, `bad_password`, `locked`, `not_active`, `password_reset_required`; in the log `unknown_tenant` | |
| `auth.lockout` | organisation | failure | user | A lock was applied after failed sign-in attempts | | `lock_seconds` |
| `auth.logout` | organisation | success | session | The session was ended by `POST /auth/logout` | | |
| `session.revoked` | organisation | success | session | A session was ended by its owner (`DELETE /me/sessions/{id}`), or after too many failed step-ups | `step_up_failures` (as `metadata.reason` on a success) | `failures` |
| `user.invited` | organisation | success | invitation | An invitation was created | | `role` |
| `user.invitation.cancelled` | organisation | success | invitation | An invitation was cancelled | | |
| `auth.step_up.required` | organisation | failure | session | A sensitive action was refused because the second factor was not checked recently | | `action` |
| `auth.password.required` | organisation | failure | session | A sensitive action was refused because the password was not checked recently on this session | | `action` |
| `auth.password.confirm` | organisation | success, failure | session | A `current_password` sent with a request was checked | `bad_password`, `locked`, `password_reset_required` | `action` |
| `mfa.totp.start` | organisation | success | user | An authenticator app enrollment was started | | `replacement` |
| `mfa.totp.confirm` | organisation | success, failure | user | An authenticator app enrollment was confirmed | `bad_code`, `not_pending` | `replacement`, `key_version` |
| `mfa.totp.remove` | organisation | success, failure | user | The user removed their authenticator app | `policy` | |
| `auth.mfa.challenge` | organisation | success | mfa_challenge | The password was right and a second-factor challenge was issued | | |
| `auth.mfa.verify` | organisation, log | failure | mfa_challenge | A second factor at login was refused | `bad_code`, `replayed_code`, `bad_recovery_code`, `challenge_dead`, `locked`, `not_active`, `wrong_tenant`, `password_reset_required`; in the log `no_challenge` | |
| `mfa.recovery_code.used` | organisation | success | user | A recovery code was used at login | | `remaining` |
| `auth.password.exposed` | organisation | failure | user | A wrong code followed a right password: the password is known to someone | `wrong_code_after_password` | |
| `auth.password.reset_required` | organisation | failure | user | Too many wrong codes after the right password: the password is blocked | `second_factor_failures` | `failures`, `block`, `unlock_required` |
| `auth.step_up` | organisation | success, failure | session | A step-up with the second factor | `bad_code`, `replayed_code`, `locked`, `password_reset_required` | |
| `mfa.recovery_codes.regenerate` | organisation | success | user | New recovery codes replaced the old ones | | |
| `auth.password.forgot` | organisation, log | success, failure | user | A password reset link was asked for | `unknown_user`, `not_active`, `rate_limited`, `owner_recovery`, `unlock_required`; in the log `unknown_tenant` | |
| `auth.password.reset` | organisation | success, failure | user; for a refused link password_reset_token | A password reset link was used | `used`, `expired`, `not_active`, `unlock_required` | `sessions_revoked` |
| `auth.password.change` | organisation | success, failure | user | The user changed their password | `bad_password`, `locked`, `password_reset_required` | `sessions_revoked` |
| `mfa.reset` | organisation | success, failure | user | An administrator removed someone's second factor | `self`, `role` | `target_role`, `sessions_revoked` |
| `user.unlock` | organisation | success, failure | user | An administrator (`via` `admin`) or the operator (`via` `cli`) sent an unlock link to a blocked user | `self`, `role`, `rate_limited` | `via`, `target_role`, `block`, `limit` |
| `owner.recover` | organisation | success | user | The operator started owner recovery (`iam recover-owner`) | | `via`, `sessions_revoked`, `password_cleared` |
| `oidc.authorize` | organisation, log | success, failure | application | An authorization request ended: a code was issued, or it was refused | `no_entitlement`, `no_role`, `locked`, `interaction_required`; in the log the library's error code (`login_required`, `invalid_client`, …) or `rate_limited` | `application`; on success `scopes`, `acr`, `amr`, `sso` |
| `oidc.token.issue` | organisation, log | success, failure | session | A code was exchanged for tokens, or the exchange was refused | `code_reused`, `code_expired`, `wrong_client`, `wrong_redirect_uri`, `pkce_failed`, `session_ended`, `no_entitlement`, `no_role`; in the log `unknown_code`, the library's error code or `rate_limited` | `application`; on success `scopes`, `refresh_token` (whether one was issued), `roles` |
| `oidc.token.refresh` | organisation, log | success, failure | session | A refresh token was used, or its use was refused | `expired`, `wrong_client`, `session_ended`, `no_entitlement`, `no_role`; in the log `unknown_token`, the library's error code or `rate_limited` | `application`; on success `roles`, `roles_changed` (whether they differ from the last issued to this application in this session) |
| `oidc.refresh.reuse` | organisation | failure | session | A refresh token that had been used already came back; the whole grant was revoked | | `application` |
| `oidc.userinfo` | organisation, log | success, failure | session | Userinfo was read with an access token, or refused | `no_entitlement`, `no_role`; in the log `unknown_token`, `expired`, `session_ended`, `invalid_token` | `application`; on success `scopes` |
| `oidc.logout` | organisation, log | success | session | RP-initiated logout ended the service session; in the log, with reason `no_session`, when there was no session of that person to end | | `application` |
| `oidc.client_auth` | log | failure | | A client failed to authenticate at the token endpoint | `invalid_client` | |
| `application.role.grant` | organisation | success | user | Role keys of an application were given to a user | | `application`, `keys` |
| `application.role.revoke` | organisation | success | user | Role keys of an application were taken from a user | | `application`, `keys` |
| `application.roles.update` | organisation | failure | user | A change of a user's role keys was refused by the role rules | `role` | `application`, `target_role` |
| `application.enable` | organisation, operator | success, failure | application | The operator enabled an application for an organisation (`iam app enable`); in the operator chain when the organisation is not known | operator command reasons | `via` (`operator`), `application`, `already_enabled` |
| `application.revoke` | organisation, operator | success, failure | application | The operator removed an organisation's entitlement and its assignments (`iam app revoke`); in the operator chain when the organisation is not known | operator command reasons | `via` (`operator`), `application`, `assignments_removed`, `was_enabled` |
| `platform.application.create` | operator | success, failure | application | `iam app create` | operator command reasons | `application`, `type`, `require_mfa`, `redirect_uris`, `post_logout_uris` |
| `platform.application.list` | operator | success, failure | application | `iam app list` | operator command reasons | `count` |
| `platform.application.show` | operator | success, failure | application | `iam app show` | operator command reasons | `application` |
| `platform.application.update` | operator | success, failure | application | `iam app update` | operator command reasons | `application`, `changed` |
| `platform.application.disable` | operator | success, failure | application | `iam app disable`; every library record of the application is deleted | operator command reasons | `application`, `records_removed` |
| `platform.application.secret_rotate` | operator | success, failure | application | `iam app rotate-secret` | operator command reasons | `application` |
| `platform.application.role_add` | operator | success, failure | application | `iam app role add` | operator command reasons | `application`, `role` |
| `platform.application.role_remove` | operator | success, failure | application | `iam app role remove`; every assignment of the key is removed, in every organisation | operator command reasons | `application`, `role`, `assignments_removed` |
| `platform.key.init` | operator | success, failure | signing_key | `iam keys init` | operator command reasons | `kids` |
| `platform.key.rotate` | operator | success, failure | signing_key | `iam keys rotate` | operator command reasons | `old`, `new`, `next` (key ids) |
| `platform.key.list` | operator | success, failure | signing_key | `iam keys list` | operator command reasons | `count` |
| `platform.prune` | operator | success, failure | database | `iam prune` | operator command reasons | `counts` |

"Operator command reasons" are those of contract section 8: `bad_arguments`, `address_refused`,
`exists`, `unknown_application`, `unknown_organisation`, `public_application`, `role_exists`,
`unknown_role`, `keys_present`, `no_active_key`, and `error` for anything unexpected. (A command
run without `MIGRATION_DATABASE_URL` is refused before it reaches the database and writes nothing.)
