# Stage 3 contract: product sign-in, products and roles, event catalogue and export

Status: written before the code (stage 3, phase 1). If the code has to depart from it, change
this document first, in the same pull request. Items marked **verified at install** depend on
how the library behaves and are confirmed, with a test, when it is installed; if the library
differs, this document is changed in that commit and the change is reported.

Stage 3 is done when a product can sign its users in through this service with OpenID Connect,
the operator can register products and their role names, an organisation's owners and admins
can give their users product roles, and every audit event is in a frozen catalogue with an
export that verifies offline, with every acceptance test in section 12 passing in CI.

The conventions of `docs/api/stage-1-contract.md` and `docs/api/stage-2-contract.md` still apply.
This document only says what is added or changed.

## 1. Scope

In stage 3:

- OpenID Connect provider: discovery, published keys, authorization, token, userinfo, logout
- Sign-in pages for products: sign in, second factor, enrollment, sign-out, error
- Applications (products), registered by the operator, enabled per organisation
- Product role names per application, and each user's product roles
- Signing keys, made and rotated by the operator
- A tamper-evident chain for operator actions
- The event catalogue, the audit read API, export and offline verification
- `iam prune`
- A demo product and an integration guide

Not in stage 3 (open, section 16): back-channel logout, pushing events to another system,
access tokens for product APIs, SAML, SCIM, LDAP, passkeys, organisation-owned applications,
the OpenID conformance suite run.

## 2. Conventions added in stage 3

### 2.1 Issuer and addresses

- **Issuer:** `APP_ORIGIN`, the existing public address of the service. It is an origin, so it
  has no path and no trailing slash. One issuer for all organisations.
- `APP_ORIGIN` must be `https` in `hosted` mode, except with `NODE_ENV` `development` or `test`
  when its host is `localhost` or `127.0.0.1` (decision D-1, section 15). The existing rule
  (`https` in staging and production, in both modes) stays.
- **Start-up guard (D-1):** with `NODE_ENV=test` the service refuses to start unless the issuer's
  host is `localhost` or `127.0.0.1`. Tested.
- The library's addresses, mounted one by one (decision 94):

| What | Method and path |
|---|---|
| Discovery | `GET /.well-known/openid-configuration` |
| Published keys | `GET /oidc/jwks` |
| Authorization | `GET /oidc/auth` |
| Authorization, resumed after a sign-in page (the library's own) | `GET /oidc/auth/{uid}` |
| Token | `POST /oidc/token` (and its CORS preflight, `OPTIONS`) |
| Userinfo | `GET /oidc/userinfo`, `POST /oidc/userinfo` (and its CORS preflight, `OPTIONS`) |
| Logout | `GET /oidc/session/end`, `POST /oidc/session/end/confirm`, `GET /oidc/session/end/success` |

Every other path under `/oidc/` is `404`. In particular these do not exist: registration,
introspection, revocation, pushed authorization requests, device authorization, back-channel
authentication.

- Every address in the discovery document starts with the issuer.
- **Forwarded headers (decision A-1).** The library's own proxy switch is off. Before a request
  reaches the library it is given the scheme and host that Fastify decided under
  `TRUSTED_PROXIES` (decision 74): the forwarded values from a trusted proxy, the connection's own
  otherwise. The issuer is never taken from a request. **Verified at install** with a test that
  sends forged `X-Forwarded-Proto` and `X-Forwarded-Host` from an untrusted peer to the discovery
  document and sees them ignored.
- The library builds its endpoint addresses from that scheme and host. A request that reaches
  the service directly with another `Host` header gets addresses on that host in its own
  answer. Recorded, not built (section 16, G-1).

### 2.2 The library

- `oidc-provider` (panva/node-oidc-provider), exact version pinned in `package.json` at install.
  Licence MIT. The README states OpenID Certification for the Basic, Config and RP-Initiated
  Logout profiles among others. Version, licence and certification are recorded in
  `docs/DECISIONS.md` at install, and the dependency goes on the no-outside-calls allowlist with
  its reason.
- Its token logic is used as it is. Nothing of ours signs, parses or validates a token.
- Extension points used, all documented by the library: the adapter (section 2.8), `findAccount`,
  `loadExistingGrant`, the interaction policy, `interactions.url`, `renderError`,
  `features.rpInitiatedLogout.logoutSource` and `postLogoutSuccessSource`, `ttl`, `cookies`,
  `extraParams`, `clientBasedCORS`, `fetch`, and its events (for audit).

**On** (and only these):

| Item | Setting |
|---|---|
| Response type | `code` only |
| PKCE | required for every client; method `S256` only |
| Client authentication | `client_secret_basic` (`web`), `none` (`public`) |
| Scopes | `openid`, `profile`, `email`, `offline_access` |
| Refresh tokens | rotated on every use (`rotateRefreshToken` always true) |
| Userinfo | on |
| RP-initiated logout | on |
| `prompt` | `none`, `login`, `consent` (consent is never shown; section 5.2) |
| `max_age`, `acr_values` | on; `acr_values_supported` `urn:whh:acr:pwd`, `urn:whh:acr:mfa` |
| Extra authorization parameter | `org` (an organisation slug; it only pre-fills the sign-in page) |
| ID token signing | `RS256` only |

**Off.** Every feature the library has that is not in the table above. The library's defaults
turn some of them on; these are switched off explicitly: `devInteractions`, `dPoP`,
`pushedAuthorizationRequests`, `resourceIndicators`. Also off: `backchannelLogout`, `ciba`,
`claimsParameter`, `clientCredentials`, `deviceFlow`, `encryption`, `fapi`, `introspection`,
`jwtIntrospection`, `jwtResponseModes`, `jwtUserinfo`, `mTLS`, `registration`,
`registrationManagement`, `requestObjects` (so `request` and `request_uri` are refused),
`revocation`, `richAuthorizationRequests`, `rpMetadataChoices`, `webMessageResponseMode`,
`externalSigningSupport`, `attestClientAuth`, `clientIdMetadataDocument`, `openid4vci`. Implicit
and hybrid flows are off because the only response type is `code`. No grant type other than
`authorization_code` and `refresh_token` is enabled or registered, so there is no password grant,
client credentials or token exchange.

- `allowOmittingSingleRegisteredRedirectUri` is `false`: `redirect_uri` is always required.
- Every application is registered with `response_modes` `["query"]`, so `form_post` and
  `fragment` are refused for every client (`invalid_request`; tested with both). The library
  always lists `form_post` and `fragment` in `response_modes_supported` and has no switch, so on
  the discovery route only our layer sets that one field to `["query"]` before the answer leaves
  (decision D-2, section 15; test 1 checks it).
- The library's `fetch` is set to a function that refuses every call. Nothing it could fetch is
  ever configured: no client has `jwks_uri`, `sector_identifier_uri`, `logo_uri`, `policy_uri`,
  `tos_uri`, `request_uris` or `backchannel_logout_uri`, and `request_uri` is refused (rule 15).
- **`offline_access`.** The library follows OpenID Connect Core 11: `offline_access` is dropped
  unless the request also has `prompt=consent`. A product that wants a refresh token sends
  `scope=openid offline_access …` with `prompt=consent`. Every application is first-party, so
  that consent is granted automatically and no consent page is ever shown; with a live session
  the request passes straight through. The demo-product test proves it: a refresh token is issued
  and no consent page appears (the owner's decision).
- **The library's cookies:** `_interaction`, `_interaction_resume`, `_session` (the library's
  names), `HttpOnly`, `SameSite=Lax`, `Secure` when the scheme is `https`, signed (`.sig`
  cookies) with a key derived from the master key, `deriveKey(master key, "oidc-cookies|v1")`,
  for the active key version first and the others while a rotation is under way (decision 93;
  no setting of its own). They identify library records only; who is signed in is always
  decided from the service session (section 2.4).

### 2.3 Lifetimes

| Item | Lifetime |
|---|---|
| Authorization code | 60 seconds, single use |
| Access token (opaque, for userinfo only) | 10 minutes |
| ID token | 10 minutes |
| Refresh token | 14 days, rotated each use, and never beyond the absolute expiry of the service session it came from |
| Sign-in interaction | 10 minutes |
| Library session and grant | never beyond the absolute expiry of the service session they belong to |

### 2.4 Service session, grants and single sign-on

The service session (stage 1 section 2.4, cookie `sid` / `__Host-sid`) is the only sign-in. The
library's session and grants follow it.

**Usable for products.** A service session is usable for products when all of these hold:

1. not revoked, idle and absolute expiry in the future (`auth_session_lookup()`);
2. scope `full`, with a second-factor check if its user has a confirmed second factor (stage 2
   section 2.5);
3. its user is `active`, and the password is not blocked (`password_reset_required_at` is null);
4. its organisation is `active`.

**Authorization** additionally needs, on every request, also when the library already has a
session and a grant:

5. the user is not locked (`locked_until` is not in the future);
6. the application is `active`;
7. the organisation has the application enabled (entitlement);
8. the user holds at least one of the application's role keys;
9. the level asked for: a second-factor check if the application has `require_mfa` or the request
   has `acr_values=urn:whh:acr:mfa` (section 2.6).

Failing 1 to 4 sends the browser to the sign-in page (or `login_required` with `prompt=none`),
except an `enroll_only` session, which goes to the enrollment page (with `prompt=none`:
`login_required`, section 16, G-5). Failing 5 shows the sign-in page with the generic failure
(or `login_required` with `prompt=none`). Failing 6 is `invalid_client` on the error page. Failing 7 or 8 is
`access_denied` back to the application. Failing 9 sends the browser to the enrollment page (or
`interaction_required` with `prompt=none`): a session of a user who has a second factor always
has a second-factor check (condition 2), so only a user without one can fail it.

**A grant lives only as long as the session that created it.** Every library record made from a
sign-in (library session, grant, code, access token, refresh token) belongs to one service
session. When that session stops being usable for products (conditions 1 to 4), every one of
those records stops working at once: the next authorization asks for a sign-in, the next code
exchange, refresh or userinfo call fails. This covers logout (`POST /auth/logout` and
RP-initiated logout), revocation of the session (`DELETE /me/sessions/{id}`), password reset or
change, an administrator's MFA reset, owner recovery, a blocked password, a disabled user and a
suspended organisation. The stage 2 actions that replace the session with a new one (changing
the password, confirming an enrollment) end the old session's grants as well: the products' next
refresh fails, and their next sign-in goes through the new session without a password.

A code, access token or refresh token also stops working when its grant has been revoked, even if
it was saved after the revocation.

**Code exchange and refresh** also re-check 6 to 8 for the requesting application. Removing a
user's last role key, revoking the entitlement or disabling the application makes the next
refresh fail (`invalid_grant`). A lock (5) does not stop a refresh: a lock can be caused by
anyone who types wrong passwords, and the session that holds the grant was signed in properly.

**A successful refresh** re-reads the user's role keys, so a change reaches the product within
one access-token lifetime, and counts as activity on the service session: its idle expiry moves
to `least(now + idle, absolute_expires_at)`, at most once a minute (stage 1 section 2.4).

**Single sign-on.** A second application signs in without a password while the service session
is usable, with the same `auth_time`. `prompt=login` and `max_age` (when exceeded) ignore the
existing session: the person signs in again with the password and, if enrolled, the second
factor, which creates a new service session and ends the one the browser held (Stage 4a, F1;
section 5.3).

The `org` parameter never decides whose identity is issued. With a usable service session it is
ignored. The organisation in every token is the service session's.

**A-9 (recorded, no change).** A blocked password does not end the service session itself
(stage 2 design: the second factor held). Under condition 3 above it ends single sign-on and
every product grant at once.

### 2.5 Claims

| Claim | Value | In |
|---|---|---|
| `sub` | the user id | ID token, userinfo |
| `org_id`, `org_slug` | the service session's organisation | ID token, userinfo |
| `roles` | the user's role keys for the requesting application only, sorted; `[]` never happens (no role, no token) | ID token, userinfo |
| `amr` | `["pwd"]`; `["pwd","otp","mfa"]` after a one-time code; `["pwd","mfa"]` after a recovery code | ID token |
| `acr` | `urn:whh:acr:pwd` or `urn:whh:acr:mfa` | ID token |
| `auth_time` | the service session's `auth_time` | ID token |
| `sid` | the service session's id: the same for every product signed in through that session (decision 100; the library's own value is given only with back-channel logout, which is off) | ID token |
| `email`, `email_verified` | with scope `email`; `email_verified` is `email_verified_at IS NOT NULL` | userinfo |
| `name` | with scope `profile`, only if the data exists. Users have no name today, so it is never sent in stage 3 | userinfo |

Plus the library's standard ID token claims (`iss`, `aud`, `exp`, `iat`, `nonce`). As built
(test 2): no `at_hash`. The library adds it only to an ID token sent from the authorization
endpoint (implicit and hybrid responses, which are off); an ID token from the token endpoint
does not need it (OpenID Connect Core 3.1.3.6). The section said `at_hash` and was corrected.
Whether `email` and `email_verified` also appear in the ID token follows the library's default
(`conformIdTokenClaims` on: they do not). **Verified at install.**

`acr`, `amr`, `auth_time` and `sid` are in every ID token: they are listed under the `openid`
scope in the library's claims setting (decision 100). `amr` and `acr` come from the service
session's `auth_methods`: `{pwd}` → `pwd`; `{pwd,otp}` →
`mfa` with `otp`; `{pwd,recovery}` → `mfa` without `otp`.

### 2.6 Second-factor level

- A request with `acr_values=urn:whh:acr:mfa`, or to an application with `require_mfa`, is never
  answered at a lower level: the interaction policy refuses a session without a second-factor
  check (section 2.4, condition 9).
- A user who has no second factor is taken to the enrollment page first, whatever the
  organisation's policy. After enrollment the flow continues and the token says
  `urn:whh:acr:mfa`.
- `prompt=none` that would need a second factor or an enrollment is answered
  `interaction_required`.

### 2.7 Signing keys

- `RS256`, RSA 2048 bits, generated with `node:crypto` by `iam keys init` and `iam keys rotate`.
- Private keys are stored sealed (section 2.9, purpose `signing-key`, bound to the key's id) and
  are opened only in memory, at start.
- States: `next` (published, not used), `active` (signs; exactly one), `retired` (published until
  `published_until`, then not).
- `iam keys init` makes an `active` and a `next` key; it refuses if any key exists.
  `iam keys rotate`: `active` → `retired` with `published_until` = now + 24 hours; `next` →
  `active`; a new `next` is made.
- The published key set (`GET /oidc/jwks`): the `active` key, the `next` key, and every `retired`
  key whose `published_until` is in the future. Public parts only.
- The service reads the keys when it starts. A rotation takes effect in each running instance
  when it is restarted; the command says so. An instance that has not been restarted keeps
  signing with the old key, which is published for 24 hours after the rotation. ID tokens live
  10 minutes, so every instance must be restarted within 23 hours of a rotation.
- The service refuses to start without an active key. The message:
  `No active signing key. Run "iam keys init" (first installation) or "iam keys rotate".`

### 2.8 Token storage

- The library's records (sessions, interactions, grants, authorization codes, access tokens,
  refresh tokens) are stored in table `oidc_records` (section 10) through an adapter written to
  the library's adapter interface (`upsert`, `find`, `findByUid`, `consume`, `destroy`,
  `revokeByGrantId`).
- **Identifiers (verified at install, decision 92).** Each record's own identifier (the code, the
  token, the cookie value, the interaction id) is stored only as its SHA-256 (`id_hash`) and is
  removed from the stored payload; the adapter puts it back from the identifier it is asked for.
  - An interaction's `returnTo` contains its own id: stored with a placeholder in its place.
  - The library copies the library session's cookie value into an interaction
    (`session.cookie`) and never reads it back: not stored.
  - A library session's `uid` is kept in its payload as well as hashed (`uid_hash`, for
    `findByUid`): the library needs it back on every lookup by cookie. It cannot be presented to
    the service in place of a code, a token or a cookie. A session found by its `uid` is returned
    without its cookie value.
  - References from one record to another (a token's grant id and session uid, a library session's
    grant ids and per-application `sid`) are kept as given: the library needs them back, and none
    of them can be presented in place of a code, a token or a cookie.
  - Payloads also hold the request's parameters (`state`, `nonce`, the PKCE challenge) for the
    record's lifetime; none of them is a credential.
- Only six kinds are stored: `Session`, `Interaction`, `Grant`, `AuthorizationCode`,
  `AccessToken`, `RefreshToken`. Storing any other kind (they belong to features that are off) is
  refused. `Client` is read, never written, from the application tables: a disabled or unknown
  application is not found, and a `web` application's secret is opened in memory for the library.
  The library looks a client up again on every use and keys its cache by the client's settings, so
  a rotated secret or a disabled application takes effect at once (verified at install).
- Records tied to a user carry `tenant_id`, `user_id` and `session_id` (the service session).
- **Every access goes through `SECURITY DEFINER` functions** that the runtime role may execute.
  The runtime role has no privilege on the table itself. Lookups return live rows only: not past
  their expiry, and, for a record that has a `session_id`, only while that service session is
  usable for products (section 2.4, conditions 1 to 4). Records that have been consumed are
  returned, marked consumed: the library needs them to detect a second use and revoke what the
  first use produced.
- **Row level security mode (decision 87):** enabled and forced, with the standard tenant policy,
  like every other tenant table, plus a second policy for the migration owner only that sees
  every row. Why the second policy: almost every lookup happens before an organisation is known
  (by code, by token, by cookie), and records made before sign-in (an interaction, a library
  session) have no organisation yet. The functions, owned by the migration owner, do those
  lookups; the runtime role cannot read or write the table directly at all.
- **Live** (the functions' rule): not expired, and: an interaction always; a library session when
  it has no user yet or its service session is usable for products; a grant when its service
  session is usable for products; a code or token when its grant is live. A code or token takes
  its organisation, user and service session from its grant when it is stored; a library session
  or grant is linked to the service session the request was made with, and only if that session
  belongs to the user the record names.
- **Consuming** an authorization code or a refresh token is one guarded statement:
  `UPDATE … SET consumed_at = now() WHERE kind = $1 AND id_hash = $2 AND consumed_at IS NULL`.
  When it changes no row, the adapter revokes the record's grant and answers the library with
  `invalid_grant` (the library's own error class). Of 16 concurrent
  redemptions of one code exactly one succeeds; the others get `400 invalid_grant`. A code or
  refresh token that loses this race counts as used twice, as it would one after the other: its
  grant is revoked (so the winner's tokens stop working too, section 2.4) and, for a refresh
  token, `oidc.refresh.reuse` is written.
- Each adapter call is one statement on the pool with no transaction held across calls. The
  adapter never takes a second pooled connection while a transaction is open.
- Expiry index on `expires_at` (decision A-4); `iam prune` deletes expired rows.
- As built (decision 109): one value the library keeps in a record is a secret of a kind. While
  the sign-out question is open, its session record holds that form's token (`state.secret`), to
  compare with the confirmation. It is a single-use form token, not an identifier; the
  confirmation also needs the service's `Origin` (section 4). Test 32 scans every row and sets
  only these aside.

### 2.9 Sealed secrets (decision A-2)

- A second function in `packages/core/src/secret-box.ts`, `sealFor({ purpose, id, … })` /
  `openFor(…)`: the same algorithm (AES-256-GCM, 12-byte nonce) and the same master keys and key
  versions as the existing function, with the authenticated data `whh-seal|v1|{purpose}|{id}`.
  Purposes in stage 3: `application-secret` (id: the application's id) and `signing-key` (id: the
  key's id).
- The existing `seal` / `open` and their tests are not changed. The new function has its own
  unit tests, including: a value sealed for one purpose or id does not open for another, and does
  not open with the existing `open`.

### 2.10 Rate limits

Counted with `rateLimitHit()` on its own connection, outside any transaction, before the request
reaches the library unless the table says after. Over a limit: `429` with `Retry-After`. As
changed by Stage 4a (F2, decision 122): a product's limits cannot be used to block its users.

| Bucket | Limit | Setting |
|---|---|---|
| Authorization (`GET /oidc/auth`), per address | 60 per minute | `RL_OIDC_AUTHORIZE_PER_IP_PER_MIN` |
| Token (`POST /oidc/token`), per address | 600 per minute | `RL_OIDC_TOKEN_PER_IP_PER_MIN` |
| Token, per product: requests that authenticated as it (counted after the library) | 1200 per minute | `RL_OIDC_TOKEN_PER_CLIENT_PER_MIN` |
| Failed client authentication, per address (counted after the library) | 10 per 15 minutes | `RL_OIDC_CLIENT_AUTH_FAILS_PER_IP` |
| Failed client authentication, per product (counted after the library) | counted, refuses nothing | the same window |

- **An address** is an IPv4 address, or the /64 of an IPv6 address, however it is written; an
  IPv4-mapped IPv6 address is its IPv4 address. This holds for every per-address limit of the
  service, the stage 1 and 2 ones included (`addressBucket()`).
- **A request that has not proved which product it comes from counts against its address only.**
  An authorization request never proves it, so authorization has no per-product limit; the
  former `RL_OIDC_AUTHORIZE_PER_CLIENT_PER_MIN` is not read, and when it is still set a startup
  warning (`config.warning`) names it. A public product never authenticates, so it has no product
  limit.
- **A token request authenticated as a web product** when the library accepted its secret: it
  answered with tokens, or with `invalid_grant`, `invalid_scope`, `unauthorized_client` or
  `unsupported_grant_type`, which it gives only after the secret is checked. Only these count
  towards the product's limit. A request naming a product that is over its limit is refused
  before the library, whoever sends it: only the product's own requests fill that count.
- **A failed client authentication** is `invalid_client` (`401`), or `invalid_request` to a request
  with an `Authorization` header that the library refused before it found the product (a
  malformed secret: not Basic, not base64, badly percent-encoded, empty). It counts against the
  address, and a request from an address over the limit is refused before the library sees it,
  with the right secret too. It also counts in the failure count of the product the request
  names, which no refusal reads: it never stops that product's own requests.
- The token endpoint's per-address limit is high because a product server sends every user's
  refreshes from one address.
- The sign-in pages use the stage 1 and 2 limits, because they call the same functions.
- A `429` at the authorization endpoint is the plain error page (the request has not been
  validated, so the browser is not sent back to the product). At the token endpoint it is
  `{"error":"rate_limited","error_description":"Too many requests."}`.

### 2.11 Errors added

Protocol endpoints answer in the OAuth and OpenID Connect formats, not the stage 1 JSON error
shape. At the authorization endpoint an error goes back to the application's registered
`redirect_uri` (`error`, `error_description`, `state`, `iss`) only when the client and the
`redirect_uri` are valid; otherwise the plain error page is shown and the browser goes nowhere.

| Where | Error | When |
|---|---|---|
| Authorization | `invalid_request` | a missing or bad parameter, `response_mode` other than `query`, PKCE missing or method not `S256` |
| Authorization | `unsupported_response_type` | anything but `code` |
| Authorization | (none) | a scope that is not one of the four is ignored, as OpenID Connect Core 3.1.2.1 says, and never granted (not refused; build item 4) |
| Authorization | `request_not_supported`, `request_uri_not_supported`, `registration_not_supported` | those parameters |
| Authorization | `login_required` | `prompt=none` without a usable session |
| Authorization | `interaction_required` | `prompt=none` that needs a second factor or an enrollment |
| Authorization | `access_denied` | no entitlement or no role (section 2.4) |
| Authorization (error page) | `invalid_client`, `invalid_redirect_uri` | unknown or disabled client; a `redirect_uri` that is not registered exactly |
| Token | `invalid_request`, `unsupported_grant_type`, `invalid_scope` | as named |
| Token | `invalid_client` (`401`) | unknown or disabled client, wrong or missing secret, a secret sent by a `public` client |
| Token | `invalid_grant` | code or refresh token unknown, expired, used, issued to another client or redirect address; PKCE verifier wrong; session no longer usable; no entitlement or role |
| Token | `rate_limited` (`429`) | section 2.10 |
| Userinfo | `invalid_token` (`401`, `WWW-Authenticate`) | missing, unknown or expired access token; session no longer usable; no entitlement or role (so `roles` is never empty, decision 99) |
| Logout (error page) | `invalid_request` | `post_logout_redirect_uri` not registered for the client, bad `id_token_hint` |

Sign-in pages and the new JSON routes use the stage 1 conventions. JSON codes added:

| HTTP | code | Meaning |
|---|---|---|
| 404 | `not_found` | (existing) also: an application not enabled for the caller's organisation |

### 2.12 Audit

- Organisation events go to the organisation's chain, as in stages 1 and 2.
- **Operator chain.** Operator actions that belong to no organisation go to a separate
  tamper-evident chain, `platform_audit_events` (section 10): the same columns minus the
  organisation, actor, address and user agent; the same digest function
  `audit_event_digest()`, called with the nil UUID `00000000-0000-0000-0000-000000000000` in
  place of the organisation; its own chain head, insert trigger, append-only triggers and verify
  function `platform_audit_verify_chain()`. Organisation chains are not changed. The runtime
  role has no privilege on the table; operator commands write it.
- Operator actions that concern one organisation (enabling or revoking an application, export)
  go to that organisation's chain, with no actor and `metadata.via` `operator`.
- A protocol event that cannot be attributed to an organisation (unknown client, unknown code or
  token, `login_required` before anyone signed in) is written to the application log only, as in
  stage 1 section 2.10, with the action, the outcome, the reason, the client id and the
  address.
- As built (decision 104): a protocol event is written after the library has answered, in a
  transaction of its own, since the library's work is done in its own statements and there is
  no request transaction for the event to be the last statement of. A failed write is logged
  (`audit.write_failed`) and the answer is unchanged. The log line is the message
  `protocol event` with `event`, `outcome`, `reason`, `client_id` and `ip`.
- Event `metadata` never contains a code, token, cookie, secret, private key, PKCE verifier,
  `state` or `nonce`.
- **Logs (decision A-3).** Every request is logged with its path only, never the query string,
  for every route including the library's and the pages'.

### 2.13 Settings added

| Setting | Meaning |
|---|---|
| `RL_OIDC_*` | Section 2.10: `RL_OIDC_AUTHORIZE_PER_IP_PER_MIN`, `RL_OIDC_TOKEN_PER_IP_PER_MIN`, `RL_OIDC_TOKEN_PER_CLIENT_PER_MIN`, `RL_OIDC_CLIENT_AUTH_FAILS_PER_IP` (`RL_OIDC_AUTHORIZE_PER_CLIENT_PER_MIN` removed in Stage 4a, F2: named in a startup warning when set) |
| `TRUSTED_PROXIES` | Phase 0, decision 74 |

`TENANT_QUOTA_OIDC_APPS` (stage 0) stays unused: applications are platform-wide in stage 3.

## 3. Applications

### 3.1 What an application is

| Field | Rule |
|---|---|
| `id` | UUID |
| `key` | the OAuth `client_id`; `^[a-z][a-z0-9-]{2,62}$`; unique; never changes, never reused |
| `name` | 1 to 100 characters; shown on the sign-in pages, escaped |
| `type` | `web` (confidential, `client_secret_basic`) or `public` (no secret, `none`) |
| `redirect_uris` | at least one; exact strings |
| `post_logout_redirect_uris` | zero or more; exact strings |
| `require_mfa` | boolean, default `false` |
| `status` | `active` or `disabled` |
| `owner_tenant_id` | always null in stage 3 (platform-wide). Room for organisation-owned applications later |

### 3.2 Redirect and post-logout addresses

- Compared by exact string, by the library. Stored exactly as given.
- An absolute URL, `https`. Exceptions: `http://localhost:{port}` and `http://127.0.0.1:{port}`
  with any path and an explicit port, allowed when `DEPLOYMENT_MODE` is `local` or `NODE_ENV` is
  `development` or `test` (decision D-1). Nothing else over `http`, and no other scheme.
- Refused: a fragment, a `*` anywhere, a user name or password in the address, white space, a
  control character or a backslash, an address with an empty host (judged on the string as
  given), anything that is not an absolute URL. Checked by the operator command before anything
  is stored (`packages/core/src/redirect-uri.ts`, with its own unit tests).
- At most 20 of each per application.

### 3.3 Secrets

- `web` applications only. 32 random bytes, base64url, made by `iam app create` and
  `iam app rotate-secret`, printed once, never logged, never in audit metadata.
- Stored sealed (section 2.9, purpose `application-secret`, id the application's id). Never as
  plaintext, never as a hash the library could not use.
- **Decision A-5:** the library compares the presented secret with the client's secret itself, so
  the adapter opens it in memory when the library looks the client up. **Verified at install.**
- One secret per application. A rotation replaces it: the old one stops working at once, also in
  a running server. **Verified at install** (the library must not keep the old secret in a cache;
  if it does, the cache is limited so that this holds, and the test proves it).

### 3.4 Who may change applications and keys

**The runtime database role cannot create, change or delete an application, a redirect address,
a role key, an entitlement, a secret or a signing key.** It has `SELECT` on those tables and
nothing else. The operator commands connect with `MIGRATION_DATABASE_URL` (the owner role) for
these changes and refuse to run without it. Proved by `db/tests/operator_only.sql`, run as
`iam_app` (test 19).

`oidc_clients` (stage 0) is not used and stays empty (decision A-5). No stage 3 route relies on
the `oidc:manage` permission; the permission map is not changed.

## 4. Protocol endpoints

Served by the library. Before a request reaches it: the rate limits of section 2.10, the 16 KB
body limit (the service reads the body, `413` above 16 KB whether declared or not, and hands the
same bytes to the library), the scheme and host hand-over of section 2.1, and the response
headers `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy: strict-origin-when-cross-origin`. The library's pages (the error page and the
sign-out pages) carry the page headers of section 5.1 instead. The organisation is never read
from a parameter. Without an active signing key every one of these addresses answers `503`
(`temporarily_unavailable`); the server itself does not start without one (section 2.7).

CORS: discovery and the published keys answer any origin (the library's behaviour: it names the
requesting origin, without credentials). The token and userinfo endpoints answer a cross-origin
request only for a `public` application, from the origin of one of its own redirect addresses
(`clientBasedCORS`). The service's own CORS rules (stage 1) do not apply to these addresses.

### GET /.well-known/openid-configuration

The library's discovery document. `issuer` equals `APP_ORIGIN`. Advertised:
`authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `jwks_uri`,
`end_session_endpoint`; `response_types_supported` `["code"]`; `grant_types_supported`
`["authorization_code","refresh_token"]`; `code_challenge_methods_supported` `["S256"]`;
`token_endpoint_auth_methods_supported` `["client_secret_basic","none"]`; `scopes_supported` the
four scopes; `acr_values_supported` the two values; `id_token_signing_alg_values_supported`
`["RS256"]`; `subject_types_supported` `["public"]`; `claims_supported`;
`claims_parameter_supported` `false`; `request_uri_parameter_supported` `false`;
`authorization_response_iss_parameter_supported` `true`; `response_modes_supported` `["query"]`
(decision D-2). Nothing that is off is advertised (test 1).

No audit event.

### GET /oidc/jwks

Section 2.7. No audit event.

### GET /oidc/auth

The authorization request. Required: `client_id`, `redirect_uri`, `response_type=code`,
`scope` containing `openid`, `code_challenge`, `code_challenge_method=S256`. Recommended: `state`,
`nonce`. Optional: `prompt`, `max_age`, `acr_values`, `org`, `login_hint` (accepted by the
library and not used).

Order of work: rate limits; the library validates the client, `redirect_uri` and parameters;
the interaction policy checks section 2.4 (1 to 9) and section 2.6 against the service session
named by the session cookie; if anything is missing the browser goes to
`/interaction/{uid}` (section 5); otherwise the library issues a code and sends the browser to
`redirect_uri` with `code`, `state` and `iss`.

The browser is only ever sent to an address the library generated: the registered
`redirect_uri` the request named, or `/interaction/{uid}`. No other return address is taken from
the request.

Errors: section 2.11.

Audit: `oidc.authorize` (success; actor the user, resource `application`, `metadata`
`application` (key), `scopes`, `acr`, `amr`, `sso` (true when no password was asked in this
flow)); `oidc.authorize` (failure, `metadata.reason` `no_entitlement`, `no_role`, `locked`,
`interaction_required`) when the organisation is known; application log otherwise.

As built (decision 104): `scopes` are the granted OpenID scopes. `sso` is also true when the
sign-in pages ended the interaction without asking for the password (the browser already had a
usable service session). A locked person refused by the sign-in pages is written by the pages
(`locked`), since the library never decides that request. In the log, the reason is the
library's error code (for example `login_required`, `invalid_client`) or `rate_limited`.

### POST /oidc/token

`grant_type=authorization_code` (with `code`, `redirect_uri`, `code_verifier`) or
`grant_type=refresh_token` (with `refresh_token`). A `web` application authenticates with HTTP
Basic; a `public` application sends `client_id` and no secret.

Answer `200`, from the library: `access_token`, `token_type` `Bearer`, `expires_in` 600,
`id_token`, `scope`, and `refresh_token` when `offline_access` was granted.

Code exchange: the code is consumed (section 2.8); a code used a second time fails and revokes
the tokens issued from its first use (library). Section 2.4 conditions 1 to 4 and 6 to 8 are
checked for the code's service session.

Refresh: the refresh token is consumed and a new one issued (always rotated). Reuse of a
consumed refresh token revokes the whole grant (library). Section 2.4 again; the role keys are
read again; the service session's idle expiry moves forward.

Errors: section 2.11.

Audit: `oidc.token.issue` (success, `metadata` `application`, `scopes`, `refresh_token` (bool));
`oidc.token.issue` (failure, `metadata.reason` `code_reused`, `code_expired`, `wrong_client`,
`wrong_redirect_uri`, `pkce_failed`, `session_ended`, `no_entitlement`, `no_role`);
`oidc.token.refresh` (success, `metadata.application`, `metadata.roles_changed` (bool));
`oidc.token.refresh` (failure, `metadata.reason` `expired`, `wrong_client`, `session_ended`,
`no_entitlement`, `no_role`); `oidc.refresh.reuse` (failure, `metadata.application`; the grant is
revoked). Failed client authentication: `oidc.client_auth` (failure, application log only,
since the client is not trusted). An unknown code or refresh token: application log only.

As built (decision 104): both success events also carry `metadata.roles`, the role keys the ID
token carries; `roles_changed` compares them with the last successful `oidc.token.issue` or
`oidc.token.refresh` of the same service session and application. The resource of every token
event is the service session (`resource_type` `session`), the actor its person. The reason of a
refusal is read from the library's own detail of it (its `grant.error` event; the client is told
only `invalid_grant`), and when that does not name it, from the code or token's record: who it
belongs to is looked up by its hash before the library runs (`oidc_source_owner()`, section 10),
since a refused code or token may be gone afterwards. In the log: `unknown_code`,
`unknown_token`, the library's error code, or `rate_limited`.

### GET or POST /oidc/userinfo

`Authorization: Bearer {access_token}`. Answer `200` with the claims of section 2.5 for the
granted scopes.

Errors: section 2.11.

Audit: `oidc.userinfo` (success, `metadata` `application`, `scopes`). An unknown or dead token:
application log only.

As built (decision 104): a live token whose person may no longer use the application (the
entitlement was revoked or the last role removed) is refused by the library and written as
`oidc.userinfo` (failure, `metadata.reason` `no_entitlement` or `no_role`) to the organisation's
chain. In the log: `unknown_token`, `expired`, `session_ended`, `invalid_token`.

### Logout: GET /oidc/session/end

RP-initiated logout. Parameters: `id_token_hint` (recommended), `client_id`,
`post_logout_redirect_uri` (must be registered exactly for the client), `state`.

The library shows the sign-out confirmation page (section 5.6), also when this browser has no
library session (decision 102). Confirming (`POST /oidc/session/end/confirm`, with the library's
own form token, and the service's `Origin` like every page post, section 5.1: checked before the
library runs, `403` and the error page otherwise, decision 109) ends the library session and the
service sessions of the person the library signed out: the one this browser's session cookie
names (the cookie is cleared) and, since Stage 4a (F1), the one behind the library session that
was signed out, when that is another (`revoked_reason` `rp_logout` for each), and with them every
grant of those sessions (section 2.4), before the browser is sent to `post_logout_redirect_uri`
with `state`, or to
`/oidc/session/end/success` (the plain "you are signed out" page). With no library session,
nothing more ends (decision 103).

Errors: an unregistered `post_logout_redirect_uri` or a bad `id_token_hint` is the plain error
page to a request that accepts HTML, as a browser's does, and the library's JSON error otherwise;
the browser goes nowhere.

Audit: `oidc.logout` (success; actor the user, resource `session`, `metadata.application` or
null). Logging out with no session: application log only (`oidc.logout`, success, reason
`no_session`).

## 5. Sign-in pages

### 5.1 Rules for every page

- Server-rendered HTML. **No JavaScript at all** and no external resource. One stylesheet,
  `GET /signin/style.css`.
- Headers: `Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self';
  base-uri 'none'; frame-ancestors 'none'`, `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`. There is no `form-action`
  directive: browsers apply it to the redirect that follows a form post, which would stop the
  return to the product.
  Corrected (decision 108): this section said `no-referrer`. Under that policy a browser sends
  `Origin: null` with every form post (Fetch standard), so the `Origin` check below refused every
  page post from a real browser; seen in headless Chrome. `same-origin` sends the service's own
  origin on its own forms and still sends nothing to any other site.
- Every value shown is HTML-escaped by one function: organisation and application names, email
  addresses, error text, and every request parameter.
- **CSRF (decision A-6).** Every form carries a hidden field `csrf`. Its value is the stage 1 CSRF
  token computed for `interaction:{uid}` instead of a session id. It is accepted from a form field
  on the page routes only, compared in constant time. The `Origin` check of stage 1 section 2.6
  also applies to every page post. Either failing: `403`, the error page.
- Form posts are `application/x-www-form-urlencoded`, parsed on the page routes only, 16 KB limit.
  Unknown fields are ignored. The JSON routes still refuse anything but JSON.
- The library's `_interaction` cookie must be present and match `{uid}`; otherwise the page says
  the sign-in has expired (`400`).
- Failures are as generic as in stages 1 and 2. A page never shows whether an organisation, a
  user or a second factor exists.
- After sign-in the browser goes to the address the library gave (`/oidc/auth/{uid}`), never to an
  address taken from the request.
- **Rule 19.** The pages call the same functions as the JSON routes for the password check,
  lockout, challenges, second factor and enrollment. Those functions are moved out of the route
  handlers so both can call them; no sign-in logic is written twice. Every audit event and email
  of those routes happens through the pages too.
- **Rule 20.** A user with no password gets the generic failure on the sign-in page, like a wrong
  password, and nothing else.

### 5.2 GET /interaction/{uid}

Decides what the person sees from the interaction (the library's prompt and reasons) and the
service session cookie:

| Situation | Result |
|---|---|
| No usable service session, or `prompt=login`, or `max_age` exceeded | Sign-in page |
| Session `enroll_only`, or the application or `acr_values` needs a second factor and the user has none | Enrollment page |
| Usable session, everything satisfied | No page: the interaction is finished at once (single sign-on) |
| No entitlement or no role | No page: finished with `access_denied` |
| Locked user with an otherwise usable session | Sign-in page with the generic failure |
| Consent prompt (`prompt=consent`, first use of an application) | No page: the grant is given (all applications are first-party) |

### 5.3 Sign-in page: POST /interaction/{uid}/login

Fields: `org` (slug, pre-filled from the `org` parameter, escaped), `email`, `password`, `csrf`.
The `org` field plays the part of the `/t/{slug}` path of `POST /t/{slug}/auth/login`; after
sign-in the organisation comes from the session row only.

Calls the login function of `POST /t/{slug}/auth/login`. Results:

- signed in (`full`): the session cookie is set, the interaction is finished;
- second factor needed: the challenge cookie is set (stage 2 section 2.7), the second-factor page
  is shown;
- `enroll_only`: the session cookie is set, the enrollment page is shown;
- any failure: `401`, the sign-in page again with "The organisation, email or password is not
  right."; over a rate limit: `429` with `Retry-After`.

**Stage 4a (F1).** When this sign-in makes a session, the live session the browser held (its
session cookie), if any, is ended in the same transaction: `revoked_reason` `replaced`, and
`session.revoked` with `metadata.reason` `replaced` in that session's organisation's chain. Every
grant made through it ends with it (section 2.4). When it was the same person's, the library's
sign-in in this browser moves to the new session, and the interaction is finished as above. When
it was another person's, the library's sign-in in this browser ended with it, so the interaction
cannot be finished: the answer is `303` to the same authorization request, every parameter the
library kept unchanged except that `login` is taken out of `prompt` (the parameter is left out when
nothing else is in it). It goes through with the new session without a page and without asking
whether to sign the earlier person out; `auth_time` is the new sign-in's.

Audit: as `POST /t/{slug}/auth/login`, and `session.revoked` for the ended session.

### 5.4 Second-factor page: POST /interaction/{uid}/mfa

Fields: `code` or `recovery_code`, `csrf`, and a hidden `org` written by the sign-in step (the
challenge cookie does not name the organisation; the field plays the part of the `/t/{slug}` path,
and the challenge must have been issued by that organisation, decision 96). Calls the function of
`POST /t/{slug}/auth/mfa/verify`.
Success: the session cookie is set, the interaction is finished; the session the browser held is
ended as in section 5.3 (Stage 4a, F1). Failure: `401`, the page again with "That code did not
work."; `429` over a limit. All stage 2 rules hold: ten wrong codes block, replayed codes are
refused.

Audit: as `POST /t/{slug}/auth/mfa/verify`.

### 5.5 Enrollment page

- `POST /interaction/{uid}/enroll/start` (`csrf`; `password` when the password check on this
  session is older than 10 minutes): calls the function of `POST /me/mfa/totp/start`. Shows the
  secret as text and as a QR code (inline SVG made on the server; the secret is never sent to
  another host), and a field for the code.
- `POST /interaction/{uid}/enroll/confirm` (`code`, `csrf`): calls the function of
  `POST /me/mfa/totp/confirm`. Shows the recovery codes once, with a "Continue" form.
- `POST /interaction/{uid}/continue` (`csrf`): finishes the interaction. The new session has
  `auth_methods` `{pwd,otp}`, so the token says `urn:whh:acr:mfa`. If confirming replaced the
  service session that the library's sign-in in this browser belonged to, that sign-in has ended
  (section 2.4) and the interaction with it: `Continue` then sends the browser to `/oidc/auth`
  with the same request the interaction was made for, which goes through with the new session
  without a page (decision 97). The cookie, `Origin` and token checks of section 5.1 apply.

Errors: wrong code `401` with "That code did not work."; others as the JSON routes, as pages.
Audit: as the JSON routes.

### 5.6 Sign-out confirmation and the error page

- Sign-out (`logoutSource`): "Sign out of {application name}?" with the library's form and one
  button. After it, `postLogoutSuccessSource`: "You are signed out."
- Error page (`renderError`, and every page failure that cannot be shown on its form): a title,
  one escaped sentence, and no link built from the request. Status as the error.

## 6. Tenant API: product roles

Same conventions as stages 1 and 2: session cookie, scope `full`, `Origin` and `X-CSRF-Token` on
`PUT`, the organisation from the session only, another organisation's objects are `404`.

### GET /applications

Permission `user:read` (owner, admin, auditor). The applications enabled for my organisation:

```json
{
  "applications": [
    { "id": "…", "key": "crm", "name": "CRM", "type": "web", "require_mfa": true,
      "status": "active", "roles": ["partner", "staff"] }
  ]
}
```

Sorted by `key`. No address, no secret. Errors: `401 unauthenticated`, `403 forbidden`,
`403 mfa_enrollment_required`. No audit event.

### GET /users/{id}/applications

Permission `user:read`. The user's role keys per enabled application, including applications
where the user has none:

```json
{ "applications": [ { "id": "…", "key": "crm", "name": "CRM", "roles": ["staff"] } ] }
```

Errors: `401`, `403 forbidden`, `403 mfa_enrollment_required`, `404 not_found` (no such user in
my organisation). No audit event.

### PUT /users/{id}/applications/{applicationId}/roles

Permission `user:update` (owner, admin). Body: `{ "roles": ["partner"] }`: 0 to 50 keys, each one
of the application's role keys, no duplicates; and `current_password` when the service asked for
it (stage 2 section 2.6). Replaces the user's role keys for that application.

Order of checks: permission; the fresh check of stage 2 section 2.6 (fresh step-up, or for an
actor without a second factor a recent password check: `403 step_up_required` /
`403 password_required`); the target user and the application (`404 not_found` if the user is not
in my organisation or the application is not enabled for it); the role rules, which are those of
`POST /users/{id}/unlock` except that an owner may change their own product roles: an admin may
change a member or an auditor; only an owner may change an admin or an owner, their own
included; so an admin may not change their own (`403 forbidden`); then the keys
(`400 invalid_request`, `fields.roles`). As on every route, the body's shape (a list of at most 50
strings) is checked before anything else, so a malformed body is `400` whoever sends it
(decision 101).

Response `200`: `{ "application_id": "…", "roles": ["partner"] }`. In one transaction: the
assignment rows are replaced, then the audit events are written last.

Errors: `400 invalid_request`, `401 unauthenticated`, `401 invalid_credentials` (wrong
`current_password`, or the account is locked), `403 csrf_failed`, `403 forbidden`,
`403 mfa_enrollment_required`, `403 step_up_required`, `403 password_required`,
`404 not_found`.

Audit: `application.role.grant` (success, actor, resource the target user,
`metadata.application` (key), `metadata.keys` added) when any key was added;
`application.role.revoke` (success, same, `metadata.keys` removed) when any was removed;
nothing when nothing changed; `application.roles.update` (failure, `metadata.reason` `role`,
`metadata.application`, `metadata.target_role`).

## 7. Audit read API and export

### GET /audit/events

Permission `audit:read` (owner, admin, auditor). My organisation's events in sequence order.

Query: `after_seq` (default 0), `limit` (1 to 500, default 100), `action` (exact name),
`actor` (user id), `since` (inclusive), `until` (exclusive; RFC 3339).

```json
{
  "events": [
    { "seq": 41, "time": "2026-12-17T09:30:00.123456Z", "action": "auth.login.success",
      "outcome": "success", "reason": null, "actor_user_id": "…", "resource_type": "user",
      "resource_id": "…", "ip": "203.0.113.5", "user_agent": "…", "metadata": { "method": "otp" } }
  ],
  "next_after_seq": 41
}
```

Keyset pagination: the next page is `after_seq=next_after_seq`. `next_after_seq` is null when
the page is not full. `reason` is `metadata.reason` or null.

Errors: `400 invalid_request`, `401`, `403 forbidden`, `403 mfa_enrollment_required`. No audit
event.

As built (decision 105): `time` is UTC with microseconds; `ip` is the address as text. `since`
and `until` need an offset (`Z` or `+hh:mm`). `reason` is `metadata.reason` when that is a
string. Query parameters other than these are ignored; none of them can name the organisation.

### iam audit export --slug {slug} [--since-seq N] --out {file}

Writes the organisation's events with `seq > N` (default 0) as JSON Lines, one event per line,
in sequence order. Refuses if the file exists. Each line:

```json
{"schema_version":1,"org_id":"…","seq":41,"time":"2026-12-17T09:30:00.123456Z","action":"auth.login.success","outcome":"success","reason":null,"actor_user_id":"…","resource_type":"user","resource_id":"…","metadata":{"method":"otp"},"prev_hash":"…hex…","hash":"…hex…"}
```

`time` has microseconds, because the hash covers them. Address and user agent are not
exported: they are not covered by the hash. The format is documented in `docs/events.md`.

Audit: `audit.export` in the organisation's chain (success, no actor, `metadata` `via`
`operator`, `since_seq`, `last_seq`, `count`).

As built (decision 105): the export reads up to the end of the chain when the command started
(the chain head), so it is one consistent piece of an append-only chain; `metadata` is written
as the database's own text, so numbers stay exactly as they were hashed. A refusal is
`audit.export` (failure) with `reason` `bad_arguments`, `unknown_organisation` or `exists` (the
file exists), in the operator chain when the organisation is not known, as for
`iam app enable`. A file the command created is removed if the export fails part way.

### iam audit verify --in {file}

Works offline: no database, no settings. Recomputes every line's hash with the algorithm of
`audit_event_digest()` (SHA-256 of the previous hash followed by the UTF-8 text of the JSON array
of the fields, in PostgreSQL's `jsonb` text form) and checks that `seq` rises by one and that
each `prev_hash` is the previous line's `hash`. The first line of a partial export is trusted as
the start; a line with `seq` 1 must have no `prev_hash`.

Output: `intact: {n} events, seq {first} to {last}` (exit 0) or
`broken at seq {seq}: {reason}` (exit 1), where `{seq}` is the first line that fails, and
reason is `hash`, `prev_hash`, `sequence` or `unreadable line`. A changed line, a removed line
and two swapped lines are each reported at the right sequence (test 30). Not audited (it touches
no database).

As built (decision 105): a removed line is reported at the line after it, and two swapped lines
at the first of them, whose `seq` is one too high: in each case the first line that fails, with
its own `seq`. An unreadable line is reported with the `seq` it should have; an unreadable first
line as `broken at line 1: unreadable line`, since its `seq` cannot be known. A line is
unreadable when it has other fields than the thirteen of the format, a field of the wrong type,
or a `reason` that is not its `metadata.reason` (`reason` is not hashed, so it must agree). A
file whose line endings were changed to CRLF still checks. The hash has no key, and the end of
a file is not marked: a file rewritten from a changed line onwards, or cut short at the end,
checks as intact. `docs/events.md` says what to compare it with.

## 8. Operator commands

All are `iam …` sub-commands, in both deployment modes. They print one line of result or one line
of error (exit 1). Commands marked *owner* connect with `MIGRATION_DATABASE_URL` and refuse to
run without it. Every command writes one audit event, success or failure, in the chain named.

| Command | Role | Effect | Audit (chain) |
|---|---|---|---|
| `iam app create --key K --name N --type web\|public --redirect-uri U… [--post-logout-uri U…] [--require-mfa]` | owner | Creates the application; for `web` prints the secret once | `platform.application.create` (platform) |
| `iam app list` | owner | Lists key, name, type, status, require_mfa | `platform.application.list` (platform) |
| `iam app show --app K` | owner | Shows one application, its addresses and role keys; never the secret | `platform.application.show` (platform) |
| `iam app update --app K [--name N] [--redirect-uri U…] [--post-logout-uri U…] [--require-mfa true\|false] [--status active]` | owner | A list given replaces the stored list | `platform.application.update` (platform, `metadata.changed` field names) |
| `iam app disable --app K` | owner | `status` `disabled`; every grant of it stops at once | `platform.application.disable` (platform) |
| `iam app rotate-secret --app K` | owner | New secret, printed once; the old one stops at once | `platform.application.secret_rotate` (platform) |
| `iam app role add --app K --role R` | owner | Adds a role key (`^[a-z][a-z0-9_-]{0,62}$`) | `platform.application.role_add` (platform) |
| `iam app role remove --app K --role R` | owner | Removes it and every assignment of it, in every organisation | `platform.application.role_remove` (platform, `metadata.assignments_removed`) |
| `iam app enable --slug S --app K` | owner | Enables the application for the organisation | `application.enable` (organisation) |
| `iam app revoke --slug S --app K` | owner | Removes the entitlement and the organisation's assignments for it | `application.revoke` (organisation, `metadata.assignments_removed`) |
| `iam keys init` | owner | Section 2.7 | `platform.key.init` (platform, `metadata.kids`) |
| `iam keys rotate` | owner | Section 2.7 | `platform.key.rotate` (platform, `metadata` old, new and next `kid`) |
| `iam keys list` | owner | kid, state, created, activated, retired, published until | `platform.key.list` (platform) |
| `iam prune` | owner | Section 8.1 | `platform.prune` (platform, counts only) |
| `iam audit export …` | runtime | Section 7 | `audit.export` (organisation) |
| `iam audit verify …` | none | Section 7 | none |

Failures (bad arguments, unknown application or organisation, a refused address, an application
that already exists, `keys init` with keys present, `rotate-secret` on a `public` application)
write the same action with outcome `failure` and `metadata.reason`, when the database can be
reached. Secrets and private keys never appear in an event, a log or an error message.

As built (decision 90):

- `metadata.reason` values: `bad_arguments`, `address_refused`, `exists`, `unknown_application`,
  `unknown_organisation`, `public_application`, `role_exists`, `unknown_role`, `keys_present`,
  `no_active_key`, and `error` for anything unexpected.
- A failure of `iam app enable` or `iam app revoke` goes to the organisation's chain when the
  organisation exists, and to the operator chain when it does not (there is no chain to write to).
- An unknown sub-command names no action: it prints the usage and writes no event.
- Without `MIGRATION_DATABASE_URL` the commands refuse before touching the database, so nothing is
  audited. Pointed at the runtime role, the database refuses the change (`permission denied`) and
  the runtime role cannot write the failure event either.
- `iam app enable` on an organisation that already has the application, and `iam app revoke` on
  one that does not, succeed and change nothing (`metadata.already_enabled`,
  `metadata.was_enabled`).
- `iam app disable` also deletes every library record (grant, code, token) whose client is the
  application (`metadata.records_removed`), so its sign-ins stop at once in the database, not only
  at the next client lookup.
- Success metadata: `create` has `application`, `type`, `require_mfa`, `redirect_uris` and
  `post_logout_uris` (counts); `list` and `keys list` have `count`; the others name the
  `application` (and `role`).

### 8.1 iam prune (decision A-4)

Deletes, in every organisation:

| Table | Rows |
|---|---|
| `oidc_records` | `expires_at` more than 1 hour ago |
| `sessions` | revoked, or past their absolute or idle expiry, more than 1 hour ago |
| `mfa_challenges` | expired or consumed more than 1 hour ago |
| `password_reset_tokens`, `email_verification_tokens` | used or expired more than 1 hour ago |
| `invitations` | accepted or expired more than 1 hour ago (verified at build: there is no revoked state; revoking an invitation deletes its row) |
| `mfa_pending_enrollments` | expired more than 1 hour ago |
| `webauthn_challenges` | used or expired more than 1 hour ago (Stage 4a contract section 9) |
| `rate_limits` | whose window ended more than 1 hour ago: the window start is more than 25 hours ago (the longest window is 24 hours, and the table does not store each bucket's window) |

Never `audit_events`, `platform_audit_events` or their chain heads. The hour of grace covers
clock differences between servers. One `platform.prune` event with the count per table, nothing
else.

## 9. Event catalogue

- Every audit action name is listed once in a typed constant
  (`apps/api/src/audit/catalogue.ts`) and documented in `docs/events.md` with its meaning, chain,
  outcomes, reasons and metadata fields.
- Existing names are frozen as they are. From now on names may be added, never renamed or reused.
- The audit writers accept only names from the constant (checked by the type checker). A test
  fails if any action written during the whole test run is not in the catalogue, or if the
  document and the constant differ (test 28).
- New fields go in `metadata`, which the hash already covers. The digest is not changed.
- Added in stage 3: `oidc.authorize`, `oidc.token.issue`, `oidc.token.refresh`,
  `oidc.refresh.reuse`, `oidc.userinfo`, `oidc.logout`, `oidc.client_auth` (application log only),
  `application.role.grant`, `application.role.revoke`, `application.roles.update`,
  `application.enable`, `application.revoke`, `audit.export`, and the `platform.*` names of
  section 8.
- Pushing events to another system needs outbound calls. Not built; open.
- As built (decision 104): the constant names each action with its chains (`organisation`,
  `operator`, `log`), and `docs/events.md` has one table row per name. Each test file runs on a
  fresh database, so `scripts/db-test.mjs` reads every organisation's chain and the operator
  chain after each file and fails the run if an action is not in the catalogue on the chain it
  was written to; test 28 checks its own file's chains and log lines, the document, and the
  event names of the code's log lines. `audit.export` joined the constant with the export
  (section 7, build item 10), on the organisation and operator chains.

## 10. Schema

New migrations only. No applied migration is edited.

| Migration | Contents |
|---|---|
| `009_applications.sql` | `applications`, `application_redirect_uris` (`kind` `login` or `post_logout`), `application_secrets`, `application_roles`, `application_entitlements`, `user_application_roles` |
| `010_signing_keys.sql` | `signing_keys` |
| `011_oidc_records.sql` | `oidc_records` and its functions |
| `012_platform_audit.sql` | `platform_audit_events`, `platform_audit_chain_head`, triggers, `platform_audit_verify_chain()` |
| `013_oidc_source_owner.sql` | `oidc_source_owner()`: whose a code or token is, by its hash, whether or not it still works, for the audit of a refused request (decision 104); `EXECUTE` for the runtime role |

| Table | Tenant data | Row level security | Runtime role |
|---|---|---|---|
| `applications`, `application_redirect_uris`, `application_secrets`, `application_roles`, `signing_keys` | no | none (platform-wide) | `SELECT` only |
| `application_entitlements` | yes (`tenant_id`) | enabled, forced, standard policy | `SELECT` only |
| `user_application_roles` | yes: `tenant_id`, composite foreign keys to `users` and to `application_entitlements` (cascade), and to `application_roles` (cascade) | enabled, forced, standard policy | `SELECT`, `INSERT`, `DELETE` |
| `oidc_records` | rows tied to a user carry `tenant_id` | enabled, forced, standard policy, plus a policy for the migration owner (section 2.8, decision 87) | none; `EXECUTE` on its functions |
| `platform_audit_events`, `platform_audit_chain_head` | no | none | none |

- `user_application_roles`, `application_entitlements` and `oidc_records` are in the structural
  check of `db/tests/rls_isolation.sql` (every table with a `tenant_id` column enabled and
  forced), which covers them unchanged. Their behaviour (no context: nothing; one organisation
  never sees, writes or deletes another's rows; an assignment cannot outlive its entitlement or
  its role key; the token functions' liveness, single-use consume and revocation) is tested in
  the new `db/tests/stage3_tables.sql`.
- The operator chain is tested in the new `db/tests/platform_audit_tamper.sql`: an edited, removed
  or reordered row is found by `platform_audit_verify_chain()`, and `UPDATE`, `DELETE` and
  `TRUNCATE` are refused. `db/tests/audit_tamper.sql` is unchanged.
- New `db/tests/operator_only.sql`: as `iam_app`, every `INSERT`, `UPDATE`, `DELETE` and `TRUNCATE`
  on the application tables and `signing_keys` fails, and so does any direct access to
  `oidc_records` and the operator chain.

## 11. Demo product and integration guide

- `examples/demo-product/`: a small server that signs in through this service with
  `openid-client` (a development dependency only), validates the ID token, shows `sub`, the
  organisation, `roles`, `amr` and `acr`, refreshes, and signs out. The acceptance tests drive it
  end to end over HTTP with a cookie jar; no browser, because the pages have no JavaScript.
  As built (decision 106): `openid-client` 6.9.1, pinned. By default it does not check an ID
  token's signature when the token came straight from the token endpoint (it relies on TLS); the
  demo turns that check on, and test 2 proves it runs.
- `docs/integration/connect-a-product.md`, for a product developer new to OpenID Connect: what
  to ask the operator for, the settings, worked examples for a Node server and a Python server
  with certified client libraries, reading `roles`, refreshing (`offline_access` with
  `prompt=consent`), signing out, and the mistakes to avoid (validating tokens by hand, trusting
  claims without checking the signature, keeping tokens in browser storage).
  As built (decision 107): Node with `openid-client` 6 (the demo product's calls) and Python with
  `pyoidc` (`oic` 1.7.0). Both code blocks were run once, unchanged, against the service on a real
  port; they are not part of CI (CI has no Python; the demo product covers the Node calls). The
  guide also covers `prompt=none` and its limit G-5 (section 16), the second-factor options, the
  errors a product sees, and the rate limit on failed client authentication.

## 12. Acceptance tests

All in CI, against a real PostgreSQL, no database mocks, time injected; where the library reads
the system clock, tests move stored timestamps and never sleep. File
`apps/api/tests/stage3.acceptance.test.ts`, plus the SQL tests named. The 36 tests of the brief,
with the sections they check:

| # | Test | Sections |
|---|---|---|
| 1 | Discovery and the published keys are correct; issuer equals the setting; nothing that is off is advertised | 2.1, 2.2, 4 |
| 2 | The demo product completes the code flow; signature, issuer, audience, expiry and nonce validate; claims as specified | 2.5, 11 |
| 3 | PKCE: no challenge, method `plain`, wrong verifier: refused | 2.2, 4 |
| 4 | Redirect address: extra path, extra query, other case, other scheme, trailing slash, userinfo trick, other subdomain, unregistered: each refused, browser never sent there | 3.2, 4 |
| 5 | A code works once; a second use fails and revokes the first use's tokens; of 16 concurrent redemptions exactly one succeeds | 2.8, 4 |
| 6 | A code cannot be redeemed by another client, with a wrong secret, or after 60 seconds | 2.3, 4 |
| 7 | Every "off" flow, grant and parameter is refused; the registration endpoint does not exist | 2.2 |
| 8 | Refresh rotates; reuse of an old refresh token revokes the grant and is audited | 2.8, 4 |
| 9 | An enrolled user never gets a code with the password alone; `amr`/`acr` right for code and for recovery code | 2.5, 5 |
| 10 | An `enroll_only` session cannot authorize; the user is taken to enrollment and the flow completes | 2.6, 5.5 |
| 11 | `require_mfa` and `acr_values` force a second factor where the policy does not; never answered lower | 2.6 |
| 12 | `prompt=login` and `max_age` force a fresh password and second factor; `prompt=none` without a session answers `login_required` with no page | 2.4, 5.2 |
| 13 | Locked, blocked, disabled user and suspended organisation cannot authorize; pages as generic as stages 1 and 2 | 2.4, 5 |
| 14 | Stage 1 and 2 limits hold through the pages: five wrong passwords lock, ten wrong codes block, replayed codes refused | 5 |
| 15 | No entitlement or no role: `access_denied`, no token | 2.4 |
| 16 | `roles` holds only the requesting application's keys; nothing of organisation B reaches a user of A; `org` cannot change whose identity is issued | 2.4, 2.5 |
| 17 | The role API enforces its role rules and step-up; a cross-organisation call gets `404` and changes nothing | 6 |
| 18 | A role change reaches the product at the next refresh; removing the last role makes the next refresh fail | 2.4 |
| 19 | As the runtime role, every attempt to create or change an application, address, secret or key fails (`db/tests/operator_only.sql`) | 3.4, 10 |
| 20 | Application secrets and private keys are sealed at rest; a sealed value does not open under another application's identifiers | 2.9, 3.3 |
| 21 | A second product signs in without a password while the session is live, with the same `auth_time` | 2.4 |
| 22 | Logout, session revocation, password reset, administrator's reset and suspended organisation each end single sign-on at once and make the next refresh fail | 2.4 |
| 23 | RP-initiated logout ends the session; an unregistered post-logout address is refused | 4 |
| 24 | After `iam keys rotate`, new tokens use the new key, old tokens still verify until they expire, rotation audited; no start without an active key | 2.7, 8 |
| 25 | No page contains a script; headers as specified; every form post without a valid `Origin` or CSRF token is refused | 5.1 |
| 26 | A `<script>` in an organisation name, an application name, an error parameter and every request parameter is shown escaped | 5.1 |
| 27 | No request parameter can make the browser leave for an address the library did not generate | 4, 5.1 |
| 28 | Every action written during the whole run is in the catalogue; the document matches the constant | 9 |
| 29 | `GET /audit/events` enforces permission and organisation, and pages in sequence order | 7 |
| 30 | An export verifies; a changed, removed or reordered line is reported at the right sequence | 7 |
| 31 | Every protocol outcome is audited, failures included; every chain verifies afterwards, the operator chain included | 2.12 |
| 32 | No code, token, cookie, secret, application secret or private key in any log, audit metadata or email of the run, nor in `oidc_records` | 2.8, 2.12 |
| 33 | The no-outside-calls check passes; `request_uri`, `jwks_uri` or `sector_identifier_uri` cause no outbound connection | 2.2 |
| 34 | Forwarded headers only from `TRUSTED_PROXIES`; ignored from any other peer; discovery addresses right behind a trusted proxy | 2.1 |
| 35 | `429` with `Retry-After` on the authorization and token endpoints | 2.10 |
| 36 | All stage 0, 1 and 2 tests pass unchanged; `rls_isolation.sql` and `audit_tamper.sql` pass with every new table covered | 10 |

Also: unit tests for the new sealing function (section 2.9), for redirect-address validation and
for the export format; a test that no request is logged with its query string (decision A-3);
`iam prune` deletes what section 8.1 lists and nothing else.

As built (decision 106): tests 2 and 24, and the owner's Phase 1 decision on `offline_access`
(a first-party product gets a refresh token with `prompt=consent` and sees no consent page), are
in `apps/api/tests/stage3.demo.test.ts`. They need the service listening on a real port, which
is its issuer, because the demo product's library talks to it over HTTP as any product does; the
acceptance file reaches its service in-process at the fixed issuer `http://localhost:3000`. The
export format's unit test (`apps/api/tests/unit/export-format.test.ts`, in `npm test`) checks
lines that PostgreSQL wrote and hashed, with no database.

As built (decision 109): tests 25, 26, 27, 32, 33, 34, 35 and 36 are in the acceptance file. Test
32 runs last before 28 and holds the owner's two M-3 checks over the file's own run: every route of
`stage3-routes.ts` is served and answered with success (2xx, or the redirect that is its success),
and the log its scan reads has each of them. Its record of everything secret starts right after
the set-up of build item 6 and reads form bodies, headers and protocol answers as well as JSON.
It scans the request log, every organisation's audit rows, the operator chain, every email except
those that deliver a link, and every row of `oidc_records`. Interaction ids are set aside, since
they are in the addresses by design, and so are the library's sign-out form tokens, in
`oidc_records` only (section 2.8). Test 36 runs the five SQL tests in a database made for it and
checks that each table made by a stage 3 migration is in at least one of them. That all stage 0,
1 and 2 tests pass is the whole run's result (`npm run test:db`); the changes made to them in stage
3, each approved by the owner, are listed in `docs/STAGE-3-REPORT.md`.

## 13. Choices made while writing this contract

Each is also recorded in `docs/DECISIONS.md`.

- **The issuer is `APP_ORIGIN`.** The brief says to reuse an existing public-address setting.
- **Protocol paths under `/oidc/`.** The library's default userinfo path `/me` and authorization
  path `/auth` would collide with existing routes (`GET /me`, `/auth/logout`, `/auth/step-up`).
- **`offline_access` needs `prompt=consent`** (the library's rule, from OpenID Connect Core).
  No consent page is shown.
- **A lock does not stop a refresh**, only a new authorization (section 2.4): a lock can be caused
  by anyone typing wrong passwords.
- **Refresh tokens last 14 days at most**, and never beyond the service session's absolute expiry.
- **Key rotation takes effect at restart**; retired keys are published for 24 hours.
- **RSA 2048** for signing keys.
- **Rate limits** as in section 2.10; failed client authentication limited per address only.
- **A code or refresh token that loses the consume race counts as used twice**: its grant is
  revoked (section 2.8). A token saved after its grant was revoked does not work (section 2.4).
- **Replacing the service session (password change, enrollment) ends the old session's product
  grants**; the products sign in again through the new session without a password (section 2.4).
- **Revoking an entitlement removes the organisation's role assignments for that application**,
  and removing a role key removes its assignments; re-enabling starts with no roles.
- **Operator commands for applications, keys and prune use the owner role**; this is how the
  runtime role is kept from changing them (section 3.4).
- **The operator chain is a separate table** with the same digest function, so organisation chains
  are untouched (section 2.12).
- **The export leaves out address and user agent**, which the hash does not cover.
- **An owner may change their own product roles** (the brief); an admin may not change their own.
- **Read-only operator commands are audited too** ("each audited").

## 14. The owner's decisions on the phase 0 audit

| Item | Decision | Where |
|---|---|---|
| A-1 | The library's proxy switch stays off; it is handed the scheme and host Fastify decided; the issuer comes from the setting. Verified at install with the forged-header test | 2.1 |
| A-2 | A second sealing function with a purpose label, same algorithm and keys, own unit tests; the existing one unchanged | 2.9 |
| A-3 | Requests are logged with the path only, everywhere; a test | 2.12 |
| A-4 | `iam prune`; never audit events; expiry index on the token table; each run audited with counts only | 8.1, 2.8 |
| A-5 | `oidc_clients` not used; new application tables; the secret stored sealed if the library needs it (it does: verified at install); no route relies on `oidc:manage`; the permission map unchanged | 3 |
| A-6 | The pages send the CSRF token as a hidden form field, accepted from a form field on the page routes only; the `Origin` check stays; no script | 5.1 |
| A-7 | The library gets the raw request on its own routes, with the 16 KB limit kept | 4 |
| A-8 | The library's clock: tests move stored timestamps if it cannot be injected; no sleeps | 12 |
| A-9 | No change: a blocked password leaves the service session alone; under section 2.4 it ends product sign-in and every grant | 2.4 |
| A-10 | No change: an admin without a second factor is still emailed about blocks | stage 2 section 2.11 |
| Reset link for an account with no password | No change now. Recorded for the passkey stage: anyone who controls the mailbox can give a password-less account a password | 16 |

## 15. The owner's decisions before the build (D-1 and D-2, both approved)

**D-1. Plain `http` for the issuer and redirect addresses in tests.** The brief: the issuer must
be `https` in `hosted` mode, and `http://localhost` redirect addresses are allowed only in
`local` mode or with `NODE_ENV=development`. The tests run with `NODE_ENV=test` in `hosted` mode
(they need several organisations, which `local` mode does not allow), and the demo product is
driven over plain HTTP. As written, the end-to-end tests cannot run. **Proposal:** treat
`NODE_ENV=test` like `development` for both rules, and in `hosted` mode accept an `http` issuer
only when `NODE_ENV` is `development` or `test` and the host is `localhost` or `127.0.0.1`.
Staging and production keep requiring `https`, in both modes, as today.
**Decided:** approved, for the hosts `localhost` and `127.0.0.1` only, with a start-up guard:
with `NODE_ENV=test` the service refuses to start unless the issuer's host is `localhost` or
`127.0.0.1`; the guard is tested. Decision 88.

**D-2. `form_post` and `fragment` in the discovery document.** Rule 14: nothing that is off may be
advertised. The library always writes `response_modes_supported: ["form_post","fragment","query"]`
and has no setting to change it. Every application is registered with `response_modes`
`["query"]`, so the library itself refuses the other two (`invalid_request`); only the
advertisement is wrong. `form_post` would also render a page with a script. **Proposal:** on the
discovery route only, our layer replaces that one field with `["query"]` before the answer
leaves; test 1 checks it. The alternative is to leave the field as the library writes it and
record the departure from rule 14. **Decided:** approved, on the discovery route only; test 1
checks the field, and a test proves that `response_mode=form_post` and `response_mode=fragment`
are refused. Decision 89.

## 16. Open, not built

- Back-channel logout, front-channel logout
- Pushing events to another system (syslog, webhook): needs outbound calls
- Access tokens for product APIs (resource indicators, JWT access tokens)
- SAML, SCIM, LDAP
- Passkeys (see `docs/STAGE-3-AUDIT.md` section 1 for the data model), and the decision on the
  emailed reset link giving a password-less account a password
- Organisation-owned applications (`owner_tenant_id` is reserved for them)
- The OpenID conformance suite run
- **G-1.** The library builds its addresses from the request's host as decided by Fastify. A
  request sent directly with another `Host` header gets addresses on that host in its own answer
  (a cache in front that ignores `Host` could store it). Proposal: answer the library's routes
  only when the decided origin equals the issuer.
- **G-2.** A lock stops authorization for a live session (test 13), so anyone who can cause a lock
  (five wrong passwords) can stop a user's new product sign-ins for the lock's duration.
  Proposal: none for now; the stage 1 lock already has this property for the password.
- **G-3.** Userinfo and logout have no rate limit of their own (the brief asks only for
  authorization and token). Proposal: per address, like authorization.
- Running server instances learn of a key rotation only at restart (section 2.7). Proposal: reload
  the key set when the key table changes.
- **G-4.** A request that asks for `response_mode=form_post` is refused (decision D-2), but the
  library delivers that refusal in the mode asked for: a page that posts the error to the
  registered address with an inline script. The service's `Content-Security-Policy` does not
  allow the script, so the browser stays on that page. Only a product that sends a mode it was
  not registered for reaches it, and no code is ever issued. Proposal: none; recorded (build
  item 4).
- **G-5.** `prompt=none` from a browser that is signed in to the service (`POST /t/{slug}/auth/login`)
  but has not yet signed in to any product answers `login_required`: the library's sign-in in a
  browser begins with an interaction, and `prompt=none` allows none. The same request without
  `prompt=none` goes through without a page. An `enroll_only` session is in the same position,
  since a library sign-in never belongs to one: with `prompt=none` it is answered
  `login_required`, not the `interaction_required` of section 2.4. Proposal: none; the
  integration guide says so (build items 5 and 6).
- **G-6 (review F1, Medium).** A sign-in on the pages that creates a new service session (after
  `prompt=login`, `max_age`, or another person signing in in the same browser) leaves the earlier
  one alive, and no browser names it any more. Signing out (RP-initiated logout, or "Sign them
  out?") ends only the session in the cookie, so a product grant made through the earlier session
  keeps refreshing until that session's absolute expiry; each refresh moves its idle expiry.
  The person can still end it from `GET /me/sessions`. Proposal: when the pages replace the
  browser's session with a new one for the same person, end the old one with it (or move its
  grants to the new one); and let a confirmed sign-out also end the service session linked to the
  library session it signs out (decision 112).
  **Stage 4a (F1, decision 121):** both done (sections 5.3 and 4, migration 016). After another
  person's sign-in on the pages, the question no longer appears; it remains for a library sign-in
  of one person in a browser whose cookie names another's session (the service's own sign-in).
- **G-7 (review F2, Medium).** The per-client limits (section 2.10) are counted before the client
  is authenticated, from a `client_id` anyone can send. A request whose Basic secret is not valid
  percent-encoding is answered `invalid_request` (`400`), not `invalid_client`, so it is never
  counted as a failed client authentication either. Two addresses can stop a product's token
  endpoint for a minute, and a few more its authorizations; each IPv6 address is its own
  per-address bucket. Proposal: count the per-client token bucket only after the client has
  authenticated, and key the authorization bucket by client and address (decision 112).
  **Stage 4a (F2, decision 122):** done as the brief set it (section 2.10): authorization counts
  per address only; the product's token limit counts only requests that authenticated as it;
  a malformed secret is a failed authentication; IPv6 addresses count by their /64.
- **G-8 (review F3, Low).** `oidc_record_live` reads the stored session scope; it does not apply
  the organisation's `mfa_required` policy or `users.mfa_enrollment_required_at`, which make a
  session `enroll_only` for the routes. After the policy changes, a user without a second factor
  can still refresh and call userinfo, though a new authorization goes to enrollment. The policy
  can only be changed in the database today, so this is Low until a policy setting ships.
  Proposal: apply the same effective-scope rule in `oidc_record_live` (decision 112).
  **Stage 4a (F3, decision 120):** done in `oidc_service_session_usable()` (migration 015), so
  refresh and userinfo give such a user nothing.
- **G-9 (review F4, Low).** After `DELETE /me/mfa` the session and its grants stay, and a refresh
  checks section 2.4 conditions 6 to 8 only, so a refreshed ID token for a `require_mfa`
  application still says `acr` `urn:whh:acr:mfa` and `amr` with `otp`. Proposal: on refresh,
  refuse a grant whose application needs a second factor when the user no longer has one, or end
  the grants of the session when the last second factor is removed (decision 112).
  **Stage 4a (F4, decision 115):** a library record made with a second factor is live only while
  its service session still has one (migration 014), so the next refresh fails, and the next
  product sign-in says password only.
- **G-10 (review F5, Low).** In production the server accepts `MIGRATION_DATABASE_URL` (the owner
  role) in its own settings, and `.env.example` puts it in the same file, so the database
  privilege split (decision 84) holds against requests but not against a compromise of the server
  process. Proposal: the server never reads the owner URL, and refuses to start with it in
  production (decision 112). **Stage 4a (F5, decision 114):** in `hosted` mode and whenever
  `NODE_ENV` is `production`, the server refuses to start when its own role is a superuser, can
  bypass row level security, or owns a table (itself or through a role it can become). Its
  settings still accept `MIGRATION_DATABASE_URL`, which the operator commands use.
