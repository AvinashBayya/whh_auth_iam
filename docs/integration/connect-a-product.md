# Connect a product to whh-auth-iam

This guide is for a developer who wants people to sign in to their product with whh-auth-iam
(called "the service" below), and who has not used OpenID Connect before. At the end, your
product will:

- send people to the service to sign in, and get them back signed in;
- know who they are, which organisation they belong to, and which of your product's roles they
  hold;
- keep that up to date while they use the product;
- sign them out, at your product and at the service.

You will not write any cryptography or check any token yourself. A certified OpenID Connect
library does that. This guide shows two: `openid-client` for Node.js and `pyoidc` for Python.

## 1. How sign-in works

OpenID Connect is a standard way for a product to let another service do the sign-in. The
service uses the **authorization code flow with PKCE**, and nothing else. In five steps:

1. A person opens your product and is not signed in. Your server makes three random values:
   - a `state`, to recognise the answer;
   - a `nonce`, to tie the ID token to this sign-in;
   - a PKCE `code_verifier`, to prove that the code comes back to the server that asked for it.

   It keeps them in the person's session, on the server, and sends the browser to the service's
   **authorization address**.
2. The service shows its sign-in page: organisation, email, password, and a second factor if the
   person has one. A person with a passkey can sign in with that alone. If the browser is already
   signed in to the service, no page is shown. The service checks three things:
   - the person's organisation has your product;
   - the person holds at least one of your product's roles;
   - the second factor, if your product requires one.
3. The service sends the browser back to your **redirect address** with a one-time `code`.
4. Your server sends that code to the service's **token address**, server to server. It sends
   your client secret and the `code_verifier` with it, and gets back tokens.
5. The library checks the **ID token**. You read the person, their organisation and their roles
   from it, and start your own session for them.

The words used below:

| Word | Meaning |
|---|---|
| Issuer | The service's address, for example `https://sign-in.example.com`. Everything else is found from it. |
| Client id | Your product's name at the service (its application key), for example `billing`. |
| Client secret | Your product's password at the service. Only your server knows it. |
| Redirect address | The address in your product that the browser comes back to after signing in. |
| ID token | A signed statement from the service: who signed in, when, how, and with which roles. It lasts 10 minutes. |
| Access token | A token for the service's userinfo address. It lasts 10 minutes. It is not for your own APIs (section 13). |
| Refresh token | A token that gets new ID and access tokens without a page. Your product gets one only if it asks for one (section 7). |

## 2. What to ask the operator for

The service's operator registers your product. Send them:

| What | Example | Notes |
|---|---|---|
| The product's name | `Billing` | Shown on the sign-in page: "Sign in to Billing". |
| Its type | `web` | `web` for a product with a server, which can keep a secret. This guide is about `web` products. |
| Redirect addresses | `https://billing.example.com/callback` | Exact strings: the service compares them character by character. At most 20. |
| Sign-out addresses | `https://billing.example.com/signed-out` | Where the browser goes after signing out. Exact strings, at most 20. |
| Role keys | `viewer`, `editor`, `admin` | The roles your product understands. Lower case, starting with a letter. |
| Second factor required? | yes or no | With yes, every sign-in to your product needs a second factor (section 10). |
| The organisations that use it | `acme`, `globex` | The operator turns your product on for each organisation. |

The addresses must be `https`. The only exception is for development on your own machine:
`http://localhost:{port}/…` or `http://127.0.0.1:{port}/…`, with an explicit port. The service
allows those only when it runs in local or development mode. Addresses with a `#fragment`, a `*`,
a user name or a password are refused.

You get back:

| What | Example |
|---|---|
| The issuer | `https://sign-in.example.com` |
| Your client id | `billing` |
| Your client secret | 43 characters, shown once |

Keep the client secret in your secret store, never in code or in front-end files. If it leaks,
ask the operator to rotate it (`iam app rotate-secret`). The old secret stops working at once,
so deploy the new one straight away.

**Giving people roles.** The operator only turns your product on for an organisation. Who holds
which role is decided by each organisation's administrators. They use the service's tenant API:
`GET /applications` lists the products the organisation has, and
`PUT /users/{id}/applications/{applicationId}/roles` sets one person's roles. A person with no
role in your product cannot sign in to it (section 6).

For reference, the operator's commands look like this:

```sh
iam app create --key billing --name Billing --type web \
  --redirect-uri https://billing.example.com/callback \
  --post-logout-uri https://billing.example.com/signed-out
iam app role add --app billing --role viewer
iam app role add --app billing --role editor
iam app enable --slug acme --app billing
```

## 3. The settings

Your library reads most settings from the service's discovery document,
`{issuer}/.well-known/openid-configuration`. You only need the issuer, your client id and your
secret. For reference:

| Setting | Value |
|---|---|
| Discovery | `{issuer}/.well-known/openid-configuration` |
| Authorization address | `{issuer}/oidc/auth` |
| Token address | `{issuer}/oidc/token` |
| Userinfo address | `{issuer}/oidc/userinfo` |
| Sign-out (end session) address | `{issuer}/oidc/session/end` |
| Published keys | `{issuer}/oidc/jwks` |
| Response type | `code`, only |
| PKCE | required on every sign-in, method `S256` only |
| Client authentication | `client_secret_basic` (HTTP Basic with the client id and secret) |
| Response mode | `query`, only (`form_post` and `fragment` are refused) |
| Scopes | `openid` (required); `offline_access` (a refresh token, section 7); `email` (`email` and `email_verified`, from the userinfo address only); `profile` (no claims yet) |
| ID token signature | `RS256` |
| `prompt` | `none` (section 9), `login` (ask the person to sign in again), `consent` (needed with `offline_access`; no page is shown) |
| `acr_values` | `urn:whh:acr:pwd`, `urn:whh:acr:mfa` (section 10) |
| `max_age` | supported: the person signs in again if their sign-in is older |
| `org` | an organisation's slug; fills in the organisation on the sign-in page |

Lifetimes:

| Item | Lifetime |
|---|---|
| Code | 60 seconds, one use |
| ID token, access token | 10 minutes |
| Refresh token | up to 14 days, used once (each refresh gives a new one), and never longer than the person's sign-in at the service |
| The person's sign-in at the service | by default it ends after 1 hour without activity, and after 24 hours in all. A refresh counts as activity. The operator can change both. |

What the service does not offer: dynamic client registration, the implicit and hybrid flows, the
password grant, client credentials, token introspection and revocation, back-channel and
front-channel logout, and request objects.

## 4. Worked example: a Node.js server

This uses [`openid-client`](https://github.com/panva/openid-client) version 6, a certified
OpenID Connect library (`npm install openid-client`); the code below was run against the service
with version 6.9.1. It makes the same calls as `examples/demo-product/server.ts`, a complete
product that the service's acceptance tests run end to end. Read that file to see the functions below wired into a small web server, with
sessions, pages and form tokens.

```ts
import * as oidc from "openid-client";

const ISSUER = new URL(process.env.IAM_ISSUER!); // https://sign-in.example.com
const BASE_URL = process.env.APP_BASE_URL!; // https://billing.example.com
const REDIRECT_URI = `${BASE_URL}/callback`;
const SIGNED_OUT_URI = `${BASE_URL}/signed-out`;

// Check every ID token's signature against the service's published keys. openid-client does not
// do this by default for a token that came straight from the token address. Turn it on.
const execute = [oidc.enableNonRepudiationChecks];
// Plain http only for a service on this machine, in development.
if (ISSUER.protocol === "http:" && ["localhost", "127.0.0.1"].includes(ISSUER.hostname)) {
  execute.push(oidc.allowInsecureRequests);
}

// Read the discovery document once, when the server starts.
const config = await oidc.discovery(ISSUER, process.env.IAM_CLIENT_ID!, undefined,
  oidc.ClientSecretBasic(process.env.IAM_CLIENT_SECRET!), { execute });

/** What your server keeps for one browser, in its own session store. Never sent to the browser. */
export type Session = {
  pending?: { state: string; nonce: string; verifier: string };
  claims?: oidc.IDToken; // sub, org_id, org_slug, roles, amr, acr, auth_time, sid, ...
  idToken?: string; // kept for signing out
  refreshToken?: string;
  logoutState?: string;
};

/** Step 1: remember what this sign-in needs, and return the address to send the browser to. */
export async function startSignIn(session: Session, wantRefresh = false): Promise<URL> {
  const state = oidc.randomState();
  const nonce = oidc.randomNonce();
  const verifier = oidc.randomPKCECodeVerifier();
  session.pending = { state, nonce, verifier };
  return oidc.buildAuthorizationUrl(config, {
    redirect_uri: REDIRECT_URI,
    // A refresh token needs offline_access, and the service grants it only with prompt=consent.
    // No consent page is shown.
    scope: wantRefresh ? "openid offline_access" : "openid",
    ...(wantRefresh ? { prompt: "consent" } : {}),
    code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
    code_challenge_method: "S256",
    state,
    nonce,
  });
}

/**
 * Steps 3 to 5: the browser came back to REDIRECT_URI. currentUrl is the whole address it asked
 * for, with its query. Throws if anything is wrong; for example, an AuthorizationResponseError
 * whose `error` is "access_denied" when the person has no role in this product.
 */
export async function finishSignIn(session: Session, currentUrl: URL): Promise<void> {
  const pending = session.pending;
  delete session.pending;
  if (!pending) throw new Error("This sign-in was not started here, or it has already finished.");
  // Checks state and iss, sends the code with the PKCE verifier, and checks the ID token:
  // signature, issuer, audience, expiry and nonce.
  const tokens = await oidc.authorizationCodeGrant(config, currentUrl, {
    pkceCodeVerifier: pending.verifier,
    expectedState: pending.state,
    expectedNonce: pending.nonce,
    idTokenExpected: true,
  });
  keep(session, tokens);
}

function keep(session: Session, tokens: oidc.TokenEndpointResponse & oidc.TokenEndpointResponseHelpers): void {
  session.claims = tokens.claims();
  session.idToken = tokens.id_token;
  session.refreshToken = tokens.refresh_token;
}

/** New tokens and claims, with the person's current roles (section 7). */
export async function refresh(session: Session): Promise<void> {
  if (!session.refreshToken) throw new Error("No refresh token: sign in with offline_access.");
  try {
    keep(session, await oidc.refreshTokenGrant(config, session.refreshToken));
  } catch (err) {
    // The service said no: the person was signed out, lost access, or the token was used twice.
    // This sign-in is over. (Other errors, such as a network failure, can be retried.)
    if (err instanceof oidc.ResponseBodyError) forget(session);
    throw err;
  }
}

/** Section 8: forget the tokens here, and return the address that ends the sign-in at the service. */
export function signOut(session: Session): URL {
  const idToken = session.idToken;
  forget(session);
  session.logoutState = oidc.randomState();
  return oidc.buildEndSessionUrl(config, {
    ...(idToken ? { id_token_hint: idToken } : {}),
    post_logout_redirect_uri: SIGNED_OUT_URI,
    state: session.logoutState,
  });
}

function forget(session: Session): void {
  delete session.claims;
  delete session.idToken;
  delete session.refreshToken;
}
```

Wire them to your routes:

| Route | Does |
|---|---|
| `GET /login` | `startSignIn(session)`, then redirect (`303`) to the address it returns |
| `GET /callback` | `finishSignIn(session, new URL(req.url, BASE_URL))`, then redirect to your home page. On an error, show a "sign-in failed" page. |
| `POST /refresh`, or a timer in your session code | `refresh(session)`. If it throws a `ResponseBodyError`, the person must sign in again. |
| `POST /logout` | `signOut(session)`, then redirect to the address it returns |
| `GET /signed-out` | Check that the `state` in the query equals `session.logoutState`, then show "You are signed out". |

Use `POST`, with a form token, for refresh and sign-out, so another site cannot trigger them.
The demo product shows how.

## 5. Worked example: a Python server

This uses [`pyoidc`](https://github.com/CZ-NIC/pyoidc) (package `oic`), a certified OpenID
Connect library, version 1.7.0, on Python 3.9 or later (`pip install oic==1.7.0`); it was run
against the service with those versions. The file is complete: it runs as a small web server with the standard library. In a real product, use your
framework's routes and its server-side sessions instead of the last part.

When pyoidc reads the service's published keys, it logs the warning `Wrong Content_type`. The
service sends the keys as `application/jwk-set+json`, the standard type for a key set (RFC 7517),
and pyoidc expects `application/json`. It reads the keys anyway; you can ignore the warning.

```python
"""A product server that signs people in with whh-auth-iam, using pyoidc.

    pip install oic==1.7.0
    IAM_ISSUER=https://sign-in.example.com IAM_CLIENT_ID=billing IAM_CLIENT_SECRET=... \
    APP_BASE_URL=http://127.0.0.1:5000 python product.py
"""
import html
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from oic.oauth2.message import ErrorResponse
from oic.oic import Client
from oic.oic.message import AuthorizationResponse, RegistrationResponse
from oic.utils.authn.client import CLIENT_AUTHN_METHOD

ISSUER = os.environ["IAM_ISSUER"]
BASE_URL = os.environ.get("APP_BASE_URL", "http://127.0.0.1:5000")
REDIRECT_URI = BASE_URL + "/callback"
SIGNED_OUT_URI = BASE_URL + "/signed-out"

# One client for the whole server. provider_config() reads the discovery document and the
# service's published keys. pyoidc checks every ID token's signature against those keys, and
# reads the keys again every few minutes, so a key rotation at the service needs nothing here.
client = Client(client_authn_method=CLIENT_AUTHN_METHOD)
client.provider_config(ISSUER)
client.store_registration_info(RegistrationResponse(
    client_id=os.environ["IAM_CLIENT_ID"],
    client_secret=os.environ["IAM_CLIENT_SECRET"],
    redirect_uris=[REDIRECT_URI],
    post_logout_redirect_uris=[SIGNED_OUT_URI],
    token_endpoint_auth_method="client_secret_basic",
))

KEEP = ("sub", "org_id", "org_slug", "roles", "amr", "acr", "auth_time", "sid")


class SignInFailed(Exception):
    pass


def start_sign_in(session, want_refresh=False):
    """Step 1: remember what this sign-in needs, and return the address to send the browser to."""
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    pkce, verifier = client.add_code_challenge()  # S256
    session["pending"] = {"state": state, "nonce": nonce, "verifier": verifier}
    args = {
        "client_id": client.client_id,
        "response_type": "code",
        "redirect_uri": REDIRECT_URI,
        "scope": ["openid", "offline_access"] if want_refresh else ["openid"],
        "state": state,
        "nonce": nonce,
        **pkce,
    }
    if want_refresh:
        args["prompt"] = "consent"  # needed for a refresh token; no consent page is shown
    request = client.construct_AuthorizationRequest(request_args=args)
    return request.request(client.authorization_endpoint)


def finish_sign_in(session, query):
    """Steps 3 to 5: the browser came back to REDIRECT_URI with this query string."""
    pending = session.pop("pending", None)
    answer = client.parse_response(AuthorizationResponse, info=query, sformat="urlencoded")
    if pending is None or answer.get("state") != pending["state"]:
        raise SignInFailed("not started here")
    if isinstance(answer, ErrorResponse):
        raise SignInFailed(answer["error"])  # for example access_denied: no role in this product
    if answer.get("iss") != ISSUER:
        raise SignInFailed("wrong issuer")
    tokens = client.do_access_token_request(
        state=pending["state"],
        request_args={"code": answer["code"], "redirect_uri": REDIRECT_URI,
                      "code_verifier": pending["verifier"]},
        authn_method="client_secret_basic",
    )
    if isinstance(tokens, ErrorResponse):
        raise SignInFailed(tokens["error"])
    # pyoidc has checked the ID token's signature, issuer, audience and expiry. Check the nonce.
    if tokens["id_token"].get("nonce") != pending["nonce"]:
        raise SignInFailed("nonce mismatch")
    session["grant"] = pending["state"]  # pyoidc keeps this sign-in's tokens under its state
    keep(session, tokens)


def keep(session, tokens):
    session["user"] = {k: tokens["id_token"][k] for k in KEEP if k in tokens["id_token"]}
    session["id_token"] = tokens["id_token_jwt"]  # the token as sent, for signing out
    session["has_refresh_token"] = "refresh_token" in tokens


def refresh(session):
    """New tokens and claims, with the person's current roles (section 7)."""
    tokens = client.do_access_token_refresh(state=session["grant"], authn_method="client_secret_basic")
    if isinstance(tokens, ErrorResponse):
        # The person was signed out, lost access, or the token was used twice: this sign-in is over.
        forget(session)
        raise SignInFailed(tokens["error"])
    keep(session, tokens)


def sign_out(session):
    """Section 8: forget the tokens here; return the address that ends the sign-in at the service."""
    id_token = session.get("id_token")
    forget(session)
    session["logout_state"] = secrets.token_urlsafe(32)
    request = client.construct_EndSessionRequest(request_args={
        "id_token_hint": id_token,
        "post_logout_redirect_uri": SIGNED_OUT_URI,
        "state": session["logout_state"],
    })
    return request.request(client.end_session_endpoint)


def forget(session):
    client.grant.pop(session.pop("grant", None), None)
    for k in ("user", "id_token", "has_refresh_token"):
        session.pop(k, None)


# ---- A minimal web server around those functions. Use your framework's instead. ----

SESSIONS = {}  # session id -> session. On the server only: memory here, a database or cache in production.
COOKIE = "product_session"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url, session = urlsplit(self.path), self.session()
        if url.path == "/":
            if "user" not in session:
                return self.page(200, "Product", '<p><a href="/login">Sign in</a></p>')
            claims = html.escape(json.dumps(session["user"], indent=2))
            refresh_token = "yes" if session["has_refresh_token"] else "no"
            return self.page(200, "Signed in", f'<pre id="claims">{claims}</pre>'
                             f'<p>Refresh token: <span id="refresh_token">{refresh_token}</span></p>'
                             + self.button("/refresh", "Refresh", session)
                             + self.button("/logout", "Sign out", session))
        if url.path == "/login":
            want_refresh = parse_qs(url.query).get("offline") == ["1"]
            return self.redirect(start_sign_in(session, want_refresh))
        if url.path == "/callback":
            try:
                finish_sign_in(session, url.query)
            except SignInFailed as e:
                return self.page(400, "Sign-in failed", f'<p id="error">{html.escape(str(e))}</p>')
            return self.redirect("/")
        if url.path == "/signed-out":
            ours = same(parse_qs(url.query).get("state", [""])[0], session.pop("logout_state", ""))
            return self.page(200, "Signed out", "<p>You are signed out.</p>" if ours else "")
        self.page(404, "Not found", "")

    def do_POST(self):
        session = self.session()
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if not same(form.get("csrf", [""])[0], session["csrf"]):
            return self.page(403, "Refused", "<p>Reload the page and try again.</p>")
        if "user" not in session:
            return self.redirect("/")
        if self.path == "/refresh" and session["has_refresh_token"]:
            try:
                refresh(session)
            except SignInFailed as e:
                return self.page(401, "Your sign-in has ended", f'<p id="error">{html.escape(str(e))}</p>')
            return self.redirect("/")
        if self.path == "/logout":
            return self.redirect(sign_out(session))
        self.page(404, "Not found", "")

    def session(self):
        cookies = dict(p.strip().partition("=")[::2] for p in self.headers.get("Cookie", "").split(";"))
        self.new_cookie = None
        sid = cookies.get(COOKIE)
        if sid not in SESSIONS:
            sid = secrets.token_urlsafe(32)
            SESSIONS[sid] = {"csrf": secrets.token_urlsafe(32)}
            secure = "; Secure" if BASE_URL.startswith("https:") else ""
            self.new_cookie = f"{COOKIE}={sid}; Path=/; HttpOnly; SameSite=Lax{secure}"
        return SESSIONS[sid]

    def button(self, action, label, session):
        return (f'<form method="post" action="{action}"><input type="hidden" name="csrf" '
                f'value="{session["csrf"]}"><button>{label}</button></form>')

    def page(self, status, title, body):
        self.reply(status, f"<!doctype html><title>{title}</title><h1>{title}</h1>{body}".encode(),
                   {"Content-Type": "text/html; charset=utf-8"})

    def redirect(self, to):
        self.reply(303, b"", {"Location": to})

    def reply(self, status, body, headers):
        self.send_response(status)
        for name, value in {**headers, "Cache-Control": "no-store", "Content-Length": str(len(body))}.items():
            self.send_header(name, value)
        if self.new_cookie:
            self.send_header("Set-Cookie", self.new_cookie)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass  # the default logs every query string, and /callback's holds a code


def same(a, b):
    return secrets.compare_digest(a.encode(), b.encode())


if __name__ == "__main__":
    where = urlsplit(BASE_URL)
    server = HTTPServer((where.hostname, where.port or 80), Handler)
    print(f"listening on {BASE_URL}", flush=True)
    server.serve_forever()
```

## 6. Reading who signed in: the claims and `roles`

After `finishSignIn` or `finish_sign_in`, the ID token's claims are in the session. All of them
have been checked by the library.

| Claim | Meaning |
|---|---|
| `sub` | The person's id. Stable, never reused. **Use it to recognise the person.** |
| `org_id`, `org_slug` | The person's organisation. Each account belongs to exactly one organisation. |
| `roles` | The person's role keys **in your product only**, sorted, for example `["editor", "viewer"]`. Never empty. |
| `amr` | How they signed in: `["pwd"]`; `["pwd", "otp", "mfa"]` after a one-time code; `["pwd", "mfa"]` after a recovery code; `["pwd", "hwk", "user", "mfa"]` with a password and a passkey; `["hwk", "user", "mfa"]` with a passkey alone. |
| `acr` | `urn:whh:acr:pwd`, or `urn:whh:acr:mfa` when a second factor or a passkey was used. |
| `auth_time` | When they signed in at the service (seconds since 1970). Signing in to a second product through the same sign-in does not change it. |
| `sid` | The person's sign-in at the service. The same for every product they signed in to through it. |
| `iss`, `aud`, `exp`, `iat`, `nonce` | Checked by the library. `aud` is your client id. |

How to use them:

- **Store your own user records under `sub`**, and keep `org_id` with them. Never use the email
  address to recognise a person: emails change, and the same address can exist in two
  organisations as two different accounts. The ID token has no email. If you need it, ask for
  the `email` scope and read it from the userinfo address with the access token.
- **Decide what a person may do from `roles`.** Check them on every request, from your session,
  not just at sign-in.
- **A person with no role in your product never reaches it.** The service answers your redirect
  address with `error=access_denied` instead of a code. The same happens when their organisation
  does not have your product. Show a page that says so; do not retry.
- **Roles change.** An organisation's administrator can change them at any time. Your product
  sees the change at the next sign-in or refresh (section 7). If a change must take effect
  quickly, refresh often.
- **Data belongs to an organisation.** Keep each organisation's data apart, keyed on `org_id`.
  Never take the organisation from the URL or a form when the ID token says otherwise. The
  `org` parameter of the sign-in request only fills in the sign-in page.

## 7. Refreshing

Without a refresh token, your product learns about a person only when they sign in. It does not
learn that they were signed out, lost their role or were disabled. Either keep your own sessions
short, or ask for a refresh token and use it:

- **Ask for it** with `scope=openid offline_access` and `prompt=consent`. Both are needed: the
  service drops `offline_access` without `prompt=consent`, as the OpenID Connect standard says.
  No consent page is shown; every product is trusted by the service. If the browser is already
  signed in, the request goes through with no page at all.
- **Refresh at least every 10 minutes** while the person is using your product, and whenever you
  need their current roles. Each refresh returns a new ID token with the current `roles`, a new
  access token, and **a new refresh token**.
- **Each refresh token works once.** Store the new one before you use it. If an old one is sent
  again, the service takes it as stolen and cancels everything your product got from that
  sign-in: every token from it stops working, and your product must send the person to sign in
  again (without a page, if they are still signed in to the service). So never refresh the
  same session twice at the same time (for example from two browser tabs). Do one refresh at a
  time per session.
- **A refresh is activity.** By default the service ends a sign-in after 1 hour without activity
  and after 24 hours in all. A refresh keeps the first from happening while the person uses your
  product. Nothing extends the second.
- **A refused refresh (`invalid_grant`) means the sign-in is over.** The person signed out (in
  any product, or at the service), their sign-in expired or was ended from their account, their
  password was changed, reset or removed, a second factor that they signed in with was removed,
  they or their organisation were disabled, their organisation lost your product, they lost their
  last role in it, or an old refresh token was sent again.
  Forget the tokens and send them to sign in again. Do not retry.

## 8. Signing out

1. Forget the person's tokens and claims in your product's session.
2. Send the browser to the end-session address with:
   - `id_token_hint`: the last ID token you received;
   - `post_logout_redirect_uri`: one of your registered sign-out addresses, exactly;
   - `state`: a new random value that you keep in the session.
3. The service asks "Sign out of Billing?". When the person confirms, the service ends their
   sign-in at the service. This also ends every product's sign-in made through it: their next
   refresh fails. The browser comes back to your sign-out address with the same `state`. Check
   it.

There is no back-channel logout: the service does not call your product when the person signs
out elsewhere. Your product finds out at its next refresh, which is another reason to refresh
often.

## 9. Silent sign-in (`prompt=none`)

A request with `prompt=none` never shows a page. It answers your redirect address with a code
if it can, and otherwise with an error:

- `login_required`: there is no sign-in to use;
- `interaction_required`: a second factor or its enrolment would be needed.

There is a known limit: a browser that is signed in to the service's own pages, but has not yet
signed in to any product, gets `login_required` with `prompt=none`. The same request without
`prompt=none` goes through without showing any page. A person who still has to enrol a second
factor also gets `login_required`, not `interaction_required`. So on either error, start a
normal sign-in (without `prompt=none`): it shows a page only when one is needed. (This limit is
recorded as G-5 in `docs/api/stage-3-contract.md`, section 16.)

## 10. Second factor

- If your product was registered with "second factor required", every ID token for it has
  `acr` `urn:whh:acr:mfa`. A person without a second factor is first taken through enrolling
  one: an authenticator app or a passkey.
- **Passkeys need no change in your product.** The browser asks for the person's fingerprint, face,
  PIN or security key on the service's own pages. A sign-in with a passkey, with or without a
  password, counts as a second factor: its `acr` is `urn:whh:acr:mfa`. So check `acr`, and do not
  expect `pwd` or `otp` in `amr`: a person may have no password at all.
- To ask for a second factor for one sign-in only (for example before a payment), add
  `acr_values=urn:whh:acr:mfa` to that sign-in request.
- Either way, **check `acr` in the ID token** before you allow what needed it. Do not rely on
  having asked: check the answer.
- To make someone sign in again, add `prompt=login`, or `max_age=N` to require a sign-in no older
  than `N` seconds. Then check `auth_time`. They may do it with their password (and second factor)
  or with a passkey.
- People manage their own passkeys at `{issuer}/account/passkeys`. You may link to it from your
  product. It needs their sign-in at the service, and shows nothing without one.

## 11. Errors you may see

At your redirect address (the person comes back with `error` instead of `code`):

| `error` | Meaning | What to do |
|---|---|---|
| `access_denied` | The person's organisation does not have your product, or the person has no role in it. | Show "You do not have access to this product". Do not retry. |
| `login_required`, `interaction_required` | Only with `prompt=none` (section 9). | Start a normal sign-in. |
| `invalid_request` | A missing or wrong parameter, such as no PKCE or a method other than `S256`. | A bug in your request: fix it. |

Leave `response_mode` out (the default is `query`). A request with `response_mode=form_post` or
`fragment` is refused, and that refusal may never reach your product.

Some errors are shown on the service's own error page, and the browser does not come back:
- an unknown or disabled client id;
- a redirect address that is not registered exactly;
- a sign-out address that is not registered exactly.

Check your settings with the operator.

At the token address:

| `error` | Meaning | What to do |
|---|---|---|
| `invalid_grant` | The code or refresh token is unknown, expired, used already or not yours; the PKCE verifier is wrong; or the person may no longer sign in (section 7). | For a code: start the sign-in again. For a refresh: the sign-in is over. |
| `invalid_client` (`401`) | Wrong or missing client secret. | Check the secret. **After 10 failures in 15 minutes from one address, every token request from that address is refused (`rate_limited`) for the rest of those 15 minutes**, so a wrong secret in production soon stops every sign-in and refresh. |
| `rate_limited` (`429`) | Too many requests: more than 600 a minute from one address, or 1200 a minute for one product. | Wait for the `Retry-After` seconds. |

At any address, `503` means the service is not ready (for example, it has no signing key yet).
Try again later.

## 12. Mistakes to avoid

- **Checking tokens by hand.** Do not decode or check an ID token with your own code or a
  general JWT library. Let the certified OpenID Connect library do all of it: signature,
  issuer, audience, expiry and nonce.
- **Trusting claims without checking the signature.** A token you decoded but did not check
  proves nothing: anyone can write one. With `openid-client`, turn on
  `enableNonRepudiationChecks` (section 4): by default it does not check the signature of an ID
  token from the token address. Never read claims from a token that came from the browser,
  such as from a URL or a form.
- **Keeping tokens in the browser.** No token belongs in `localStorage`, `sessionStorage`, a
  cookie that scripts can read, or a page. Keep the tokens on your server. Give the browser one
  random session id in an `HttpOnly` cookie (`Secure` over https, `SameSite=Lax`).
- **Skipping `state`, `nonce` or PKCE.** Each one stops a different attack. The libraries create
  and check them when you pass them as shown.
- **Using the email address as the person's identity.** Use `sub` (section 6).
- **Sending an old refresh token, or refreshing in parallel.** The whole sign-in is cancelled
  (section 7).
- **Logging secrets.** Never log the client secret, a token, or the query string of your
  redirect address (it holds the code).
- **Putting the client secret in front-end code or a mobile app.** Anyone can read it there.
- **Taking the organisation from the request.** It comes from the ID token (section 6).
- **Keeping the service's keys forever.** The service changes its signing key from time to time.
  Both libraries above fetch the published keys themselves and pick up new ones; do not copy a
  key into your configuration.

## 13. Limits today

- **Access tokens are for the service's userinfo address only.** Do not send them to your own
  APIs as proof of who is calling. Your server knows who is signed in from its own session.
- **No back-channel or front-channel logout** (section 8).
- **Products without a server** (a single-page app or a mobile app) are registered as `public`:
  no secret, PKCE still required. Their tokens live in the browser or the device. This guide
  covers products with a server, which is what a `web` registration is for.

## 14. Try it on your own machine

The demo product in `examples/demo-product/` signs in, shows the claims, refreshes and signs
out with the same library calls as section 4. Ask the operator of a service in development
mode to register `http://127.0.0.1:4000/callback` and `http://127.0.0.1:4000/signed-out`, then
run it. `examples/demo-product/README.md` has the steps.
