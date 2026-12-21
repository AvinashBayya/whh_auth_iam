# Demo product

A small product that signs its users in through whh-auth-iam with OpenID Connect (the
authorization code flow with PKCE), using the certified client library
[`openid-client`](https://github.com/panva/openid-client). It is the example that
[docs/integration/connect-a-product.md](../../docs/integration/connect-a-product.md) explains,
and the acceptance tests (`apps/api/tests/stage3.demo.test.ts`) drive it end to end.

What it does:

- **Sign in.** `/login` sends the browser to the service with a fresh `state`, `nonce` and PKCE
  verifier; `/callback` exchanges the code. The library checks the ID token: its signature
  against the service's published keys, the issuer, the audience, the expiry and the nonce.
- **Shows who signed in:** `sub`, the organisation (`org_id`, `org_slug`), `roles`, `amr` and `acr`.
- **Stay signed in.** `/login?offline=1` asks for `offline_access` with `prompt=consent`; the
  service then issues a refresh token (without showing a consent page to a first-party product).
- **Refresh.** The Refresh button uses the refresh token; new roles show at once.
- **Sign out.** The product forgets its tokens, then sends the browser to the service, which
  asks the person and ends its own sign-in too, then sends the browser back to `/signed-out`.

Tokens stay on the product's server. The browser holds one opaque, `HttpOnly` session cookie.

## Run it

Ask the operator of the sign-in service to register the product (a `web` application) with
these two addresses, and to enable it for your organisation and give you a role in it:

- sign-in address: `http://127.0.0.1:4000/callback`
- sign-out address: `http://127.0.0.1:4000/signed-out`

The operator gives you the client id and the secret (printed once). Then, with Node.js 22 or later
and this repository's development dependencies installed (`npm install`):

```sh
DEMO_ISSUER=https://signin.example.com \
DEMO_CLIENT_ID=demo-product \
DEMO_CLIENT_SECRET=the-secret-you-were-given \
DEMO_BASE_URL=http://127.0.0.1:4000 \
node examples/demo-product/server.ts
```

Open `http://127.0.0.1:4000`. Plain `http` for the service is accepted only on this machine
(`localhost` or `127.0.0.1`), for trying it out; anywhere else the issuer must be `https`.

This is a demonstration: its sessions live in memory and end when it stops.
