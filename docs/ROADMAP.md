# Roadmap: whh-auth-iam

Owner: Whhoohh Path LLP. This file is the overall plan. Stage briefs in `docs/prompts/` say how
each stage is built; this file says what the finished product is and where each piece fits. When
a question is about scope or future stages, answer from here. Only the owner changes this file.

Decisions marked **(default)** were set by the planning assistant on the owner's behalf. They
stand until the owner changes them.

## 1. What the product is

A commercial security, identity and access product: one sign-in service for all Whhoohh products
and for clients' own applications, offered hosted (online) and as an offline install on a
client's own servers. It is a business product and is held to commercial standards.

Target: the identity and access features of products such as Keycloak, Okta and Microsoft Entra
ID, plus privileged access (PAM), governance (IGA) and identity threat detection (ITDR), and a
login-monitoring view across every connected product.

Out of scope: EDR and XDR (software on laptops and servers). This product exports its events so
any XDR or SIEM can read them.

## 2. Modules of the finished product

| # | Module | Contents | Where |
|---|---|---|---|
| 1 | Identity core | Organisations, users, login, sessions, tamper-evident audit log | Built (stages 0-1) |
| 2 | Strong sign-in | One-time codes, recovery codes, passkeys, own authenticator app, tap-to-approve; optional SMS codes | Codes built (stage 2); passkeys stage 4a; app track B; tap-to-approve and SMS later |
| 3 | Single sign-on | OpenID Connect for web and mobile products; SAML for third-party apps | Web stage 3; mobile stage 4b; SAML stage 7+ |
| 4 | Enterprise connections | Sign-in with a client's Microsoft or Google; LDAP and Active Directory; SCIM provisioning | Stage 7+ |
| 5 | Access control | Products, product roles, groups, conditional access (network, device, time); access for product servers and automation | Product roles stage 3; machine access stage 5; the rest 7+ |
| 6 | Governance (IGA) | Joiner, mover, leaver; access requests with approval; periodic access reviews; reports | Track F |
| 7 | Privileged access (PAM) | Time-limited admin rights with approval; emergency accounts; vault for admin secrets; audited support access | Track F |
| 8 | Login monitoring and threat detection (ITDR) | A dashboard of sign-in activity across all connected products; detection of password guessing, impossible travel, new device, stolen session; alerts and automatic response | Basic view stage 5; full dashboard and detection track D |
| 9 | Consoles | Admin console per organisation, with client branding; self-service page per user | Stage 5 (design in track E) |
| 10 | Deployment | Hosted service; offline installer; signed updates; backups and restore; master-key backup | Track C; stage 6 |
| 11 | Proof and compliance | Outside penetration test; OpenID conformance suite; DPDP, CERT-In, ISO 27001 documents | Stage 6 and before selling |

## 3. Build order

### Track A: sign-in core (one lead agent, in order, never two agents at once)

| Stage | Delivers | State |
|---|---|---|
| 0 | Foundation: tenancy, row level security, audit chain | Done |
| 1 | Accounts and login | Done |
| 2 | Second factor, recovery, password reset | Done |
| 3 | Product sign-in (OIDC) for web, products and roles, event catalogue and export, demo product | In progress |
| Trial | **Internal trial:** connect one real internal Whhoohh product to a test install and use it for real work. Findings feed stage 4a | After stage 3 merges |
| 4a | Passkeys; several second factors per user; password-less accounts; free CI checks added (see section 6) | |
| 4b | Mobile app sign-in (React Native and Expo, through the system browser) with a guide; import of existing users from current products, keeping their password hashes and upgrading them at next login | |
| 5 | Admin console and self-service pages; client branding on sign-in pages; basic login-activity view; access for product servers and automation (API) | |
| 6 | Hardening: simplify the account-blocking rules to the fewest that still protect users; high availability; load testing; service monitoring and alerts; master-key backup and recovery; signed audit checkpoints and signed exports; data deletion and export on request; audit retention rule; offline installer with signed updates; conformance suite; outside test | |
| Pilot | **Customer pilot** with one real client | After stage 6 |
| 7+ | SAML, enterprise connections (federation, LDAP, SCIM), conditional access, client-registered applications, optional SMS codes | |

### Parallel tracks (each with its own branch, brief and independent review)

At most **two tracks run at once** (track A plus one other), because the owner reviews every
report.

| Track | Work | Starts |
|---|---|---|
| B | Own authenticator app: Android first, then iPhone, React Native and Expo **(default)** | After the pilot is planned |
| C | Deployment: packaging, offline installer, backups, update packages | Next, alongside stage 4a |
| D | Login-monitoring dashboard and threat detection, reading the event catalogue; never changes sign-in code | After stage 3 merges |
| E | Console and sign-in page design; build in stage 5 | Design any time |
| F | Governance (IGA) and privileged access (PAM), on top of product roles | After stage 3 merges |

## 4. Locked decisions

1. **One fixed public address** for the hosted service: `id.whhoohh.com` **(default)**. Neutral,
   never containing a product name. It may change only until the first real product connects.
   Offline installs use the client's own address.
2. **One person, one organisation (default).** The same email may hold separate accounts in
   several organisations. A "switch organisation" screen may be added later on top of this,
   without changing the data model.
3. **Product permissions, option C.** The service stores which role keys a user holds in each
   product. Each product decides what its roles may do. Rules about a product's own data stay
   in the product. The four service roles (owner, admin, member, auditor) govern the service only.
4. **Several second factors per user.** The data model allows them side by side.
5. **No code may assume every user has a password.**
6. **The sign-in protocol is never hand-written.** Certified libraries only (`oidc-provider`).
7. **Products are registered by the operator (default)**, not by organisation admins, until
   client-registered applications arrive in stage 7+.
8. **No outbound calls** from the service except SMTP. Anything that needs them is a separate,
   opt-in owner decision made before that feature is built. Known features that need one: event
   push to a SIEM, back-channel logout, webhooks to products, sign-in with Microsoft or Google,
   tap-to-approve notifications, SMS codes. Offline installs keep every outbound feature off by
   default.
9. **Passkeys come before the admin console (default).**
10. **SMS codes (default):** later, optional, off by default, never allowed for admins and
    owners.
11. **Hosted data stays in India (default):** the hosted service's database, backups and logs are
    kept in Indian data centres.

## 5. Languages

- **TypeScript on Node** for the whole service. Chosen for one codebase, strict typing and
  certified OIDC and passkey libraries.
- **React Native and Expo** for the authenticator app (track B).
- **Rust:** only possibly for the authenticator app's cryptographic core (track B).
- **Go:** only possibly for the offline installer (track C).
- Neither Rust nor Go is used in the service itself. Any other use is an owner decision
  recorded here.

## 6. How every stage is built

- `CLAUDE.md` in the repository root holds the standing rules for every agent session.
- A brief in `docs/prompts/`, starting with an audit of the previous stage.
- A contract written and committed before code.
- Tests written first; no test changed without the owner's approval, except where a standing
  permission says so.
- One independent review with a fresh context. Critical and High are fixed; the rest is recorded.
- A report, a full CI run, and a pull request that the agent never merges itself.
- `main` is protected on GitHub: pull request and passing CI required.
- **Free CI checks, from stage 4a:** ESLint with TypeScript rules, knip (unused code and
  dependencies), c8 coverage report, gitleaks (committed secrets), OSV-Scanner (known holes in
  dependencies), Semgrep Community (common security mistakes).
- **Slop audit every two stages:** a fresh agent looks only for dead code, duplicated logic,
  weak tests, and documents that no longer match the code. First one after stage 4a.
- No third-party plugins, skills or hooks on the build machine without the owner's review.

## 7. Open items

### Owner actions

| Item | When |
|---|---|
| Turn on branch protection for `main` (pull request and CI required) | Now |
| Turn on MFA for the GitHub account, the email account and the domain registrar of whhoohh.com | Now |
| Check GitHub Actions minutes each month (Settings, Billing) | Monthly |
| Move the repository to the company GitHub account, with MFA on | Before anything goes live |
| Choose the internal product for the trial | Before stage 3 merges |
| Legal review: DPDP role (fiduciary or processor), CERT-In directions (log retention in India, incident reporting), terms, data processing agreement, privacy policy | Before selling |
| A human security engineer reads the code once | Before the customer pilot |
| Outside penetration test; CERT-In empanelled audit for government and defence clients | Before real customers |
| Product name, licence and pricing, support hours, status page, security contact | Before selling |

### Technical items

| Item | When |
|---|---|
| Real email test through the production mail server; SPF, DKIM and DMARC | Before the internal trial |
| Signed audit checkpoints and signed exports, so a database insider cannot rewrite history unnoticed | Stage 6 |
| Master-key backup and recovery, including offline installs | Stage 6 |
| OpenID Foundation conformance suite run against this service | Stage 6 |
| Expiry of unverified signups and a resend option (audit L-6) | Before hosted launch |
| Hosted owner recovery: second channel and waiting period | Before hosted launch |
| Password-less accounts and the emailed reset link | Stage 4a |
| Push of events to a SIEM | Track D, after an outbound-call decision |
| Back-channel logout and webhooks to products | After an outbound-call decision |
| Version support policy for offline installs | Stage 6 |
