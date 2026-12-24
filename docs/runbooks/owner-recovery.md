# Runbook: an organisation's only owner has lost their second factor (hosted mode)

Use this when the **sole active owner** of an organisation can no longer produce a one-time code
**and** has no recovery code left. Nobody inside the organisation can help them: an admin cannot
reset an owner, and nobody can reset themselves.

In local mode this is done with `iam recover-owner`. In hosted mode nothing is built on purpose:
the command would be a way round the second factor for whoever can reach it, so the same work is
done by hand, by two people, with a record.

If the organisation has a second active owner, stop: that owner resets their colleague in the
product (`POST /users/{id}/mfa/reset`). This runbook is not needed.

## What it does

What `iam recover-owner` does, by hand:

- deletes the owner's authenticator enrollment, any pending enrollment and all recovery codes;
- ends every session the owner has;
- kills any login that is waiting for a code;
- makes the old password unusable, and marks the account as having to set up a second factor;
- stores a one-time link (30 minutes, single use) that sets a new password;
- writes `owner.recover` to the organisation's audit log.

It does not change the role, the policy or any other user.

From this moment until the owner has set up a second factor again (an authenticator app or a
passkey), the account is **in recovery**: the old password opens nothing, and "forgot password"
answers as usual but sends nothing. The link made in this procedure is the only way in. If it runs
out unused, run the procedure again; nothing else can issue another.

## Who

Two members of the operations team: one runs the steps, one checks each step and the result.
Neither may be the person asking. Record both names in the ticket.

## Before touching anything

1. Open a ticket. Everything below is recorded in it.
2. Confirm the request comes from the owner. A message from the owner's registered email address
   is **not** enough on its own: a stolen mailbox is the most likely way this request is forged.
   Use a second channel that was agreed before the incident (a call back to the phone number on
   the contract, or a signed request from the contract's named contact). If there is no such
   channel, escalate to the service owner. Do not improvise.
3. Send a notice to the owner's registered email address saying that a recovery was requested and
   will be carried out, and wait for the period the service owner has set before continuing.
   (This is the chance for the real owner to object.)
4. Check there really is no other way: one active owner, no admin route.

Steps 2 and 3 depend on decisions this repository cannot make (which second channel, how long to
wait). They are listed as open in `docs/STAGE-2-REPORT.md`. Until they are decided, a recovery
needs the service owner's approval in the ticket.

## Steps

The link's token is made on the operator's machine and **never leaves it except inside the
link**. The database is given only its SHA-256 hash, which is all it ever stores. The token is
not typed into psql, is not a psql variable and is in no statement, so it cannot reach the
database server's log or psql's history. (Earlier versions of this runbook passed the token
itself; that was finding R3-1 of the third review.)

**1. In a shell on the operator's machine**, make the token and its hash. Do not type a token by
hand and do not reuse one.

```sh
token=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
token_hash=$(printf '%s' "$token" | openssl dgst -sha256 -r | cut -d' ' -f1)
echo "$token_hash"
```

The last line prints 64 characters, `0-9` and `a-f`. That is the hash; it is not secret. Keep
this shell open: the token exists only in it.

**2. In psql**, connected to the production database **as the runtime role** (`iam_app`), not as
the owner role or a superuser. Row level security then confines the session to the one
organisation named below, whatever is typed.

Set the four values. `token_hash` is the 64 characters printed in step 1. (Left as it is below,
the block stops and changes nothing.)

```
\set ON_ERROR_STOP on
\set slug 'acme'
\set email 'owner@acme.example'
\set ticket 'OPS-1234'
\set token_hash 'paste-the-64-characters-from-step-1-here'
```

Then run the block as one piece. It is one transaction: if anything is wrong (unknown slug, no
such active owner, something that is not a hash) it stops with an error and changes nothing.

```sql
BEGIN;
SELECT set_config('app.tenant_id',
         (SELECT id::text FROM tenants WHERE slug = :'slug' AND status = 'active'), true);
SELECT set_config('recovery.user_id',
         (SELECT id::text FROM users
           WHERE tenant_id = current_setting('app.tenant_id')::uuid
             AND role = 'owner' AND status = 'active' AND email = :'email'), true);
SELECT 1 / (:'token_hash' ~ '^[0-9a-f]{64}$')::int AS token_hash_is_a_sha256_hash;

UPDATE users SET password_hash = NULL, mfa_enrollment_required_at = now(), updated_at = now()
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND id = current_setting('recovery.user_id')::uuid;
DELETE FROM mfa_enrollments
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND user_id = current_setting('recovery.user_id')::uuid;
DELETE FROM mfa_pending_enrollments
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND user_id = current_setting('recovery.user_id')::uuid;
DELETE FROM webauthn_credentials
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND user_id = current_setting('recovery.user_id')::uuid;
DELETE FROM webauthn_challenges
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND user_id = current_setting('recovery.user_id')::uuid;
DELETE FROM recovery_codes
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND user_id = current_setting('recovery.user_id')::uuid;
DELETE FROM password_reset_tokens
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND user_id = current_setting('recovery.user_id')::uuid
   AND used_at IS NULL;
INSERT INTO password_reset_tokens (tenant_id, user_id, token_hash, expires_at, issued_by)
VALUES (current_setting('app.tenant_id')::uuid, current_setting('recovery.user_id')::uuid,
        decode(:'token_hash', 'hex'), now() + interval '30 minutes', 'operator');
UPDATE sessions SET revoked_at = now(), revoked_reason = 'owner_recovery'
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND user_id = current_setting('recovery.user_id')::uuid
   AND revoked_at IS NULL;
UPDATE mfa_challenges SET consumed_at = now()
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND user_id = current_setting('recovery.user_id')::uuid
   AND consumed_at IS NULL;

INSERT INTO audit_events (tenant_id, actor_user_id, action, resource_type, resource_id, outcome, metadata)
VALUES (current_setting('app.tenant_id')::uuid, NULL, 'owner.recover', 'user',
        current_setting('recovery.user_id')::uuid, 'success',
        jsonb_build_object('via', 'runbook', 'ticket', :'ticket', 'password_cleared', true));
SELECT audit_verify_chain() AS must_be_null;
COMMIT;
```

The second person checks, before psql is closed:

- no statement reported an error, and the transaction committed;
- `must_be_null` came back empty (the audit chain still verifies).

**3. Back in the shell of step 1**, print the link, once, then forget the token:

```sh
echo "https://<the web address of the service>/t/acme/reset#token=$token"
unset token token_hash
```

Replace `acme` with the organisation's slug. Close that shell when the link has been handed
over.

The SQL block is executed, exactly as written here, by acceptance test 24
(`apps/api/tests/stage2.acceptance.test.ts`) and by tests `r2-1c` and `r3-1`
(`apps/api/tests/stage2.review2.test.ts`, `stage2.review3.test.ts`), so it cannot drift from the
schema unnoticed. If you change it, run the tests.

## Afterwards

1. Give the link to the owner through the verified channel, and through nothing else. It works
   once and for 30 minutes. Do not open it, and never set a password for them.
2. The owner sets a new password with the link and logs in. Their first session can only set up a
   second factor: an authenticator app or a passkey. Ask them to confirm when it is done and to
   store the new recovery codes. Until then the account stays in recovery.
3. If the link ran out before it was used, run the procedure again from step 1, with a new token.
4. Close the ticket with: who asked, how they were verified, who ran and who checked the steps,
   the time, and the organisation slug. Do not put any secret, code, token or link in the ticket.

## If something looks wrong

- The block stops with `division by zero`: `token_hash` is not 64 characters of `0-9` and `a-f`.
  Nothing was changed. Set it again from the output of step 1. If what was pasted was the token
  itself, it has now been sent to the database: throw it away and start again from step 1.
- The block stops with `invalid input syntax for type uuid: ""`: the slug or the email did not
  match one active organisation and one active owner. Nothing was changed. Check the values and
  run it again; do not edit the block to force it through. The same hash can be used again: it
  is not secret.
- `must_be_null` shows a number: the audit chain of that organisation does not verify from that
  sequence number on. Roll back if the transaction is still open, and escalate; this is an
  incident in its own right.
