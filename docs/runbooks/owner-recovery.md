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

What `iam recover-owner` does, with two differences: it does not make the old password unusable,
and it prints no link.

- deletes the owner's authenticator enrollment, any pending enrollment and all recovery codes;
- ends every session the owner has;
- kills any login that is waiting for a code;
- writes `owner.recover` to the organisation's audit log.

It does **not** change the password, the role, the policy or any other user. Afterwards the owner
logs in with their password (or uses "forgot password", which goes to their registered mailbox),
gets a session that can do one thing only, and sets up an authenticator app again.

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

Connect to the production database **as the runtime role** (`iam_app`), not as the owner role or
a superuser. Row level security then confines the session to the one organisation named below,
whatever is typed.

Set the three values, then run the block as one piece. It is one transaction: if anything is
wrong (unknown slug, no such active owner) it stops with an error and changes nothing.

```
\set slug 'acme'
\set email 'owner@acme.example'
\set ticket 'OPS-1234'
```

```sql
BEGIN;
SELECT set_config('app.tenant_id',
         (SELECT id::text FROM tenants WHERE slug = :'slug' AND status = 'active'), true);
SELECT set_config('recovery.user_id',
         (SELECT id::text FROM users
           WHERE tenant_id = current_setting('app.tenant_id')::uuid
             AND role = 'owner' AND status = 'active' AND email = :'email'), true);

DELETE FROM mfa_enrollments
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND user_id = current_setting('recovery.user_id')::uuid;
DELETE FROM mfa_pending_enrollments
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND user_id = current_setting('recovery.user_id')::uuid;
DELETE FROM recovery_codes
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND user_id = current_setting('recovery.user_id')::uuid;
UPDATE sessions SET revoked_at = now(), revoked_reason = 'owner_recovery'
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND user_id = current_setting('recovery.user_id')::uuid
   AND revoked_at IS NULL;
UPDATE mfa_challenges SET consumed_at = now()
 WHERE tenant_id = current_setting('app.tenant_id')::uuid AND user_id = current_setting('recovery.user_id')::uuid
   AND consumed_at IS NULL;

INSERT INTO audit_events (tenant_id, actor_user_id, action, resource_type, resource_id, outcome, metadata)
VALUES (current_setting('app.tenant_id')::uuid, NULL, 'owner.recover', 'user',
        current_setting('recovery.user_id')::uuid, 'success',
        jsonb_build_object('via', 'runbook', 'ticket', :'ticket'));
SELECT audit_verify_chain() AS must_be_null;
COMMIT;
```

The second person checks, before the session is closed:

- no statement reported an error, and the transaction committed;
- `must_be_null` came back empty (the audit chain still verifies).

This block is executed, exactly as written here, by acceptance test 24
(`apps/api/tests/stage2.acceptance.test.ts`), so it cannot drift from the schema unnoticed. If
you change it, run the tests.

## Afterwards

1. Tell the owner, through the verified channel, to log in. If they have also forgotten the
   password they use "forgot password" themselves. Never set a password for them and never
   handle a reset link on their behalf.
2. Their first session can only set up an authenticator app. Ask them to confirm when it is done
   and to store the new recovery codes.
3. Close the ticket with: who asked, how they were verified, who ran and who checked the steps,
   the time, and the organisation slug. Do not put any secret, code or link in the ticket.

## If something looks wrong

- The block stops with `invalid input syntax for type uuid: ""`: the slug or the email did not
  match one active organisation and one active owner. Nothing was changed. Check the values; do
  not edit the block to force it through.
- `must_be_null` shows a number: the audit chain of that organisation does not verify from that
  sequence number on. Roll back if the transaction is still open, and escalate; this is an
  incident in its own right.
