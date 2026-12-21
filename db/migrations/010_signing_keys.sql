-- 010_signing_keys.sql
-- Stage 3: the keys that sign ID tokens (docs/api/stage-3-contract.md section 2.7).
-- Requires 001 to 009.
--
-- RS256 only. The private key is sealed (secret-box sealFor, purpose 'signing-key', bound to the
-- row's id) and opened only in the server's memory. States:
--   next     published, not used yet
--   active   signs; exactly one
--   retired  published until published_until, then not
-- Written only by `iam keys init` and `iam keys rotate`, which connect as the owner role. The
-- runtime role may only read (proved by db/tests/operator_only.sql).

CREATE TABLE signing_keys (
  id                 UUID PRIMARY KEY,
  kid                TEXT NOT NULL UNIQUE CHECK (kid ~ '^[A-Za-z0-9_-]{16,64}$'),
  alg                TEXT NOT NULL DEFAULT 'RS256' CHECK (alg = 'RS256'),
  public_jwk         JSONB NOT NULL,
  private_ciphertext BYTEA NOT NULL,                         -- AES-256-GCM (ciphertext||tag) of the PKCS#8 DER
  private_nonce      BYTEA NOT NULL,
  key_version        INTEGER NOT NULL,
  state              TEXT NOT NULL CHECK (state IN ('next', 'active', 'retired')),
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  activated_at       TIMESTAMPTZ,
  retired_at         TIMESTAMPTZ,
  published_until    TIMESTAMPTZ,
  CHECK ((state = 'retired') = (retired_at IS NOT NULL AND published_until IS NOT NULL)),
  CHECK (state = 'next' OR activated_at IS NOT NULL)
);
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (state) WHERE state = 'active';
CREATE UNIQUE INDEX signing_keys_one_next ON signing_keys (state) WHERE state = 'next';

REVOKE ALL ON signing_keys FROM PUBLIC;
GRANT SELECT ON signing_keys TO iam_app;
