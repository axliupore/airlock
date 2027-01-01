-- +goose Up
-- Per-worker enrollment secret hash. The plaintext secret is returned once on
-- the worker's first registration and persisted by the worker; re-registering
-- an existing worker ID (and changing its endpoint) requires it. This prevents
-- a holder of the shared bootstrap token from hijacking another worker's ID.
ALTER TABLE workers ADD COLUMN IF NOT EXISTS enrollment_secret_hash text NOT NULL DEFAULT '';
-- Fencing token for idempotency claims: a slow request whose pending claim
-- was reclaimed must not clobber the newer request's stored response.
ALTER TABLE idempotency_keys ADD COLUMN IF NOT EXISTS claim_id text;

-- +goose Down
ALTER TABLE idempotency_keys DROP COLUMN IF EXISTS claim_id;
ALTER TABLE workers DROP COLUMN IF EXISTS enrollment_secret_hash;
