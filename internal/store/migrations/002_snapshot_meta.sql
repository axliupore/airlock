-- +goose Up
ALTER TABLE snapshots ADD COLUMN IF NOT EXISTS name text;
ALTER TABLE snapshots ADD COLUMN IF NOT EXISTS digest text;
ALTER TABLE snapshots ADD COLUMN IF NOT EXISTS manifest_key text;
ALTER TABLE snapshots ADD COLUMN IF NOT EXISTS source_spec jsonb NOT NULL DEFAULT '{}';
ALTER TABLE snapshots ADD COLUMN IF NOT EXISTS delete_requested_at timestamptz;
ALTER TABLE snapshots ADD COLUMN IF NOT EXISTS cache_purged boolean NOT NULL DEFAULT false;
ALTER TABLE snapshots ADD COLUMN IF NOT EXISTS deleted_at timestamptz;
ALTER TABLE sandboxes ADD COLUMN IF NOT EXISTS snapshot_id text REFERENCES snapshots(id);
CREATE INDEX IF NOT EXISTS snapshots_digest_idx ON snapshots (digest);
CREATE INDEX IF NOT EXISTS sandboxes_snapshot_idx ON sandboxes (snapshot_id);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION snapshot_ref_inc() RETURNS trigger AS $$
BEGIN
  IF NEW.snapshot_id IS NOT NULL THEN
    UPDATE snapshots SET refcount = refcount + 1 WHERE id = NEW.snapshot_id;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS sandboxes_snapshot_ref_inc ON sandboxes;
CREATE TRIGGER sandboxes_snapshot_ref_inc
  AFTER INSERT ON sandboxes
  FOR EACH ROW EXECUTE FUNCTION snapshot_ref_inc();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION snapshot_ref_dec() RETURNS trigger AS $$
BEGIN
  IF OLD.snapshot_id IS NOT NULL
     AND OLD.state IN ('creating','ready','running','stopping')
     AND NEW.state IN ('stopped','failed') THEN
    UPDATE snapshots SET refcount = GREATEST(refcount - 1, 0) WHERE id = OLD.snapshot_id;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS sandboxes_snapshot_ref_dec ON sandboxes;
CREATE TRIGGER sandboxes_snapshot_ref_dec
  BEFORE UPDATE OF state ON sandboxes
  FOR EACH ROW EXECUTE FUNCTION snapshot_ref_dec();

-- +goose Down
DROP TRIGGER IF EXISTS sandboxes_snapshot_ref_dec ON sandboxes;
DROP FUNCTION IF EXISTS snapshot_ref_dec();
DROP TRIGGER IF EXISTS sandboxes_snapshot_ref_inc ON sandboxes;
DROP FUNCTION IF EXISTS snapshot_ref_inc();
DROP INDEX IF EXISTS sandboxes_snapshot_idx;
DROP INDEX IF EXISTS snapshots_digest_idx;
ALTER TABLE sandboxes DROP COLUMN IF EXISTS snapshot_id;
ALTER TABLE snapshots DROP COLUMN IF EXISTS deleted_at;
ALTER TABLE snapshots DROP COLUMN IF EXISTS cache_purged;
ALTER TABLE snapshots DROP COLUMN IF EXISTS delete_requested_at;
ALTER TABLE snapshots DROP COLUMN IF EXISTS source_spec;
ALTER TABLE snapshots DROP COLUMN IF EXISTS manifest_key;
ALTER TABLE snapshots DROP COLUMN IF EXISTS digest;
ALTER TABLE snapshots DROP COLUMN IF EXISTS name;
