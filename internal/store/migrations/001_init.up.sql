-- +goose Up
CREATE TABLE tenants (
  id          text PRIMARY KEY,
  name        text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE api_keys (
  id          text PRIMARY KEY,
  tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  key_hash    text NOT NULL UNIQUE,
  scopes      text[] NOT NULL DEFAULT '{}',
  revoked_at  timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX api_keys_tenant_idx ON api_keys (tenant_id);

CREATE TABLE templates (
  name        text NOT NULL,
  version     text NOT NULL,
  manifest    jsonb NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (name, version)
);

CREATE TABLE workers (
  id              text PRIMARY KEY,
  endpoint        text NOT NULL,
  version         text,
  capacity        jsonb NOT NULL DEFAULT '{}',
  warm            jsonb NOT NULL DEFAULT '{}',
  usage           jsonb NOT NULL DEFAULT '{}',
  last_heartbeat  timestamptz,
  state           text NOT NULL DEFAULT 'offline',
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX workers_state_idx ON workers (state);

CREATE TABLE sandboxes (
  id            text PRIMARY KEY,
  tenant_id     text NOT NULL REFERENCES tenants(id),
  template      text NOT NULL,
  tier          text NOT NULL DEFAULT 'native',
  state         text NOT NULL,
  worker_id     text,
  spec          jsonb NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz,
  destroyed_at  timestamptz,
  exit_reason   text
);
CREATE INDEX sandboxes_tenant_state_idx ON sandboxes (tenant_id, state);
CREATE INDEX sandboxes_worker_state_idx ON sandboxes (worker_id, state);
CREATE INDEX sandboxes_state_idx ON sandboxes (state);

CREATE TABLE execs (
  id            text PRIMARY KEY,
  sandbox_id    text NOT NULL REFERENCES sandboxes(id) ON DELETE CASCADE,
  tenant_id     text NOT NULL REFERENCES tenants(id),
  cmd_preview   text NOT NULL,
  cmd_hash      text,
  tty           boolean NOT NULL DEFAULT false,
  decision_id   text,
  started_at    timestamptz NOT NULL,
  ended_at      timestamptz,
  exit_code     integer,
  exit_reason   text,
  usage         jsonb NOT NULL DEFAULT '{}',
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX execs_tenant_started_idx ON execs (tenant_id, started_at);
CREATE INDEX execs_sandbox_idx ON execs (sandbox_id);

CREATE TABLE snapshots (
  id          text PRIMARY KEY,
  tenant_id   text NOT NULL REFERENCES tenants(id),
  template    text NOT NULL,
  layers      jsonb NOT NULL DEFAULT '[]',
  size_bytes  bigint NOT NULL DEFAULT 0,
  state       text NOT NULL DEFAULT 'active',
  refcount    integer NOT NULL DEFAULT 0 CHECK (refcount >= 0),
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX snapshots_tenant_idx ON snapshots (tenant_id);

CREATE TABLE policies (
  id          text PRIMARY KEY,
  tenant_id   text REFERENCES tenants(id),
  version     integer NOT NULL DEFAULT 1,
  doc         jsonb NOT NULL,
  active      boolean NOT NULL DEFAULT true,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE approvals (
  id            text PRIMARY KEY,
  tenant_id     text NOT NULL REFERENCES tenants(id),
  sandbox_id    text REFERENCES sandboxes(id) ON DELETE CASCADE,
  requested_by  text NOT NULL,
  cmd_hash      text,
  request       jsonb NOT NULL DEFAULT '{}',
  status        text NOT NULL DEFAULT 'pending',
  expires_at    timestamptz,
  consumed_at   timestamptz,
  decided_by    text,
  decided_at    timestamptz,
  note          text,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX approvals_tenant_status_idx ON approvals (tenant_id, status);

CREATE TABLE leases (
  id          bigserial PRIMARY KEY,
  sandbox_id  text NOT NULL UNIQUE REFERENCES sandboxes(id) ON DELETE CASCADE,
  worker_id   text NOT NULL,
  epoch       bigint NOT NULL,
  expires_at  timestamptz NOT NULL,
  renewed_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX leases_worker_idx ON leases (worker_id);
CREATE INDEX leases_expires_idx ON leases (expires_at);

CREATE TABLE decisions (
  id          text PRIMARY KEY,
  tenant_id   text NOT NULL REFERENCES tenants(id),
  sandbox_id  text,
  exec_id     text,
  source      text NOT NULL,
  decision    text NOT NULL,
  reason      text,
  tags        jsonb NOT NULL DEFAULT '[]',
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX decisions_tenant_idx ON decisions (tenant_id, created_at);

CREATE TABLE tenant_quotas (
  tenant_id   text PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  quotas      jsonb NOT NULL DEFAULT '{}',
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE quota_reservations (
  id          text PRIMARY KEY,
  tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind        text NOT NULL,
  dimensions  jsonb NOT NULL DEFAULT '{}',
  expires_at  timestamptz NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX quota_reservations_tenant_idx ON quota_reservations (tenant_id);
CREATE INDEX quota_reservations_expires_idx ON quota_reservations (expires_at);

CREATE TABLE usage_daily (
  tenant_id       text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  day             date NOT NULL,
  exec_count      bigint NOT NULL DEFAULT 0,
  egress_bytes    bigint NOT NULL DEFAULT 0,
  snapshot_bytes  bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, day)
);

CREATE TABLE audit_events (
  id          bigserial PRIMARY KEY,
  tenant_id   text,
  sandbox_id  text,
  kind        text NOT NULL,
  actor       text,
  payload     jsonb NOT NULL DEFAULT '{}',
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_events_tenant_idx ON audit_events (tenant_id, id);
CREATE INDEX audit_events_sandbox_idx ON audit_events (sandbox_id);

-- +goose StatementBegin
CREATE FUNCTION audit_events_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only';
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd
CREATE TRIGGER audit_events_no_update_delete
  BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();

CREATE TABLE idempotency_keys (
  tenant_id    text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  key          text NOT NULL,
  state        text NOT NULL CHECK (state IN ('pending', 'done', 'expired')),
  response     jsonb,
  status_code  integer,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, key)
);
CREATE INDEX idempotency_keys_pending_idx ON idempotency_keys (state, created_at);

-- +goose Down
DROP TABLE IF EXISTS idempotency_keys;
DROP TRIGGER IF EXISTS audit_events_no_update_delete ON audit_events;
DROP FUNCTION IF EXISTS audit_events_immutable();
DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS usage_daily;
DROP TABLE IF EXISTS quota_reservations;
DROP TABLE IF EXISTS tenant_quotas;
DROP TABLE IF EXISTS decisions;
DROP TABLE IF EXISTS leases;
DROP TABLE IF EXISTS approvals;
DROP TABLE IF EXISTS policies;
DROP TABLE IF EXISTS snapshots;
DROP TABLE IF EXISTS execs;
DROP TABLE IF EXISTS sandboxes;
DROP TABLE IF EXISTS workers;
DROP TABLE IF EXISTS templates;
DROP TABLE IF EXISTS api_keys;
DROP TABLE IF EXISTS tenants;
