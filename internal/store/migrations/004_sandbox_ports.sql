-- +goose Up
-- Sandbox port forwarding registrations. The worker holds the actual TCP
-- listener; this row is the control-plane record (who exposed what, when).
-- host_port is the 127.0.0.1 port the worker bound for the forwarding.
CREATE TABLE IF NOT EXISTS sandbox_ports (
    id           text PRIMARY KEY,
    tenant_id    text NOT NULL,
    sandbox_id   text NOT NULL REFERENCES sandboxes(id) ON DELETE CASCADE,
    sandbox_port integer NOT NULL CHECK (sandbox_port BETWEEN 1 AND 65535),
    host_port    integer NOT NULL CHECK (host_port BETWEEN 1 AND 65535),
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_sandbox_ports_sandbox ON sandbox_ports(sandbox_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_sandbox_ports_sandbox_port ON sandbox_ports(sandbox_id, sandbox_port);
CREATE UNIQUE INDEX IF NOT EXISTS uq_sandbox_ports_host_port ON sandbox_ports(host_port);

-- +goose Down
DROP TABLE IF EXISTS sandbox_ports;
