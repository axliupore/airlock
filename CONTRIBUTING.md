# Contributing to Airlock

Thanks for your interest in Airlock. Please read the security model in
[docs/threat-model.md](docs/threat-model.md) before proposing changes to the
sandbox engine, worker, egress proxy or guardrails.

## Development setup

Prerequisites: Go 1.26+, Docker (OrbStack/Docker Desktop on macOS, Docker
Engine on Linux), `make`, `curl`.

```bash
./scripts/dev-up.sh
source .dev/env.sh
./scripts/demo/05-sdk-tour.sh
./scripts/dev-up.sh --down
```

On Linux, the worker can run natively as root; on macOS/Windows only the
privileged worker runs in Docker (see the README's split-worker-container
mode).

## Before submitting a PR

```bash
gofmt -l cmd internal pkg examples benchmarks redteam tools   # must be empty
go vet ./...
GOOS=linux go vet ./...
go test -race ./...
go run ./tools/evalguard --evalset guardrail/evalset/ --out /tmp/guardrail-eval.md
diff -u docs/guardrail-eval.md /tmp/guardrail-eval.md
```

Integration tests requiring root/Postgres:

```bash
make test-control                 # Postgres-backed control-plane tests
make test-integration-docker      # privileged Linux container (native + worker)
sudo ./scripts/ci-vm.sh           # full root Ubuntu VM suite (optional)
```

Please keep tests hermetic where possible and make privileged tests
explicitly `t.Skip` with a reason when kernel capabilities are unavailable.

## Design and documentation

- `DESIGN.md` is the design source of truth. If behavior changes, update the
  relevant implementation task in `docs/implementation/` and add an ADR under
  `docs/adr/` when the decision is architectural.
- Keep `docs/protocol.md`, the README, and `CHANGELOG.md` in sync with API or
  behavior changes.
- New demo scripts belong under `scripts/demo/` and should verify their own
  output (non-zero exit on failure).

## Security

- Never commit real API keys, LLM credentials, private keys or JWT key files.
  The fixed dev key and `dev-worker-token` are for local development only.
- Do not weaken the mechanism-level security boundary (namespaces, cgroup,
  seccomp, Landlock, netns/nftables, egress proxy, token fencing) to satisfy a
  test or demo.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md),
  not in public issues.
