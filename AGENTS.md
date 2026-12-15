# AGENTS.md — `thinkseek/spawn-node`

## Canonical Design SSOT
- Cross-repo architecture, wire protocols, security boundaries, and release contracts live in [`thinkseek/spawn/docs/SPAWN-MANUAL.tree.md`](https://github.com/thinkseek/spawn/blob/main/docs/SPAWN-MANUAL.tree.md).
- Keep [`README.md`](./README.md) and [`README.zh-CN.md`](./README.zh-CN.md) in exact section and config/RPC parity with `origin/main` source (`internal/daemon/config.go`, `agentexec/guardian.go`, `proto/messages.go`, `proto/terminal_bridge.go`, `agentobs/bridge.go`).

## Hard Invariants (Enforced by `internal/guard` & CI)
- **Go stdlib only & `CGO_ENABLED=0`**: `go.mod` must have zero external `require` entries and no `go.sum`. On Linux, `sandbox` refuses cgo at compile time; always build and test with `CGO_ENABLED=0`.
- **Zero database credentials**: never import `database/*` or a Postgres driver; worker packages never import `front/` or `coord/`; `*DATABASE_URL*`, `PGPASSWORD`, and `PGPASSFILE` fail closed (exit `78`) and are rejected in `guardian.env` and agent grants.
- **`#71` Herdr test isolation**: tests MUST NEVER connect to or reconcile a host's live `spawn-hc` / `herdr-core` socket. Point `herdr_socket` at a never-existing temp path or inject a mock `HerdrClient` (with `DisableHostScan` / mock listers).
- **ADR-012 test hygiene**: all tests must pass under `umask 0077` with a `>= 90`-byte `TMPDIR` (exercising the 108-byte `sun_path` limit).
- **Operational safety & hygiene**:
  - Never use `rm -rf` in commands or scripts (use `shutil.rmtree` or safe Go cleanup).
  - Never touch live `spawn-node` / `spawn-hc` services during repo work.
  - Never loosen [`scripts/code-health-watch.json`](./scripts/code-health-watch.json) baselines or allowlists.
  - Zero `Co-Authored-By` or AI trailers in commits or PR descriptions.

## Mandatory Verification on Every Change
Run before committing or opening a PR:
```bash
python3 -I scripts/check-docs.py
python3 -I scripts/check-code-health.py --enforce --diff-base origin/main
CGO_ENABLED=0 go vet ./...
```
- When touching doc scripts: also run `bash scripts/test-check-docs.sh` and `shellcheck scripts/*.sh`.
- When touching Go code: run targeted `CGO_ENABLED=0 go test -count=1 <pkg>` (and `gofmt -l .` must be empty).
