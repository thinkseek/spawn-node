# spawn-node

Static pure-stdlib Go node daemon and UDS-backed host frontend/relay suite for Spawn (`CGO_ENABLED=0`, zero external modules in [`go.mod`](go.mod), zero `go.sum`, zero `database/*` / Postgres drivers).

In Phase 2, one `spawn-node` binary (`cmd/spawn-node`) serves all three non-DB planes while Rust `spawn serve --ipc` remains the sole Postgres credential holder behind local `core.sock`:

```text
  Browser / PWA ──HTTPS──▶ spawn-node front --serve edge      (:8787)  ──┐
  Remote Nodes  ──HTTPS──▶ spawn-node front --serve node      (:18096) ──┼─▶ core.sock (0600, SO_PEERCRED) ──▶ spawn serve --ipc ──▶ Postgres
  Rust Bridge   ──UDS───▶  spawn-node front --serve outbound  (out.sock) ──▶ HTTPS allowlist (Keep LoadCredential)
  Node Daemon   ──HTTPS──▶ spawn-node run / enroll (outbound HTTPS + namespace sandbox, zero listeners)
  E2E Clients   ──HTTPS──▶ spawn-node coord (:8792, zero-trust ciphertext blind relay)
```

## Subcommands (`cmd/spawn-node`)

| Command | Role & Boundary |
| --- | --- |
| `spawn-node enroll` | Enrolls a worker identity (`--gateway`, `--token-file <path\|->`; never `--token`), pins `primary.pub`, creates mode-`0600` `node.key`. |
| `spawn-node run` | Worker daemon: serial heartbeat loop (`power/` AC/battery telemetry), CAS sync/retention, namespace sandbox execution, streaming result upload. Exits `78` on revocation, `76` on `stale_boot`. |
| `spawn-node sandbox-init` | Internal Linux user+mount namespace helper re-executed by `sandbox/` (`no_new_privs`, full cap drop). Takes no arguments. |
| `spawn-node front --serve <edge\|node\|outbound[,...]>` | UDS-backed host frontends (`zero *DATABASE_URL*`): `edge` (`GET`/`HEAD` L4 cache + SSE `/api/stream` + API proxy over `core.sock`), `node` (signed `/node/v1/*` gateway + CAS artifacts/results over `core.sock`), `outbound` (private `out.sock` named unary RPCs `/out/v1/health` and `/out/v1/jev/call`). |
| `spawn-node coord` | Pure-stdlib `spawn-e2e-v2` ciphertext blind relay (`--listen 127.0.0.1:8792`, `--max-envelope-bytes` capped at 4 MiB, `--envelope-ttl`, `--channel-ttl`, `--rate-per-sec`, `--rate-burst`, optional `SPAWN_COORD_TOKEN`; zero decryption, zero DB access). |
| `spawn-node version` / `help` | Prints build version or CLI usage. |

## Packages

| Package | What |
| --- | --- |
| `proto/` | Request envelope (8 signed lines), response signature (7 lines), grant signature, strict validators (target, decimals, JSON, base64url), size caps, `tree_sha256_v1`. |
| `identity/` | `node.key` (Ed25519, PKCS#8, `0600`), state-directory `flock`, fsynced `boot_counter` → `boot_id`, pinned `primary.pub`. |
| `enroll/` | `spawn-node enroll`: seq-0 proof of possession, primary key pinned through the token's 16-byte prefix. |
| `heartbeat/` | Strictly serial beat loop: adaptive pacing, jitter, edges, Full Jitter backoff, signed-only clock skew, refusals, and `power` telemetry early-beat triggers. |
| `power/` | Stdlib-only host AC/battery probe (Linux `/sys/class/power_supply/*` skipping `scope=Device`; macOS `pmset -g batt`), deep clone, and `MovedPct = 5` trigger logic. |
| `leases/` | `state/leases.json` (crash-only, rewritten whole), monotonic self-fence, process-group kill, pending results. |
| `cas/` | `spawn-cas`: `objects/<algo>/<2 hex>/<hex>` (`0444`), `pins/`, store-recorded LRU, crash-only GC (`artifacts` 20 GiB, `base-cache` 50 GiB), `cargo-homes`/`web-deps` retention; `sha256:`/`blake3:` digests (`blake3` parsed, never verified: stdlib only). |
| `artifacts/` | `GET /node/v1/artifacts/<algo:hex>` with the envelope, absolute `https://` URLs without it; `Range` resume, digest verification, refetch from zero on mismatch; signed `registry-manifest`. |
| `mirror/` | Bare mirror `repos/<repo>.git`: baseline/delta unbundle, `warm_bases` (≤ 4), restricted no-hardlink clone; controller pack unpack + `scenarios_sha256` (`tree_sha256_v1`). |
| `spec/` | Exact spec bytes (section 3.3 key order) and `spec_sha256`; canonical `holds`. |
| `sync/` (`nodesync`) | `need_sync`: registry pack → `cargo-homes/<R>`, lockfile → `web-deps/<W>`, toolchain; staging → verify → `flock` → rename, never touching a live version. |
| `sandbox/` | Tier 1 launcher and `spawn-node sandbox-init` (Linux): identity-mapped user+mount namespace, sized tmpfs, `ro000` masks + readable-path assertion, full capability drop + `no_new_privs`; `Direct` (no isolation) for tests; `nocgo_linux.go` compile-time cgo refusal. |
| `watchdog/` | Local `tmpfs_budget_mb` reservations and the 2 s `Shmem` watchdog with the 2 s post-exit grace (`delayed_mntput`), one victim at a time. |
| `result/` | Bounded stdout/stderr capture, streamed log with the 32 MiB head+tail rule, metadata line, signed streaming upload with restart retry. |
| `executor/` | `gate` executor: budget, pins, fetch, mirror, controller, `requires`, cleared environment, timeout, result. |
| `front/` | Host UDS frontends (`edge`, `node`, `outbound`): L4 `atomic.Pointer` read cache (`DefaultCacheMaxBytes = 32 MiB`, includes `/api/features/truth` and `/api/episodes`, strips `?token=`/`Authorization`, `HEAD` `Content-Length` parity, transparent non-`POST` write forwarding preserving upstream `405 Allow`), SSE `StreamHub` (`DefaultMaxRingBytes = 32 MiB`, `>= 4096` ring with `resync`), signed `/node/v1/*` gateway (`core.sock` `/ipc/v1/node/*`), `out.sock` outbound unary relay, 50 ms `--bind-retry-timeout` (`5s` default), `SO_PEERCRED` UDS bind/dial validation, and cross-process Rust-vs-Go parity tests. |
| `coord/` | Zero-trust `spawn-e2e-v2` ciphertext blind relay (`SPAWN_COORD_TOKEN` auth when non-loopback, 256 KiB default / 4 MiB max envelope cap, 60 s envelope TTL, 10 m channel TTL, per-peer/source token bucket, zero DB env guard). |
| `e2e/` | `spawn-e2e-v2` end-to-end envelope cryptography (X25519 + HKDF-SHA256 + AES-256-GCM + Ed25519), low-order point rejection, `±120s` `ReplayCache`, and PKCS#8 Ed25519 v1/v2 key codec. |
| `cmd/spawn-node/` | Unified multi-role CLI (`enroll`, `run`, `sandbox-init`, `front`, `coord`, `version`) and systemd-vs-CLI flag parity tests (`front_test.go`). |
| `cmd/gwstub/` | Probe P3 local signing gateway test stub. |
| `internal/daemon` | `spawn-node run`: wires heartbeat, sync, mirror, lease, CAS, sandbox, watchdog, and result upload around one node identity. |
| `internal/guard` | Architecture invariant suite (`TestDepsStandardLibraryOnly`, `TestLinuxBuildRefusesCgo`, `TestNoListenerOutsideTests`, `TestWorkerPackagesDoNotImportFrontOrCoord`, `TestFrontZeroDatabaseBoundary`, `TestSystemdUnitsInvariants`). |
| `internal/fakegw` | Fake signing gateway (`http.Handler` for `httptest`): beats, spec, artifacts with `Range`, registry manifest, results. |
| `testdata/` | Golden cross-repo fixtures (`node-protocol-v1/`, `spawn-ipc-v1/`, `spawn-e2e-v2/`, `pkcs8-ed25519-v2/`). |

## Systemd Units (`deploy/systemd/`)

Three user systemd units split host frontends cleanly with explicit `GOMEMLIMIT` / `MemoryMax` bounds and zero Postgres credentials:

| Unit | Role & Address | Memory Caps | Key Settings |
| --- | --- | --- | --- |
| [`deploy/systemd/spawn-node-edge.service`](deploy/systemd/spawn-node-edge.service) | `front --serve edge` (`127.0.0.1:8787` ↔ `%t/spawn/core.sock`) | `GOMEMLIMIT=256MiB`, `MemoryMax=512M` | `--bind-retry-timeout 5s`, optional `EnvironmentFile=-%h/.config/spawn/node-edge.env` |
| [`deploy/systemd/spawn-node-gw.service`](deploy/systemd/spawn-node-gw.service) | `front --serve node` (`127.0.0.1:18096` ↔ `%t/spawn/core.sock`) | `GOMEMLIMIT=256MiB`, `MemoryMax=512M` | `--bind-retry-timeout 5s`, mode-`0600` primary PKCS#8 key + local CAS/artifacts/results dirs, optional `node-gw.env` |
| [`deploy/systemd/spawn-node-out.service`](deploy/systemd/spawn-node-out.service) | `front --serve outbound` (`%t/spawn/out.sock`) | `GOMEMLIMIT=128MiB`, `MemoryMax=256M` | `LoadCredential=typesafe.api-key:/run/keep/typesafe.api-key`, `RestartPreventExitStatus=243 78`, `SPAWN_OUT_ALLOWLIST=https://api.typesafe.ai/v1/systemone`, optional `node-out.env` |

## Security & Hard Isolation Contracts

- **`CGO_ENABLED=0` Pure Stdlib Red Line**: Zero external modules in [`go.mod`](go.mod) and no `go.sum` (`TestDepsStandardLibraryOnly`). On Linux, `sandbox/nocgo_linux.go` refuses cgo compilation at build time because `syscall.AllThreadsSyscall` (capability drop) returns `ENOTSUP` whenever `runtime/cgo` is linked (`TestLinuxBuildRefusesCgo`).
- **D3 Hard Isolation (Zero PG Driver / Zero `spawn.env`)**: No package in `thinkseek/spawn-node` may import `database/*` or Postgres drivers; the 17 worker packages cannot import `front/` or `coord/` (`TestWorkerPackagesDoNotImportFrontOrCoord`); no `deploy/systemd/*.service` unit may reference `spawn.env` or `DATABASE_URL`; and `front` / `coord` abort startup if any `*DATABASE_URL*` variable exists in the process environment (`CheckZeroDatabaseEnv`).
- **`core.sock` (`0600` + `SO_PEERCRED`)**: Rust `spawn serve --ipc` binds `%t/spawn/core.sock` inside a mode-`0700` directory with mode `0600` and kernel `SO_PEERCRED` effective-UID checks. `front.NewCoreTransport` re-validates via `os.Lstat` (non-symlink, socket, `st.Uid == euid`, `perm & 0o077 == 0`) on startup and every dial, keeping `CoreIdleConnTimeout = 30s` below Rust core's `60s` idle timeout.
- **`out.sock` (`0600` + `SO_PEERCRED` + `503`/`200`/`HEAD`)**: `BindPrivateUnixSocket` creates the parent dir (`0700`), holds an exclusive `flock` (`out.sock.lock`), binds atomically via temp path + `0600` + rename, and verifies `SO_PEERCRED` `ucred.Uid == euid` on every accepted connection. Over `out.sock`:
  - `/out/v1/health` handles `GET` and `HEAD` (`405` + `Allow: GET, HEAD` otherwise; `HEAD` writes exact `Content-Length` with an empty body), returning `200 OK` (`{"ok":true,"role":"outbound","routes":["/out/v1/health","/out/v1/jev/call"],"jev_configured":true}`) when a key is loaded and `503 Service Unavailable` (`jev_configured: false`) when unconfigured so Keep health probes catch missing credentials.
  - `/out/v1/jev/call` accepts `POST` `application/json` with explicit `Content-Length` (1 B..256 KiB, no `Transfer-Encoding`), strict allowlist URL validation, no auth forwarding on redirects, and Bearer redaction in `502` error details.

## Fixtures

`testdata/node-protocol-v1/vectors.json` is the output of the design's `gen_vectors.py`, copied verbatim. Every other fixture file in `node-protocol-v1/` is derived from it by `proto/fixtures_test.go`; `MANIFEST.sha256` (`sha256sum` format, sorted) covers all of them. `go test ./proto` fails on any byte of difference; after a deliberate change (which must land in both repositories), regenerate with:

    go test ./proto -run TestFixtures -update

`TestProbeP6` is Probe P6: every key, id, digest and signature of `vectors.json` reproduced by `crypto/ed25519`.

`gate-outcomes/*.json` (one per row of section 6.2) are produced by a fake `gate.sh` through the real executor; regenerate them (and the manifest) with:

    go test ./executor -run TestGateOutcomes -update

Every fact in them has `scripts/rsi/gate.sh`'s exact shape (main `a2f1ab397`): written as one line to `$SPAWN_GATE_VERDICT` (so it is in `verdict_raw`, the only place `gate.rs::decide` reads it) and echoed as stdout's last line; exit 4's base disagreement is the gate's own two text lines. The Rust side asserts `decide`'s class (the `decide` field) on these exact bytes, so a change of wording lands in both repositories at once. A run the node killed (`timed_out`, fenced, revoked, self-fenced, the watchdog) carries no verdict.

Golden cross-repo fixtures under `testdata/spawn-ipc-v1/`, `testdata/spawn-e2e-v2/`, and `testdata/pkcs8-ed25519-v2/` are also verified by `MANIFEST.sha256`.

## Configuration (`spawn-node run --config <file>`)

JSON, every key optional. On N252:

    {"work_root": "/data01/spawn-node",
     "forbid_readable_paths": ["/data00/spawn-postgres"],
     "gate_pg_bin": "/data00/spawn-toolchain/bin",
     "holds": {"pg": "16"},
     "labels": ["linux", "x86_64", "tier:tmpfs-bwrap", "kernel:5.4"],
     "capacities_total": {"gate_sandbox": 4, "batch_cpu": 160},
     "tmpfs_budget_mb": 262144}

`sandbox` is `namespace` (default) or `direct-unsafe` (no isolation; tests only).

## Build & Checks

Build the full workspace and release binary (requires `CGO_ENABLED=0` on Linux):

    CGO_ENABLED=0 go build ./...
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X github.com/thinkseek/spawn-node/internal/buildinfo.BuildSHA=$(git rev-parse HEAD)" ./cmd/spawn-node

Run static vet and the full pure-Go test suite across all 27 packages (including `./sandbox`, `./executor`, `./internal/daemon`, `./cmd/spawn-node`, and `./internal/guard`):

    CGO_ENABLED=0 go vet ./...
    CGO_ENABLED=0 go test -count=1 ./...

Run the race detector:
- On non-Linux hosts:

      go test -race -count=1 ./...

- On Linux, `-race` requires cgo, which `sandbox/nocgo_linux.go` intentionally rejects for `sandbox` and the 3 packages that import it (`executor`, `internal/daemon`, `cmd/spawn-node`), so pair `CGO_ENABLED=0 go test -count=1 ./...` with `-race` on all remaining 22 packages:

      go test -race -count=1 $(CGO_ENABLED=0 go list ./... | grep -Ev '/(sandbox|executor|internal/daemon|cmd/spawn-node)$')
