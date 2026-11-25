# spawn-node

The node daemon of spawn-node v1 (design: `design-spawn-node-and-storage-v1-fable52.md`,
sections 1–3, 7 and 12.1). Static Go, standard library only, `CGO_ENABLED=0`.
It talks to the gateway over outbound HTTPS only: no listener, no database
driver, no model SDK.

| Package | What |
| --- | --- |
| `proto/` | request envelope (8 signed lines), response signature (7 lines), grant signature, strict validators (target, decimals, JSON, base64url), size caps, `tree_sha256_v1` |
| `identity/` | `node.key` (Ed25519, PKCS#8, 0600), state-directory `flock`, fsynced `boot_counter` → `boot_id`, pinned `primary.pub` |
| `enroll/` | `spawn-node enroll`: seq-0 proof of possession, primary key pinned through the token's 16-byte prefix |
| `heartbeat/` | the strictly serial beat loop: adaptive pacing, jitter, edges, Full Jitter backoff, signed-only clock skew, refusals |
| `leases/` | `state/leases.json` (crash-only, rewritten whole), monotonic self-fence, process-group kill, pending results |
| `cas/` | spawn-cas: `objects/<algo>/<2 hex>/<hex>` (0444), `pins/`, store-recorded LRU, crash-only GC (`artifacts` 20 GiB, `base-cache` 50 GiB), result and `cargo-homes`/`web-deps` retention; `sha256:`/`blake3:` digests (blake3 parsed, never verified: stdlib only) |
| `artifacts/` | `GET /node/v1/artifacts/<algo:hex>` with the envelope, absolute `https://` URLs without it; `Range` resume, digest verification, refetch from zero on mismatch; signed `registry-manifest` |
| `mirror/` | bare mirror `repos/<repo>.git`: baseline/delta unbundle, `warm_bases` (≤ 4), restricted no-hardlink clone; controller pack unpack + `scenarios_sha256` (`tree_sha256_v1`) |
| `spec/` | the spec's exact bytes (section 3.3 key order) and `spec_sha256`; canonical `holds` |
| `sync/` (package `nodesync`) | `need_sync`: registry pack → `cargo-homes/<R>`, lockfile → `web-deps/<W>`, toolchain; staging → verify → `flock` → rename, never touching a live version |
| `sandbox/` | Tier 1 launcher and the `spawn-node sandbox-init` helper (Linux): identity-mapped user+mount namespace, sized tmpfs, `ro000` masks + readable-path assertion, full capability drop + `no_new_privs`; `Direct` (no isolation) for tests |
| `watchdog/` | local `tmpfs_budget_mb` reservations and the 2 s `Shmem` watchdog with the 2 s post-exit grace (`delayed_mntput`, addendum 16), one victim at a time |
| `result/` | bounded stdout/stderr capture, streamed log with the 32 MiB head+tail rule, the metadata line, signed streaming upload with restart retry |
| `executor/` | the `gate` executor: budget, pins, fetch, mirror, controller, `requires`, cleared environment, timeout, result |
| `internal/daemon` | `spawn-node run`: everything above around one identity |
| `internal/fakegw` | a fake signing gateway (an `http.Handler`; tests wrap it in `httptest`): beats, spec, artifacts with `Range`, registry manifest, results |
| `testdata/node-protocol-v1/` | golden fixtures shared byte-for-byte with `crates/spawn-node-proto` |

## Fixtures

`testdata/node-protocol-v1/vectors.json` is the output of the design's
`gen_vectors.py`, copied verbatim. Every other fixture file is derived from it by
`proto/fixtures_test.go`; `MANIFEST.sha256` (sha256sum format, sorted) covers all
of them. `go test ./proto` fails on any byte of difference; after a deliberate
change (which must land in both repositories), regenerate with

    go test ./proto -run TestFixtures -update

`TestProbeP6` is Probe P6: every key, id, digest and signature of `vectors.json`
reproduced by `crypto/ed25519`.

`gate-outcomes/*.json` (one per row of section 6.2) are produced by a fake
`gate.sh` through the real executor; regenerate them (and the manifest) with

    go test ./executor -run TestGateOutcomes -update

Every fact in them has `scripts/rsi/gate.sh`'s exact shape (main `a2f1ab397`):
written as one line to `$SPAWN_GATE_VERDICT` (so it is in `verdict_raw`, the
only place `gate.rs::decide` reads it) and echoed as stdout's last line;
exit 4's base disagreement is the gate's own two text lines. The Rust side
asserts `decide`'s class (the `decide` field) on these exact bytes, so a
change of wording lands in both repositories at once. A run the node killed
(`timed_out`, fenced, revoked, self-fenced, the watchdog) carries no verdict.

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

## Build

    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" ./cmd/spawn-node

`CGO_ENABLED=0` is required on Linux: the capability drop uses
`syscall.AllThreadsSyscall`, which returns `ENOTSUP` whenever `runtime/cgo` is
linked (a native Linux build links it through `net` by default).
`sandbox/nocgo_linux.go` makes a Linux build with cgo fail to compile
(`undefined: spawn_node_needs_CGO_ENABLED_0_on_Linux_...`).

## Checks

    go vet ./... && go test -race ./...

On Linux, `-race` needs cgo, which the guard refuses for `sandbox` and the
packages that import it (`executor`, `internal/daemon`, `cmd/spawn-node`); run

    CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test ./...
