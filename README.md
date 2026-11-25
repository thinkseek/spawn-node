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
| `internal/fakegw` | a fake signing gateway (an `http.Handler`; tests wrap it in `httptest`) |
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

## Build

    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" ./cmd/spawn-node

## Checks

    go vet ./... && go test -race ./...
