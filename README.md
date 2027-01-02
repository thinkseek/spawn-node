# spawn-node

English · [简体中文](./README.zh-CN.md)

`spawn-node` is the Go side of [Spawn](https://github.com/thinkseek/spawn): one static binary that runs gate and agent jobs (including the optional per-node Guardian) on worker machines, bridges local terminals outbound to the gateway, and serves the database-free host fronts (web edge, node gateway, outbound relay). It uses only the Go standard library (`CGO_ENABLED=0`, no external modules) and never holds a database credential.

## The Spawn ecosystem

| Repository | Role |
| --- | --- |
| [`thinkseek/spawn`](https://github.com/thinkseek/spawn) | Rust core: `spawn` CLI, PostgreSQL event log, missions, landing gate, `spawn serve --ipc` |
| [`thinkseek/spawn-node`](https://github.com/thinkseek/spawn-node) (this repo) | Worker daemon and host fronts; reach the core only over a local Unix socket or signed HTTPS |
| [`thinkseek/spawn-android`](https://github.com/thinkseek/spawn-android) | Android client for the dashboard API served through the edge front |

The cross-repo canonical design manual SSOT lives in `thinkseek/spawn` at [`docs/SPAWN-MANUAL.tree.md`](https://github.com/thinkseek/spawn/blob/main/docs/SPAWN-MANUAL.tree.md). Coding agents working in this repo should also follow [`AGENTS.md`](./AGENTS.md).

## Architecture

```text
Browser / app ──HTTP───▶ front --serve edge     (127.0.0.1:8787)  ─┐
Worker nodes  ──HTTPS──▶ front --serve node     (127.0.0.1:18096) ─┼─▶ core.sock ─▶ spawn serve --ipc ─▶ PostgreSQL
Rust core     ──UDS────▶ front --serve outbound (out.sock) ─▶ allowlisted HTTPS
Worker node:  spawn-node run ──signed HTTPS/WSS──▶ node gateway (outbound only, no listener)
E2E peers     ──TCP────▶ spawn-node coord (127.0.0.1:8792, ciphertext-only relay)
```

Only the Rust core (`spawn serve --ipc`) connects to PostgreSQL. Every Go role reaches it through `core.sock` or the signed node protocol (including the outbound signed WebSocket terminal bridge `GET /node/v1/terminal-bridge` and `POST /node/v1/agent-events`).

## Subcommands

| Command | What it does |
| --- | --- |
| `enroll` | Registers this machine with a gateway using a one-time token from `--token-file <path\|->` (never an argument); writes a `0600` Ed25519 `node.key` and pins the primary's public key. Flags: `--gateway`, `--name`, `--cell` (default `c0`), `--spec-file`, `--root`, `--replace` |
| `run` | Worker daemon: heartbeats (with version, build SHA, and optional `guardian` status), syncs what the gateway asks for, runs gate jobs (`controller_pack` or `d6-cas-v1` `controller_tree`) in a Linux namespace sandbox and agent jobs in `spawn-hc` / `herdr-core`, supervises the optional per-node Guardian, runs the outbound terminal bridge (`/node/v1/terminal-bridge`), and uploads results; beats `draining` with `unready_reasons` and refuses grants while "/", node data or memory is under its floor or the gate executor lacks a program; reports memory, disks and a root-disk placement advisory in each beat; fails closed with exit `78` if `*DATABASE_URL*`, `PGPASSWORD`, or `PGPASSFILE` is present. Flags: `--gateway`, `--config`, `--root`, `--drain-timeout`, `--keep-agent-socket`. Exit `78`: revoked or forbidden DB env (do not restart); exit `76`: another process owns this identity |
| `front --serve <roles>` | Host fronts, any comma-separated mix of `edge` (HTTP/SSE `/api/*` proxy, read cache, optional `--web` static files; reads bearer token from `$CREDENTIALS_DIRECTORY/spawn-serve.token` or transitions via `SPAWN_SERVE_TOKEN`, `--require-serve-token-credential`), `node` (signed `/node/v1/*` gateway and CAS artifacts) and `outbound` (`/out/v1/health`, `/out/v1/jev/call` on `out.sock`) |
| `coord` | Blind relay for `spawn-e2e-v2` encrypted envelopes (`--listen`, default `127.0.0.1:8792`); never decrypts, never touches a database |
| `status`, `doctor` | Read-only node diagnostics (`doctor` adds the Linux OOM order, `oom_protection`) reporting `buildinfo` version/SHA, Go runtime info, zero-DB env audit, namespace/`bwrap` probe, `d6-cas-v1` state, storage (memory, disks, root-disk advisory, readiness floors), and optional `--config <file>` M2 gate readiness (`--root`, `--cas`, `--config`, `--keep-agent-socket`, `--json`; `doctor --strict` exits `1` when unhealthy); `doctor --live-probe` is an opt-in post-release loopback-only diagnostic that starts an in-process `127.0.0.1` capture proxy (no disk or credential retention), checks engine executable/tool-schema compliance, fails closed on unexpected external hosts/MCP endpoints or secret headers/bodies, reports the structured `live_probe` field (`pass`/`fail`/`skipped`), and exits `1` under `--strict` on failure; it is never wired into `run`, heartbeat, or dispatch; never reads or prints credentials |
| `toolchain <sync\|doctor>` | Manages the SHA-256-verified relocatable Gate Toolchain bundle configured by `gate_toolchain` (`sync` ensures, verifies, probes, and atomically activates; `doctor` runs read-only inspection and live `bwrap`/PG16 health probes); flags `--config`, `--root`, `--json` |
| `protect` | Writes (`--undo` removes) a `systemd --user` drop-in `50-spawn-oom.conf` pinning `OOMScoreAdjust=-500` on `spawn-node.service` and `spawn-hc.service`; previews and asks first (`--dry-run` writes nothing, `--yes` skips the prompt), refuses to touch a drop-in it did not write, and never restarts units. Independently, every namespace-sandboxed gate raises itself to `oom_score_adj` 500, so the kernel kills a gate before the daemon even where an unprivileged user manager ignores the negative score; `doctor` reports the effective order as `oom_protection` (`protected`, `exposed` or `unsupported_platform`; advisory, never unhealthy) |
| `trace summary` | Zero-dependency hotspot summary of JSON-lines spans `{"ts","op","dur_ms","status"}` from files or stdin: per-op count, errors, interruptions, p50/p95/max/total ms sorted by total (`--since 30m`, `--limit 25`, `--json`); log prefixes before `{` and truncated lines are tolerated |
| `cas <subcommand>` | Read-only `d6-cas-v1` CAS tooling (`inspect`, `verify [--digest <sha256:...> \| --all]`, `project-oid --tree <sha256:...>`, `materialize --tree <sha256:...> --dest <empty-dir>`); flags `--cas`, `--root`, `--json`; opens CAS strictly read-only |
| `selftest` | Deterministic offline loopback verification of core Network Agent Runtime invariants (CAS singleflight dedup, bulk/heartbeat transport isolation, `*artifacts.Error` wrapping fidelity, multi-repo `warm_bases`); flags `--json`, `--timeout <dur>`; exits `0` when all pass or `1` on failure |
| `version`, `help` | `version` prints `spawn-node <version> <build SHA>`; `help` prints usage |

`sandbox-init`, `agent-wrap`, and `agent-mcp` also exist as internal helpers re-executed inside the job namespace, agent jail, or structured MCP stdio bridge. Do not call them directly.

## Quick start

```bash
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X github.com/thinkseek/spawn-node/internal/buildinfo.BuildSHA=$(git rev-parse HEAD)" \
  -o spawn-node ./cmd/spawn-node
./spawn-node version

# Worker: on the primary, `spawn node enroll-token <name>` prints a one-time token.
./spawn-node enroll --gateway https://gw.example --token-file - --name worker-1 < token.txt
./spawn-node run --gateway https://gw.example --config node.json
# Re-enroll a worker (daemon stopped, no lease or unacknowledged result left):
./spawn-node enroll --replace --gateway https://gw.example --token-file - --name worker-1 < token.txt

# Primary host: start `spawn serve --ipc` first, then the fronts.
./spawn-node front --serve edge,node,outbound \
  --node-key-file ~/.config/spawn/node-gateway.pk8 --cas <dir> --artifacts <dir> --results <dir>
```

Without `-ldflags`, `version` falls back to the VCS revision Go embeds, if any. State lives in `$HOME/.spawn-node` unless `--root` is given. `run --config` takes an optional JSON file, every key optional:

```json
{"work_root": "/data/spawn-node",
 "forbid_readable_paths": ["/data/postgres"],
 "holds": {"pg": "16"},
 "labels": ["linux", "x86_64"],
 "capacities_total": {"gate_sandbox": 4},
 "tmpfs_budget_mb": 65536}
```

`tmpfs_budget_mb` omitted keeps the enrolled spec's budget; any value, `0` included, replaces it (0 to 2^43-1 MB, so its size in bytes fits a signed 64-bit integer). `0` disables tmpfs reservations: no tmpfs-backed gate can run, and `doctor` reports it while `gate_sandbox` is offered.

`enroll --replace` re-enrolls a node whose `primary.pub` is already pinned. It refuses while `leases.json` holds any lease or unacknowledged result (start the daemon until they are fenced or acknowledged, then drain it). The new node key and spec are staged in `state/replace-pending/` before the token is sent, and `node.key`, `spec.json` and `primary.pub` are replaced together only after the gateway's signed answer is verified (a crash after that point is finished by the next start). Until then the old identity stays byte for byte. If an answer is lost, running the same command again asks the gateway, with the staged key, whether that attempt was taken. When that cannot be verified (the attempt targeted a primary other than the pinned one, and its key was never recorded), the command names the candidate `node_id`: do not remove `state/replace-pending/` until you have confirmed on that primary whether the candidate was accepted. Once the primary has accepted the candidate, a retry finishes the replacement without contacting the gateway; a finished one leaves `state/replace-receipt.json` (the token only as its SHA-256, plus the node, boot and primary key ids), so running the command again with the same token reports it recovered, while a fresh token starts a new re-enrollment.

`root_min_free_gb`, `work_min_free_gb` and `mem_min_free_gb` set the readiness floors in GiB for "/", each filesystem holding node data, and available memory (defaults 4, 16 and max(2, RAM/16)). Under a floor the node beats `draining` with `unready_reasons` and takes no grant; at 5/4 of it the node is ready again. Under twice a floor the GC first sweeps abandoned agent scratch (`<job_id>.<epoch>` under `agent_work_root`), TMPDIR leftovers (`spawn-*`, `pr<digit>*`) and Spawn-owned Tier-0 tmpfs directories (`spawn-*`). It fails closed: it keeps anything a lease names, a live process uses (including mapped files) or a lock holds, anything holding a mount point, another filesystem or another user's file, and anything not provably unused (no `/proc`). Removal never follows a symlink or leaves the entry's filesystem. Every ten idle minutes the GC sweeps what has stood untouched for a day.

`gc_quotas` overrides the store's per-namespace byte quotas (`artifacts`, `base-cache`). `peer_mirrors` configures up to 8 opt-in `http://` or `https://` peer mirror base URLs (no userinfo, query, or fragment; normalized without a trailing slash) tried in order on CAS cache misses at `<mirror>/artifacts/<algo>/<2-hex>/<hex>` with fast failover (2 s dial / 5 s response header timeouts), zero gateway/auth/cookie headers, strict SHA-256 verification before CAS commit, and automatic fallback to the primary URL on error or mismatch. Boot-fixed execution, storage-tier, and Keep credential keys in `--config` (`internal/daemon/config.go`) include `name`, `cell_id`, `tier`, `work_root`, `agent_work_root`, `forbid_readable_paths`, `holds`, `gate_pg_bin`, `gate_path`, `rustup_home`, `gate_toolchain_dir` (optional install root for control-plane auto-pushed Gate Toolchain bundles, defaulting to `<root>/gate-toolchains`), `gate_toolchain` (optional local seed spec for the built-in SHA-256-verified relocatable Gate Toolchain manager with `version`/`url`/`sha256`/`size`/`dir`/`keep`, also manageable via `spawn-node toolchain sync|doctor`; gate nodes automatically accept signed heartbeat `Ack.gate_toolchain` push offers, hot-swap `current` and executor paths without restarting, detect drift/probe faults via continuous Tier-1 fast inspection and seq-bound Tier-2 live `bwrap`+PG16 probes, verify both `seq` and on-disk bundle content digest on the `.verified` fast path (re-downloading on mismatch), require a matching `MANIFEST.json` `sha256` with no existing `.verified-*` marker before adopting pre-existing releases, keep Tier-2 probes running on the serving version even while a newer offer is in `Failed` backoff without clobbering its backoff metadata, self-drain with `gate_toolchain_unhealthy`, and auto-heal on control-plane re-push), `web_install`, `pnpm_web_install`, `toolchain_install`, `git`, `drain_timeout`, `herdr_socket`, `sandbox` (`namespace` default or `direct-unsafe` for tests only), L1 NVMe scratch tiers (`l1_cap_mb`, `l1_roots`), and optional local Keep leasing (`keep_agent_socket`, `keep_routes`, `keep_route_skip_model_prefixes`), plus `auto_discover_local_profiles` (opt-in boot discovery of local isolated already-signed-in AGY homes under `~/.t3/userdata/providers/antigravity/*/usage-home` and `~/.spawn-node/agy-homes/*` via official `agy login --status`, advertising `<engine>-profile:<profile>` labels without reading secret files). `keep_route_skip_model_prefixes` maps each engine to the model prefixes (such as `model_api/`) whose jobs bypass that engine's `keep_routes` entry and run on its pinned `agent_engine_homes` directory instead; the engine's other models keep leasing per job through Keep. `raw_archive` configures source-encrypted (`SRW1` X25519 + HKDF-SHA256 + chunked AES-256-GCM) verbatim raw session archival across remote jobs (captured before `ephemeralHome` cleanup), Guardians, local interactive sessions (`~/.claude`, `~/.codex`, `~/.gemini`, `~/.t3`), PA archives, and `extra_roots`, adopting the gateway's non-secret `Ack.raw_archive_pubkey` unless pinned locally via `raw_archive.public_key` or opted out via `raw_archive.disabled`. `usage_scan_homes` optionally lists extra host home directories scanned read-only for hourly local token usage buckets uploaded to `POST /node/v1/usage` (excluding spawn-node working directories and credential files).

SIGHUP (`systemctl --user reload spawn-node`) re-reads `--config` as one transaction, applied between two beats: all 17 reloadable keys — `labels`, `resources_total`, `capacities_total`, `tmpfs_budget_mb`, `versions`, `agent_engines`, `agent_engine_homes`, `agent_engine_models`, `gate_cap_mb`, `min_free_gb`, `root_min_free_gb`, `work_min_free_gb`, `mem_min_free_gb`, `gc_quotas`, `peer_mirrors`, `guardian`, and `agent_wrap_up_grace_s` — apply in place (`config.reloaded`); a lower `tmpfs_budget_mb` keeps the reservations of running jobs whole, and new grants fit once enough are released. Any other key changed, or an unknown top-level key, refuses the whole reload (`config.reload_refused`). The reload fails instead (`config.reload_failed`) when the file is not exactly one valid JSON object, when a value has the wrong type or is out of range, when a typed nested object such as `resources_total` has an unknown field, when `min_free_gb` is over `gate_cap_mb`, when `agent_engine_homes` overlaps protected paths or changes while a job is active, or when the next heartbeat would pass its 4 KiB budget with the new configuration (new capacities, or the unready reasons new floors would bring). In both cases the running configuration is kept. These events name keys only, never values.

`agent_wrap_up_grace_s` (integer seconds, `0`–`600`; omitted defaults to `120`, explicit `0` disables) is the lead before an agent job's hard timeout at which the node injects one wrap-up prompt. For a job whose effective timeout is at least `600 s` (`timeout_s`, else `turn_timeout_s`, else the `1 h` default turn timeout), the prompt is due at `timeout - agent_wrap_up_grace_s`, clamped to at most half the timeout, and is sent exactly once through the structured driver (`turn.steer`, with a queued `turn.followup` when no turn is active) or `terminal.send` on the herdr PTY path; it asks the agent to commit completed code, write `.spawn/report.md` as the checkpoint/handoff and list residual gaps. The hard deadline is not extended and still cancels/SIGKILLs the job; a job that has finished, been cancelled or entered drain before the prompt is due receives none. A reload changes the setting for attempts started after it; a running attempt keeps the schedule it armed with.

Static `linux/amd64` + `linux/arm64` release binaries with verified `SHA256SUMS` can be built via `./scripts/build-release.sh`; published builds are rolled out to nodes with `scripts/fleet-build-manifest.sh` and `scripts/fleet-sync-node.sh` in `thinkseek/spawn`.

## Security & isolation

Each rule is enforced by a test in `internal/guard` or the package that owns it.

- **Standard library only.** `go.mod` has no requirements and there is no `go.sum`. On Linux, cgo builds are refused at compile time because the sandbox's capability drop needs a cgo-free runtime.
- **No database access.** No package imports `database/*` or a PostgreSQL driver; no unit references `spawn.env` or `DATABASE_URL`; `run`, `front`, and `coord` fail closed if any `*DATABASE_URL*` variable (and `PGPASSWORD` / `PGPASSFILE` for `run`) is set; `guardian.env` and agent grants also reject `*DATABASE_URL*`, `PGPASSWORD`, and `PGPASSFILE`. Worker packages may not import `front/` or `coord/`.
- **`core.sock`.** The core binds it `0600` in a `0700` directory and checks `SO_PEERCRED`. The Go dialer re-checks owner, type and mode on every dial and refuses symlinks.
- **`out.sock`.** Same `0600` + `SO_PEERCRED` rules. `/out/v1/health` returns `503` until an API key is loaded. `/out/v1/jev/call` accepts bounded JSON `POST`s to allowlisted URLs only and redacts bearer tokens from errors.
- **Edge credential & fail-closed boundaries.** `spawn-node front --serve edge` reads `$CREDENTIALS_DIRECTORY/spawn-serve.token` (Keep `LoadCredential=spawn-serve.token`, stripping at most one trailing `\n` and requiring `1..=256` visible ASCII bytes); when that file is present/unreadable/invalid—or when `--require-serve-token-credential` is passed—it fails closed with exit `78` without printing any secret or falling back to `SPAWN_SERVE_TOKEN` (transitional env fallback remains active only when `$CREDENTIALS_DIRECTORY/spawn-serve.token` is absent and `--require-serve-token-credential` is unset).
- **Read-only CAS tooling.** `status`, `doctor`, and `cas <inspect|verify|project-oid|materialize>` never read secrets, never create missing CAS roots, never delete or mutate corrupt objects, and `cas materialize` verifies every chunk/file SHA-256 and rejects symlink escapes before completing.
- **`android_gui` is off by default.** `device` denies every action until a `PolicyEnabled` is set (a nil policy is disabled, the kill switch). Under every policy it denies `input_text` into a password field and any action on the Spawn app itself, and holds a node with no package for confirmation. The baseline policy also holds system packages and keywords such as `delete` or `transfer` for human confirmation. A click lands on the topmost clickable node under it and is checked over that node's subtree and every node overlapping its bounds, so a row wrapping a "Delete account" label, a sibling label in a flat layout and a badge over a button are all caught. While the Spawn app is in the foreground every action but `screen_observe` is denied. A password node's text is written and stored only as `[REDACTED]`.
- **Loopback by default.** `run` and `enroll` only dial out. The edge front requires a non-empty `SPAWN_SERVE_TOKEN` / `spawn-serve.token` bearer token for every `/api/*` request on every listen address, including loopback (only an explicit `AllowInsecureLoopback` test/development opt-in bypasses it), refuses a non-loopback address without a token, and `coord` refuses without `SPAWN_COORD_TOKEN`.

## Layout

| Area | Packages |
| --- | --- |
| Entry point | `cmd/spawn-node`, `internal/daemon` |
| Protocol & identity | `proto`, `identity`, `enroll`, `heartbeat`, `power`, `internal/buildinfo`, `internal/transport` |
| Jobs & agent runtime | `leases`, `spec`, `executor`, `sandbox`, `watchdog`, `result`, `agentexec`, `agentobs`, `agentbackend`, `agentbackend/builtins`, `agentbackend/conformance`, `rawarchive`, `tiers`, `internal/hotreload`, `internal/upgrade` |
| Host storage & readiness | `internal/hostcpu`, `internal/hostdisk`, `internal/hostload`, `internal/hostmem`, `internal/readiness`, `internal/nodegc`, `internal/safedir` |
| Caches & sync | `cas`, `internal/cas`, `cassync`, `artifacts`, `mirror`, `sync`, `internal/untar`, `internal/gatetoolchain`, `internal/targetcache` |
| Fronts & encrypted relay | `front`, `coord`, `e2e` |
| Device tool-use | `device` (`android_gui` protocol v1) |
| Tests & guards | `internal/guard`, `internal/fakegw`, `internal/fakehost`, `internal/testrepo`, `cmd/gwstub` |

## Systemd units

User units in [`deploy/systemd/`](./deploy/systemd/), all free of database credentials. The fronts are memory-capped; the worker daemon budgets its gates itself:

| Unit | Runs | Memory |
| --- | --- | --- |
| `spawn-node-edge.service` | `front --serve edge` on `127.0.0.1:8787` | `GOMEMLIMIT=256MiB`, `MemoryMax=512M` |
| `spawn-node-gw.service` | `front --serve node` on `127.0.0.1:18096` | `GOMEMLIMIT=256MiB`, `MemoryMax=512M` |
| `spawn-node-out.service` | `front --serve outbound` on `%t/spawn/out.sock`; API key via `LoadCredential` | `GOMEMLIMIT=128MiB`, `MemoryMax=256M` |
| `spawn-node.service` | `run` (the worker daemon); `KillMode=mixed`, `TimeoutStopSec=360`, SIGHUP reload | `GOMEMLIMIT=512MiB`, `MemoryMax=infinity` (gates budgeted by the node) |

The three front units read optional overrides from `~/.config/spawn/node-{edge,gw,out}.env` (`node-edge.env`, `node-gw.env`, `node-out.env`); the worker unit `spawn-node.service` reads `~/.config/spawn/node.env`. All four files are optional (the units use `EnvironmentFile=-...`). The Rust `spawn-node-gateway.service` shipped by the core side in `thinkseek/spawn` reads `~/.config/spawn/node-gateway.env` (a non-optional `EnvironmentFile=` directive there).

At startup, a node with agents logs one `herdr cgroup:` line saying whether herdr-core runs outside `spawn-node.service`'s cgroup. Outside, for example in a transient `hc-*` user unit, stopping or upgrading the node spares its agents. This is informational only: Linux and cgroup v2, read via the socket's `SO_PEERCRED`.

## Node auto-upgrade

The worker follows the fleet release the control plane offers in the signed heartbeat answer (`release` object; control-plane half in `thinkseek/spawn` PR [#464](https://github.com/thinkseek/spawn/pull/464), node design in issue [#26](https://github.com/thinkseek/spawn-node/issues/26)). The node needs no GitHub credentials and no ssh: it fetches the platform binary over the same signed `/node/v1/artifacts/sha256:<hex>` route as job inputs through `artifacts.Fetcher`, verifies the SHA-256 against the offer digest, runs `.spawn-node.new version` with a 10 s limit (it must print `spawn-node <version> <release.build_sha>`), and performs the atomic swap next to the running binary — write `spawn-node.trial`, hard-link `spawn-node` to `spawn-node.prev`, rename `.spawn-node.new` over `spawn-node`, fsync the directory. The daemon then enters the same graceful drain as SIGTERM/SIGUSR1 and exits 0; `Restart=always` boots the new image. Agents in `spawn-hc`'s own units are never touched (`KillMode=mixed`).

Trial and rollback live in [`internal/upgrade`](./internal/upgrade/): the first lines of `spawn-node run` add one to `starts` in `spawn-node.trial` when it names the running build; the 4th start rolls back (`crash_loop`); a trial build with no signed 200 within 120 s rolls back (`no_beat`); and any non-zero exit before the first signed beat rolls back, while exit codes 76 (stale boot) and 78 (revoked) are preserved for `RestartPreventExitStatus`. A hand install always wins: a trial naming a build other than the running one is deleted. The first signed 200 of a good trial deletes the trial. A rolled-back record (`{"seq","rolled_back","reason"}`) is kept and reported as the beat's `upgrade` block on every beat, so the control plane's per-seq circuit breaker and this node's offer filter never retry that or any older `seq` publication; the closed reason words are `fetch_failed`, `verify_failed`, `crash_loop`, `no_beat`. Once `Swap` succeeds, the upgrade manager stays busy through asynchronous graceful drain until process restart so no second offer can overwrite `spawn-node.prev`. Context cancellation during fetch or version probing (handover, `OnExit`, shutdown) aborts cleanly without persisting a rolled-back marker or blacklisting that `seq`. While following, the beat carries `upgrade: {"seq","state":"upgrading","build_sha"}`.

Following is enabled only under systemd (`$INVOCATION_ID` set), because the swap relies on `Restart=always` to come back; set `SPAWN_NODE_AUTO_UPGRADE=off` (also `0`, `false`, `no`, `disabled`) in `~/.config/spawn/node.env` for a node that must not follow releases, or `=on` (`1`/`true`/`yes`/`enabled`) to force it for a hand-run daemon. The fleet-wide kill switch is the owner command `spawn node release off`, after which answers stop carrying `release`. Release builds stamp `buildinfo.Version` from the tag: `scripts/build-release.sh --tag v0.1.30` (or `RELEASE_TAG`, else the latest git tag) passes `-X ...buildinfo.Version=0.1.30`, so `spawn-node version` and the beat's `node_version` report the release version alongside the stamped commit SHA.
## Hot reload and detached agent adoption (PR-C2)

`spawn-node#32` PR-C2 keeps live agent turns alive across a worker handover. Agent panes run under the resident `spawn-hc` in their own long-lived `hc-*` cgroup units, so they survive the worker process exiting; the worker reconnects to them on the next boot instead of killing and restarting the turn.

- **Handover (`SIGUSR2`, `HandingOver`)**: `kill -USR2 $MAINPID` (or the in-place hot-reload path) makes the daemon persist a versioned manifest at `state/hot-reload-handover.json` (`internal/hotreload`): one descriptor per live/adopted session — job id, lease epoch, launch nonce, herdr address/pid/start id, cgroup scope (`hc`/`node`), the engine's native resume session id, the agentobs cursor terminal/offset and the last snapshot digest. The beat then carries `hot_reload: {"phase":"handing_over","handover_seq":N,"adopted":K,…}` and the command exits 0; `Restart=always` boots the new image.
- **Adoption (`Executor.Adopt`)**: at startup `agentexec.Executor.Adopt` reads the manifest, lists spawn-hc's live labelled panes and loads the persisted `agent_obs_cursors.json`, then `hotreload.Plan` matches every session whose lease is held (the lease table plus the manifest's own handover epochs) and whose pane is live, also discovering live labelled panes the manifest missed (crash before the write). Adoption is real re-attachment, not a bookkeeping map: each planned session becomes a supervised `*Job` in the executor's live registry with a fresh `agentobs.SessionTailer` seeked to the persisted `CursorOffset` (a newer cursor-store offset wins; the tailer's shorter-file/replaced-file reset is the clean fallback when the offset is unseekable or the transcript rotated). The adopted loop drives the same `tailUsage` path as a fresh job, so transcript usage lines flow through the real Pusher to the gateway, the line-aligned offset is persisted back to the cursor store, real turn boundaries queue the checkpoint worker, and pane end runs the normal usage drain/ack/result commit. The daemon keeps manifest epochs out of `ReconcileDetached`'s kill path and re-registers the signed grants persisted in the manifest with the lease manager, so the same lease epochs keep beating and the adopted job's result is published. Adopted sessions are reported as `hot_reload: {"phase":"adopted","adopted":K,"sessions":[…≤16…]}`. Nothing is killed or respawned; sessions whose pane ended are left to the existing settlement path. A successfully planned manifest is consumed; a failed pane listing keeps it for the next boot. The `hot_reload` beat block is optional and strictly validated; the core and the Go front tolerate the unknown key and forward the raw beat.
- **Crash-safe resume / checkpoints**: agent grants accept `inputs.snapshot_digest` (`sha256:<64hex>`); before the engine starts the executor calls the injected `SnapshotMaterializer` seam, wired in the daemon to `cassync` (`PullSnapshot` + `Materialize` from the node's D6 CAS) into the job's `snapshot/` directory, and that directory is genuinely the engine's working directory: runtime-2 passes `--snapshot-dir <job>/snapshot` to `agent-wrap` (the jail binds it read-write), and wrap runs the engine with `cmd.Dir` equal to the materialized tree, skipping the git clone/checkout (CAS tree capture excludes `.git`) while still unpacking the context pack and writing an outcome handoff. Ordinary workspace grants keep the `<tier>/ws` git mirror checkout and bundle hand-back. `prompt_mode:"resume"` with `resume_native_session_id` continues the same native Claude session via `--resume <id>` on a same-host restart. Checkpoints fire at **real turn boundaries**: every queued `model_usage` event enqueues the per-job serial checkpoint worker with a monotonic, manifest-continuing `TurnSeq` and the event's `source_event_id`; the `CheckpointPusher` seam calls `cassync.CaptureAndPushDelta` for the resolved workspace tree (the snapshot dir in snapshot mode, else `<tier>/ws`), and `r2Done` drains the worker and pushes one final quiesced boundary before cleanup (best-effort, bounded, logged — never the only checkpoint and never a hardcoded sequence). `PrepareHandover` persists `checkpoint_turn_seq`, `last_checkpoint_event_id`, `checkpoint_at_ms`, the latest `snapshot_digest`, the tail cursor/config/dirs and the signed grant in the manifest; `Adopt` restores the sequence and digest. These support same-host continuation and cross-host failover (`thinkseek/spawn#392-393`).

The SIGUSR2 flow is covered by an end-to-end `cmd/spawn-node` test (real signal to the test process, manifest asserted). The r2 rework adds live integration tests that adopt a surviving pane over a real transcript and a signed fake gateway (CursorOffset seek resumes only the later lines into the live Pusher/e.live, offsets persist, appended turns follow, the manifest gains the live checkpoint state and the adopted job completes on pane end without a kill), a wrap test asserting the engine cwd is the materialized `--snapshot-dir`, and unit tests for turn-sequenced checkpoints, worker drain and manifest checkpoint/grant persistence.

## Per-node Guardian & terminal bridge

### Per-node Guardian

Added in `v0.1.30` (`2d99ba31`, PR [#80](https://github.com/thinkseek/spawn-node/pull/80)): an optional `guardian` block in `--config` JSON (`internal/daemon/config.go`, `agentexec/guardian.go`) supervises one resident per-node Guardian agent inside `herdr-core`:

```json
{"guardian": {
  "enabled": true,
  "engine": "claude",
  "command": "",
  "args": [],
  "model": "claude-sonnet-4-6",
  "workdir": "/data/spawn-node/guardian",
  "charter_file": "/etc/spawn/guardian-charter.md",
  "env": {},
  "adopt_session_id": "",
  "backoff_min_ms": 10000,
  "backoff_max_ms": 300000
}}
```

- **Validation & DB boundary**: when `enabled: true`, at least one of `engine`, `command`, or `adopt_session_id` is required; `workdir`, `charter_file`, and path-bearing `command` must be clean absolute paths below `/`; `backoff_min_ms` and `backoff_max_ms` must be non-negative with `backoff_max_ms >= backoff_min_ms` (defaults `10000` / `300000` ms, 10 s poll); `env` rejects any `*DATABASE_URL*`, `PGPASSWORD`, or `PGPASSFILE` key (plus empty keys or `=` / NUL bytes). `workdir` defaults to `<root>/guardian` and is protected from node GC; if `<workdir>/CHARTER.md` is absent, `GuardianManager` creates it (`0600` in a `0700` dir) from `charter_file` or a built-in charter and exports `SPAWN_GUARDIAN_CHARTER`, `SPAWN_NODE_NAME`, `SPAWN_AGENT_ID`, `SPAWN_SESSION_ID` (and `SPAWN_GUARDIAN_MODEL` when set).
- **Labels & adoption**: launched panes run in a `200×50` PTY stamped with `spawn_owner=spawn`, `spawn_role=node_guardian`, `spawn_node=<node>`, `spawn_agent_id=agent_guardian_<node>`, `spawn_session_id=session_guardian_<node>`, `spawn_terminal=guardian-<sanitized_node>`, and `spawn_workspace=agent_guardian_<node>:<workdir>`. On restart, `GuardianManager` adopts an existing live local pane matching `adopt_session_id` (against `spawn_workspace`, `spawn_session_id`, or `spawn_agent_id`) before matching `spawn_role=node_guardian` + `spawn_node=<node>`, and respawns with exponential backoff only if none is alive.
- **SIGHUP hot reload**: `guardian` is reloadable (`config.reloaded`). Reloading while `enabled: true` and the pane is already `live` updates metadata (`engine`, `model`, `updated_at_ms`) in place without killing or restarting the healthy pane; state or terminal changes trigger an immediate bridge inventory refresh and `EdgeSync` heartbeat.
- **`Heartbeat.guardian` (`GuardianBeat`)**: optional `guardian` object on `POST /node/v1/heartbeat` (`proto/messages.go`, omitted when `nil` so nodes without Guardian stay byte-identical) carrying `enabled`, closed `state` (`live` | `starting` | `restarting` | `degraded` | `disabled` | `standby`), optional `mode` (`resident` | `on_demand`), `agent_id`, `session_id`, `terminal_local`, `engine`, `model`, `primary_engine`, `primary_model`, `fallback`, closed `fallback_reason` (`api_error` | `rate_limited` | `quota_exhausted` | `auth_error` | `launch_failed` | `process_crashed`), `switches`, `pool_size` (`<= 16`), `healthy_candidates`, `candidates` (`<= 8` entries, `<= 128` printable ASCII), `pid`, `restarts`, `last_error` (redacted, validated `<= 256` bytes), `activity` (sanitized/redacted, `<= 120` runes), optional `screen_preview` (`<= 8` lines, `<= 96` runes each; `[]` denotes a clean live read, omitted when unavailable or budget-trimmed), and `updated_at_ms`. Under the 4 KiB heartbeat budget (`heartbeat/beat.go`), trimming drops lease `phase`/`elapsed_s` first, then `guardian.screen_preview`, then `guardian.candidates`, then `disks`/`root_disk_misuse`/`local_quotas`, and finally `guardian.activity`/`guardian.last_error` while preserving core `guardian` state, active model, fallback status, and pool counts. Codex guardian launches inject `-c check_for_update_on_startup=false` and Claude guardian launches ensure `.claude.json` onboarding/theme completion; `observe_status.go` classifies `request rejected (429)`, `upstream account quota`, `quota usage limit`, Codex update modals, and Claude onboarding pickers as `blocked`.
- **Multi-model automatic failover & 0-Keep boundary**: `guardian` supports optional `mode` (`resident` default or `on_demand`), `profile`, `fallbacks` (`<= 16`), `auto_pool` (default `true`, drawing strictly from this node's `agent_engine_models` in configured slice order, skipping retired/banned channels and exhausted `local_quotas` windows), `engine_order`, and `failover_cooldown_{min,max}_ms`. Live API faults (429/500/502/503/504/529/quota/auth) or startup/early crashes automatically cool down the failing candidate, write a redacted `HANDOFF.md` (`0600`, `<= 8 KiB`) referencing `CHARTER.md`, confirm old pane exit before launching the next healthy candidate, send one non-blocking handoff prompt (no trailing newline), and preserve `spawn_engine`/`spawn_model`/`spawn_profile`/`spawn_guardian_fallback`/`spawn_guardian_reason` labels across `adopt-on-restart`. Zero-Keep nodes (resolved via `EffectiveKeep` with no `keep_agent_socket` or `keep_routes`) forbid Keep socket vars across boot, `SIGHUP` reload, launch, and `doctor`, and wrap launches with `env -u` to strip inherited Keep/relay credentials. `doctor --json` emits read-only `guardian_pool` diagnostics.

### Outbound terminal bridge & live status

- **Signed outbound WebSocket**: `spawn-node run` dials `GET /node/v1/terminal-bridge` (subprotocol `spawn-node-bridge.v1`, `proto/terminal_bridge.go`, `agentobs/bridge.go`) using the pinned primary key (`VerifyBridgeUpgrade`). On `409 beat_first` it triggers an `EdgeSync` beat, and signed heartbeat acks (`OnAck`) wake reconnect backoff immediately. The bridge pushes `inventory` frames (`<= 256` `NodeTerminalSummary` entries) and serves `snapshot_req` (`RemoteRawSnapshot`), `attach_open` (`observe` read-only default or `interactive` bidirectional PTY with `WireData`/`WireCredit`/`WireClose`/`WireResize`; `spawn_managed_only` viewer scope refuses interactive attach with `403 forbidden_readonly` and external terminals with `403 forbidden_external`), and `rpc_req` (`terminal.send`, `terminal.keys`, `terminal.interrupt`, `terminal.wait`, `guardian.ensure`).
- **Structured agent turns** use the same signed socket. A jailed node with a supported engine advertises `versions["structured-driver"]="1"`. The signed grant opts in with `structured_driver: true`, `session_id` and `driver_kind` (`claude_stream`, `codex_appserver` or `acp`). Inventory announces the driver. Frames tagged by `type` carry `turn.item`, `turn.steer`, `turn.followup`, `turn.interrupt`, `turn.ack`, `mcp.request` and `mcp.response`. Per-job Unix sockets expose only `spawn_report`, `spawn_delegate_task`, `spawn_wait` and `spawn_read_thread` through the control plane. A blocked or waiting agent lends its engine slot until follow-up while keeping its workspace. Legacy grants and manual PTY attach remain supported.
- **Real-time `agent_status`, `current_activity`, & `screen_preview`**: `agentexec/observe_status.go` and `agentexec/observe_discover.go` extract live `agent_status` (closed enum `working` | `idle` | `blocked` | `unknown`), optional `current_activity` (ANSI-stripped, secret-redacted, control-char-free, `<= 120` runes), and optional `screen_preview` on `NodeTerminalSummary` (`<= 8` bottommost meaningful lines, `<= 96` runes each, ANSI/control/divider stripped and secret-redacted, sampled best-effort on live `herdr-core` panes with a `150 ms` per-pane timeout; unchanged inventory frames are deduplicated on the wire) across `herdr-core` panes, `tmux` panes (`tmux-*`), and actionable standalone host agent processes (`proc-*`, filtering out host plumbing and headless `agy acp` / `claude --*-format stream-json` workers) by combining terminal OSC status, descendant process-tree inspection (skipping `<defunct>` zombies, kernel stubs, and sidecars like `mcp-server`, `language-server`, `keep-agent`), fresh (`<= 10m`, last `8 KiB`) JSONL transcript tails for `claude`, `agy`/`antigravity`, and `codex`, and screen/title approval/spinner cues.
- **`guardian.ensure` bridge RPC**: node-scoped `rpc_req` with `command.method = "guardian.ensure"` accepts `local` equal to the sentinel `"_guardian"` (`proto.GuardianRPCLocal`), empty `""`, or a safe local terminal ID (non-guardian RPCs still reject `"_guardian"` and `""` with `400 invalid_params`). It allows `spawn_managed_only` and `all` scopes, rejects read-only scopes (`observe_only`, `observe`, `readonly`) with `403 forbidden_readonly`, calls `GuardianManager.EnsureNow` (bypassing backoff), forces an immediate bridge `inventory` refresh on success, and returns `{"method":"guardian.ensure","terminal":"<local>","status":"<state>"}` plus optional additive fields `engine`, `model`, `fallback`, and `fallback_reason` (or `409 guardian_disabled` / `503 guardian_unavailable`).

## Environment variables

The user units in [`deploy/systemd/`](./deploy/systemd/) wire the operator-facing variables below; the same names may be supplied through the optional `~/.config/spawn/node.env` and `node-{edge,gw,out}.env` files (the units call them optional non-secret overrides). Every value is non-secret configuration: credentials are delivered via `LoadCredential` or the credential file, never through these variables. For durations and flag values the resolution order is explicit CLI flag, then environment variable, then `node.json` / built-in default.

**Gateway and worker daemon.**

| Variable | Default / shipped value | Semantics and consumer |
| --- | --- | --- |
| `SPAWN_NODE_GATEWAY` | `http://127.0.0.1:18096` (`spawn-node.service`) | Base URL of the node gateway the `run` worker beats to and dials; consumed as `run --gateway` (required; production uses signed HTTPS). |
| `SPAWN_NODE_ROOT` | `%h/.spawn-node` (`spawn-node.service`) | Worker state root (identity, leases, spec); `run --root`; code default `$HOME/.spawn-node`. |
| `SPAWN_NODE_CONFIG` | `%h/.config/spawn/node.json` (`spawn-node.service`) | Path to the optional JSON node config; `run --config`; SIGHUP reloads it as one transaction between beats. |
| `SPAWN_NODE_DRAIN_TIMEOUT` | `5m` (unit and built-in default) | Drain budget for gates on SIGTERM/SIGUSR1; `run --drain-timeout`; `TimeoutStopSec=360` must stay at least this plus 60 s. |
| `SPAWN_NODE_AUTO_UPGRADE` | unset (follow only when `$INVOCATION_ID` is set, i.e. under systemd) | Node follow-release kill switch for [#26](https://github.com/thinkseek/spawn-node/issues/26): `off`/`0`/`false`/`no`/`disabled` disables; `on`/`1`/`true`/`yes`/`enabled` forces on for a hand-run daemon. Consumed by `run` via `internal/upgrade.AutoEnabled`. |
| `SPAWN_NODE_SHUTDOWN_TIMEOUT` | `30s` (built-in) | Grace for HTTP/UDS connection drain in `front` and `coord`; `--shutdown-timeout`. |
| `SPAWN_NODE_GATEWAY_KEY_FILE` | `%h/.config/spawn/node-gateway.pk8` (`spawn-node-gw.service`) | Primary Ed25519 PKCS#8 key (mode `0600`, generated on first start if absent) for `front --serve node`; `--node-key-file`; required by the node role. |
| `SPAWN_NODE_GATEWAY_CELLS` | `c0` (`spawn-node-gw.service`; code default `c0`) | Comma-separated cell IDs served by the node gateway; `--cells`; distinct from the enroll `--cell`. |
| `SPAWN_HERDR_SOCKET` | Auto-discovered under `$XDG_RUNTIME_DIR/herdr-core` and sibling paths | Explicit herdr-core UDS endpoint for terminal RPC (`agentexec`); takes precedence over `HERDR_SOCKET` and the filesystem scan; also settable via the `herdr_socket` key in `node.json`. |
| `SPAWN_KEEP_AGENT_SOCKET` | unset | Optional local `keep-agent` UDS path for per-job credential leasing (`keep_routes`); overrides `keep_agent_socket` in `node.json` and is overridden by `--keep-agent-socket`. |

**Storage and artifacts.**

| Variable | Default / shipped value | Semantics and consumer |
| --- | --- | --- |
| `SPAWN_CAS_DIR` | `%h/.local/share/spawn-rsi/cas` (`spawn-node-gw.service`) | Shared `d6-cas-v1` content-addressed store directory; `front --serve node --cas`. |
| `SPAWN_NODE_ARTIFACTS` | `%h/.local/share/spawn-rsi/node-artifacts` (`spawn-node-gw.service`) | Node artifacts / registry-manifest directory; `--artifacts`. |
| `SPAWN_NODE_RESULTS` | `%h/.local/share/spawn-rsi/node-results` (`spawn-node-gw.service`) | Node job-result directory; `--results`. |

**Edge and outbound socket.**

| Variable | Default / shipped value | Semantics and consumer |
| --- | --- | --- |
| `SPAWN_SERVE_ADDRESS` | `127.0.0.1:8787` (`spawn-node-edge.service`; code default) | Listen address of the HTTP/SSE edge front; `front --serve edge --listen`; loopback by default. |
| `SPAWN_WEB_DIR` | `%h/.local/share/spawn-rsi/web` (`spawn-node-edge.service`) | Directory of the optional static web distribution served by the edge; `--web`. |
| `SPAWN_OUT_SOCK` | `$XDG_RUNTIME_DIR/spawn/out.sock` (the out unit passes `%t/spawn/out.sock`) | UDS path of the private outbound unary-RPC relay; `front --serve outbound --out-sock`. |
| `SPAWN_OUT_ALLOWLIST` | `https://api.typesafe.ai/v1/systemone` (`spawn-node-out.service`) | Comma-separated strict allowlist of outbound HTTPS URLs for `/out/v1/jev/call`; `--jev-allowlist`. |

Grant and child-process environment names — the `AGENT_GRANT_ENV` allowlist and the eight `NODE_OWNED_ENV` names (`PATH`, `HOME`, `TMPDIR`, `CARGO_HOME`, `RUSTUP_HOME`, `SPAWN_TEST_DATABASE_URL`, `SPAWN_GATE_PG_IMAGE`, `SPAWN_GATE_PG_BIN`) — are wire/contract variables enforced by the Rust core rather than operator unit settings; see [Node protocol v1](https://github.com/thinkseek/spawn/blob/main/docs/node-protocol-v1.md) in `thinkseek/spawn`.

## Build & test

```bash
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -count=1 ./...     # 49 Go packages, 46 with tests
python3 -I scripts/check-docs.py
python3 -I scripts/check-code-health.py --enforce --diff-base origin/main
```

The three packages without `_test.go` are the test-helper packages `internal/fakegw`, `internal/fakehost`, and `internal/testrepo`. CI runs `go test` under ADR-012 (`umask 0077` with a `>= 90`-byte `TMPDIR` to exercise the 108-byte `sun_path` limit). Tests must isolate `herdr_socket` (never touch a host's live `spawn-hc` panes, `#71`).

Race detector: `go test -race -count=1 ./...` on macOS. On Linux `-race` needs cgo, which the sandbox refuses, so leave out `sandbox` and the packages that import it:

```bash
go test -race -count=1 $(CGO_ENABLED=0 go list ./... | grep -Ev '/(sandbox|executor|internal/daemon|cmd/spawn-node)$')
```

### Cross-repo fixtures

[`testdata/`](./testdata/) holds byte-exact fixtures shared with `thinkseek/spawn` (`node-protocol-v1/`, `spawn-ipc-v1/`, `spawn-e2e-v2/`, `pkcs8-ed25519-v2/`, `d6-cas-v1/`) and with `thinkseek/spawn-android` (`android-gui-v1/`: actions, UI tree redaction, guard verdicts, baseline policy), covered by `MANIFEST.sha256` or `manifest.json`. A deliberate change lands in both repos; regenerate with:

```bash
go test ./proto -run TestFixtures -update
go test ./executor -run TestGateOutcomes -update
go test ./device -run TestGoldenVectors -update
```

## Further reading

- [Spawn Canonical Design Manual (`docs/SPAWN-MANUAL.tree.md`)](https://github.com/thinkseek/spawn/blob/main/docs/SPAWN-MANUAL.tree.md) in `thinkseek/spawn` — cross-repo design SSOT
- [`AGENTS.md`](./AGENTS.md) — coding-agent invariants and mandatory verification gates
- [Node protocol](https://github.com/thinkseek/spawn/blob/main/docs/node-protocol-v1.md) and [API / local IPC contract](https://github.com/thinkseek/spawn/blob/main/docs/api.md#local-ipc-v1) in `thinkseek/spawn`
- `spawn node --help` on the primary: enroll tokens, list (version and build SHA per node), drain, revoke
