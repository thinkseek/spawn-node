# spawn-node

[English](./README.md) · 简体中文

`spawn-node` 是 [Spawn](https://github.com/thinkseek/spawn) 的 Go 部分：一个静态二进制，在 worker 机器上运行门禁任务，并提供不接触数据库的主机前端（网页 edge、节点网关、出站中继）。只用 Go 标准库（`CGO_ENABLED=0`，无外部模块），从不持有数据库凭据。

## Spawn 生态

| 仓库 | 角色 |
| --- | --- |
| [`thinkseek/spawn`](https://github.com/thinkseek/spawn) | Rust 核心：`spawn` CLI、PostgreSQL 事件日志、mission、落地门禁、`spawn serve --ipc` |
| [`thinkseek/spawn-node`](https://github.com/thinkseek/spawn-node)（本仓库） | Worker 守护进程与主机前端；只经本地 Unix socket 或签名 HTTPS 访问核心 |
| [`thinkseek/spawn-android`](https://github.com/thinkseek/spawn-android) | Android 客户端，读取经 edge 前端提供的看板 API |

## 架构

```text
Browser / app ──HTTP───▶ front --serve edge     (127.0.0.1:8787)  ─┐
Worker nodes  ──HTTPS──▶ front --serve node     (127.0.0.1:18096) ─┼─▶ core.sock ─▶ spawn serve --ipc ─▶ PostgreSQL
Rust core     ──UDS────▶ front --serve outbound (out.sock) ─▶ allowlisted HTTPS
Worker node:  spawn-node run ──signed HTTPS──▶ node gateway   (outbound only, no listener)
E2E peers     ──TCP────▶ spawn-node coord (127.0.0.1:8792, ciphertext-only relay)
```

只有 Rust 核心（`spawn serve --ipc`）连接 PostgreSQL。每个 Go 角色都经 `core.sock` 或签名节点协议访问它。

## 子命令

| 命令 | 作用 |
| --- | --- |
| `enroll` | 用一次性 token 把本机注册到网关，token 来自 `--token-file <path\|->`（从不作为参数）；写入 `0600` 的 Ed25519 `node.key` 并固定主节点公钥。参数：`--gateway`、`--name`、`--cell`（默认 `c0`）、`--spec-file`、`--root` |
| `run` | Worker 守护进程：发送心跳（附带版本与构建 SHA），同步网关要求的内容，在 Linux 命名空间沙箱中运行门禁任务（支持 `controller_pack` 与只读 `d6-cas-v1` `controller_tree` 物化）并上传结果；当 "/"、节点数据或内存低于下限，或门禁执行器缺少程序时，心跳为 `draining` 并附带 `unready_reasons`，拒绝新授权；每次心跳上报内存、磁盘与根盘放置建议；若进程环境存在 `*DATABASE_URL*`、`PGPASSWORD` 或 `PGPASSFILE` 则以退出码 `78` Fail-Closed。参数：`--gateway`、`--config`、`--root`。退出码 `78`：已吊销或禁止的数据库环境变量（不要重启）；`76`：另一个进程占用了此身份 |
| `front --serve <roles>` | 主机前端，可用逗号组合 `edge`（HTTP/SSE `/api/*` 代理、读缓存、可选 `--web` 静态文件；支持读取 `$CREDENTIALS_DIRECTORY/spawn-serve.token` 或过渡回退 `SPAWN_SERVE_TOKEN`，可配 `--require-serve-token-credential`）、`node`（签名 `/node/v1/*` 网关与 CAS 制品）和 `outbound`（`out.sock` 上的 `/out/v1/health`、`/out/v1/jev/call`） |
| `coord` | `spawn-e2e-v2` 加密信封的盲中继（`--listen`，默认 `127.0.0.1:8792`）；从不解密，从不接触数据库 |
| `status`、`doctor` | 只读节点诊断：输出 `buildinfo` 版本与 SHA、Go 运行时信息、零 DB 环境边界检查、命名空间 / `bwrap` 能力探测、`d6-cas-v1` 存储状态、存储（内存、磁盘、根盘放置建议、就绪下限），以及可选 `--config <file>` M2 门禁就绪度检查（`--root`、`--cas`、`--config`、`--json`；`doctor --strict` 在不健康时退出码 `1`）；严禁读取或打印凭据 |
| `cas <subcommand>` | 只读 `d6-cas-v1` CAS 工具（`inspect`、`verify [--digest <sha256:...> \| --all]`、`project-oid --tree <sha256:...>`、`materialize --tree <sha256:...> --dest <empty-dir>`）；支持 `--cas`、`--root`、`--json`；严格以只读方式打开 CAS |
| `version`、`help` | `version` 输出 `spawn-node <版本> <构建 SHA>`；`help` 输出用法 |

另有 `sandbox-init`：守护进程在任务命名空间内重新执行的内部辅助命令，不要直接调用。

## 快速开始

```bash
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X github.com/thinkseek/spawn-node/internal/buildinfo.BuildSHA=$(git rev-parse HEAD)" \
  -o spawn-node ./cmd/spawn-node
./spawn-node version

# Worker：在主节点上，`spawn node enroll-token <name>` 输出一次性 token。
./spawn-node enroll --gateway https://gw.example --token-file - --name worker-1 < token.txt
./spawn-node run --gateway https://gw.example --config node.json
# 重新注册 worker（守护进程已停止，且没有遗留的租约或未确认的结果）：
./spawn-node enroll --replace --gateway https://gw.example --token-file - --name worker-1 < token.txt

# 主节点：先启动 `spawn serve --ipc`，再启动前端。
./spawn-node front --serve edge,node,outbound \
  --node-key-file ~/.config/spawn/node-gateway.pk8 --cas <dir> --artifacts <dir> --results <dir>
```

不带 `-ldflags` 时，`version` 退回到 Go 嵌入的 VCS 版本（如有）。状态默认存放在 `$HOME/.spawn-node`，可用 `--root` 指定。`run --config` 接受可选的 JSON 文件，每个键都可省略：

```json
{"work_root": "/data/spawn-node",
 "forbid_readable_paths": ["/data/postgres"],
 "holds": {"pg": "16"},
 "labels": ["linux", "x86_64"],
 "capacities_total": {"gate_sandbox": 4},
 "tmpfs_budget_mb": 65536}
```

省略 `tmpfs_budget_mb` 时沿用注册时 spec 中的预算；给出任何值（包括 `0`）都会替换它（0 到 2^43-1 MB，使其字节数能放进有符号 64 位整数）。`0` 表示关闭 tmpfs 预留：任何依赖 tmpfs 的 gate 都无法运行，`gate_sandbox` 开放时 `doctor` 会报告这一点。

`enroll --replace` 为已固定 `primary.pub` 的节点重新注册。只要 `leases.json` 中还有租约或未确认的结果，它就拒绝执行（先启动守护进程，等这些租约被隔离或确认后再排空）。新的节点密钥和 spec 会在发送 token 之前暂存到 `state/replace-pending/`；只有在验证了网关的签名应答之后，`node.key`、`spec.json` 和 `primary.pub` 才会一起被替换（此后若崩溃，下次启动时会完成替换）。在此之前，旧身份逐字节保持不变。如果应答丢失，再次运行同一命令会用暂存的密钥询问网关上一次尝试是否已被接受。若无法验证（该尝试指向的不是当前固定的主控，且其公钥未被记录），命令会给出候选的 `node_id`：在目标主控上确认该候选是否已被接受之前，不要删除 `state/replace-pending/`。主控一旦接受了候选，重试会在不联系网关的情况下完成替换；完成的替换会留下 `state/replace-receipt.json`（token 只以其 SHA-256 记录，另有节点、启动和主控密钥的 ID），因此用同一 token 再次运行该命令会报告已恢复，而新的 token 会开始一次新的重新注册。

`root_min_free_gb`、`work_min_free_gb` 与 `mem_min_free_gb` 分别设定 "/"、每个存放节点数据的文件系统和可用内存的就绪下限，单位 GiB（默认 4、16 与 max(2, RAM/16)）。低于下限时节点心跳为 `draining` 并附带 `unready_reasons`，不接受授权；回到下限的 5/4 时重新就绪。低于两倍下限时，GC 先清扫遗弃的 agent 工作目录（`agent_work_root` 下的 `<job_id>.<epoch>`）、TMPDIR 残留（`spawn-*`、`pr<数字>*`）以及 Spawn 自有的 Tier-0 tmpfs 目录（`spawn-*`）。GC 以 Fail-Closed 方式运行：凡是租约指名、活进程使用（包括内存映射的文件）或被锁持有的条目都会保留；内含挂载点、其他文件系统或其他用户文件的条目也会保留；无法证明未被使用（无 `/proc`）的条目同样保留。删除时从不跟随符号链接，也不会越出条目所在的文件系统。空闲时 GC 每十分钟清扫一次超过一天未改动的条目。

`gc_quotas` 覆盖存储按命名空间的字节配额（`artifacts`、`base-cache`）。SIGHUP（`systemctl --user reload spawn-node`）把 `--config` 作为一个事务重新读取，并在两次心跳之间应用：`labels`、`resources_total`、`capacities_total`、`tmpfs_budget_mb`、`versions`、`agent_engines`、`gate_cap_mb`、`min_free_gb`、就绪下限与 `gc_quotas` 就地生效（`config.reloaded`）；调低 `tmpfs_budget_mb` 时，运行中作业的预留保持不变，新的授权要等到足够的预留释放后才能放入。其他任何键被改动，或文件含有未知的顶层键，整个重载被拒绝（`config.reload_refused`）。以下情况重载失败（`config.reload_failed`）：文件不是恰好一个合法 JSON 对象；某个值类型错误或超出范围；`resources_total` 这类有类型的嵌套对象含有未知字段；`min_free_gb` 超过 `gate_cap_mb`；新配置（新的容量，或新下限会带来的未就绪原因）会让下一次心跳超出 4 KiB 预算。两种情况都保留运行中的配置。这些事件只记录键名，从不记录值。

`sandbox` 取 `namespace`（默认）或 `direct-unsafe`（无隔离，仅用于测试）。可通过 `./scripts/build-release.sh` 一键编译带完整 `SHA256SUMS` 校验文件的 `linux/amd64` + `linux/arm64` 静态二进制；已发布的构建通过 `thinkseek/spawn` 中的 `scripts/fleet-build-manifest.sh` 与 `scripts/fleet-sync-node.sh` 分发到节点。

## 安全与隔离

每条规则都由 `internal/guard` 或所属包中的测试强制执行。

- **只用标准库。** `go.mod` 没有依赖，也没有 `go.sum`。在 Linux 上，cgo 构建在编译期即被拒绝，因为沙箱的权能丢弃需要不含 cgo 的运行时。
- **不访问数据库。** 没有包导入 `database/*` 或 PostgreSQL 驱动；没有 unit 引用 `spawn.env` 或 `DATABASE_URL`；只要设置了任何 `*DATABASE_URL*` 变量，`front` 和 `coord` 就拒绝启动。Worker 包不得导入 `front/` 或 `coord/`。
- **`core.sock`。** 核心在 `0700` 目录中以 `0600` 绑定它并检查 `SO_PEERCRED`。Go 端每次拨号都重新检查属主、类型与权限，并拒绝符号链接。
- **`out.sock`。** 同样遵循 `0600` + `SO_PEERCRED`。API key 加载前 `/out/v1/health` 返回 `503`。`/out/v1/jev/call` 只接受发往白名单 URL、大小受限的 JSON `POST`，并在错误中隐去 bearer token。
- **Edge 凭据与 Fail-Closed 边界。** `spawn-node front --serve edge` 支持从 `$CREDENTIALS_DIRECTORY/spawn-serve.token`（Keep `LoadCredential=spawn-serve.token`，剥除至多 1 个末尾 `\n` 并校验 `1..=256` 可见 ASCII）读取 Bearer Token；只要该凭据文件存在却不可读/空/非法，或启用了 `--require-serve-token-credential` 时缺失/无效，立即以退出码 `78` Fail-Closed 且绝不回显 Secret 或回退到 `SPAWN_SERVE_TOKEN`（仅当未启用 `--require-serve-token-credential` 且文件不存在时保留环境变量过渡兼容）。
- **只读 CAS 工具约束。** `status`、`doctor` 与 `cas <inspect|verify|project-oid|materialize>` 绝不输出凭据，不创建缺失的 CAS 目录，不在损坏时删改对象；`cas materialize` 逐块核验 SHA-256 摘要并拒绝任何符号链接越界或非空目标目录。
- **`android_gui` 默认关闭。** 在设置 `PolicyEnabled` 之前，`device` 拒绝一切动作（nil 策略即关闭，也就是急停开关）。在任何策略下，向密码字段 `input_text` 与作用于 Spawn 应用自身的动作一律拒绝，没有包名的节点须二次确认；基线策略还要求系统包与 `delete`、`transfer` 等关键字经人工二次确认。点击落在其下最上层的可点击节点上，并检查该节点的整棵子树以及所有与其边界重叠的节点，因此包裹“Delete account”标签的列表行、扁平布局中的兄弟标签、覆盖在按钮上的徽章都会被拦截。Spawn 应用处于前台时，除 `screen_observe` 外的一切动作均被拒绝。密码节点的文本只以 `[REDACTED]` 写出和保存。
- **默认仅回环。** `run` 和 `enroll` 只向外拨号。没有 `SPAWN_SERVE_TOKEN` / `spawn-serve.token` 时 edge 前端拒绝非回环地址，没有 `SPAWN_COORD_TOKEN` 时 `coord` 同样拒绝。

## 目录结构

| 领域 | 包 |
| --- | --- |
| 入口 | `cmd/spawn-node`、`internal/daemon` |
| 协议与身份 | `proto`、`identity`、`enroll`、`heartbeat`、`power`、`internal/buildinfo`、`internal/transport` |
| 任务 | `leases`、`spec`、`executor`、`sandbox`、`watchdog`、`result` |
| 主机存储与就绪 | `internal/hostdisk`、`internal/hostmem`、`internal/readiness`、`internal/nodegc` |
| 缓存与同步 | `cas`、`internal/cas`、`artifacts`、`mirror`、`sync`、`internal/untar` |
| 前端与加密中继 | `front`、`coord`、`e2e` |
| 设备操控 | `device`（`android_gui` 协议 v1） |
| 测试与守卫 | `internal/guard`、`internal/fakegw`、`internal/fakehost`、`internal/testrepo`、`cmd/gwstub` |

## Systemd unit

用户 unit 位于 [`deploy/systemd/`](./deploy/systemd/)，均不含数据库凭据。前端 unit 限制内存；工作守护进程自行为 gate 分配预算：

| Unit | 运行 | 内存 |
| --- | --- | --- |
| `spawn-node-edge.service` | `front --serve edge`，监听 `127.0.0.1:8787` | `GOMEMLIMIT=256MiB`、`MemoryMax=512M` |
| `spawn-node-gw.service` | `front --serve node`，监听 `127.0.0.1:18096` | `GOMEMLIMIT=256MiB`、`MemoryMax=512M` |
| `spawn-node-out.service` | `front --serve outbound`，监听 `%t/spawn/out.sock`；API key 经 `LoadCredential` 提供 | `GOMEMLIMIT=128MiB`、`MemoryMax=256M` |
| `spawn-node.service` | `run`（工作守护进程）；`KillMode=mixed`、`TimeoutStopSec=360`、SIGHUP 重载配置 | `GOMEMLIMIT=512MiB`、`MemoryMax=infinity`（gate 由节点自行分配预算） |

每个 unit 从 `~/.config/spawn/node-{edge,gw,out}.env` 读取可选覆盖配置。核心一侧随 `thinkseek/spawn` 发布。

## 构建与测试

```bash
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -count=1 ./...     # 全部 33 个含测试的包（共 36 个）
```

竞态检测：macOS 上运行 `go test -race -count=1 ./...`。Linux 上 `-race` 需要 cgo，而沙箱拒绝 cgo，因此排除 `sandbox` 及导入它的包：

```bash
go test -race -count=1 $(CGO_ENABLED=0 go list ./... | grep -Ev '/(sandbox|executor|internal/daemon|cmd/spawn-node)$')
```

### 跨仓库 fixture

[`testdata/`](./testdata/) 存放与 `thinkseek/spawn` 共享的逐字节 fixture（`node-protocol-v1/`、`spawn-ipc-v1/`、`spawn-e2e-v2/`、`pkcs8-ed25519-v2/`、`d6-cas-v1/`），以及与 `thinkseek/spawn-android` 共享的 `android-gui-v1/`（动作、UI 树脱敏、守卫裁决、基线策略），由 `MANIFEST.sha256` 或 `manifest.json` 覆盖。有意的修改须同时落到两个仓库；重新生成：

```bash
go test ./proto -run TestFixtures -update
go test ./executor -run TestGateOutcomes -update
go test ./device -run TestGoldenVectors -update
```

## 延伸阅读

- `thinkseek/spawn` 中的[节点协议](https://github.com/thinkseek/spawn/blob/main/docs/node-protocol-v1.md)与[本地 IPC 契约](https://github.com/thinkseek/spawn/blob/main/docs/spawn-ipc-v1.md)（英文）
- 在主节点上运行 `spawn node --help`：enroll token、列出节点（每个节点的版本与构建 SHA）、drain、吊销
