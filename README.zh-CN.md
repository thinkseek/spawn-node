# spawn-node

[English](./README.md) · 简体中文

`spawn-node` 是 [Spawn](https://github.com/thinkseek/spawn) 的 Go 部分：一个静态二进制，在 worker 机器上运行门禁与 agent 任务（含可选单节点 Guardian）、向网关建立出站终端桥接，并提供不接触数据库的主机前端（网页 edge、节点网关、出站中继）。只用 Go 标准库（`CGO_ENABLED=0`，无外部模块），从不持有数据库凭据。

## Spawn 生态

| 仓库 | 角色 |
| --- | --- |
| [`thinkseek/spawn`](https://github.com/thinkseek/spawn) | Rust 核心：`spawn` CLI、PostgreSQL 事件日志、mission、落地门禁、`spawn serve --ipc` |
| [`thinkseek/spawn-node`](https://github.com/thinkseek/spawn-node)（本仓库） | Worker 守护进程与主机前端；只经本地 Unix socket 或签名 HTTPS 访问核心 |
| [`thinkseek/spawn-android`](https://github.com/thinkseek/spawn-android) | Android 客户端，读取经 edge 前端提供的看板 API |

跨仓库权威设计手册 SSOT 位于 `thinkseek/spawn` 的 [`docs/SPAWN-MANUAL.tree.md`](https://github.com/thinkseek/spawn/blob/main/docs/SPAWN-MANUAL.tree.md)。本仓库内的编码代理同时遵循 [`AGENTS.md`](./AGENTS.md)。

## 架构

```text
Browser / app ──HTTP───▶ front --serve edge     (127.0.0.1:8787)  ─┐
Worker nodes  ──HTTPS──▶ front --serve node     (127.0.0.1:18096) ─┼─▶ core.sock ─▶ spawn serve --ipc ─▶ PostgreSQL
Rust core     ──UDS────▶ front --serve outbound (out.sock) ─▶ allowlisted HTTPS
Worker node:  spawn-node run ──signed HTTPS/WSS──▶ node gateway (outbound only, no listener)
E2E peers     ──TCP────▶ spawn-node coord (127.0.0.1:8792, ciphertext-only relay)
```

只有 Rust 核心（`spawn serve --ipc`）连接 PostgreSQL。每个 Go 角色都经 `core.sock` 或签名节点协议访问它（含出站签名 WebSocket 终端桥接 `GET /node/v1/terminal-bridge` 与 `POST /node/v1/agent-events`）。

## 子命令

| 命令 | 作用 |
| --- | --- |
| `enroll` | 用一次性 token 把本机注册到网关，token 来自 `--token-file <path\|->`（从不作为参数）；写入 `0600` 的 Ed25519 `node.key` 并固定主节点公钥。参数：`--gateway`、`--name`、`--cell`（默认 `c0`）、`--spec-file`、`--root`、`--replace` |
| `run` | Worker 守护进程：发送心跳（附带版本、构建 SHA 与可选 `guardian` 状态），同步网关要求的内容，在 Linux 命名空间沙箱中运行门禁任务（支持 `controller_pack` 与只读 `d6-cas-v1` `controller_tree` 物化），经 `spawn-hc` / `herdr-core` 运行 agent 任务与可选单节点 Guardian，建立出站终端桥接（`/node/v1/terminal-bridge`）并上传结果；当 "/"、节点数据或内存低于下限，或门禁执行器缺少程序时，心跳为 `draining` 并附带 `unready_reasons`，拒绝新授权；每次心跳上报内存、磁盘与根盘放置建议；若进程环境存在 `*DATABASE_URL*`、`PGPASSWORD` 或 `PGPASSFILE` 则以退出码 `78` Fail-Closed。参数：`--gateway`、`--config`、`--root`、`--drain-timeout`、`--keep-agent-socket`。退出码 `78`：已吊销或禁止的数据库环境变量（不要重启）；`76`：另一个进程占用了此身份 |
| `front --serve <roles>` | 主机前端，可用逗号组合 `edge`（HTTP/SSE `/api/*` 代理、读缓存、可选 `--web` 静态文件；支持读取 `$CREDENTIALS_DIRECTORY/spawn-serve.token` 或过渡回退 `SPAWN_SERVE_TOKEN`，可配 `--require-serve-token-credential`）、`node`（签名 `/node/v1/*` 网关与 CAS 制品）和 `outbound`（`out.sock` 上的 `/out/v1/health`、`/out/v1/jev/call`） |
| `coord` | `spawn-e2e-v2` 加密信封的盲中继（`--listen`，默认 `127.0.0.1:8792`）；从不解密，从不接触数据库 |
| `status`、`doctor` | 只读节点诊断：输出 `buildinfo` 版本与 SHA、Go 运行时信息、零 DB 环境边界检查、命名空间 / `bwrap` 能力探测、`d6-cas-v1` 存储状态、存储（内存、磁盘、根盘放置建议、就绪下限），以及可选 `--config <file>` M2 门禁就绪度检查（`--root`、`--cas`、`--config`、`--keep-agent-socket`、`--json`；`doctor --strict` 在不健康时退出码 `1`）；`doctor --live-probe` 是发版后按需运行的可选诊断：在进程内启动仅监听 `127.0.0.1` 的临时抓包代理（不落盘、不留存凭据），校验引擎可执行文件与 tool-schema 契约，对意外外部主机 / 外部 MCP 端点或请求头 / 请求体中的密钥泄露 fail-closed，输出结构化 `live_probe` 字段（`pass`/`fail`/`skipped`），并在 `--strict` 下检测到失败时退出码 `1`；该探针绝不接入 `run`、心跳或派单热路径；严禁读取或打印凭据 |
| `toolchain <sync\|doctor>` | 管理 `gate_toolchain` 配置的 SHA-256 校验可重定位 Gate 工具链包（`sync` 执行拉取、校验、探针验证与原子切换；`doctor` 执行只读检查与实时 `bwrap`/PG16 健康探针）；参数：`--config`、`--root`、`--json` |
| `protect` | 写入（`--undo` 撤销）`systemd --user` drop-in `50-spawn-oom.conf`，为 `spawn-node.service` 与 `spawn-hc.service` 固定 `OOMScoreAdjust=-500`；先预览并询问（`--dry-run` 不落盘，`--yes` 跳过确认），拒绝改动非本命令写入的 drop-in，绝不重启单元。另外，每个命名空间沙箱门禁都会把自身 `oom_score_adj` 抬到 500，即使非特权 user manager 忽略负分，内核也先杀门禁再杀守护进程；`doctor` 以 `oom_protection`（`protected`、`exposed` 或 `unsupported_platform`；仅提示，不影响 healthy）报告实际梯度 |
| `trace summary` | 零外部依赖的热点汇总：从文件或 stdin 读取 JSON 行 span `{"ts","op","dur_ms","status"}`，按 op 输出次数、失败、中断、p50/p95/max/total 毫秒并按总耗时降序（`--since 30m`、`--limit 25`、`--json`）；容忍 `{` 前的日志前缀与半截行 |
| `cas <subcommand>` | 只读 `d6-cas-v1` CAS 工具（`inspect`、`verify [--digest <sha256:...> \| --all]`、`project-oid --tree <sha256:...>`、`materialize --tree <sha256:...> --dest <empty-dir>`）；支持 `--cas`、`--root`、`--json`；严格以只读方式打开 CAS |
| `selftest` | 离线回环确定性自检核心 Network Agent Runtime 不变量（CAS singleflight 去重、批量下载与心跳传输隔离、`*artifacts.Error` 错误包装保留、多仓库 `warm_bases`）；支持 `--json`、`--timeout <dur>`；全通过退出 `0`，失败退出 `1` |
| `version`、`help` | `version` 输出 `spawn-node <版本> <构建 SHA>`；`help` 输出用法 |

另有 `sandbox-init`、`agent-wrap` 与 `agent-mcp`：守护进程在任务命名空间、agent jail 或结构化 MCP stdio 桥接中重新执行的内部辅助命令，不要直接调用。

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

`gc_quotas` 覆盖存储按命名空间的字节配额（`artifacts`、`base-cache`）。`peer_mirrors` 可选配置至多 8 个 `http://` 或 `https://` 对等镜像基址（禁止 userinfo、query 与 fragment，并去除末尾 `/`），在 CAS 未命中时按序请求 `<mirror>/artifacts/<algo>/<2-hex>/<hex>`，具备快速故障切换（2 秒建连 / 5 秒响应头超时）、不发送任何网关/认证/Cookie 请求头、写入 CAS 前严格校验 SHA-256 并在失败或校验不匹配时自动回落主源站的特性。`--config`（`internal/daemon/config.go`）中启动期固定的执行、存储分层与 Keep 凭据键包括 `name`、`cell_id`、`tier`、`work_root`、`agent_work_root`、`forbid_readable_paths`、`holds`、`gate_pg_bin`、`gate_path`、`rustup_home`、`gate_toolchain_dir`（可选，控制面自动推送 Gate 工具链包的安装根目录，默认 `<root>/gate-toolchains`）、`gate_toolchain`（可选本地种子配置，对应内置 SHA-256 校验可重定位 Gate 工具链管理器，含 `version`/`url`/`sha256`/`size`/`dir`/`keep`，亦可通过 `spawn-node toolchain sync|doctor` 管理；Gate 节点自动接收签名心跳 `Ack.gate_toolchain` 推送、零重启热切换 `current` 与执行器路径，并通过持续 Tier-1 快速巡检与绑定 `seq` 的 Tier-2 实时 `bwrap`+PG16 探针检测漂移/探针故障、在 `.verified` 快路径上同时校验 `seq` 与磁盘内容摘要（不匹配即重下）、采纳已有目录前严格核验 `MANIFEST.json` 携带匹配的 `sha256` 且不存在旧 `.verified-*` 标记、新版同步失败退避期间仍对在服旧版持续执行 Tier-2 探针且不覆写新版退避字段、以 `gate_toolchain_unhealthy` 自动排空并在控制面重推时自愈）、`web_install`、`pnpm_web_install`、`toolchain_install`、`git`、`drain_timeout`、`herdr_socket`、`sandbox`（默认 `namespace`，或仅限测试的 `direct-unsafe`）、L1 NVMe 暂存分层（`l1_cap_mb`、`l1_roots`）以及可选本地 Keep 凭据租约（`keep_agent_socket`、`keep_routes`、`keep_route_skip_model_prefixes`）与 `auto_discover_local_profiles`（可选，启动时仅在本机自动探测 `~/.t3/userdata/providers/antigravity/*/usage-home` 与 `~/.spawn-node/agy-homes/*` 中已通过官方 `agy login --status` 登录的隔离目录并广播 `<engine>-profile:<profile>` 标签，绝不读取原始密钥文件）。 `keep_route_skip_model_prefixes` 为每个引擎列出模型前缀（如 `model_api/`）：匹配这些前缀的作业绕过该引擎的 `keep_routes`，改为在其固定（pin）的 `agent_engine_homes` 目录中运行；该引擎的其他模型仍按作业通过 Keep 租用凭据。`raw_archive` 配置端侧加密（`SRW1` X25519 + HKDF-SHA256 + 分块 AES-256-GCM）原样全量会话归档，覆盖远程作业（在 `ephemeralHome` 删除前同步封存）、Guardian、本机交互会话（`~/.claude`、`~/.codex`、`~/.gemini`、`~/.t3`）、PA 归档与 `extra_roots`；默认自动采纳网关签名心跳下发的非密钥公钥 `Ack.raw_archive_pubkey`，也可通过 `raw_archive.public_key` 本地钉选或 `raw_archive.disabled` 关闭。`usage_scan_homes` 可选列出额外只读扫描的宿主机 home 目录，用于按 UTC 小时汇总本地 token 用量桶并上报至 `POST /node/v1/usage`（自动排除 spawn-node 工作目录，绝不读取凭据文件）。

SIGHUP（`systemctl --user reload spawn-node`）把 `--config` 作为一个事务重新读取，并在两次心跳之间应用：全部 17 个可热重载键——`labels`、`resources_total`、`capacities_total`、`tmpfs_budget_mb`、`versions`、`agent_engines`、`agent_engine_homes`、`agent_engine_models`、`gate_cap_mb`、`min_free_gb`、`root_min_free_gb`、`work_min_free_gb`、`mem_min_free_gb`、`gc_quotas`、`peer_mirrors`、`guardian` 与 `agent_wrap_up_grace_s`——就地生效（`config.reloaded`）；调低 `tmpfs_budget_mb` 时，运行中作业的预留保持不变，新的授权要等到足够的预留释放后才能放入。其他任何键被改动，或文件含有未知的顶层键，整个重载被拒绝（`config.reload_refused`）。以下情况重载失败（`config.reload_failed`）：文件不是恰好一个合法 JSON 对象；某个值类型错误或超出范围；`resources_total` 这类有类型的嵌套对象含有未知字段；`min_free_gb` 超过 `gate_cap_mb`；`agent_engine_homes` 与受保护路径重叠或在有活跃作业时变更；新配置（新的容量，或新下限会带来的未就绪原因）会让下一次心跳超出 4 KiB 预算。两种情况都保留运行中的配置。这些事件只记录键名，从不记录值。

`agent_wrap_up_grace_s`（整数秒，`0`–`600`；省略时默认 `120`，显式 `0` 关闭）是长 Agent 作业硬超时前注入收尾提示的提前量。当作业的有效超时至少为 `600 s`（优先 `timeout_s`，其次 `turn_timeout_s`，都未设置时取默认 `1 h` 回合超时）时，提示在 `timeout - agent_wrap_up_grace_s` 时刻到期（最多钳制为超时的一半），且全程只发送一次：结构化驱动走 `turn.steer`（无活动 turn 时改为排队的 `turn.followup`），herdr PTY 路径走 `terminal.send`；提示 Agent 提交已完成代码、把 `.spawn/report.md` 写为检查点/交接说明并列出剩余缺口。硬截止时间不变，仍会取消/SIGKILL 作业；在提示到期前已完成、被取消或进入 drain 的作业不会收到提示。热重载对重载后启动的尝试生效；正在运行的尝试沿用其启动时排定的计划。

可通过 `./scripts/build-release.sh` 一键编译带完整 `SHA256SUMS` 校验文件的 `linux/amd64` + `linux/arm64` 静态二进制；已发布的构建通过 `thinkseek/spawn` 中的 `scripts/fleet-build-manifest.sh` 与 `scripts/fleet-sync-node.sh` 分发到节点。

## 安全与隔离

每条规则都由 `internal/guard` 或所属包中的测试强制执行。

- **只用标准库。** `go.mod` 没有依赖，也没有 `go.sum`。在 Linux 上，cgo 构建在编译期即被拒绝，因为沙箱的权能丢弃需要不含 cgo 的运行时。
- **不访问数据库。** 没有包导入 `database/*` 或 PostgreSQL 驱动；没有 unit 引用 `spawn.env` 或 `DATABASE_URL`；只要设置了任何 `*DATABASE_URL*` 变量（`run` 同时检查 `PGPASSWORD` 与 `PGPASSFILE`），`run`、`front` 和 `coord` 立即 Fail-Closed；`guardian.env` 与 agent grant 同样拒绝 `*DATABASE_URL*`、`PGPASSWORD` 与 `PGPASSFILE`。Worker 包不得导入 `front/` 或 `coord/`。
- **`core.sock`。** 核心在 `0700` 目录中以 `0600` 绑定它并检查 `SO_PEERCRED`。Go 端每次拨号都重新检查属主、类型与权限，并拒绝符号链接。
- **`out.sock`。** 同样遵循 `0600` + `SO_PEERCRED`。API key 加载前 `/out/v1/health` 返回 `503`。`/out/v1/jev/call` 只接受发往白名单 URL、大小受限的 JSON `POST`，并在错误中隐去 bearer token。
- **Edge 凭据与 Fail-Closed 边界。** `spawn-node front --serve edge` 支持从 `$CREDENTIALS_DIRECTORY/spawn-serve.token`（Keep `LoadCredential=spawn-serve.token`，剥除至多 1 个末尾 `\n` 并校验 `1..=256` 可见 ASCII）读取 Bearer Token；只要该凭据文件存在却不可读/空/非法，或启用了 `--require-serve-token-credential` 时缺失/无效，立即以退出码 `78` Fail-Closed 且绝不回显 Secret 或回退到 `SPAWN_SERVE_TOKEN`（仅当未启用 `--require-serve-token-credential` 且文件不存在时保留环境变量过渡兼容）。
- **只读 CAS 工具约束。** `status`、`doctor` 与 `cas <inspect|verify|project-oid|materialize>` 绝不输出凭据，不创建缺失的 CAS 目录，不在损坏时删改对象；`cas materialize` 逐块核验 SHA-256 摘要并拒绝任何符号链接越界或非空目标目录。
- **`android_gui` 默认关闭。** 在设置 `PolicyEnabled` 之前，`device` 拒绝一切动作（nil 策略即关闭，也就是急停开关）。在任何策略下，向密码字段 `input_text` 与作用于 Spawn 应用自身的动作一律拒绝，没有包名的节点须二次确认；基线策略还要求系统包与 `delete`、`transfer` 等关键字经人工二次确认。点击落在其下最上层的可点击节点上，并检查该节点的整棵子树以及所有与其边界重叠的节点，因此包裹“Delete account”标签的列表行、扁平布局中的兄弟标签、覆盖在按钮上的徽章都会被拦截。Spawn 应用处于前台时，除 `screen_observe` 外的一切动作均被拒绝。密码节点的文本只以 `[REDACTED]` 写出和保存。
- **默认仅回环。** `run` 和 `enroll` 只向外拨号。edge 前端对所有监听地址（包括回环）的每个 `/api/*` 请求都要求非空的 `SPAWN_SERVE_TOKEN` / `spawn-serve.token` Bearer Token（只有显式启用 `AllowInsecureLoopback` 测试/开发选项才跳过），没有 token 时拒绝非回环地址；没有 `SPAWN_COORD_TOKEN` 时 `coord` 同样拒绝。

## 目录结构

| 领域 | 包 |
| --- | --- |
| 入口 | `cmd/spawn-node`、`internal/daemon` |
| 协议与身份 | `proto`、`identity`、`enroll`、`heartbeat`、`power`、`internal/buildinfo`、`internal/transport` |
| 任务与 Agent 运行时 | `leases`、`spec`、`executor`、`sandbox`、`watchdog`、`result`、`agentexec`、`agentobs`、`agentbackend`、`agentbackend/builtins`、`agentbackend/conformance`、`rawarchive`、`tiers`、`internal/hotreload`、`internal/upgrade` |
| 主机存储与就绪 | `internal/hostcpu`、`internal/hostdisk`、`internal/hostload`、`internal/hostmem`、`internal/readiness`、`internal/nodegc`、`internal/safedir` |
| 缓存与同步 | `cas`、`internal/cas`、`cassync`、`artifacts`、`mirror`、`sync`、`internal/untar`、`internal/gatetoolchain`、`internal/targetcache` |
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

三个前端 unit 从 `~/.config/spawn/node-{edge,gw,out}.env`（即 `node-edge.env`、`node-gw.env`、`node-out.env`）读取可选覆盖；worker unit `spawn-node.service` 读取 `~/.config/spawn/node.env`。这四个文件均为可选（unit 使用 `EnvironmentFile=-...`）。核心一侧 `thinkseek/spawn` 发布的 Rust `spawn-node-gateway.service` 读取 `~/.config/spawn/node-gateway.env`（在该 unit 中为非可选的 `EnvironmentFile=` 指令）。

带 agent 的节点启动时会记一行 `herdr cgroup:`，说明 herdr-core 是否运行在 `spawn-node.service` 的 cgroup 之外。若在之外（例如在临时的 `hc-*` 用户 unit 里），停止或升级节点不会杀掉其 agent。这一行仅供参考：需 Linux 与 cgroup v2，通过 socket 的 `SO_PEERCRED` 读取。

## 节点自动升级

worker 会跟随控制面在签名心跳应答中下发的舰队发布（`release` 对象；控制面一半见 `thinkseek/spawn` PR [#464](https://github.com/thinkseek/spawn/pull/464)，节点设计见 issue [#26](https://github.com/thinkseek/spawn-node/issues/26)）。节点无需 GitHub 凭据、也无需 ssh：它通过与作业输入相同的签名路由 `/node/v1/artifacts/sha256:<hex>`，经 `artifacts.Fetcher` 拉取本平台二进制，按 offer 摘要校验 SHA-256，以 10 秒上限运行 `.spawn-node.new version`（必须打印 `spawn-node <version> <release.build_sha>`），随后在运行中二进制旁完成原子替换——先写 `spawn-node.trial`，把 `spawn-node` 硬链接为 `spawn-node.prev`，再把 `.spawn-node.new` 重命名覆盖 `spawn-node`，最后 fsync 目录。守护进程随即进入与 SIGTERM/SIGUSR1 相同的优雅排空并以 0 退出；`Restart=always` 启动新镜像。`spawn-hc` 自有 unit 中的 agent 不受影响（`KillMode=mixed`）。

试验与回滚位于 [`internal/upgrade`](./internal/upgrade/)：`spawn-node run` 的最开头在 `spawn-node.trial` 指名当前运行构建时把 `starts` 加一；第 4 次启动回滚（`crash_loop`）；试验构建 120 秒内没有签名 200 则回滚（`no_beat`）；首次签名 beat 之前的任何非零退出也回滚，而退出码 76（stale boot）与 78（revoked）按 `RestartPreventExitStatus` 原样保留。手工安装永远优先：trial 指名的构建与实际运行的不同即删除 trial。良好试验的第一个签名 200 会删除 trial。回滚标记（`{"seq","rolled_back","reason"}`）会保留，并在每条 beat 的 `upgrade` 块中上报，使控制面的按 seq 熔断与本节点的 offer 过滤都不再重试该次或更旧 `seq` 的发布；关闭的原因词为 `fetch_failed`、`verify_failed`、`crash_loop`、`no_beat`。`Swap` 成功后升级管理器在异步优雅排空期间持续保持 busy 直至进程重启，避免第二个 offer 覆写 `spawn-node.prev`。拉取或版本探测期间若因交接、`OnExit` 或停机信号取消 context，会干净中止且不持久化回滚标记、不拉黑该 `seq`。跟随期间 beat 携带 `upgrade: {"seq","state":"upgrading","build_sha"}`。

仅在 systemd 下（设置了 `$INVOCATION_ID`）才启用跟随，因为替换依赖 `Restart=always` 把新镜像拉起来；若某节点不得跟随发布，可在 `~/.config/spawn/node.env` 中设置 `SPAWN_NODE_AUTO_UPGRADE=off`（同样接受 `0`、`false`、`no`、`disabled`），或用 `=on`（`1`/`true`/`yes`/`enabled`）为手工运行的守护进程强制开启。舰队级 kill switch 是 owner 命令 `spawn node release off`，此后应答不再携带 `release`。发布构建由 tag 盖戳 `buildinfo.Version`：`scripts/build-release.sh --tag v0.1.30`（或 `RELEASE_TAG`，否则取最新 git tag）传入 `-X ...buildinfo.Version=0.1.30`，使 `spawn-node version` 与 beat 的 `node_version` 在提交 SHA 之外报告发布版本。
## 热重载与分离 agent 租约接管（PR-C2）

`spawn-node#32` PR-C2 让活跃 agent 回合在 worker 交接期间保持存活。agent 面板运行在常驻 `spawn-hc` 自己的长生命周期 `hc-*` cgroup unit 中，因此能在 worker 进程退出后存活；新进程在启动时重新连接它们，而不是杀掉并重启回合。

- **交接（`SIGUSR2`，`HandingOver`）**：`kill -USR2 $MAINPID`（或原地热重载路径）让守护进程把带版本的清单持久化到 `state/hot-reload-handover.json`（`internal/hotreload`）：每个存活/已接管会话一条描述符——作业 id、租约 epoch、launch nonce、herdr 地址/pid/start id、cgroup 作用域（`hc`/`node`）、引擎原生 resume 会话 id、agentobs 游标终端/偏移与最近快照摘要。随后 beat 携带 `hot_reload: {"phase":"handing_over","handover_seq":N,"adopted":K,…}`，命令以 0 退出；`Restart=always` 启动新镜像。
- **接管（`Executor.Adopt`）**：启动时 `agentexec.Executor.Adopt`读取清单、列出 spawn-hc 带标签的存活面板并加载持久化的 `agent_obs_cursors.json`，然后由 `hotreload.Plan` 对“租约仍持有（租约表加上清单自身的交接 epoch）且面板存活”的每个会话完成匹配，也会发现清单遗漏的存活带标签面板（写清单前崩溃的情形）。接管是真正的重新挂接而非记账映射：每个规划中的会话都在执行器存活注册表中成为一个受监督的 `*Job`，拥有一个全新的 `agentobs.SessionTailer`，并从持久化的 `CursorOffset` 定位（优先采用游标存储中更新的偏移；当偏移不可定位或转录被轮换/缩短时，tailer 的文件缩短/身份重置是干净的回退）。接管循环驱动与新作业相同的 `tailUsage` 路径，因此转录 usage 行经真实 Pusher 送到网关、行对齐偏移回写游标存储、真实回合边界进入串行检查点 worker，面板结束时走正常的 usage 排空/确认/结果提交。守护进程在 `ReconcileDetached` 的杀除路径中保留清单 epoch，并把清单中持久化的已签名 grant 重新登记到租约管理器，使同一租约 epoch 继续上报、接管作业的结果得以发布。已接管会话以 `hot_reload: {"phase":"adopted","adopted":K,"sessions":[…≤16…]}` 上报。全程不杀、不重启任何回合；面板已结束的会话交给既有结算路径。成功规划后清单被消费；面板列举失败则保留到下次启动。`hot_reload` beat 块为可选且严格校验；核心与 Go 前端容忍该未知键并原样转发 beat。
- **崩溃安全恢复 / 检查点**：agent grant 接受 `inputs.snapshot_digest`（`sha256:<64hex>`）；引擎启动前执行器调用注入的 `SnapshotMaterializer` 接缝，守护进程将其接到 `cassync`（从节点 D6 CAS `PullSnapshot` + `Materialize`），把快照解包到作业的 `snapshot/` 目录，且该目录真正成为引擎工作目录：运行时 2 向 `agent-wrap` 传 `--snapshot-dir <job>/snapshot`（jail 以读写绑定），wrap 以该物化树作为 `cmd.Dir` 运行引擎，跳过 git clone/checkout（CAS 树捕获不含 `.git`），同时仍解包上下文包并写出结果 handoff。普通工作区 grant 仍走 `<tier>/ws` 的 git 镜像检出与 bundle 回交。`prompt_mode:"resume"` 配合 `resume_native_session_id` 在同机重启时通过 Claude 的 `--resume <id>` 继续同一原生会话。检查点在**真实回合边界**触发：每个入队的 `model_usage` 事件都向每作业串行检查点 worker 投递一个单调、跨交接续号的 `TurnSeq` 与该事件的 `source_event_id`；`CheckpointPusher` 接缝对解析出的工作区树（快照模式为 snapshot 目录，否则 `<tier>/ws`）调用 `cassync.CaptureAndPushDelta`；`r2Done` 排空 worker 并在清理前推送最后一个静止边界（尽力而为、有超时、记日志——绝不是唯一检查点，也绝不硬编码序号）。`PrepareHandover` 把 `checkpoint_turn_seq`、`last_checkpoint_event_id`、`checkpoint_at_ms`、最近 `snapshot_digest`、tail 游标/配置/目录与已签名 grant 持久化进清单；`Adopt` 恢复序号与摘要。这些支撑同机续跑与跨主机故障转移（`thinkseek/spawn#392-393`）。

SIGUSR2 流程有 `cmd/spawn-node` 端到端测试（向测试进程发真实信号并断言清单）。r2 返工新增了真实集成测试：用真实转录与签名假网关接管存活面板（CursorOffset 定位只恢复后续行进入真实 Pusher/e.live、偏移持久化、追加回合继续跟随、清单获得实时检查点状态、面板结束后接管作业完成且不杀面板），以及断言引擎 cwd 为物化 `--snapshot-dir` 的 wrap 测试，还有回合序号检查点、worker 排空与清单检查点/grant 持久化的单元测试。

## 单节点 Guardian 与终端桥接

### 单节点 Guardian

自 `v0.1.30`（`2d99ba31`，PR [#80](https://github.com/thinkseek/spawn-node/pull/80)）起，`--config` JSON 中新增可选的 `guardian` 配置块（`internal/daemon/config.go`、`agentexec/guardian.go`），在 `herdr-core` 内托管单个常驻节点 Guardian agent：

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

- **校验与 DB 边界**：`enabled: true` 时至少需提供 `engine`、`command` 或 `adopt_session_id` 之一；`workdir`、`charter_file` 以及带路径的 `command` 必须是 `/` 之下的规范绝对路径；`backoff_min_ms` 与 `backoff_max_ms` 须非负且满足 `backoff_max_ms >= backoff_min_ms`（默认 `10000` / `300000` ms，每 10 秒轮询）；`env` 严禁任何 `*DATABASE_URL*`、`PGPASSWORD` 或 `PGPASSFILE` 键（以及空键、`=` 或 NUL 字节）。`workdir` 默认 `<root>/guardian` 并受节点 GC 保护；若 `<workdir>/CHARTER.md` 不存在，`GuardianManager` 会以 `0600`（目录 `0700`）从 `charter_file` 或内置章程自动生成，并注入 `SPAWN_GUARDIAN_CHARTER`、`SPAWN_NODE_NAME`、`SPAWN_AGENT_ID`、`SPAWN_SESSION_ID`（配置 `model` 时一并注入 `SPAWN_GUARDIAN_MODEL`）。
- **标准化标签与接管**：拉起的面板使用 `200×50` PTY，并写入 `spawn_owner=spawn`、`spawn_role=node_guardian`、`spawn_node=<node>`、`spawn_agent_id=agent_guardian_<node>`、`spawn_session_id=session_guardian_<node>`、`spawn_terminal=guardian-<sanitized_node>` 与 `spawn_workspace=agent_guardian_<node>:<workdir>` 标签。重启时 `GuardianManager` 优先按 `adopt_session_id` 匹配现有存活本地面板（比对 `spawn_workspace`、`spawn_session_id` 或 `spawn_agent_id`），再回落匹配 `spawn_role=node_guardian` + `spawn_node=<node>`；仅在无存活面板时按指数退避拉起。
- **SIGHUP 热重载**：`guardian` 属于可热重载键（`config.reloaded`）。当 `enabled: true` 且面板处于 `live` 时，重载仅就地刷新元数据（`engine`、`model`、`updated_at_ms`），不会杀掉或重启健康面板；状态或终端变更时立即触发桥接 `inventory` 刷新与 `EdgeSync` 心跳。
- **`Heartbeat.guardian`（`GuardianBeat`）**：`POST /node/v1/heartbeat` 上的可选 `guardian` 对象（`proto/messages.go`，为 `nil` 时省略以保持无 Guardian 节点字节一致），包含 `enabled`、封闭 `state`（`live` | `starting` | `restarting` | `degraded` | `disabled` | `standby`）、可选 `mode`（`resident` | `on_demand`）、`agent_id`、`session_id`、`terminal_local`、`engine`、`model`、`primary_engine`、`primary_model`、`fallback`、封闭 `fallback_reason`（`api_error` | `rate_limited` | `quota_exhausted` | `auth_error` | `launch_failed` | `process_crashed`）、`switches`、`pool_size`（`<= 16`）、`healthy_candidates`、`candidates`（`<= 8` 条、`<= 128` 可打印 ASCII）、`pid`、`restarts`、`last_error`（脱敏，校验上限 `<= 256` 字节）、`activity`（清洗脱敏 `<= 120` 字符）、可选 `screen_preview`（`<= 8` 行、每行 `<= 96` 字符；`[]` 表示实时读取为空屏，省略表示不可用或被裁剪）与 `updated_at_ms`。超出 4 KiB 心跳预算时（`heartbeat/beat.go`），依次裁去租约的 `phase`/`elapsed_s`、`guardian.screen_preview`、`guardian.candidates`、磁盘/配额遥测 `disks`/`root_disk_misuse`/`local_quotas`，最后才裁去 `guardian.activity`/`guardian.last_error`，保留核心 `guardian` 状态、当前模型、兜底标志与候选池计数。Codex 守护启动会自动注入 `-c check_for_update_on_startup=false`，Claude 守护启动会自动补齐 `.claude.json` 首次引导与默认主题；`observe_status.go` 会将 `request rejected (429)`、`upstream account quota`、`quota usage limit`、Codex 更新弹窗及 Claude 引导界面识别为 `blocked`。
- **多模型自动兜底与 0-Keep 边界**：`guardian` 支持可选 `mode`（默认 `resident` 或 `on_demand`）、`profile`、`fallbacks`（`<= 16`）、`auto_pool`（默认 `true`，仅按节点自身 `agent_engine_models` 配置切片顺序取候选，跳过淘汰/禁用通道与耗尽的 `local_quotas` 窗口）、`engine_order` 与 `failover_cooldown_{min,max}_ms`。运行期 API 故障（429/500/502/503/504/529/quota/auth）或启动/早期闪退会自动冷却失效候选，写入脱敏 `HANDOFF.md`（`0600`、`<= 8 KiB`，引用 `CHARTER.md`），确认旧面板退出后再拉起下一健康候选，发送一条不带尾换行的非阻塞交接提示，并写入 `spawn_engine`/`spawn_model`/`spawn_profile`/`spawn_guardian_fallback`/`spawn_guardian_reason` 标签供 `adopt-on-restart` 保留。零 Keep 节点（经 `EffectiveKeep` 解析后 `keep_agent_socket` 与 `keep_routes` 均为空）在启动、`SIGHUP` 热重载、拉起及 `doctor` 时均禁止 Keep socket 变量，并以 `env -u` 包裹启动以剥离继承的 Keep/中继凭据。`doctor --json` 输出只读 `guardian_pool` 诊断。

### 出站终端桥接与实时状态

- **签名出站 WebSocket**：`spawn-node run` 主动外连 `GET /node/v1/terminal-bridge`（子协议 `spawn-node-bridge.v1`，`proto/terminal_bridge.go`、`agentobs/bridge.go`），使用固定主公钥验签（`VerifyBridgeUpgrade`）。遇 `409 beat_first` 时主动触发 `EdgeSync` 心跳，收到签名心跳确认（`OnAck`）后立即打断重连退避。桥接推送 `inventory` 帧（单次最多 `256` 条 `NodeTerminalSummary`），并响应 `snapshot_req`（`RemoteRawSnapshot`）、`attach_open`（默认只读 `observe` 或双向交互 PTY `interactive`，载荷 `WireData`/`WireCredit`/`WireClose`/`WireResize`；`spawn_managed_only` 视角拒绝交互挂载返回 `403 forbidden_readonly`，拒绝外部终端返回 `403 forbidden_external`）以及 `rpc_req`（`terminal.send`、`terminal.keys`、`terminal.interrupt`、`terminal.wait`、`guardian.ensure`）。
- **结构化 Agent 回合**复用签名 WS。已启用 jail 且支持相应引擎的节点宣告 `versions["structured-driver"]="1"`。签名 grant 通过 `structured_driver: true`、`session_id`、`driver_kind`（`claude_stream`、`codex_appserver` 或 `acp`）启用，终端在 inventory 中宣告驱动。以 `type` 区分的帧包括 `turn.item`、`turn.steer`、`turn.followup`、`turn.interrupt`、`turn.ack`、`mcp.request` 和 `mcp.response`。每个任务独享 Unix socket，仅经控制面调用 `spawn_report`、`spawn_delegate_task`、`spawn_wait` 和 `spawn_read_thread`。停驻时保留工作区并释放引擎份额，收到后续消息后重新获取份额。旧 grant 和人工 PTY attach 继续可用。
- **实时 `agent_status`、`current_activity` 与 `screen_preview`**：`agentexec/observe_status.go` 与 `agentexec/observe_discover.go` 横跨 `herdr-core` 面板、`tmux` 面板（`tmux-*`）及可操作的独立主机 agent 进程（`proc-*`，过滤系统基础设施及无头 `agy acp` / `claude --*-format stream-json` 子进程），综合终端 OSC 状态、后代进程树检查（忽略 `<defunct>` 僵尸进程、内核存根及 `mcp-server`、`language-server`、`keep-agent` 等旁路进程）、新鲜（`<= 10m`、尾部 `8 KiB`）的 `claude` / `agy`（`antigravity`）/ `codex` JSONL 转录以及屏幕/标题审批与旋转提示，实时提取封闭的 `agent_status`（`working` | `idle` | `blocked` | `unknown`）、脱敏去 ANSI 控制符的 `current_activity`（`<= 120` 字符），以及 `NodeTerminalSummary` 可选字段 `screen_preview`（对存活 `herdr-core` 面板以单面板 `150 ms` 超时尽力采样，脱敏并去除 ANSI/控制符/分隔线后保留底部 `<= 8` 行、每行 `<= 96` 字符；未变化的 `inventory` 帧在线路层自动去重）。
- **`guardian.ensure` 桥接 RPC**：节点级 `rpc_req`（`command.method = "guardian.ensure"`）接受 `local` 为哨兵 `"_guardian"`（`proto.GuardianRPCLocal`）、空字符串 `""` 或合法本地终端标识（非 guardian RPC 仍对 `"_guardian"` 与 `""` 返回 `400 invalid_params`）。作用域校验允许 `spawn_managed_only` 与 `all`，拒绝只读作用域（`observe_only`、`observe`、`readonly`，返回 `403 forbidden_readonly`）；调用 `GuardianManager.EnsureNow`（绕过退避即时接管或拉起），成功后立刻刷新桥接 `inventory` 并返回 `{"method":"guardian.ensure","terminal":"<local>","status":"<state>"}` 及可选附加字段 `engine`、`model`、`fallback`、`fallback_reason`（禁用时返回 `409 guardian_disabled`，不可用时返回 `503 guardian_unavailable`）。

## 环境变量

[`deploy/systemd/`](./deploy/systemd/) 中的用户 unit 接线了下面这些面向运维的变量；也可以在可选的 `~/.config/spawn/node.env` 与 `node-{edge,gw,out}.env` 文件中设置同名变量（unit 注释称其为可选的非密覆盖）。它们全部是非密配置：凭据经 `LoadCredential` 或凭据文件投递，绝不经过这些变量。时长与 flag 的解析顺序为：显式 CLI flag → 环境变量 → `node.json` / 内建默认值。

**网关与 worker 守护进程。**

| 变量 | 默认值 / 随 unit 发布的值 | 语义与消费方 |
| --- | --- | --- |
| `SPAWN_NODE_GATEWAY` | `http://127.0.0.1:18096`（`spawn-node.service`） | `run` worker 心跳与拨号的节点网关基址；作为 `run --gateway` 消费（必填；生产使用签名 HTTPS）。 |
| `SPAWN_NODE_ROOT` | `%h/.spawn-node`（`spawn-node.service`） | Worker 状态根目录（身份、租约、spec）；`run --root`；代码默认 `$HOME/.spawn-node`。 |
| `SPAWN_NODE_CONFIG` | `%h/.config/spawn/node.json`（`spawn-node.service`） | 可选 JSON 节点配置文件路径；`run --config`；SIGHUP 在两次心跳之间将其作为一个事务重新读取。 |
| `SPAWN_NODE_DRAIN_TIMEOUT` | `5m`（unit 与内建默认） | SIGTERM/SIGUSR1 时 gate 的排空预算；`run --drain-timeout`；`TimeoutStopSec=360` 必须至少为该值加 60 秒。 |
| `SPAWN_NODE_AUTO_UPGRADE` | 未设置（仅在 `$INVOCATION_ID` 存在即 systemd 下跟随） | [#26](https://github.com/thinkseek/spawn-node/issues/26) 的节点跟随发布开关：`off`/`0`/`false`/`no`/`disabled` 关闭；`on`/`1`/`true`/`yes`/`enabled` 为手工运行强制开启。由 `run` 经 `internal/upgrade.AutoEnabled` 消费。 |
| `SPAWN_NODE_SHUTDOWN_TIMEOUT` | `30s`（内建默认） | `front` 与 `coord` 中 HTTP/UDS 连接排空的宽限；`--shutdown-timeout`。 |
| `SPAWN_NODE_GATEWAY_KEY_FILE` | `%h/.config/spawn/node-gateway.pk8`（`spawn-node-gw.service`） | `front --serve node` 的主 Ed25519 PKCS#8 密钥（权限 `0600`，缺失时首次启动生成）；`--node-key-file`；node 角色必填。 |
| `SPAWN_NODE_GATEWAY_CELLS` | `c0`（`spawn-node-gw.service`；代码默认 `c0`） | 节点网关服务的逗号分隔 cell ID 列表；`--cells`；与 enroll 的 `--cell` 不同。 |
| `SPAWN_HERDR_SOCKET` | 自动发现于 `$XDG_RUNTIME_DIR/herdr-core` 及同类路径 | 终端 RPC（`agentexec`）使用的显式 herdr-core UDS 端点；优先级高于 `HERDR_SOCKET` 与文件系统扫描；也可通过 `node.json` 的 `herdr_socket` 键设置。 |
| `SPAWN_KEEP_AGENT_SOCKET` | 未设置 | 可选本地 `keep-agent` UDS 路径，配合 `keep_routes` 为每作业租用凭据；覆盖 `node.json` 中的 `keep_agent_socket`，并可被 `--keep-agent-socket` 覆盖。 |

**存储与制品。**

| 变量 | 默认值 / 随 unit 发布的值 | 语义与消费方 |
| --- | --- | --- |
| `SPAWN_CAS_DIR` | `%h/.local/share/spawn-rsi/cas`（`spawn-node-gw.service`） | 共享的 `d6-cas-v1` 内容寻址存储目录；`front --serve node --cas`。 |
| `SPAWN_NODE_ARTIFACTS` | `%h/.local/share/spawn-rsi/node-artifacts`（`spawn-node-gw.service`） | 节点制品 / registry-manifest 目录；`--artifacts`。 |
| `SPAWN_NODE_RESULTS` | `%h/.local/share/spawn-rsi/node-results`（`spawn-node-gw.service`） | 节点作业结果目录；`--results`。 |

**Edge 与 outbound socket。**

| 变量 | 默认值 / 随 unit 发布的值 | 语义与消费方 |
| --- | --- | --- |
| `SPAWN_SERVE_ADDRESS` | `127.0.0.1:8787`（`spawn-node-edge.service`；代码默认） | HTTP/SSE edge 前端的监听地址；`front --serve edge --listen`；默认仅回环。 |
| `SPAWN_WEB_DIR` | `%h/.local/share/spawn-rsi/web`（`spawn-node-edge.service`） | edge 提供的可选静态 web 发行目录；`--web`。 |
| `SPAWN_OUT_SOCK` | `$XDG_RUNTIME_DIR/spawn/out.sock`（out unit 传入 `%t/spawn/out.sock`） | 私有出站一元 RPC 中继的 UDS 路径；`front --serve outbound --out-sock`。 |
| `SPAWN_OUT_ALLOWLIST` | `https://api.typesafe.ai/v1/systemone`（`spawn-node-out.service`） | `/out/v1/jev/call` 的逗号分隔严格出站 HTTPS URL 白名单；`--jev-allowlist`。 |

授权与子进程环境变量名——`AGENT_GRANT_ENV` 允许列表与八个 `NODE_OWNED_ENV` 名称（`PATH`、`HOME`、`TMPDIR`、`CARGO_HOME`、`RUSTUP_HOME`、`SPAWN_TEST_DATABASE_URL`、`SPAWN_GATE_PG_IMAGE`、`SPAWN_GATE_PG_BIN`）——是由 Rust 核心强制的线协议/契约变量，而非运维 unit 设置；见 `thinkseek/spawn` 中的[节点协议 v1](https://github.com/thinkseek/spawn/blob/main/docs/node-protocol-v1.md)。

## 构建与测试

```bash
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -count=1 ./...     # 49 个 Go 包，46 个含测试
python3 -I scripts/check-docs.py
python3 -I scripts/check-code-health.py --enforce --diff-base origin/main
```

不含 `_test.go` 的三个包为测试辅助包 `internal/fakegw`、`internal/fakehost` 与 `internal/testrepo`。CI 遵循 ADR-012 在 `umask 0077` 与 `>= 90` 字节 `TMPDIR` 下运行 `go test`（覆盖 108 字节 `sun_path` 上限）。测试必须隔离 `herdr_socket`，绝不触碰宿主机在线 `spawn-hc` 面板（`#71`）。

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

- `thinkseek/spawn` 中的 [Spawn 权威设计手册（`docs/SPAWN-MANUAL.tree.md`）](https://github.com/thinkseek/spawn/blob/main/docs/SPAWN-MANUAL.tree.md)——跨仓库设计 SSOT
- [`AGENTS.md`](./AGENTS.md)——编码代理不变量与必跑校验门禁
- `thinkseek/spawn` 中的[节点协议](https://github.com/thinkseek/spawn/blob/main/docs/node-protocol-v1.md)与 [API / 本地 IPC 契约](https://github.com/thinkseek/spawn/blob/main/docs/api.md#local-ipc-v1)（英文）
- 在主节点上运行 `spawn node --help`：enroll token、列出节点（每个节点的版本与构建 SHA）、drain、吊销
