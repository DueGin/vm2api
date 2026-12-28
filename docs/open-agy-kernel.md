# 开源 `agy cli` 内核（`open_agy` / `kin-agy-kernel`）

本文档说明 `vm2api` 的开源 Antigravity CLI（`agy`）推理内核 `kin-agy-kernel`（[`crates/agy-kernel`](../crates/agy-kernel)）及其在 `gemini-host.py`、`vm2-gemini-admin` 与 Rust 网关中的双后端接入方式。

> **合规与边界说明**：本内核完全开源、不包含闭源载荷或二进制 `LD_PRELOAD` 补丁、不伪造官方 HTTP 客户端；底层仍由操作者自行安装的**官方未修改 `agy` 二进制**执行 Google OAuth 与上游通信。请在确认获准的使用方式后仅对本人拥有且获准使用的账号启用；隔离不改变上游授权条款，也不构成任何防封保证。

---

## 1. 架构对比与核心设计

本内核综合参考了 **Magpie Claude/agy 全链路**、**Claude-Cage / `cage-kernel` 隔离全链路** 与 **`vm2api` Claude `cli-node`（含 `claude-fp-273` 加固基线）**：

| 维度 | 核心机制 |
|---|---|
| **推理传输** | 纯 Rust 守护进程 `kin-agy-kernel` 经 ACP JSON-RPC (`agy acp --stdio`) 驱动官方未修改 `agy`，由官方二进制原生保持真实 TLS/HTTP2、Header 顺序、User-Agent 与 OAuth 生命周期 |
| **7 层账号隔离** | (1) 独立 Linux UID/GID + `setpriv` + `bwrap`（root 宿主机预创建并绑定 `kernel.sock`：启动期间 `native_dir` 锁定 `root:root 0700`，健康就绪后由 `Host._expose_direct_socket` 先校正 `kernel.json` `root:gateway_gid 0640`（无网关组时 `0600`）与 `kernel.sock` `0660`，最后才将 `native_dir` 开放为 `root:gateway_gid 0750`；`native_dir` 整体**完全不挂载进 `bwrap`**，沙箱仅挂 `self.directory/rt`（`0711` 父目录下属主为槽 UID 的 `0700` 目录，`bwrap` 以槽 UID 运行可读）作为 `/tmp/rt`，关闭时删除；`gemini_host_native.py` 把自身 stdin 直接交给内核解析（不把 `kernel.json` 读进与 `agy` 同 UID 的进程内存），内核经 `--config-stdin` 管道与 `--listen-fd` 继承 fd 启动并立即设 `FD_CLOEXEC` + Linux `prctl(PR_SET_DUMPABLE, 0)`）+ `setsid`/`killpg` 进程组；(2) 独立 `vm2agy<slot>` netns + `nft` default-DROP + `kin-egress` 仅放行绑定 IPv4 SOCKS5（无直连回落）；(3) `env_clear()` 白名单（中性 `USER=user` / `LOGNAME=user`）+ `SSH_CONNECTION` 强制屏蔽宿主 OS Keyring + 清理 `DBUS_SESSION_BUS_ADDRESS`/`GEMINI_API_KEY`/`ANTHROPIC_*` 等；(4) `O_NOFOLLOW` + `0400`/`0600` + 属主校验 + 与宿主对齐的 `principal_email`/`email`/`id_token` 校验，宿主 `gemini_host_account.py` 单写者 `.oauth-refresh.lock` 刷新 + 写后回读一致性校验；(5) 每回合独立 `0700` `cwd` 与媒体 spool，移除 `--dangerously-skip-permissions`，启用官方 `agy acp --sandbox` + `0600` `settings.json`（由内核与宿主经 `dir_fd` 写入）仅拒绝内建 shell/读写文件/URL 工具；客户端工具由 ACP `session/request_permission` 逐次批准：合法工具（含 `agy 1.6.4` 的 `mcp_client-tools_<name>` 与懒加载 `call_mcp_tool` 的 `ServerName=client-tools`/`ToolName` 形态）回选代理给出的 `allow_once` 选项，拒绝时回选 `reject_once`（不用会终止整轮 prompt 的 `cancelled`），其余一律回 `cancelled`；未声明的代理请求（如 `elicitation/create`）立即回 `-32601`，工具调用前的文本先于工具调用实时推送，`agy_args` 改为严格白名单；(6) 每会话 24B CSPRNG 随机 token 环回 HTTP MCP 工具桥（`_meta.antigravity.eagerMcpServers` + `antigravity/alwaysLoad` 急切加载 + 防重放 `call_id` 账本 + 跨账号拒绝 + parked 续轮硬上限与断连清理 + 工具挂起暂停 idle 计时 + token 绝不入 prompt/argv/日志）；(7) 内核层绝不跨账号自动重试或重放 |
| **槽级指纹一致性** | 每环境 `0600` 持久化私密 `slot.seed` 仅留在 root 宿主机（绝不进入 `kernel.json` 或 API/日志，内核仅接收单向域分离派生子密钥 `session_salt`），Python 宿主与 Rust 内核以完全一致的域分离 HMAC-SHA256 派生：`installation_id`（UUIDv4，原子预写至 `<gemini-dir>/antigravity-cli/installation_id`）、`machine_id`（32-hex，regular file 挂载）、自然工作站 `hostname`（不含 `vm2api`/`crag`/`cage`/`agy`/`proxy`/`slot` 品牌词）、`/etc/os-release` 只读挂载及按 `(account_id, raw_conversation_id, reset_epoch)` 加盐的 `scoped_conversation_id`；MCP 服务名（`client-tools`）与 ACP `clientInfo`（`acp-client`）均保持品牌中性 |
| **原生工具与流式链路** | 实测 `agy 1.6.4` 原生声明 `mcpCapabilities.http: true`、`promptCapabilities.{image,audio,embeddedContext}`、`sessionCapabilities.{resume,close,load,list}` 与 `_meta.antigravity.{tier,systemPrompt.append,turnUsage}`；两阶段提交实时 SSE（首字节前返回精确 HTTP 错误 JSON，提交后断流发 `partial_output_nonretryable`，绝不伪造 `STOP`）；`tag` 的 `_meta.antigravity.tier` 是订阅等级而非思考强度，推理强度经 `session/set_config_option(configId=thought_level)` 应用（不支持的档位回退到邻近档）；`agy 1.6.4` 会把上游 401/403/400/404/429/5xx 失败包装成普通 `agent_message_chunk`（`⚠ agent executor error: ... Error <code> ... Status: <GRPC>, Details: [...]`）加 `end_turn` 返回，内核暂扣该通知，在确认无真实输出/用量时按原状态映射为 HTTP 错误（401 `gemini_oauth_required`、403 `permission_denied`/资格类 403、400、404、429 `gemini_quota_exhausted`、5xx `gemini_upstream_unavailable`），已输出可见内容后则走 `partial_output_nonretryable`；`agy` 对 429/5xx 静默重试约 2 分钟，期间首字节超时按 FIFO 里的 `attempt N failed (Error ..., Status: ...)` 归类而非裸 `first_byte_timeout`；`usage` 拆分为未缓存输入 / 含思考的总输出 / 缓存读取 / 思考子集，`candidatesTokenCount` 发送 `output_tokens - thinking_tokens` 避免重复计数；额度探测优先使用只读 `agy usage --json`（`agy >= 1.5.22`）避免 `-p` print 异常特征 |
| **并发平滑与防封保护** | 保持 **1 活跃会话 = 1 独立 `agy` 进程**（不跨租户复用进程，空载不常驻预热 `agy`，单槽空载零额外内存增幅）；满并发时按 `max_queue` / `queue_timeout_ms` 进入有界 FIFO 排队（同会话重复并发仍立即 `409 Conflict`，断连/超时/扩容 `/scale` 均精确归还或唤醒槽位，超队返 `503 kernel_busy` + `x-kernel-error-scope: local_capacity`）；任意会话命中账号级 `429 gemini_quota_exhausted` 或 `403` 资格/核验锁时**立即排空并拒绝所有排队请求**（防止排队雪崩轰炸上游），配置 `circuit_failure_threshold > 0` 与 `circuit_open_ms > 0` 后启用槽级定时熔断（保留原始 `validation_url`，忽略客户端 400/404/409，可通过 `PUT /internal/v1/policy` 热调与 `POST /internal/v1/accounts/{id}/lifecycle {"action":"reset_circuit"}` 立即复位）；热路径 `settings.json` / `installation_id` 内容与 `0600` 权限一致时只校验不重复 `fsync`+`rename` |

---

## 2. 双后端切换（保留原 `craggemini` 零改动）

`scripts/gemini-host.py` 默认后端仍为 `craggemini`（原有 Ed25519 验签、`CRAGR1`/`CGG1` 兑换与座次逻辑完全保留）。显式切换到开源后端：

### 2.1 编译开源内核

```sh
cargo build --release -p agy-kernel
./target/release/kin-agy-kernel --version
./target/release/kin-agy-kernel --probe-acp --agy-bin /path/to/agy
```

### 2.2 启动 `gemini-host.py`（`open_agy` 模式）

```sh
python3 scripts/gemini-host.py \
  --kernel-backend open_agy \
  --open-agy-bin /path/to/kin-agy-kernel \
  --agy-bin /path/to/official/agy \
  --state /var/lib/vm2api-gemini \
  --payload /opt/vm2api/share/gemini/current \
  --public-key /etc/vm2api/gemini-ed25519.pub \
  --egress /opt/vm2api/bin/kin-egress \
  --socket /run/vm2api-gemini/control.sock \
  --gateway-group vm2api \
  --uid-base 29000
```

亦可通过环境变量启用：

- `KIN_GEMINI_KERNEL_BACKEND=open_agy`
- `KIN_OPEN_AGY_KERNEL_BIN=/abs/path/to/kin-agy-kernel`
- `KIN_AGY_BIN=/abs/path/to/official/agy`

### 2.3 安全前提（Fail-Closed）

- `kin-agy-kernel` 与 `agy` 必须为绝对路径、非 symlink、普通可执行文件且无 group/other 写权限（`mode & 0o022 == 0`）。
- 若 `agy` 版本属于 `AGY_SUPPORTED` 已登记版本，宿主额外核验其 stock SHA-256；摘要不匹配直接 fail-closed 拒绝。
- `vm2-gemini-admin` 与 `cp_wire/gemini.rs` 自动识别 `payload_mode == "open_agy"`（`seat_required = false`），无需商业 CRAG 订阅座次即可走完导入、OAuth、模型发现、额度探测、预热与统一网关调度。

---

## 3. 验证命令

```sh
# 1. Rust 开源内核单元测试 + 11 场景端到端 mock ACP 集成测试 + 真实 agy 无凭据隔离烟测
cargo build -p agy-kernel --bin kin-agy-kernel
cargo test -p agy-kernel
cargo clippy -p agy-kernel --all-targets -- -D warnings

# 2. 控制面、真实 CragGeminiClient UDS 互操作与网关兼容性验证
cargo test -p vm2-gemini-admin
cargo test -p gateway-upstream --test open_agy_uds_compat
cargo test -p gateway-upstream --lib craggemini_client
cargo check -p gateway-bin

# 3. 宿主双后端、Python↔Rust HMAC 一致性、真实 kin-agy-kernel --config-stdin E2E、usage 探测与 OAuth 写后回读校验
OPEN_AGY_REQUIRE_BINARY=1 python3 -m unittest discover -s test/gemini_open_agy -v
python3 -m py_compile scripts/gemini-host.py scripts/gemini_host_native.py scripts/gemini_host_account.py
```
