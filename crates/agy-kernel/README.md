# `kin-agy-kernel` — Open-Source Antigravity CLI (`agy`) Kernel for `vm2api`

Pure-Rust, zero-closed-source kernel (`crates/agy-kernel`) that adapts the official unmodified Antigravity CLI (`agy acp --stdio`) to `vm2api`'s Unix domain socket contract (`open_agy` backend), without `LD_PRELOAD` binary patching, commercial `CRAGR1`/`CGG1` redemption codes, or fake HTTP client re-implementations.

## Design Lineage

| Reference | Adopted Patterns |
|---|---|
| **Magpie Claude / agy full chain** | Official unmodified CLI owns OAuth, TLS/HTTP2, headers, and upstream transport; `SSH_CONNECTION` + private `--gemini-dir`/`--app-data-dir` bypasses host OS keyring; loopback HTTP MCP callback bridge for client tools (`bridge_tool_name`, `oneOf`/`anyOf`/`allOf` object-root folding, `tool_choice=none` prefix protection); read-only `agy usage --json` over print mode. |
| **Claude-Cage & `cage-kernel`** | One environment = one account; fail-closed config/proxy/permission checks (`O_NOFOLLOW`, `0700`/`0600`/`0400`, no socket overwrite); honest capability negotiation (never fabricate 200/STOP or silently drop unsupported fields); process-group cancellation (`setsid` + `killpg`); never replay or fail over across accounts inside the kernel. |
| **`vm2api` `cli-node` & `claude-fp-273`** | Per-slot domain-separated HMAC-SHA256 deterministic identity (`installation_id`, 32-hex `machine_id`, brand-free workstation `hostname`, account-salted `scoped_conversation_id`); transparent per-account `vm2agy<slot>` netns + `kin-egress` SOCKS5 enforcement; `X-Craggemini-*` / `kin_provider_result` / FIFO `EligibilityDiagnostic` wire compatibility. |

## 7-Layer Account Isolation

1. **OS / Process**: Dedicated UID/GID + `setpriv` + `bwrap` (via `gemini-host.py`); `gemini-host.py` pre-binds the socket as root and exposes it only after health readiness. `setsid()` per `agy` child and `killpg` process-group termination on cancel/drop/shutdown.
2. **Network / Egress**: Fails closed when `oauth_proxy_required=true` unless running inside transparent `vm2agy<slot>` netns (`netns_transparent_egress=true`) or given a validated explicit proxy URL; never injects `HTTP_PROXY`/`HTTPS_PROXY` in transparent egress mode.
3. **Keyring & State Isolation**: `env_clear()` + strict allowlist (`HOME`, `XDG_*`, neutral `USER=user`/`LOGNAME=user`, `SSH_CONNECTION=127.0.0.1 1 127.0.0.1 22`, `AGY_CLI_DISABLE_AUTO_UPDATE=1`), explicit `--gemini-dir`/`--app-data-dir`, stripping `DBUS_SESSION_BUS_ADDRESS`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `GOOGLE_GEMINI_BASE_URL`, `AGY_LLM_GATEWAY_URL`, `ANTHROPIC_*`, `OPENAI_*`, `CLAUDE_*`.
4. **Read-Only Credential Boundary**: `gemini_host_account.py` is the only writer (under `.oauth-refresh.lock`, write + readback + rollback). The kernel never writes tokens; it inspects `antigravity-oauth-token[-unified]` with `O_NOFOLLOW`, `owner-only` mode, `<= 64 KiB`, and `expected_email` / signed `id_token` claim agreement (absent identity is accepted, a conflicting one is `401`).
5. **Deterministic Per-Slot Fingerprint**: HMAC-derived `installation_id` (all identity files written together), 32-hex `machine_id`, brand-free `hostname`, and account+epoch-salted `scoped_conversation_id`.
6. **Per-Turn Sandbox & Loopback MCP Isolation**: `0700` `cwd` per conversation lineage; 24-byte CSPRNG token on `127.0.0.1:0` HTTP MCP server, never in prompt/argv/logs; bounded body; notifications/pings answered per Streamable HTTP; `structuredContent` only for objects; `audio`/`image`/`resource` media blocks forwarded. Built-in tools denied in `settings.json`; client tools (eager `mcp_client-tools_<name>` or lazy `call_mcp_tool`) are approved one call at a time via `session/request_permission` (`allow_once`), denials select `reject_once`, everything else is `cancelled`.
7. **Session & Stream Honesty**: ACP agent requests are always answered (id collision safe, unknown → `-32601`), stale/wrong-role notifications dropped; warm sessions reused only for the same system prompt and tool list (TTL `0` = never expire, recycled sessions retire mid-turn processes); lost tool continuations and failed turns rebuild from the full transcript (history dropped first when over 190 000 bytes); `agy` failure notices are mapped to real HTTP errors (never a fake 200/STOP), `cancelled` stops never report STOP, post-commit failures emit `partial_output_nonretryable`.

## Conversation Rewind

Direct clients must send the **full history on every request**; a request with a single user segment starts a new conversation. The gateway always does this.

- **History guard** (`history.rs`, `lineage.rs`): each session remembers a hash of the request it answered and of its answer. The next request continues the session only if it adds exactly one answer and one user turn to that. `x-craggemini-lineage-state: verified` replaces the content comparison, never the turn count.
- **Fork**: every turn that ends in `end_turn` with a valid `messageId` becomes a checkpoint, keyed by the hash of the history it contains. A rewind to it runs `session/fork` in a new `agy` process and sends only the new message. Checkpoints are scoped by `x-craggemini-lineage-base` (default: the conversation id) and require the same system prompt.
- **Replay**: no checkpoint, or the fork failed: `session/new` with the whole transcript. This happens before the first response byte, so clients never see it.
- **Cleanup** (`session_disk.rs`): a fork copies its source's database but still reads the source's uploaded media, so session files are only deleted per lineage, never while one of its processes runs. A fork does not erase the removed turns from disk; cleanup does.

| `kernel.json` key | Default | |
|---|---|---|
| `history_guard` | `"enforce"` | `"shadow"` only counts mismatches, `"off"` never compares; neither forks |
| `session_fork` | `true` | `false` always replays |
| `checkpoint_ttl_secs` | `7200` | sliding; also limits `session/resume` |
| `fork_timeout_ms` | `10000` | |
| `disk_cleanup` | `true` | keep on while `session_fork` is on |
| `disk_retention_secs` | `86400` | must exceed `checkpoint_ttl_secs`; `0` = no age limit |
| `max_disk_bytes_per_account` | `536870912` | oldest idle lineages first; `0` = no budget |

Counters are in `GET /internal/health` under `pool`.

## CLI Usage

```sh
# Build release binary
PATH="$HOME/.cargo/bin:$PATH" cargo build --release -p agy-kernel

# Inspect version
./target/release/kin-agy-kernel --version

# Run zero-credential isolated ACP capability probe against official agy
./target/release/kin-agy-kernel --probe-acp --agy-bin /path/to/agy

# Run as vm2api gateway worker (normally launched inside bwrap/netns by gemini-host.py --kernel-backend open_agy)
./target/release/kin-agy-kernel --gateway-worker --config /tmp/craggemini/kernel.json
```

## Internal Unix Socket API

All routes require constant-time `x-kin-internal-token` (or `x-internal-token`; conflicting values rejected with `401`). Socket is bound under `umask 0077` (refusing to overwrite an existing socket) and set to `0660`.

- `GET /internal/health`
- `POST /internal/v1/messages` & `POST /internal/v1/accounts/{id}/messages`
- `POST /internal/v1/responses/compact` & `POST /internal/v1/accounts/{id}/responses/compact`
- `POST /internal/v1/cancel` & `POST /internal/v1/accounts/{id}/cancel`
- `POST /internal/v1[/accounts/{id}]/images/{generations,edits}` (honest `400 gemini_unsupported_turn` until verified)
- `PUT /internal/v1/policy`
- `POST /internal/v1/accounts` & `DELETE /internal/v1/accounts/{id}`
- `POST /internal/v1/accounts/{id}/{scale,proxy,lifecycle}`

## Testing

```sh
PATH="$HOME/.cargo/bin:$PATH" cargo test -p agy-kernel
PATH="$HOME/.cargo/bin:$PATH" cargo clippy -p agy-kernel --all-targets -- -D warnings

# Before shipping a new agy version: real binary, dummy key, loopback fake model, fresh /tmp HOME
AGY_FORK_CONFORMANCE=1 cargo test -p agy-kernel --test agy_fork_conformance -- --ignored
```
