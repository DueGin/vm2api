# Claude 思考签名检测

脚本：`scripts/verify-thinking-signatures.mjs`，需要 Node.js 22+，只用标准库。在线模式需要可访问的网关；离线模式不需要服务、数据库或凭证。

## 能测什么

- **在线观察**：串行向指定网关的 Anthropic `/v1/messages` 发起独立请求，统计每个 `thinking` 块的签名长度、SHA-256、跨请求重复情况。
- **离线比对**：读取**同一次请求**的上下游响应体，逐块比较签名与可见思考正文是否原样保留。支持 JSON 与 SSE 交叉比较。
- SSE 按 `index` 拼接 `signature_delta`，要求块关闭、`message_delta`、`message_stop` 和完整事件分隔符；断流、流内 `error`、非成功 HTTP 状态均不会算成功。
- 输出只有签名哈希、长度、计数、耗时和固定错误码，不输出 API Key、完整签名、思考正文、回答正文或服务端错误正文。不自动读取 `.env`，不保存原始响应。

## 不能证明什么

“现签/复签”是社区说法，不是官方两种包格式。按本文口径，现签指原样透传本次上游响应携带的签名；复签指用历史签名替代本次签名。两者在公开协议上的字段可以一样：JSON 为 `thinking` 块中的 `type`、`thinking`、`signature`，SSE 通过块索引将 `thinking_delta`、`signature_delta` 归入同一个块。区别在**签名来源**，不是字段多少。这里讨论的是 `thinking.signature`，不是请求身份层的 `cch` 校验码。

只凭下游签名存在、长度大、每次不同，都不能证明“现签”；签名池也可能产生不同值。跨独立请求完全重复只是排查线索，不能直接断言“复签”。正常多轮原样回放先前的完整 thinking 块和原签名，不属于本脚本的独立请求重复场景。

脚本不验证签名的密码学真伪、不解密或解析签名，也不提取签发时间。公开接口中的 signature 是不透明字段；HTTP `Date`、本地时间、请求耗时均不能证明签名含时间戳或何时签发。官方说明：[Thinking encryption](https://platform.claude.com/docs/en/build-with-claude/thinking#thinking-encryption)。

## 在线测试

**会产生真实模型用量/费用**。默认 3 次、每次 `max_tokens=4096`；最大请求次数 10。顺序执行，任何请求失败立即停止；脚本不自动重试、不跟随重定向，但不能控制网关自身的重试策略。

以下适用于 macOS 的 zsh，先替换网关和模型 ID；密钥通过隐藏输入读取，不直接写入命令历史：

```zsh
cd /path/to/vm2api
export VM2API_BASE_URL='https://你的网关/v1'
export VM2API_MODEL='你的实际模型ID'
read -rs 'VM2API_API_KEY?请输入 vm2api 测试 Key（不回显）: '; echo
export VM2API_API_KEY

# 先用 1 次确认接入和参数兼容性；只能观察到签名，不能检验跨请求重复
node scripts/verify-thinking-signatures.mjs --count 1

# 再用 3 个独立请求观察签名重复情况
node scripts/verify-thinking-signatures.mjs --count 3

# 验证非流式聚合是否保留签名（同样会新增 3 次调用）
node scripts/verify-thinking-signatures.mjs --count 3 --no-stream

unset VM2API_API_KEY
```

`VM2API_BASE_URL` 接受网关根地址、以 `/v1` 结尾的基址或完整 `/v1/messages` 地址；也保留 `/prefix` 一类部署前缀。不允许 URL 自带用户名、密码、查询参数或 fragment，防止误传密钥。远程网关应使用 HTTPS；HTTP 只建议本机/可信测试环境。

默认请求 `thinking: {"type":"adaptive"}`。对于只支持预算型思考的模型：

```sh
node scripts/verify-thinking-signatures.mjs \
  --thinking enabled --budget-tokens 1024 --max-tokens 4096
```

仅当模型/上游支持时，可添加 `--display summarized` 或 `--display omitted`。`omitted` 下思考正文可以为空但仍有签名，这是允许的；`adaptive` 也可能选择不产生思考块，未观察到签名不等于假模型或复签。模型不支持某种参数时，脚本不会偷偷降级再请求。

其他选项：`--timeout-ms 120000` 是每次请求的总超时，包含响应体读取；`--help` 无需凭证、不联网。每个响应体/捕获文件上限为 16 MiB。

当前分支的原生 Anthropic 路径能透传上游提供的签名，网关不负责生成 Claude 签名，也不需要单独开启“现签”。脚本不修改 vm2api 配置；`routing.failover.signature_repair` 是历史签名错误清理/重试策略，不是签名生成开关。测试时应使用原生 Anthropic 协议，避免 OpenAI 协议转换时丢失字段。样本只覆盖实际被调度到的请求，不能证明其他路由或账号也一样。

### 在线结果

stdout 是 JSON，可用 `> report.json` 保存脱敏报告；进度和费用提醒输出到 stderr。`summary.result`：

| 值 | 含义 | 退出码 |
| --- | --- | --- |
| `signatures_observed` | 完整响应中观察到签名，样本间未发现重复且无其他警告；**不是现签认证** | 0 |
| `needs_review` | 跨请求重复、无可见 thinking 块、缺少签名或触及 `max_tokens`，查看 warnings/repeated_signatures | 1 |
| `request_failed` | HTTP 错误、超时、断流、格式异常等，查看 requests 中的固定 error 码 | 2 |

签名长度按 JavaScript UTF-16 code unit 计数；哈希使用原始字段字符串的 UTF-8 字节计算，不做 trim 或 Base64 解包。`redacted_thinking` 单独计数，不把其加密 data 当作 signature。

## 同次请求的离线比对

只有已授权取得的、**同一条实际请求**的上游与下游响应记录才有比对价值；不要分别向两个接口各发一次请求再比较。捕获方法取决于实际部署的日志/调试设施，本脚本不会开启抓包、读取生产日志或收集账号凭证。

文件必须是完整、解压后的 UTF-8 Anthropic **响应体**：直接 JSON message，或完整 SSE 文本；不接受 HAR、NDJSON、HTTP 头、请求体或网关日志包裹。SSE 每个事件包含结尾空行，不能是截断片段。

```sh
node scripts/verify-thinking-signatures.mjs \
  --upstream /安全目录/upstream.sse \
  --downstream /安全目录/downstream.json \
  --same-request
```

`--same-request` 是你已通过 trace/request ID 等外部证据确认同次请求的声明，**不是脚本自动做出的判断**。两份 message ID 若都存在却不一致，脚本保守报告证据不足；ID 一致也不是来源真实性证明。

`comparison.result`：

| 值 | 含义 | 退出码 |
| --- | --- | --- |
| `match` | 可见 thinking 块的索引、签名与思考正文逐项一致，只能支持“这份下游记录保留了这份上游记录” | 0 |
| `mismatch` | 上游存在签名，但下游对应签名、正文、块索引或块数不一致，需排查转换/过滤/替换 | 1 |
| `inconclusive` | 上游无可比签名，或 message ID 冲突，证据不足 | 2 |

另有 `signatures_match` 与 `thinking_matches` 区分“签名相同但正文改变”。该模式不比较回答正文、工具块、usage 或 redacted_thinking 的 data，也不能证明上游签名本身新鲜、真实，或整个网关没有复用行为。

原始捕获文件可能包含敏感内容和完整签名，需限制权限并按需删除，不要提交到 Git；脚本输出的哈希也应作为内部诊断信息处理。

## 本地自测

以下只使用测试夹具和 `127.0.0.1` 模拟服务，不调用真实模型：

```sh
node scripts/run-isolated-tests.mjs test/unit .test.mjs verify-thinking-signatures
```
