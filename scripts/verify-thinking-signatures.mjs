#!/usr/bin/env node
import { createHash, randomUUID } from 'node:crypto'
import { open } from 'node:fs/promises'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const MAX_BYTES = 16 * 1024 * 1024
const NOTES = [
  '只观察 thinking.signature；不验证密码学真伪，也不证明签名由本次上游新生成。',
  '跨独立请求重复仅是排查线索；不同签名也可能来自签名池。正常多轮原样回放不属于本脚本的重复检测场景。',
  'signature 是不透明字段，不解析时间戳；本地耗时和 HTTP Date 均不是签发时间证据。',
]

class CheckError extends Error {}

function requireValue(condition, code = 'invalid_response') {
  if (!condition) throw new CheckError(code)
}

function digest(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function validateBlock(block) {
  requireValue(block && typeof block.type === 'string')
  if (block.type === 'thinking') {
    requireValue(typeof block.thinking === 'string')
    requireValue(block.signature === undefined || typeof block.signature === 'string')
  }
  return block
}

function normalizedMessage(message, content = message?.content, indices) {
  requireValue(message?.type === 'message' && message.role === 'assistant' && Array.isArray(content))
  requireValue(typeof message.stop_reason === 'string' && message.stop_reason.length > 0, 'incomplete_message')
  return {
    id: typeof message.id === 'string' ? message.id : null,
    content: content.map(validateBlock),
    block_indices: indices ?? content.map((_, index) => index),
    stop_reason: message.stop_reason,
  }
}

function parseSse(raw) {
  const frames = raw.replaceAll('\r\n', '\n').replaceAll('\r', '\n').split('\n\n')
  requireValue(frames.pop().trim() === '', 'incomplete_sse_frame')
  const blocks = new Map()
  const active = new Set()
  let message = null
  let stopped = false
  let sawDelta = false
  for (const frame of frames) {
    let event = ''
    const data = []
    for (const line of frame.split('\n')) {
      if (!line || line.startsWith(':')) continue
      const separator = line.indexOf(':')
      const name = separator < 0 ? line : line.slice(0, separator)
      const value = separator < 0 ? '' : line.slice(separator + 1).replace(/^ /, '')
      if (name === 'event') event = value
      if (name === 'data') data.push(value)
    }
    if (!data.length) continue
    let payload
    try {
      payload = JSON.parse(data.join('\n'))
    } catch {
      throw new CheckError('invalid_sse_json')
    }
    requireValue(payload && typeof payload.type === 'string', 'invalid_sse_event')
    requireValue(!event || event === payload.type, 'sse_event_type_mismatch')
    requireValue(payload.type !== 'error', 'upstream_sse_error')
    requireValue(!stopped, 'sse_event_after_stop')
    if (payload.type === 'ping') continue
    if (payload.type === 'message_start') {
      requireValue(!message && payload.message?.type === 'message', 'invalid_message_start')
      requireValue(payload.message.role === 'assistant' && Array.isArray(payload.message.content))
      requireValue(payload.message.content.length === 0, 'unexpected_initial_content')
      message = { ...payload.message }
      continue
    }
    requireValue(message, 'missing_message_start')
    if (payload.type.startsWith('content_block_')) {
      const index = payload.index
      requireValue(Number.isSafeInteger(index) && index >= 0, 'invalid_block_index')
      if (payload.type === 'content_block_start') {
        requireValue(!blocks.has(index) && !sawDelta, 'invalid_block_start')
        blocks.set(index, { ...validateBlock(payload.content_block) })
        active.add(index)
      } else {
        requireValue(active.has(index), 'inactive_content_block')
        if (payload.type === 'content_block_stop') active.delete(index)
        else {
          requireValue(payload.type === 'content_block_delta', 'unsupported_sse_event')
          const block = blocks.get(index)
          const delta = payload.delta
          requireValue(delta && typeof delta.type === 'string', 'invalid_block_delta')
          if (delta.type === 'thinking_delta' || delta.type === 'signature_delta') {
            const field = delta.type === 'thinking_delta' ? 'thinking' : 'signature'
            requireValue(block.type === 'thinking' && typeof delta[field] === 'string', 'invalid_thinking_delta')
            block[field] = (block[field] || '') + delta[field]
          } else {
            requireValue(
              (delta.type === 'text_delta' && block.type === 'text' && typeof delta.text === 'string') ||
                (delta.type === 'input_json_delta' && typeof delta.partial_json === 'string') ||
                delta.type === 'citations_delta',
              'unsupported_block_delta',
            )
          }
        }
      }
    } else if (payload.type === 'message_delta') {
      requireValue(active.size === 0 && payload.delta, 'invalid_message_delta')
      if (payload.delta.stop_reason !== undefined) message.stop_reason = payload.delta.stop_reason
      sawDelta = true
    } else if (payload.type === 'message_stop') {
      requireValue(active.size === 0 && sawDelta, 'incomplete_message')
      stopped = true
    } else throw new CheckError('unsupported_sse_event')
  }
  requireValue(stopped, 'missing_message_stop')
  const indices = [...blocks.keys()].sort((left, right) => left - right)
  return normalizedMessage(
    message,
    indices.map((index) => blocks.get(index)),
    indices,
  )
}

export function parseCapture(raw, format) {
  raw = raw.replace(/^\uFEFF/, '')
  if (format === 'sse' || (!format && !raw.trimStart().startsWith('{'))) return parseSse(raw)
  let message
  try {
    message = JSON.parse(raw)
  } catch {
    throw new CheckError('invalid_json_response')
  }
  return normalizedMessage(message)
}

export function summarizeResponse(message) {
  return {
    thinking_blocks: message.content.flatMap((block, position) => {
      if (block.type !== 'thinking') return []
      return [
        {
          index: message.block_indices[position],
          thinking_chars: block.thinking.length,
          signature_chars: block.signature?.length || 0,
          signature_sha256: block.signature ? digest(block.signature) : null,
        },
      ]
    }),
    redacted_thinking_blocks: message.content.filter((block) => block.type === 'redacted_thinking').length,
    stop_reason: ['end_turn', 'tool_use', 'max_tokens', 'stop_sequence', 'pause_turn', 'refusal'].includes(
      message.stop_reason,
    )
      ? message.stop_reason
      : 'other',
  }
}

export function analyzeRuns(runs) {
  const signatures = new Map()
  const warnings = []
  for (const run of runs.filter((entry) => entry.status === 'ok')) {
    const blocks = run.response.thinking_blocks
    if (!blocks.length) warnings.push(`request_${run.request}:no_visible_thinking_block`)
    if (blocks.some((block) => !block.signature_chars)) warnings.push(`request_${run.request}:missing_signature`)
    if (run.response.stop_reason === 'max_tokens') warnings.push(`request_${run.request}:max_tokens_reached`)
    for (const block of blocks.filter((entry) => entry.signature_chars)) {
      if (!signatures.has(block.signature_sha256)) signatures.set(block.signature_sha256, new Set())
      signatures.get(block.signature_sha256).add(run.request)
    }
  }
  const repeats = [...signatures]
    .filter(([, requests]) => requests.size > 1)
    .map(([hash, requests]) => ({
      signature_sha256: hash,
      requests: [...requests],
    }))
  return {
    result: runs.some((run) => run.status === 'error')
      ? 'request_failed'
      : warnings.length || repeats.length || !signatures.size
        ? 'needs_review'
        : 'signatures_observed',
    unique_signatures: signatures.size,
    repeated_signatures: repeats,
    warnings,
  }
}

export function compareCaptures(upstream, downstream, sameRequest = false) {
  const select = (message) =>
    message.content.flatMap((block, position) =>
      block.type === 'thinking'
        ? [
            {
              ...block,
              index: message.block_indices[position],
            },
          ]
        : [],
    )
  const before = select(upstream)
  const after = select(downstream)
  const signaturesMatch =
    before.length === after.length &&
    before.every(
      (block, position) => block.index === after[position].index && block.signature === after[position].signature,
    )
  const thinkingMatches =
    before.length === after.length &&
    before.every(
      (block, position) => block.index === after[position].index && block.thinking === after[position].thinking,
    )
  const idConflict = Boolean(upstream.id && downstream.id && upstream.id !== downstream.id)
  const comparable = sameRequest && !idConflict && before.length > 0 && before.every((block) => block.signature)
  return {
    result: !comparable ? 'inconclusive' : signaturesMatch && thinkingMatches ? 'match' : 'mismatch',
    same_request_attested: sameRequest,
    message_id_conflict: idConflict,
    signatures_match: signaturesMatch,
    thinking_matches: thinkingMatches,
    upstream: summarizeResponse(upstream),
    downstream: summarizeResponse(downstream),
  }
}

function positiveInt(value, minimum, maximum, code) {
  requireValue(/^\d+$/.test(value) && Number.isSafeInteger(Number(value)), code)
  const number = Number(value)
  requireValue(number >= minimum && number <= maximum, code)
  return number
}

function optionsFrom(argv, env) {
  const values = {}
  const switches = new Set(['--no-stream', '--same-request'])
  const named = new Set([
    '--count',
    '--thinking',
    '--display',
    '--budget-tokens',
    '--max-tokens',
    '--timeout-ms',
    '--upstream',
    '--downstream',
  ])
  for (let position = 0; position < argv.length; position++) {
    const flag = argv[position]
    requireValue((switches.has(flag) || named.has(flag)) && !(flag in values), 'unknown_or_duplicate_option')
    if (switches.has(flag)) values[flag] = true
    else {
      const value = argv[++position]
      requireValue(value && !value.startsWith('--'), 'missing_option_value')
      values[flag] = value
    }
  }
  if (values['--upstream'] || values['--downstream']) {
    requireValue(
      values['--upstream'] && values['--downstream'] && values['--same-request'],
      'offline_requires_same_request',
    )
    requireValue(Object.keys(values).length === 3, 'offline_options_conflict')
    return { upstream: values['--upstream'], downstream: values['--downstream'] }
  }
  requireValue(!values['--same-request'], 'same_request_is_offline_only')
  const thinking = values['--thinking'] || 'adaptive'
  requireValue(['adaptive', 'enabled'].includes(thinking), 'invalid_thinking_option')
  requireValue(
    !values['--display'] || ['summarized', 'omitted'].includes(values['--display']),
    'invalid_display_option',
  )
  requireValue(thinking === 'enabled' || !values['--budget-tokens'], 'budget_requires_enabled')
  const options = {
    count: positiveInt(values['--count'] || '3', 1, 10, 'invalid_count'),
    maxTokens: positiveInt(values['--max-tokens'] || '4096', 1, 131072, 'invalid_max_tokens'),
    timeoutMs: positiveInt(values['--timeout-ms'] || '120000', 100, 600000, 'invalid_timeout'),
    stream: !values['--no-stream'],
    thinking: { type: thinking },
  }
  if (thinking === 'enabled') {
    options.thinking.budget_tokens = positiveInt(values['--budget-tokens'] || '1024', 1024, 131071, 'invalid_budget')
    requireValue(options.thinking.budget_tokens < options.maxTokens, 'budget_must_be_less_than_max_tokens')
  }
  if (values['--display']) options.thinking.display = values['--display']
  requireValue(env.VM2API_BASE_URL && env.VM2API_API_KEY && env.VM2API_MODEL, 'missing_environment')
  let url
  try {
    url = new URL(env.VM2API_BASE_URL)
  } catch {
    throw new CheckError('invalid_base_url')
  }
  requireValue(['http:', 'https:'].includes(url.protocol), 'invalid_base_url')
  requireValue(!url.username && !url.password && !url.search && !url.hash, 'unsafe_base_url')
  const basePath = url.pathname.replace(/\/+$/, '')
  url.pathname = basePath.endsWith('/v1/messages')
    ? basePath
    : `${basePath}${basePath.endsWith('/v1') ? '/messages' : '/v1/messages'}`
  return { ...options, url, key: env.VM2API_API_KEY, model: env.VM2API_MODEL }
}

async function readBounded(chunks) {
  const buffers = []
  let bytes = 0
  for await (const chunk of chunks) {
    bytes += chunk.length
    requireValue(bytes <= MAX_BYTES, 'response_too_large')
    buffers.push(Buffer.from(chunk))
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(buffers))
  } catch {
    throw new CheckError('invalid_utf8')
  }
}

async function readCapture(file) {
  let handle
  try {
    handle = await open(file, 'r')
    const stat = await handle.stat()
    requireValue(stat.isFile() && stat.size <= MAX_BYTES, 'invalid_capture_file')
    return parseCapture(await readBounded(handle.createReadStream({ autoClose: false })))
  } catch {
    throw new CheckError('capture_unreadable_or_invalid')
  } finally {
    await handle?.close()
  }
}

async function probe(options, request) {
  const started = Date.now()
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), options.timeoutMs)
  try {
    const response = await fetch(options.url, {
      method: 'POST',
      redirect: 'manual',
      signal: controller.signal,
      headers: {
        'content-type': 'application/json',
        accept: options.stream ? 'text/event-stream' : 'application/json',
        'anthropic-version': '2023-06-01',
        'x-api-key': options.key,
      },
      body: JSON.stringify({
        model: options.model,
        max_tokens: options.maxTokens,
        stream: options.stream,
        thinking: options.thinking,
        messages: [
          {
            role: 'user',
            content: `独立测试标记 ${randomUUID()}。请认真核算满足以下全部条件的最小正整数：除以 7 余 3，除以 11 余 5，除以 13 余 8。只给出结果与简短校验，不需要展示内部思考。`,
          },
        ],
      }),
    })
    if (!response.ok) {
      await response.body?.cancel()
      return { request, status: 'error', error: `http_${response.status}`, elapsed_ms: Date.now() - started }
    }
    const contentType = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase()
    const format = contentType === 'text/event-stream' ? 'sse' : contentType === 'application/json' ? 'json' : null
    requireValue(format, 'unsupported_content_type')
    requireValue(response.body, 'missing_response_body')
    const parsed = parseCapture(await readBounded(response.body), format)
    return { request, status: 'ok', elapsed_ms: Date.now() - started, response: summarizeResponse(parsed) }
  } catch (error) {
    return {
      request,
      status: 'error',
      error: controller.signal.aborted
        ? 'timeout'
        : error instanceof CheckError
          ? error.message
          : 'network_or_read_error',
      elapsed_ms: Date.now() - started,
    }
  } finally {
    controller.abort()
    clearTimeout(timer)
  }
}

const HELP = `用法（Node.js 22+）：
  VM2API_BASE_URL=https://gateway.example/v1 VM2API_MODEL='模型ID' \\
    node scripts/verify-thinking-signatures.mjs [选项]
  VM2API_API_KEY 从环境变量读取；不自动读取 .env、不输出原始签名或正文。

在线选项（会产生真实模型用量；串行、失败立即停止、不自动重试）：
  --count N            请求次数，默认 3，范围 1..10
  --no-stream          使用非流式 JSON（默认 SSE）
  --thinking TYPE      adaptive（默认）或 enabled
  --budget-tokens N    enabled 的思考预算，默认 1024，须小于 max-tokens
  --max-tokens N       默认 4096
  --display TYPE       可选 summarized / omitted，仅用于支持该参数的模型
  --timeout-ms N       每次请求总超时，默认 120000，范围 100..600000

离线比对（不联网；文件为同一次请求的完整 Anthropic JSON 或 SSE 响应体）：
  node scripts/verify-thinking-signatures.mjs \\
    --upstream upstream.sse --downstream downstream.json --same-request
  --same-request 是人工确认，脚本无法独立证明两份记录的来源或时间。

结果：0=观察到签名且无警告/离线一致，1=需排查/离线不一致，2=失败/证据不足。
注意：0 也不证明“现签”、签名真伪或签发时间。详见 docs/thinking-signature-check.md。
`

export async function main(argv = process.argv.slice(2), env = process.env) {
  if (argv.length === 1 && ['--help', '-h'].includes(argv[0])) {
    process.stdout.write(HELP)
    return 0
  }
  const options = optionsFrom(argv, env)
  if (options.upstream) {
    const upstream = await readCapture(options.upstream)
    const downstream = await readCapture(options.downstream)
    const comparison = compareCaptures(upstream, downstream, true)
    process.stdout.write(`${JSON.stringify({ mode: 'offline', comparison, notes: NOTES }, null, 2)}\n`)
    return comparison.result === 'match' ? 0 : comparison.result === 'mismatch' ? 1 : 2
  }
  process.stderr.write('将串行调用模型（可能计费）；只输出签名哈希与统计，不验证“现签”。\n')
  const runs = []
  for (let request = 1; request <= options.count; request++) {
    process.stderr.write(`请求 ${request}/${options.count}…\n`)
    const run = await probe(options, request)
    runs.push(run)
    if (run.status === 'error') break
  }
  const summary = analyzeRuns(runs)
  process.stdout.write(`${JSON.stringify({ mode: 'online', requests: runs, summary, notes: NOTES }, null, 2)}\n`)
  return summary.result === 'request_failed' ? 2 : summary.result === 'needs_review' ? 1 : 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main()
    .then((code) => {
      process.exitCode = code
    })
    .catch((error) => {
      const code = error instanceof CheckError ? error.message : 'local_check_failed'
      process.stderr.write(`检测失败：${code}。运行 --help 查看用法；未输出服务端正文或底层异常。\n`)
      process.exitCode = 2
    })
}
