/**
 * cli-node 内核：下游带了缓存字段就原样透传，没带就由网关补默认断点。
 *
 * 走真实 handler → callAttempt → go-worker-client，截获发给 slot worker 的信封，
 * 断言最终出站 body 上的 cache_control。模板用"微注入"official_full：只保留
 * billing / identity / caller_system，没有 harness、guidance 和 dynamic boundary。
 */
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { createHandleProtocol } from '../../src/lib/protocol/handle-protocol.mjs'
import { FailoverRunner } from '../../src/lib/pool/failover-runner.mjs'
import { createFailoverMockSchedulerRuntime } from '../helpers/mock-scheduler-runtime.mjs'
import { DEFAULT_PERSONA_TEMPLATES } from '../../src/lib/identity/persona-template.mjs'
import { listCacheMarkers } from '../../src/lib/protocol/cache-ttl.mjs'
import { callerHasAnyCacheControl } from '../../src/lib/protocol/pool-prompt-policy.mjs'
import { officialSystemTemplate } from '../../src/lib/protocol/outbound-attempt.mjs'
import { CRS_OFFICIAL_CLI_SYSTEM } from '../../src/lib/identity/crs-persona.mjs'
import { clearRustHealthCache, rememberRustHealth } from '../../src/lib/transport/kernel-router.mjs'

const unixTest = process.platform === 'win32' ? test.skip : test

const MICRO_TEMPLATE = DEFAULT_PERSONA_TEMPLATES.official_full.filter((block) =>
  ['billing', 'identity', 'caller_system'].includes(block.id),
)
const MODEL = 'claude-sonnet-5-5'
const eph = (ttl, extra = {}) => ({ type: 'ephemeral', ...(ttl ? { ttl } : {}), ...extra })
const text = (t, cc) => (cc ? { type: 'text', text: t, cache_control: cc } : { type: 'text', text: t })
const user = (...content) => ({ role: 'user', content })
const assistant = (t) => ({ role: 'assistant', content: [text(t)] })

async function dispatch(t, input, { template = MICRO_TEMPLATE, headers = {}, compat = {} } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cli-cache-passthrough-'))
  const vm = { id: 'vm-cli-cache', official_cc_inference: 'cli-hop', persona_preset: 'official_full' }
  const runDir = path.join(root, 'vms', vm.id, 'run')
  const homeDir = path.join(root, 'vms', vm.id, 'cli-home')
  fs.mkdirSync(runDir, { recursive: true })
  fs.mkdirSync(homeDir, { recursive: true })
  fs.writeFileSync(path.join(runDir, 'internal.token'), 'internal-test\n', { mode: 0o600 })
  const kernelSock = path.join(runDir, 'kernel.sock')
  const workerSock = path.join(runDir, 'worker.sock')
  const prevKernelBin = process.env.KIN_KERNEL_BIN
  process.env.KIN_KERNEL_BIN = '/bin/true'
  clearRustHealthCache()
  t.after(() => {
    if (prevKernelBin === undefined) delete process.env.KIN_KERNEL_BIN
    else process.env.KIN_KERNEL_BIN = prevKernelBin
    clearRustHealthCache()
    fs.rmSync(root, { recursive: true, force: true })
  })
  const patchedVm = {
    ...vm,
    runtime: {
      worker_run_dir: runDir,
      worker_token_file: path.join(runDir, 'internal.token'),
      kernel_socket: kernelSock,
      worker_socket: workerSock,
    },
  }
  const routing = {
    compatibility: {
      persona_preset: 'official_full',
      overlay_preset: 'off',
      cache_ttl: '5m',
      ...(template ? { persona_templates: { official_full: template } } : {}),
      ...compat,
    },
    inference: { engine: 'rust' },
    failover: {},
  }
  const routingFile = path.join(root, 'routing.json')
  fs.writeFileSync(routingFile, JSON.stringify(routing))
  const health = { ok: true, ready: true, status: 'ready', cli_pid: 12345, ready_slots: 1 }
  const exec = { vmId: patchedVm.id, vm: patchedVm, homeDir, projectRoot: root, workerStatus: health }
  rememberRustHealth(exec, { ok: true, health })

  let envelope = null
  const usage = { input_tokens: 10, cache_read_input_tokens: 0, cache_creation_input_tokens: 0, output_tokens: 2 }
  const onSocket = async (req, res) => {
    if (req.url === '/internal/health' || req.url === '/health') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(health))
      return
    }
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    envelope = JSON.parse(Buffer.concat(chunks).toString('utf8'))
    res.writeHead(200, {
      'content-type': 'text/event-stream',
      trailer: 'x-usage, x-stop-reason',
      'x-terminal-state': 'verified',
      'x-model': MODEL,
    })
    const emit = (event) => res.write(`data: ${JSON.stringify(event)}\n\n`)
    emit({
      type: 'message_start',
      message: { id: 'm', type: 'message', role: 'assistant', model: MODEL, content: [], usage },
    })
    emit({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } })
    emit({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'OK' } })
    emit({ type: 'content_block_stop', index: 0 })
    emit({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 2 } })
    emit({ type: 'message_stop' })
    res.addTrailers({ 'x-usage': JSON.stringify(usage), 'x-stop-reason': 'end_turn' })
    res.end()
  }
  const servers = []
  for (const sock of [kernelSock, workerSock]) {
    const srv = http.createServer(onSocket)
    await new Promise((resolve, reject) => {
      srv.once('error', reject)
      srv.listen(sock, resolve)
    })
    servers.push(srv)
  }
  t.after(async () => {
    for (const srv of servers) await new Promise((resolve) => srv.close(resolve))
  })

  const scheduler = {
    async selectAndReserve() {
      return { ok: true, vmId: patchedVm.id, accountId: patchedVm.id, vm: patchedVm, exec, release() {} }
    },
    markSuccess() {},
    markCooldown() {},
    releaseAccountSessions() {},
  }
  const runner = new FailoverRunner({
    scheduler,
    schedulerRuntime: createFailoverMockSchedulerRuntime({ scheduler }),
    config: { max_same_account_retries: 0 },
  })
  const body = { model: MODEL, max_tokens: 64, stream: true, ...input }
  const handler = createHandleProtocol({
    json: (res, status, payload) => {
      res.status = status
      res.body = payload
      return payload
    },
    writeSSEHeaders(res) {
      res.headersSent = true
    },
    readBody: async () => structuredClone(body),
    requireAuth: () => true,
    cfg: {
      rewrite: { enabled: false },
      intercept: { rules: [] },
      distill: { enabled: false },
      limits: { max_body_bytes: 4 * 1024 * 1024, upstream_timeout_ms: 2000 },
      paths: { data: root, project: root },
    },
    requestLog: { start: () => ({ request_id: 'cli-cache' }), finish() {} },
    stickyRouter: { extractPoolKey: () => null, collectPoolKeys: () => [] },
    accountQuota: { ingestHeaders() {} },
    apiKeyStore: { acquire: () => ({ ok: true }), release() {}, recordUsage() {} },
    apiScheduler: {},
    apiEndpointStore: {},
    stats: { errors: 0, requests: 0, by_route: {}, passthrough: 0, rewrite: 0, convert: 0 },
    routingConfigPath: routingFile,
    routingConfig: routing,
    groupsRepo: { rateMultiplier: () => 1 },
    admitCragInference: () => null,
    failoverRunner: runner,
  })
  const response = {
    headersSent: false,
    on() {},
    once() {},
    off() {},
    write: () => true,
    end() {},
  }
  await handler.handleProtocol(
    {
      method: 'POST',
      url: '/v1/messages',
      headers: { authorization: 'Bearer fixture', 'user-agent': 'cache-probe/1.0', ...headers },
      apiKeyKind: 'managed',
      apiKeyRecord: { id: 'key-cli-cache', category: 'oauth' },
      once() {},
      off() {},
    },
    response,
    'anthropic.messages',
    '/v1/messages',
  )
  assert.ok(envelope, `worker envelope not captured (status=${response.status} ${JSON.stringify(response.body)})`)
  const out = typeof envelope.body === 'string' ? JSON.parse(envelope.body) : envelope.body
  return { out, envelope }
}

/** 断点所在块的文本开头，方便断言"标记在哪段内容上"。 */
function markedTexts(body) {
  const hits = []
  for (const tool of body.tools || []) if (tool?.cache_control) hits.push(`tool:${tool.name}`)
  for (const block of Array.isArray(body.system) ? body.system : []) {
    if (block?.cache_control) hits.push(`system:${String(block.text).slice(0, 12)}`)
  }
  for (const message of body.messages || []) {
    for (const block of Array.isArray(message.content) ? message.content : []) {
      if (block?.cache_control)
        hits.push(
          `${message.role}:${String(block.text ?? block.type)
            .replace(/\s+/g, ' ')
            .trim()
            .slice(0, 40)}`,
        )
    }
  }
  return hits
}

const markerOn = (body, needle) =>
  (body.messages || [])
    .flatMap((m) => (Array.isArray(m.content) ? m.content : []))
    .find((b) => String(b?.text || '').includes(needle))?.cache_control

unixTest('caller uses all four legal breakpoints: every one reaches cli-node', async (t) => {
  const { out } = await dispatch(t, {
    system: [text('CALLER_SYSTEM_PREFIX', eph('5m'))],
    messages: [
      user(text('FIRST_USER_BLOCK', eph('5m'))),
      assistant('OK'),
      user(text('SECOND_USER_BLOCK', eph('5m'))),
      assistant('OK'),
      user(text('THIRD_USER_BLOCK', eph('5m')), text('Reply with OK')),
    ],
  })
  assert.equal(listCacheMarkers(out).length, 4, markedTexts(out).join(' | '))
  for (const needle of ['CALLER_SYSTEM_PREFIX', 'FIRST_USER_BLOCK', 'SECOND_USER_BLOCK', 'THIRD_USER_BLOCK']) {
    assert.ok(markerOn(out, needle), `${needle} lost its breakpoint: ${markedTexts(out).join(' | ')}`)
  }
})

unixTest('top-level cache_control is kept (materialized on the tail) next to a system breakpoint', async (t) => {
  const { out } = await dispatch(t, {
    system: [text('CALLER_SYSTEM_PREFIX', eph('5m'))],
    cache_control: eph('5m'),
    messages: [user(text('LONG_USER_SEGMENT'), text('Reply with OK'))],
  })
  assert.ok(markerOn(out, 'CALLER_SYSTEM_PREFIX'), markedTexts(out).join(' | '))
  assert.ok(markerOn(out, 'Reply with OK'), `automatic cache dropped: ${markedTexts(out).join(' | ')}`)
  assert.equal(out.cache_control, undefined, 'kernel reads block markers only')
})

unixTest('tool breakpoint passes through and the gateway adds no message breakpoint of its own', async (t) => {
  const { out } = await dispatch(t, {
    system: 'Short caller system.',
    tools: [
      {
        name: 'lookup_record',
        description: 'Look up a record.',
        input_schema: { type: 'object', properties: { id: { type: 'string' } } },
        cache_control: eph('5m'),
      },
    ],
    messages: [user(text('LONG_USER_SEGMENT'), text('Reply with OK'))],
  })
  const tool = out.tools.find(
    (candidate) => candidate.name === 'lookup_record' || candidate.description === 'Look up a record.',
  )
  assert.deepEqual(tool?.cache_control, eph('5m'), markedTexts(out).join(' | '))
  assert.equal(
    listCacheMarkers(out).filter((marker) => marker.section === 'messages').length,
    0,
    markedTexts(out).join(' | '),
  )
})

unixTest('explicit caller TTLs are forwarded verbatim, not re-pinned to the panel default', async (t) => {
  // The panel default here is 5m; the caller's 1h system anchor must survive as 1h.
  // (A third-party `scope` is dropped by the shared unofficial ingress rectifier
  // for every kernel, so it is not part of this cli-node contract.)
  const { out } = await dispatch(t, {
    system: [text('CALLER_SYSTEM_PREFIX', eph('1h'))],
    messages: [user(text('ONLY_USER', eph('5m')))],
  })
  assert.deepEqual(markerOn(out, 'CALLER_SYSTEM_PREFIX'), eph('1h'), markedTexts(out).join(' | '))
  assert.deepEqual(markerOn(out, 'ONLY_USER'), eph('5m'))
  assert.equal(listCacheMarkers(out).length, 2, markedTexts(out).join(' | '))
})

unixTest('no caller cache field: the gateway still supplies its default message breakpoints', async (t) => {
  const { out } = await dispatch(t, {
    system: 'Short caller system.',
    messages: [user(text('FIRST')), assistant('OK'), user(text('SECOND')), assistant('OK'), user(text('THIRD'))],
  })
  const messageMarkers = listCacheMarkers(out).filter((marker) => marker.section === 'messages')
  assert.equal(messageMarkers.length, 2, markedTexts(out).join(' | '))
  assert.ok(markerOn(out, 'THIRD'), markedTexts(out).join(' | '))
})

// Panel「完整官方提示词」with 核心提示词 / 行为指引 / 环境注入 off: identity + caller prompt only.
const MICRO_SECTIONS = {
  persona_block_presets: { official_full: { harness: false, guidance: false } },
  persona_env_presets: { official_full: false },
  persona_guidance_presets: { official_full: false },
}
const FOUR_CALLER_MARKERS = {
  system: [text('CALLER_SYSTEM_PREFIX', eph('5m'))],
  messages: [
    user(text('FIRST_USER_BLOCK', eph('5m'))),
    assistant('OK'),
    user(text('SECOND_USER_BLOCK', eph('5m'))),
    assistant('OK'),
    user(text('THIRD_USER_BLOCK', eph('5m')), text('Reply with OK')),
  ],
}
const TOOL_MARKER_ONLY = {
  system: 'Short caller system.',
  tools: [
    {
      name: 'lookup_record',
      description: 'Look up a record.',
      input_schema: { type: 'object', properties: { id: { type: 'string' } } },
      cache_control: eph('5m'),
    },
  ],
  messages: [user(text('LONG_USER_SEGMENT'), text('Reply with OK'))],
}

unixTest('direct-spec official_full with core prompt and guidance off: every caller marker passes', async (t) => {
  // cli-node stamps its own system markers on the core prompt and guidance;
  // with both off it stamps none, so a caller-owned policy keeps the budget.
  const { out } = await dispatch(t, FOUR_CALLER_MARKERS, { template: null, compat: MICRO_SECTIONS })
  assert.equal(listCacheMarkers(out).length, 4, markedTexts(out).join(' | '))
  for (const needle of ['CALLER_SYSTEM_PREFIX', 'FIRST_USER_BLOCK', 'SECOND_USER_BLOCK', 'THIRD_USER_BLOCK']) {
    assert.ok(markerOn(out, needle), `${needle} lost its breakpoint: ${markedTexts(out).join(' | ')}`)
  }
  const { out: withTool } = await dispatch(t, TOOL_MARKER_ONLY, { template: null, compat: MICRO_SECTIONS })
  assert.deepEqual(withTool.tools[0].cache_control, eph('5m'), markedTexts(withTool).join(' | '))
  assert.equal(listCacheMarkers(withTool).length, 1, markedTexts(withTool).join(' | '))
})

unixTest('direct-spec official_full with the core prompt or guidance on still reserves two system slots', async (t) => {
  const { out } = await dispatch(t, FOUR_CALLER_MARKERS, { template: null })
  const messageMarkers = listCacheMarkers(out).filter((marker) => marker.section === 'messages')
  assert.equal(messageMarkers.length, 2, markedTexts(out).join(' | '))
  assert.ok(markerOn(out, 'SECOND_USER_BLOCK') && markerOn(out, 'THIRD_USER_BLOCK'), 'the newest two are kept')
  const { out: withTool } = await dispatch(t, TOOL_MARKER_ONLY, { template: null })
  assert.equal(withTool.tools[0].cache_control, undefined, markedTexts(withTool).join(' | '))
  const guidanceOnly = { persona_block_presets: { official_full: { harness: false, guidance: true } } }
  const { out: partial } = await dispatch(t, FOUR_CALLER_MARKERS, { template: null, compat: guidanceOnly })
  assert.equal(
    listCacheMarkers(partial).filter((marker) => marker.section === 'messages').length,
    2,
    markedTexts(partial).join(' | '),
  )
})

unixTest('a custom template that keeps the dynamic boundary still reserves the two system slots', async (t) => {
  const { out } = await dispatch(
    t,
    {
      system: [text('CALLER_SYSTEM_PREFIX', eph('5m'))],
      messages: [
        user(text('FIRST_USER_BLOCK', eph('5m'))),
        assistant('OK'),
        user(text('SECOND_USER_BLOCK', eph('5m'))),
        assistant('OK'),
        user(text('THIRD_USER_BLOCK', eph('5m')), text('Reply with OK')),
      ],
    },
    { template: DEFAULT_PERSONA_TEMPLATES.official_full },
  )
  const messageMarkers = listCacheMarkers(out).filter((marker) => marker.section === 'messages')
  assert.ok(messageMarkers.length <= 2, markedTexts(out).join(' | '))
  assert.ok(markerOn(out, 'THIRD_USER_BLOCK'), 'the newest caller anchors are the ones kept')
})

test('officialSystemTemplate callerOwned keeps caller markers and adds none', () => {
  const unmarked = officialSystemTemplate([text('caller one'), text('caller two')], '1h', { callerOwned: true })
  assert.deepEqual(unmarked, [text(CRS_OFFICIAL_CLI_SYSTEM), text('caller one\n\ncaller two')])
  const marked = officialSystemTemplate(
    [text(CRS_OFFICIAL_CLI_SYSTEM, eph('1h')), text('caller one', eph('1h')), text('caller two', eph('5m'))],
    '1h',
    { callerOwned: true },
  )
  assert.deepEqual(marked, [text(CRS_OFFICIAL_CLI_SYSTEM, eph('1h')), text('caller one\n\ncaller two', eph('5m'))])
})

test('callerHasAnyCacheControl sees top-level automatic cache and nested tool_result markers', () => {
  assert.equal(callerHasAnyCacheControl({ cache_control: eph('5m'), messages: [user(text('x'))] }), true)
  assert.equal(
    callerHasAnyCacheControl({
      messages: [user({ type: 'tool_result', tool_use_id: 't1', content: [text('result', eph('5m'))] })],
    }),
    true,
  )
  assert.equal(callerHasAnyCacheControl({ system: 'plain', messages: [user(text('x'))] }), false)
})
