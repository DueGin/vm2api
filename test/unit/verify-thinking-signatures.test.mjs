import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createServer } from 'node:http'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { promisify } from 'node:util'
import {
  analyzeRuns,
  compareCaptures,
  parseCapture,
  summarizeResponse,
} from '../../scripts/verify-thinking-signatures.mjs'

const execFileAsync = promisify(execFile)
const SCRIPT = path.resolve(import.meta.dirname, '../../scripts/verify-thinking-signatures.mjs')
const SECRET = 'opaque-signature-DO-NOT-PRINT'

function message(signature = SECRET, thinking = '') {
  return {
    id: 'msg_local_test',
    type: 'message',
    role: 'assistant',
    content: [
      { type: 'thinking', thinking, signature },
      { type: 'text', text: 'answer-DO-NOT-PRINT' },
    ],
    stop_reason: 'end_turn',
  }
}

function frame(type, fields = {}) {
  return `event: ${type}\ndata: ${JSON.stringify({ type, ...fields })}\n\n`
}

function stream(signature = SECRET) {
  return (
    ': keep-alive\n\n' +
    frame('message_start', { message: { ...message(), content: [], stop_reason: null } }) +
    frame('content_block_start', { index: 0, content_block: { type: 'thinking', thinking: '' } }) +
    frame('content_block_delta', { index: 0, delta: { type: 'thinking_delta', thinking: '思考内容' } }) +
    frame('content_block_delta', { index: 0, delta: { type: 'signature_delta', signature: signature.slice(0, 7) } }) +
    frame('ping') +
    frame('content_block_delta', { index: 0, delta: { type: 'signature_delta', signature: signature.slice(7) } }) +
    frame('content_block_stop', { index: 0 }) +
    frame('content_block_start', { index: 1, content_block: { type: 'text', text: '' } }) +
    frame('content_block_delta', { index: 1, delta: { type: 'text_delta', text: 'answer-DO-NOT-PRINT' } }) +
    frame('content_block_stop', { index: 1 }) +
    frame('message_delta', { delta: { stop_reason: 'end_turn' } }) +
    frame('message_stop')
  )
}

async function localServer(context, handler) {
  const server = createServer(handler)
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  context.after(() => {
    server.closeAllConnections()
    return new Promise((resolve) => server.close(resolve))
  })
  return `http://127.0.0.1:${server.address().port}`
}

async function cli(args = [], env = {}) {
  try {
    const result = await execFileAsync(process.execPath, [SCRIPT, ...args], {
      env: {
        ...process.env,
        VM2API_BASE_URL: '',
        VM2API_API_KEY: '',
        VM2API_MODEL: '',
        ...env,
      },
      timeout: 10_000,
    })
    return { ...result, code: 0 }
  } catch (error) {
    return { stdout: error.stdout, stderr: error.stderr, code: error.code }
  }
}

test('JSON accepts empty thinking with a signature and summarizes without plaintext', () => {
  const parsed = parseCapture(JSON.stringify(message()))
  const summary = summarizeResponse(parsed)
  assert.equal(summary.thinking_blocks[0].thinking_chars, 0)
  assert.equal(summary.thinking_blocks[0].signature_chars, SECRET.length)
  assert.match(summary.thinking_blocks[0].signature_sha256, /^[a-f0-9]{64}$/)
  assert.equal(JSON.stringify(summary).includes(SECRET), false)
  assert.equal(JSON.stringify(summary).includes('DO-NOT-PRINT'), false)
})

test('SSE assembles split signatures, Chinese thinking, CRLF and multiple blocks', () => {
  const parsed = parseCapture(stream().replaceAll('\n', '\r\n'))
  assert.equal(parsed.content[0].signature, SECRET)
  assert.equal(parsed.content[0].thinking, '思考内容')
  assert.equal(parsed.content.length, 2)
  assert.equal(parsed.stop_reason, 'end_turn')
})

test('SSE supports multiline data and a signature present in content_block_start', () => {
  const input =
    frame('message_start', { message: { ...message(), content: [], stop_reason: null } }) +
    'event: content_block_start\ndata: {"type":"content_block_start",\ndata: "index":0,"content_block":{"type":"thinking","thinking":"","signature":"sig"}}\n\n' +
    frame('content_block_stop', { index: 0 }) +
    frame('message_delta', { delta: { stop_reason: 'end_turn' } }) +
    frame('message_stop')
  assert.equal(parseCapture(input).content[0].signature, 'sig')
})

test('SSE associates thinking blocks by index rather than delta arrival order', () => {
  const input =
    frame('message_start', { message: { ...message(), content: [], stop_reason: null } }) +
    frame('content_block_start', { index: 2, content_block: { type: 'thinking', thinking: '' } }) +
    frame('content_block_start', { index: 0, content_block: { type: 'thinking', thinking: '' } }) +
    frame('content_block_delta', { index: 0, delta: { type: 'signature_delta', signature: 'first' } }) +
    frame('content_block_delta', { index: 2, delta: { type: 'signature_delta', signature: 'second' } }) +
    frame('content_block_stop', { index: 2 }) +
    frame('content_block_stop', { index: 0 }) +
    frame('message_delta', { delta: { stop_reason: 'end_turn' } }) +
    frame('message_stop')
  assert.deepEqual(
    summarizeResponse(parseCapture(input)).thinking_blocks.map((block) => [block.index, block.signature_chars]),
    [
      [0, 5],
      [2, 6],
    ],
  )
})

test('incomplete, malformed and error responses cannot be counted as complete signatures', () => {
  const invalid = [
    JSON.stringify({ ...message(), stop_reason: null }),
    JSON.stringify({ type: 'error', error: { message: SECRET } }),
    stream().replace(frame('message_stop'), ''),
    stream().replace(frame('content_block_stop', { index: 0 }), ''),
    stream().trimEnd(),
    stream().replace('"index":0', '"index":-1'),
    stream().replace('event: message_stop', 'event: error'),
    stream().replace(frame('ping'), frame('error', { error: { message: SECRET } })),
    stream().replace(frame('ping'), 'data: not-json\n\n'),
    stream() + frame('message_stop'),
  ]
  for (const raw of invalid) {
    assert.throws(
      () => parseCapture(raw),
      (error) => !error.message.includes(SECRET),
    )
  }
})

test('cross-request repeats are clues, not a verdict about reused signatures', () => {
  const response = summarizeResponse(parseCapture(JSON.stringify(message())))
  const summary = analyzeRuns([
    { request: 1, status: 'ok', response },
    { request: 2, status: 'ok', response },
  ])
  assert.equal(summary.result, 'needs_review')
  assert.deepEqual(summary.repeated_signatures[0].requests, [1, 2])
  assert.equal(JSON.stringify(summary).includes(SECRET), false)
  const distinct = structuredClone(response)
  distinct.thinking_blocks[0].signature_sha256 = 'a'.repeat(64)
  assert.equal(
    analyzeRuns([
      { request: 1, status: 'ok', response },
      { request: 2, status: 'ok', response: distinct },
    ]).result,
    'signatures_observed',
  )
})

test('missing thinking, unsigned thinking and redacted-only thinking are inconclusive', () => {
  for (const content of [
    [{ type: 'text', text: 'ok' }],
    [{ type: 'thinking', thinking: '', signature: '' }],
    [{ type: 'redacted_thinking', data: SECRET }],
  ]) {
    const response = summarizeResponse(parseCapture(JSON.stringify({ ...message(), content })))
    assert.equal(analyzeRuns([{ request: 1, status: 'ok', response }]).result, 'needs_review')
  }
})

test('offline compares signatures and thinking only with same-request evidence', () => {
  const upstream = parseCapture(stream())
  const downstream = parseCapture(JSON.stringify(message(SECRET, '思考内容')))
  assert.equal(compareCaptures(upstream, downstream, true).result, 'match')
  assert.equal(compareCaptures(upstream, downstream, false).result, 'inconclusive')
  downstream.content[0].signature = 'changed'
  assert.equal(compareCaptures(upstream, downstream, true).result, 'mismatch')
  downstream.content[0].signature = SECRET
  downstream.content[0].thinking = 'changed'
  const changedThinking = compareCaptures(upstream, downstream, true)
  assert.equal(changedThinking.signatures_match, true)
  assert.equal(changedThinking.thinking_matches, false)
  assert.equal(changedThinking.result, 'mismatch')
  downstream.id = 'msg_another_request'
  assert.equal(compareCaptures(upstream, downstream, true).result, 'inconclusive')
  assert.equal(compareCaptures(parseCapture(JSON.stringify(message(''))), downstream, true).result, 'inconclusive')
})

test('CLI makes independent native requests, accepts /v1 base and never logs secrets', async (context) => {
  const requests = []
  const base = await localServer(context, async (request, response) => {
    let body = ''
    for await (const chunk of request) body += chunk
    requests.push({ url: request.url, headers: request.headers, body: JSON.parse(body) })
    response.writeHead(200, { 'content-type': 'text/event-stream' })
    const bytes = Buffer.from(stream(`secret-signature-${requests.length}`))
    for (let offset = 0; offset < bytes.length; offset += 7) response.write(bytes.subarray(offset, offset + 7))
    response.end()
  })
  const result = await cli(['--count', '2', '--display', 'omitted'], {
    VM2API_BASE_URL: `${base}/v1/`,
    VM2API_API_KEY: 'secret-api-key',
    VM2API_MODEL: 'local-model',
  })
  assert.equal(result.code, 0, result.stderr)
  assert.equal(JSON.parse(result.stdout).summary.result, 'signatures_observed')
  assert.equal(requests.length, 2)
  assert.equal(requests[0].url, '/v1/messages')
  assert.equal(requests[0].headers['x-api-key'], 'secret-api-key')
  assert.equal(requests[0].body.model, 'local-model')
  assert.equal(requests[0].body.stream, true)
  assert.deepEqual(requests[0].body.thinking, { type: 'adaptive', display: 'omitted' })
  assert.equal(requests[0].body.messages.length, 1)
  assert.notEqual(requests[0].body.messages[0].content, requests[1].body.messages[0].content)
  assert.doesNotMatch(result.stdout + result.stderr, /secret-api-key|secret-signature|思考内容|DO-NOT-PRINT/)
})

test('CLI supports non-streaming enabled thinking and flags repeated signatures', async (context) => {
  const bodies = []
  const base = await localServer(context, async (request, response) => {
    let body = ''
    for await (const chunk of request) body += chunk
    bodies.push(JSON.parse(body))
    response.writeHead(200, { 'content-type': 'application/json' })
    response.end(JSON.stringify(message()))
  })
  const result = await cli(['--count', '2', '--no-stream', '--thinking', 'enabled'], {
    VM2API_BASE_URL: base,
    VM2API_API_KEY: 'key',
    VM2API_MODEL: 'local-model',
  })
  assert.equal(result.code, 1, result.stderr)
  assert.equal(JSON.parse(result.stdout).summary.result, 'needs_review')
  assert.deepEqual(bodies[0].thinking, { type: 'enabled', budget_tokens: 1024 })
  assert.equal(bodies[0].stream, false)
})

test('CLI resolves root, /v1, full endpoint and deployment prefixes without double slashes', async (context) => {
  const paths = []
  const base = await localServer(context, async (request, response) => {
    for await (const _chunk of request) {
    }
    paths.push(request.url)
    response.writeHead(200, { 'content-type': 'application/json' })
    response.end(JSON.stringify(message()))
  })
  for (const suffix of ['', '/', '/v1', '/v1/', '/v1/messages', '/prefix', '/prefix/v1']) {
    const result = await cli(['--count', '1'], {
      VM2API_BASE_URL: `${base}${suffix}`,
      VM2API_API_KEY: 'key',
      VM2API_MODEL: 'model',
    })
    assert.equal(result.code, 0, result.stderr)
    assert.equal(paths.at(-1), `${suffix.startsWith('/prefix') ? '/prefix' : ''}/v1/messages`)
  }
})

test('CLI treats stream errors, missing thinking and unsigned thinking as non-success', async (context) => {
  let current
  const base = await localServer(context, async (request, response) => {
    for await (const _chunk of request) {
    }
    response.writeHead(200, { 'content-type': current.type })
    response.end(current.body)
  })
  const cases = [
    { type: 'text/event-stream', body: stream().replace(frame('message_stop'), ''), code: 2 },
    { type: 'text/event-stream', body: frame('error', { error: { message: SECRET } }), code: 2 },
    { type: 'text/html', body: SECRET, code: 2 },
    { type: 'application/json', body: JSON.stringify(message('')), code: 1 },
    { type: 'application/json', body: JSON.stringify({ ...message(), content: [] }), code: 1 },
  ]
  for (const entry of cases) {
    current = entry
    const result = await cli(['--count', '1'], {
      VM2API_BASE_URL: base,
      VM2API_API_KEY: 'key',
      VM2API_MODEL: 'model',
    })
    assert.equal(result.code, entry.code, result.stderr)
    assert.doesNotMatch(result.stdout + result.stderr, /DO-NOT-PRINT/)
  }
})

test('CLI does not retry HTTP errors or follow redirects, and suppresses server error bodies', async (context) => {
  for (const status of [401, 429, 302]) {
    let requests = 0
    const base = await localServer(context, (_request, response) => {
      requests++
      response.writeHead(status, { location: '/must-not-follow' })
      response.end(SECRET)
    })
    const result = await cli([], { VM2API_BASE_URL: base, VM2API_API_KEY: 'key', VM2API_MODEL: 'model' })
    assert.equal(result.code, 2)
    assert.equal(JSON.parse(result.stdout).requests[0].error, `http_${status}`)
    assert.equal(requests, 1)
    assert.equal((result.stdout + result.stderr).includes(SECRET), false)
  }
})

test('CLI timeout covers the response body after headers arrive', async (context) => {
  const base = await localServer(context, (_request, response) => {
    response.writeHead(200, { 'content-type': 'text/event-stream' })
    response.write(frame('ping'))
  })
  const result = await cli(['--timeout-ms', '100'], {
    VM2API_BASE_URL: base,
    VM2API_API_KEY: 'key',
    VM2API_MODEL: 'model',
  })
  assert.equal(result.code, 2)
  assert.equal(JSON.parse(result.stdout).requests[0].error, 'timeout')
})

test('CLI validates options before making requests and help needs no credentials', async () => {
  assert.equal((await cli(['--help'])).code, 0)
  for (const args of [
    [],
    ['--count', '0'],
    ['--count', '11'],
    ['--unknown'],
    ['--thinking', 'disabled'],
    ['--display', 'invalid'],
    ['--thinking', 'enabled', '--budget-tokens', '4096', '--max-tokens', '4096'],
    ['--upstream', 'missing.json'],
  ]) {
    const result = await cli(args)
    assert.equal(result.code, 2, JSON.stringify(args))
  }
  const unsafeUrl = await cli([], {
    VM2API_BASE_URL: 'https://user:DO-NOT-PRINT@example.invalid/v1?key=DO-NOT-PRINT',
    VM2API_API_KEY: 'DO-NOT-PRINT',
    VM2API_MODEL: 'model',
  })
  assert.equal(unsafeUrl.code, 2)
  assert.doesNotMatch(unsafeUrl.stdout + unsafeUrl.stderr, /DO-NOT-PRINT/)
})

test('offline CLI reads JSON and SSE captures without credentials or network', async (context) => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'thinking-signatures-'))
  context.after(() => rm(directory, { recursive: true, force: true }))
  const upstream = path.join(directory, 'upstream.sse')
  const downstream = path.join(directory, 'downstream.json')
  await writeFile(upstream, stream())
  await writeFile(downstream, JSON.stringify(message(SECRET, '思考内容')))
  const args = ['--upstream', upstream, '--downstream', downstream]
  assert.equal((await cli(args)).code, 2)
  const result = await cli([...args, '--same-request'])
  assert.equal(result.code, 0, result.stderr)
  assert.equal(JSON.parse(result.stdout).comparison.result, 'match')
  assert.equal((result.stdout + result.stderr).includes(SECRET), false)
})
