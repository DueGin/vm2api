/**
 * Per-pool default cache TTL (scheduler_pools.cache_ttl).
 *
 * Applies to markers that omit `ttl` on /v1/messages: the request header and
 * any explicit inbound 5m/1h still win; 'inherit_global' follows
 * compatibility.cache_ttl.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { POOL_CACHE_TTLS, resolvePoolCacheTtl } from '../../src/lib/protocol/pool-prompt-policy.mjs'
import { resolveCacheTtl } from '../../src/lib/protocol/cache-ttl.mjs'
import { prepareCliHopBody } from '../../src/lib/protocol/outbound-attempt.mjs'

const bare = { type: 'ephemeral' }
const routing1h = { compatibility: { cache_ttl: '1h' } }
const routing5m = { compatibility: { cache_ttl: '5m' } }

function bareBody() {
  return {
    model: 'claude-opus-5-5',
    max_tokens: 100,
    tools: [{ name: 't1', description: 'd', input_schema: { type: 'object' }, cache_control: { ...bare } }],
    system: [{ type: 'text', text: 'You are helpful.', cache_control: { ...bare } }],
    messages: [
      { role: 'user', content: [{ type: 'text', text: 'hi', cache_control: { ...bare } }] },
      { role: 'assistant', content: [{ type: 'text', text: 'hello' }] },
      { role: 'user', content: [{ type: 'text', text: 'again', cache_control: { ...bare } }] },
    ],
  }
}

function ttls(body) {
  const out = []
  for (const tool of body.tools || []) if (tool?.cache_control) out.push(tool.cache_control.ttl ?? null)
  for (const block of Array.isArray(body.system) ? body.system : []) {
    if (block?.cache_control) out.push(block.cache_control.ttl ?? null)
  }
  for (const message of body.messages || []) {
    for (const block of Array.isArray(message?.content) ? message.content : []) {
      if (block?.cache_control) out.push(block.cache_control.ttl ?? null)
    }
  }
  return out
}

test('resolvePoolCacheTtl: 5m / 1h pass through, everything else follows global', () => {
  assert.deepEqual(POOL_CACHE_TTLS, ['inherit_global', '5m', '1h'])
  assert.equal(resolvePoolCacheTtl({ cache_ttl: '5m' }), '5m')
  assert.equal(resolvePoolCacheTtl({ cache_ttl: '1h' }), '1h')
  assert.equal(resolvePoolCacheTtl({ cache_ttl: ' 1H ' }), '1h')
  assert.equal(resolvePoolCacheTtl({ cache_ttl: 'inherit_global' }), null)
  assert.equal(resolvePoolCacheTtl({ cache_ttl: 'bogus' }), null)
  assert.equal(resolvePoolCacheTtl({}), null)
  assert.equal(resolvePoolCacheTtl(null), null)
})

test('resolveCacheTtl: pool default overrides the global setting', () => {
  assert.equal(resolveCacheTtl({ headers: {}, body: bareBody(), routing: routing1h, poolTtl: '5m' }), '5m')
  assert.equal(resolveCacheTtl({ headers: {}, body: bareBody(), routing: routing5m, poolTtl: '1h' }), '1h')
  assert.equal(resolveCacheTtl({ headers: {}, body: bareBody(), routing: {}, poolTtl: '5m' }), '5m')
})

test('resolveCacheTtl: inherit (null) or invalid pool value keeps the global setting', () => {
  assert.equal(resolveCacheTtl({ headers: {}, body: bareBody(), routing: routing5m, poolTtl: null }), '5m')
  assert.equal(resolveCacheTtl({ headers: {}, body: bareBody(), routing: routing5m }), '5m')
  assert.equal(resolveCacheTtl({ headers: {}, body: bareBody(), routing: routing1h, poolTtl: 'inherit_global' }), '1h')
})

test('resolveCacheTtl: header and explicit inbound ttl still beat the pool default', () => {
  assert.equal(
    resolveCacheTtl({ headers: { 'x-kin-cache-ttl': '1h' }, body: bareBody(), routing: routing5m, poolTtl: '5m' }),
    '1h',
  )
  const explicit = bareBody()
  explicit.messages[2].content[0].cache_control = { type: 'ephemeral', ttl: '1h' }
  assert.equal(resolveCacheTtl({ headers: {}, body: explicit, routing: routing5m, poolTtl: '5m' }), '1h')
})

test('cli-node hop: bare caller markers are filled with the pool TTL', () => {
  const poolTtl = resolveCacheTtl({ headers: {}, body: bareBody(), routing: routing1h, poolTtl: '5m' })
  const out = prepareCliHopBody(bareBody(), { stream: true, callerCache: true, cacheTtl: poolTtl })
  const got = ttls(out)
  assert.ok(got.length > 0)
  assert.ok(
    got.every((ttl) => ttl === '5m'),
    `expected every marker at 5m, got ${JSON.stringify(got)}`,
  )
})

test('cli-node hop: gateway default markers use the pool TTL when the caller sent none', () => {
  const body = {
    model: 'claude-opus-5-5',
    max_tokens: 100,
    messages: [{ role: 'user', content: [{ type: 'text', text: 'hello' }] }],
  }
  const poolTtl = resolveCacheTtl({ headers: {}, body, routing: routing1h, poolTtl: '5m' })
  const out = prepareCliHopBody(body, { stream: true, cacheTtl: poolTtl })
  const got = ttls(out)
  assert.ok(got.length > 0, 'expected injected markers')
  assert.ok(
    got.every((ttl) => ttl === '5m'),
    `expected every marker at 5m, got ${JSON.stringify(got)}`,
  )
})
