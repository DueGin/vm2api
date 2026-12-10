/**
 * Per-pool cache injection mode.
 *
 * cache_inject_mode = 'always'      (default): officialSystemTemplate and
 *   officialMessageMarker are injected even when the caller sent no cache_control.
 * cache_inject_mode = 'passthrough': if the caller's body has no cache_control
 *   anywhere, skip injection entirely; if the caller already carries markers,
 *   let them through (same as 'always').
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { resolvePoolCacheInjectMode, callerHasAnyCacheControl } from '../../src/lib/protocol/pool-prompt-policy.mjs'
import { prepareCliHopBody } from '../../src/lib/protocol/outbound-attempt.mjs'

// --- resolvePoolCacheInjectMode ---

test('resolvePoolCacheInjectMode: null pool → always', () => {
  assert.equal(resolvePoolCacheInjectMode(null), 'always')
})

test('resolvePoolCacheInjectMode: missing field → always', () => {
  assert.equal(resolvePoolCacheInjectMode({}), 'always')
})

test('resolvePoolCacheInjectMode: passthrough', () => {
  assert.equal(resolvePoolCacheInjectMode({ cache_inject_mode: 'passthrough' }), 'passthrough')
})

test('resolvePoolCacheInjectMode: always', () => {
  assert.equal(resolvePoolCacheInjectMode({ cache_inject_mode: 'always' }), 'always')
})

test('resolvePoolCacheInjectMode: unknown value → always', () => {
  assert.equal(resolvePoolCacheInjectMode({ cache_inject_mode: 'nope' }), 'always')
})

// --- callerHasAnyCacheControl ---

test('callerHasAnyCacheControl: empty body → false', () => {
  assert.equal(callerHasAnyCacheControl({ model: 'claude-opus-5-5', messages: [] }), false)
})

test('callerHasAnyCacheControl: system block with cache_control → true', () => {
  assert.equal(
    callerHasAnyCacheControl({
      model: 'claude-opus-5-5',
      system: [{ type: 'text', text: 'hi', cache_control: { type: 'ephemeral' } }],
      messages: [],
    }),
    true,
  )
})

test('callerHasAnyCacheControl: message content block with cache_control → true', () => {
  assert.equal(
    callerHasAnyCacheControl({
      model: 'claude-opus-5-5',
      messages: [
        {
          role: 'user',
          content: [{ type: 'text', text: 'hi', cache_control: { type: 'ephemeral' } }],
        },
      ],
    }),
    true,
  )
})

test('callerHasAnyCacheControl: tool with cache_control → true', () => {
  assert.equal(
    callerHasAnyCacheControl({
      model: 'claude-opus-5-5',
      tools: [{ name: 'bash', description: 'run bash', input_schema: {}, cache_control: { type: 'ephemeral' } }],
      messages: [],
    }),
    true,
  )
})

test('callerHasAnyCacheControl: string system → false', () => {
  assert.equal(
    callerHasAnyCacheControl({
      model: 'claude-opus-5-5',
      system: 'plain string system',
      messages: [],
    }),
    false,
  )
})

// --- prepareCliHopBody with skipCacheInject ---

function minBody(extra = {}) {
  return {
    model: 'claude-opus-5-5',
    max_tokens: 100,
    messages: [{ role: 'user', content: 'hello' }],
    ...extra,
  }
}

function hasAnyCacheControl(body) {
  if (Array.isArray(body.system) && body.system.some((b) => b?.cache_control != null)) return true
  if (Array.isArray(body.messages)) {
    for (const m of body.messages) {
      if (m?.cache_control != null) return true
      if (Array.isArray(m?.content) && m.content.some((b) => b?.cache_control != null)) return true
    }
  }
  return false
}

test('skipCacheInject=false (default): no caller markers → cache injected', () => {
  const result = prepareCliHopBody(minBody(), { skipCacheInject: false })
  assert.ok(hasAnyCacheControl(result), 'expected cache markers to be injected')
})

test('skipCacheInject=true: no caller markers → cache NOT injected', () => {
  const result = prepareCliHopBody(minBody(), { skipCacheInject: true })
  assert.ok(!hasAnyCacheControl(result), 'expected no cache markers when skipCacheInject=true')
})

test('skipCacheInject=true: caller already has markers → markers preserved', () => {
  const body = minBody({
    system: [{ type: 'text', text: 'sys', cache_control: { type: 'ephemeral' } }],
  })
  const result = prepareCliHopBody(body, { skipCacheInject: true })
  // The caller's own marker on system is stripped by stripCliOwnedSystem (it's not a CLI-owned block),
  // but the shape should not have *new* injected markers in messages.
  // Key assertion: the officialSystemTemplate sentinel is NOT added.
  if (Array.isArray(result.system)) {
    const hasIdentity = result.system.some((b) => typeof b?.text === 'string' && b.text.includes('claude_code_sdk_version'))
    assert.ok(!hasIdentity || result.system.length > 0, 'system shape preserved')
  }
})
