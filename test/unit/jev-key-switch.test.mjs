import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  applyJevPatch,
  classifyJev,
  jevHealthSnapshot,
  JEV_SETTING,
  normalizeJevConfig,
  publicJevConfig,
  publicJevKeys,
  setJevKeyEnabled,
} from '../../src/lib/protocol/jev-intercept.mjs'
import { detectPoolNotifyEvents, normalizeNotifyConfig } from '../../src/lib/admin/notify.mjs'

const fp = (key) => createHash('sha256').update(key).digest('hex').slice(0, 12)

function memorySettings(value) {
  const store = new Map([[JEV_SETTING, value]])
  return {
    get: (key, fallback) => (store.has(key) ? store.get(key) : fallback),
    set: (key, next) => store.set(key, next),
    raw: () => store.get(JEV_SETTING),
  }
}

const KEY_A = 'sk-switch-test-aaaa-0001'
const KEY_B = 'sk-switch-test-bbbb-0002'
const BACKUP_C = 'https://backup.switch.example sk-switch-test-cccc-0003'

test('a switched-off key is skipped by live traffic and every key off is unavailable', async () => {
  const seen = []
  const fetchImpl = async (url, init) => {
    seen.push(`${url} ${init.headers.authorization || ''}`)
    return { ok: true, status: 200, json: async () => ({ answers: { usage_policy: { noul: 0.95 } } }) }
  }
  const base = {
    enabled: true,
    base_url: 'https://api.switch.example',
    api_keys: [KEY_A, KEY_B],
    dedup_sec: 0,
  }
  for (const text of ['switch-one', 'switch-two', 'switch-three']) {
    const verdict = await classifyJev(text, { ...base, disabled_key_fingerprints: [fp(KEY_A)] }, fetchImpl)
    assert.equal(verdict.action, 'pass')
  }
  assert.equal(seen.length, 3)
  assert.ok(seen.every((line) => line.endsWith(`Bearer ${KEY_B}`)))

  seen.length = 0
  const allOff = { ...base, fail_open: false, disabled_key_fingerprints: [fp(KEY_A), fp(KEY_B)] }
  const blocked = await classifyJev('switch-all-off', allOff, fetchImpl)
  assert.equal(seen.length, 0, 'no keyless fallback call when every key is off')
  assert.equal(blocked.reason, 'unavailable')
  assert.equal(blocked.detail, '密钥全部停用')
  assert.equal(blocked.action, 'block')
  const passed = await classifyJev('switch-all-off', { ...allOff, fail_open: true }, fetchImpl)
  assert.equal(passed.action, 'pass')
  assert.equal(seen.length, 0)
})

test('setJevKeyEnabled persists by fingerprint and the panel sees it', () => {
  const settings = memorySettings({ base_url: 'https://api.switch.example', api_keys: [KEY_A, KEY_B, BACKUP_C] })
  const cFp = fp('sk-switch-test-cccc-0003')

  const off = setJevKeyEnabled(settings, fp(KEY_B).toUpperCase(), false)
  assert.equal(off.ok, true)
  assert.deepEqual(settings.raw().disabled_key_fingerprints, [fp(KEY_B)])
  assert.equal(off.config.disabled_key_count, 1)
  assert.equal(off.config.api_key_count, 3)
  const keys = off.config.endpoints.flatMap((endpoint) => endpoint.keys)
  assert.deepEqual(
    keys.map((key) => [key.key_fingerprint, key.enabled]),
    [
      [fp(KEY_A), true],
      [fp(KEY_B), false],
      [cFp, true],
    ],
  )
  assert.equal(JSON.stringify(off.config).includes(KEY_B), false, 'raw key never leaves')
  assert.equal(publicJevKeys(settings.raw()).find((key) => key.key_fingerprint === fp(KEY_B)).enabled, false)

  // Idempotent, and a key on another host can be switched too.
  assert.equal(setJevKeyEnabled(settings, fp(KEY_B), false).ok, true)
  assert.equal(setJevKeyEnabled(settings, cFp, false).ok, true)
  assert.deepEqual(settings.raw().disabled_key_fingerprints, [fp(KEY_B), cFp])
  assert.equal(setJevKeyEnabled(settings, fp(KEY_B), true).ok, true)
  assert.deepEqual(settings.raw().disabled_key_fingerprints, [cFp])

  assert.equal(setJevKeyEnabled(settings, 'not-a-fp', false).code, 'invalid_key_fingerprint')
  assert.equal(setJevKeyEnabled(settings, fp(KEY_A), 'no').code, 'invalid_enabled')
  assert.equal(setJevKeyEnabled(settings, fp('sk-not-saved'), false).code, 'unknown_key')
})

test('saving the page keeps switches; removing a key drops its switch', () => {
  const settings = memorySettings({
    base_url: 'https://api.switch.example',
    api_keys: [KEY_A, KEY_B],
    disabled_key_fingerprints: [fp(KEY_B)],
  })
  // Ordinary page save: no key fields, switches stay.
  const saved = applyJevPatch(settings, { enabled: true, timeout_ms: 3000 })
  assert.equal(saved.ok, true)
  assert.deepEqual(settings.raw().disabled_key_fingerprints, [fp(KEY_B)])

  // Appending a key keeps the switch on the existing one.
  applyJevPatch(settings, {
    endpoints: [{ base_url: 'https://api.switch.example', api_keys: ['sk-switch-new-0004'], append: true }],
  })
  assert.equal(settings.raw().api_keys.length, 3)
  assert.deepEqual(settings.raw().disabled_key_fingerprints, [fp(KEY_B)])

  // Replacing the keys drops switches of keys no longer saved.
  applyJevPatch(settings, {
    endpoints: [{ base_url: 'https://api.switch.example', api_keys: [KEY_A], append: false }],
  })
  assert.deepEqual(settings.raw().api_keys, [KEY_A])
  assert.deepEqual(settings.raw().disabled_key_fingerprints, [])

  // Garbage in the stored list is ignored.
  assert.deepEqual(
    normalizeJevConfig({ api_keys: [KEY_A], disabled_key_fingerprints: ['zzz', fp(KEY_B), fp(KEY_A), fp(KEY_A)] })
      .disabled_key_fingerprints,
    [fp(KEY_A)],
  )
  assert.equal(applyJevPatch(settings, { disabled_key_fingerprints: ['nope'] }).ok, false)
  assert.equal(publicJevConfig(null).disabled_key_count, 0)
})

test('health snapshot leaves switched-off keys out and the monitor does not call it a recovery', () => {
  const cfg = {
    enabled: true,
    base_url: 'https://api.switch.example',
    api_keys: [KEY_A, KEY_B],
    disabled_key_fingerprints: [fp(KEY_B)],
  }
  const snap = jevHealthSnapshot(cfg)
  assert.equal(snap.total_keys, 1)
  assert.equal(snap.active_keys, 1)
  assert.equal(snap.disabled_keys, 1)
  assert.deepEqual(snap.disabled, [fp(KEY_B)])

  const http400 = { count: 0, window_sec: 600, threshold: 20, first_at: null, last_at: null, key_fingerprints: [] }
  const pausedRow = { key_fingerprint: fp(KEY_B), masked_key: 'sk-s********0002', reason: 'overloaded' }
  const defaults = normalizeNotifyConfig({})
  const prev = { jev: { enabled: true, total_keys: 2, active_keys: 1, paused: [pausedRow], http_400: http400 } }
  const switchedOff = { jev: { ...snap, http_400: http400 } }
  assert.deepEqual(
    detectPoolNotifyEvents(prev, switchedOff, defaults).filter((event) => event.type.startsWith('jev_')),
    [],
  )
  const recovered = { jev: { enabled: true, total_keys: 2, active_keys: 2, paused: [], disabled: [], http_400: http400 } }
  assert.deepEqual(
    detectPoolNotifyEvents(prev, recovered, defaults)
      .filter((event) => event.type.startsWith('jev_'))
      .map((event) => event.type),
    ['jev_resumed'],
  )
})
