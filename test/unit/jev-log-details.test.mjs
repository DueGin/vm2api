import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { classifyJev } from '../../src/lib/protocol/jev-intercept.mjs'
import {
  applyJevDecisionToLogBag,
  evaluateProtocolIntercept,
  jevKeyDetails,
} from '../../src/lib/protocol/intercept-gate.mjs'
import { toGateDecision } from '../../src/lib/protocol/unified-pre-dispatch.mjs'
import { sanitizeErrorDetailsForLog } from '../../src/lib/core/errors.mjs'

const fp = (key) => createHash('sha256').update(key).digest('hex').slice(0, 12)

const KEY_A = 'sk-ts-logtest-aaaa-1111'
const KEY_B = 'sk-ts-logtest-bbbb-2222'
const BASE = 'https://api.typesafe.example'
const MASK_A = 'sk-t********1111'
const MASK_B = 'sk-t********2222'

const BODY = { model: 'claude-test', messages: [{ role: 'user', content: 'hello there' }] }

function okFetch(score) {
  return async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      model: 'jev-latest',
      answers: { usage_policy: { noul: score } },
    }),
  })
}

test('classifyJev carries the answering key on pass and block verdicts', async () => {
  const pass = await classifyJev(
    '[user message 1]\nhello',
    { enabled: true, base_url: BASE, api_keys: [KEY_A], dedup_sec: 0 },
    okFetch(0.97),
  )
  assert.equal(pass.action, 'pass')
  assert.deepEqual(pass.key, {
    fingerprint: fp(KEY_A),
    masked: MASK_A,
    endpoint: 'api.typesafe.example',
  })
  assert.equal(pass.scores.usage_policy, 0.97)

  const block = await classifyJev(
    '[user message 1]\nblock me',
    { enabled: true, base_url: BASE, api_keys: [KEY_A], dedup_sec: 0 },
    okFetch(0.05),
  )
  assert.equal(block.action, 'block')
  assert.deepEqual(block.key, {
    fingerprint: fp(KEY_A),
    masked: MASK_A,
    endpoint: 'api.typesafe.example',
  })
})

test('classifyJev reports the key that actually answered when an earlier key is switched off', async () => {
  const seen = []
  const verdict = await classifyJev(
    '[user message 1]\nhello',
    {
      enabled: true,
      base_url: BASE,
      api_keys: [KEY_A, KEY_B],
      disabled_key_fingerprints: [fp(KEY_A)],
      dedup_sec: 0,
    },
    async (url, init) => {
      seen.push(init.headers.authorization)
      return okFetch(0.96)(url, init)
    },
  )
  assert.equal(seen.length, 1)
  assert.equal(seen[0], `Bearer ${KEY_B}`)
  assert.equal(verdict.key.fingerprint, fp(KEY_B))
  assert.equal(verdict.key.masked, MASK_B)
})

test('a passed JEV request keeps scores and key in the gate decision and log details', async () => {
  const raw = await evaluateProtocolIntercept({
    inbound: BODY,
    body: BODY,
    headers: {},
    requestId: 'req-jev-pass-log',
    distillRules: { enabled: false },
    policy: { risk_audit: { block_system_prompt_rewrite: false } },
    jev: {
      enabled: true,
      hard_regex_enabled: false,
      base_url: BASE,
      api_keys: [KEY_A],
      dedup_sec: 0,
      fail_open: false,
    },
    fetchImpl: okFetch(0.97),
  })
  assert.equal(raw.action, 'pass')
  assert.equal(raw.jevPassed, true)
  assert.equal(raw.jevScores.usage_policy, 0.97)
  assert.deepEqual(raw.jevKey, {
    fingerprint: fp(KEY_A),
    masked: MASK_A,
    endpoint: 'api.typesafe.example',
  })

  const decision = toGateDecision(raw, { requestId: 'req-jev-pass-log', backend: 'oauth' })
  assert.equal(decision.action, 'allow')
  assert.equal(decision.jev_passed, true)
  assert.deepEqual(decision.jev_key, raw.jevKey)

  const logBag = { error_details: null }
  applyJevDecisionToLogBag(decision, logBag)
  assert.equal(logBag._jevPassed, true)
  assert.equal(logBag.error_details.jev_score_usage_policy, 0.97)
  assert.equal(logBag.error_details.jev_key_fingerprint, fp(KEY_A))
  assert.equal(logBag.error_details.jev_key_masked, MASK_A)
  assert.equal(logBag.error_details.jev_key_endpoint, 'api.typesafe.example')
  assert.equal(JSON.stringify(logBag.error_details).includes(KEY_A), false)

  const sanitized = sanitizeErrorDetailsForLog(logBag.error_details, { status: 200 })
  assert.equal(sanitized.jev_score_usage_policy, 0.97)
  assert.equal(sanitized.jev_key_fingerprint, fp(KEY_A))
  assert.equal(sanitized.jev_key_masked, MASK_A)
  assert.equal(sanitized.jev_key_endpoint, 'api.typesafe.example')
})

test('a blocked JEV request logs scores and key through toGateDecision and sanitization', async () => {
  const raw = await evaluateProtocolIntercept({
    inbound: BODY,
    body: BODY,
    headers: {},
    requestId: 'req-jev-block-log',
    distillRules: { enabled: false },
    policy: { risk_audit: { block_system_prompt_rewrite: false } },
    jev: {
      enabled: true,
      hard_regex_enabled: false,
      base_url: BASE,
      api_keys: [KEY_A],
      dedup_sec: 0,
      fail_open: false,
    },
    fetchImpl: okFetch(0.05),
  })
  assert.equal(raw.action, 'block')
  const decision = toGateDecision(raw, { requestId: 'req-jev-block-log', backend: 'oauth' })
  assert.equal(decision.action, 'block')
  assert.equal(decision.error_details.jev_score_usage_policy, 0.05)
  assert.equal(decision.error_details.jev_key_fingerprint, fp(KEY_A))
  assert.equal(decision.error_details.jev_key_masked, MASK_A)
  assert.equal(decision.error_details.jev_key_endpoint, 'api.typesafe.example')
  const sanitized = sanitizeErrorDetailsForLog(decision.error_details, { status: 400 })
  assert.equal(sanitized.jev_score_usage_policy, 0.05)
  assert.equal(sanitized.jev_key_masked, MASK_A)
})

test('downgrade decisions keep scores and key without claiming JEV passed', () => {
  const logBag = {}
  applyJevDecisionToLogBag(
    {
      action: 'downgrade',
      jev_passed: false,
      scores: { usage_policy: 0.55 },
      jev_key: { fingerprint: fp(KEY_A), masked: MASK_A, endpoint: 'api.typesafe.example' },
    },
    logBag,
  )
  assert.equal(logBag._jevPassed, undefined)
  assert.equal(logBag._jevPassScores.usage_policy, 0.55)
  assert.equal(logBag.error_details.jev_score_usage_policy, 0.55)
  assert.equal(logBag.error_details.jev_key_fingerprint, fp(KEY_A))
})

test('jevKeyDetails and log sanitization drop a raw key or malformed key metadata', () => {
  assert.deepEqual(jevKeyDetails(null), {})
  assert.deepEqual(jevKeyDetails({ masked: KEY_A, fingerprint: 'nope', endpoint: 'bad host' }), {})
  const sanitized = sanitizeErrorDetailsForLog(
    {
      jev_key_fingerprint: 'ABCDEF123456',
      jev_key_masked: KEY_A,
      jev_key_endpoint: BASE,
      jev_score_usage_policy: 0.9,
      attacker: 'x',
    },
    { status: 200 },
  )
  assert.deepEqual(sanitized, {
    jev_key_fingerprint: 'abcdef123456',
    jev_score_usage_policy: 0.9,
  })
})
