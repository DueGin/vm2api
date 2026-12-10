/**
 * A redeem changes the usage windows a slot reports, but its answer only carries
 * the card receipt. The panel route asks for one usage probe right after a
 * confirmed reset so the numbers are not left pre-reset until the schedule comes
 * around. The probe is detached: it never delays or changes the redeem answer.
 */
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { buildClaudeResetRedeem } from '../../src/lib/admin/panel-api.mjs'
import { resetClaudeResetLeasesForTest } from '../../src/lib/oauth/claude-reset-credits.mjs'

const ORG = '11111111-1111-4111-8111-111111111111'
const STATUS = {
  cedar_ember: {
    eligible: true,
    at_limit: true,
    next_grant_id: 'grant_next',
    grants: [{ id: 'grant_next', resets_left: 2, usable_now: true, use_requires_limit: false, clears: ['five_hour'] }],
  },
}

function fixture() {
  resetClaudeResetLeasesForTest()
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kin-reset-probe-'))
  fs.mkdirSync(path.join(root, 'vms'), { recursive: true })
  fs.writeFileSync(
    path.join(root, 'vms', 'vm-1.json'),
    JSON.stringify({
      id: 'vm-1',
      platform: 'anthropic',
      family: 'claude',
      claude: { mode: 'oauth', scope: 'user:profile user:inference' },
    }),
  )
  return { root, cfg: { paths: { project: root } } }
}

function scripted({ claim = { result: 'reset', cleared: ['five_hour'] }, claimStatus = 200 } = {}) {
  return async (_exec, op) => {
    if (op === 'profile') return { ok: true, status: 200, body: { organization: { uuid: ORG } } }
    if (op === 'reset-status') return { ok: true, status: 200, body: STATUS }
    if (op === 'reset-redeem') {
      return { ok: claimStatus >= 200 && claimStatus < 300, status: claimStatus, body: claim }
    }
    throw new Error(`unexpected op ${op}`)
  }
}

async function settle() {
  for (let i = 0; i < 20; i += 1) await new Promise((resolve) => setImmediate(resolve))
}

test('a confirmed redeem asks for one usage probe without waiting for it', async (t) => {
  const { root, cfg } = fixture()
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const probed = []
  let release = null
  const gate = new Promise((resolve) => {
    release = resolve
  })
  const result = await buildClaudeResetRedeem({
    cfg,
    id: 'vm-1',
    idempotencyKey: 'op-probe',
    transport: scripted(),
    probeUsage: async (vmId) => {
      probed.push(vmId)
      await gate
    },
  })
  assert.equal(result.ok, true)
  assert.equal(result.data.outcome, 'reset')
  assert.deepEqual(probed, [], 'the answer never waits for the probe')
  release()
  await settle()
  assert.deepEqual(probed, ['vm-1'])
})

test('a claim the server did not reset asks for no probe', async (t) => {
  const { root, cfg } = fixture()
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const probed = []
  const result = await buildClaudeResetRedeem({
    cfg,
    id: 'vm-1',
    idempotencyKey: 'op-refused',
    transport: scripted({ claimStatus: 409 }),
    probeUsage: async (vmId) => {
      probed.push(vmId)
    },
  })
  assert.equal(result.ok, true)
  assert.notEqual(result.data.outcome, 'reset')
  await settle()
  assert.deepEqual(probed, [])
})

test('a failing probe never changes the redeem answer', async (t) => {
  const { root, cfg } = fixture()
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  let calls = 0
  const result = await buildClaudeResetRedeem({
    cfg,
    id: 'vm-1',
    idempotencyKey: 'op-probe-down',
    transport: scripted(),
    probeUsage: async () => {
      calls += 1
      throw new Error('probe went away')
    },
  })
  assert.equal(result.ok, true)
  assert.equal(result.data.outcome, 'reset')
  await settle()
  assert.equal(calls, 1)
})
