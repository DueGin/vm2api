/**
 * A manual memory change leaves the guest's observed hardware on the old
 * cgroup limit until something probes again. The panel refreshes it in the
 * background; these tests pin the two rules that make that safe: it never runs
 * inside the request, and never more than one pass per slot at a time.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createMemoryIdentityRefresher, profileOwnsHardware } from '../../src/lib/vm/memory-identity-refresh.mjs'
import { mergeGuestFingerprint } from '../../src/lib/vm/guest-identity.mjs'

const tick = () => new Promise((resolve) => setImmediate(resolve))

/** Give a deferred pass (setImmediate + awaited collector) time to finish. */
async function settle() {
  for (let i = 0; i < 4; i += 1) await tick()
}

function projectWith(vm) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kin-identity-refresh-'))
  fs.mkdirSync(path.join(root, 'vms'), { recursive: true })
  if (vm) fs.writeFileSync(path.join(root, 'vms', `${vm.id}.json`), JSON.stringify(vm))
  return root
}

function recorder({ fail = null, block = null } = {}) {
  const calls = []
  const warnings = []
  const collect = async (projectRoot, vm) => {
    calls.push({ projectRoot, id: vm?.id })
    if (block) await block
    if (fail) return fail
    return { ok: true, id: vm?.id }
  }
  const log = { warn: (line) => warnings.push(String(line)) }
  return { calls, warnings, collect, log }
}

test('a memory change is collected in the background, not inside the caller', async (t) => {
  const root = projectWith({ id: 'vm-01', status: 'running', machine: { memory: '1g' } })
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const rec = recorder()
  const { refresh } = createMemoryIdentityRefresher({ collect: rec.collect, log: rec.log })
  assert.equal(refresh(root, 'vm-01'), true)
  assert.equal(rec.calls.length, 0, 'the pass must be deferred')
  await settle()
  assert.deepEqual(rec.calls, [{ projectRoot: root, id: 'vm-01' }])
  assert.deepEqual(rec.warnings, [])
})

test('a change while a pass runs merges into one trailing pass', async (t) => {
  const root = projectWith({ id: 'vm-02', status: 'running' })
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const gate = Promise.withResolvers()
  const rec = recorder({ block: gate.promise })
  const { refresh } = createMemoryIdentityRefresher({ collect: rec.collect, log: rec.log })
  assert.equal(refresh(root, 'vm-02'), true)
  await tick()
  assert.equal(rec.calls.length, 1, 'first pass is running')
  // Two more edits while it runs: neither starts a second concurrent pass.
  assert.equal(refresh(root, 'vm-02'), false)
  assert.equal(refresh(root, 'vm-02'), false)
  gate.resolve()
  await settle()
  assert.equal(rec.calls.length, 2, 'one trailing pass, not one per edit')
  // The slot is idle again: a later edit starts a fresh pass.
  assert.equal(refresh(root, 'vm-02'), true)
  await settle()
  assert.equal(rec.calls.length, 3)
})

test('a profile-backed slot is skipped: its hardware is not taken from the probe', async (t) => {
  const root = projectWith({
    id: 'vm-03',
    status: 'running',
    machine_profile: { os_family: 'linux' },
    fingerprint: {},
  })
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const rec = recorder()
  const { refresh } = createMemoryIdentityRefresher({ collect: rec.collect, log: rec.log })
  refresh(root, 'vm-03')
  await settle()
  assert.deepEqual(rec.calls, [])
})

test('a stopped or deleted slot is skipped without a probe', async (t) => {
  const root = projectWith({ id: 'vm-04', status: 'stopped' })
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  for (const [id, vm] of [
    ['vm-05', { id: 'vm-05', status: 'running', runtime: { stopped: true } }],
    ['vm-06d', { id: 'vm-06d', status: 'dead' }],
    ['vm-06e', { id: 'vm-06e', status: 'error' }],
    ['vm-06x', { id: 'vm-06x', status: 'disabled' }],
  ]) {
    fs.writeFileSync(path.join(root, 'vms', `${id}.json`), JSON.stringify(vm))
  }
  const rec = recorder()
  const { refresh } = createMemoryIdentityRefresher({ collect: rec.collect, log: rec.log })
  for (const id of ['vm-04', 'vm-05', 'vm-06d', 'vm-06e', 'vm-06x', 'vm-gone']) {
    refresh(root, id)
  }
  await settle()
  assert.deepEqual(rec.calls, [])
  assert.deepEqual(rec.warnings, [], 'a skip is not a failure')
})

test('a failed probe only logs a warning and never reaches the caller', async (t) => {
  const root = projectWith({ id: 'vm-06', status: 'running' })
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const failed = recorder({ fail: { ok: false, error: 'worker offline' } })
  const throwing = createMemoryIdentityRefresher({
    collect: async () => {
      throw new Error('docker exec failed')
    },
    log: failed.log,
  })
  const { refresh } = createMemoryIdentityRefresher({ collect: failed.collect, log: failed.log })
  refresh(root, 'vm-06')
  await settle()
  throwing.refresh(root, 'vm-06')
  await settle()
  assert.equal(failed.warnings.length, 2)
  assert.match(failed.warnings[0], /vm-06 collect failed: worker offline/)
  assert.match(failed.warnings[1], /vm-06 collect threw: docker exec failed/)
})

test('an unreadable record is a warning, not an exception', async (t) => {
  const root = projectWith({ id: 'vm-07', status: 'running' })
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const warnings = []
  const { refresh } = createMemoryIdentityRefresher({
    readVm: () => {
      throw new Error('EACCES')
    },
    collect: async () => assert.fail('must not probe without a record'),
    log: { warn: (line) => warnings.push(String(line)) },
  })
  refresh(root, 'vm-07')
  await settle()
  assert.match(warnings[0], /vm-07 record unreadable: EACCES/)
})

test('profileOwnsHardware matches the decision mergeGuestFingerprint makes', () => {
  const prev = { hardware: { memory_bytes: 1 } }
  const guest = { hardware: { memory_bytes: 2 }, collected_at: '2026-01-01T00:00:00.000Z' }
  const profile = { os_family: 'linux' }
  assert.equal(profileOwnsHardware({ machine_profile: profile }), true)
  assert.equal(mergeGuestFingerprint(prev, guest, { machineProfile: profile }).hardware.memory_bytes, 1)
  // A fingerprint already carrying an os_family is profile-derived too.
  assert.equal(profileOwnsHardware({ fingerprint: { os_family: 'linux' } }), true)
  assert.equal(profileOwnsHardware({ machine_profile: {} }), false)
  assert.equal(profileOwnsHardware({}), false)
  assert.equal(profileOwnsHardware(null), false)
  // No profile: the guest probe is authoritative and does move the value.
  assert.equal(mergeGuestFingerprint(prev, guest, { machineProfile: null }).hardware.memory_bytes, 2)
})
