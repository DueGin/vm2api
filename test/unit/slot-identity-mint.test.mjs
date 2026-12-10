/**
 * The closed kin-computer binary derives hostname, machine-id, MAC, DMI serials,
 * SMBIOS UUID and the account name from one seed: its `--vm-id`. v2.0.149 passes
 * the slot id, so every install's `vm-02` is one machine and a deleted slot comes
 * back under the same id as the same machine. Slots now keep a random seed.
 */
import '../fixtures/kin-computer-test-env.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  assignComputerFingerprint,
  computerSeed,
  ensureSlotComputer,
  fingerprintDir,
  mintComputerSeed,
  persistComputerSeed,
  publishedComputerSeed,
  rememberComputer,
} from '../../src/lib/identity/slot-computer.mjs'
import {
  HOSTNAME_RE,
  MACHINE_ID_RE,
  ensureGuestMachineIdFile,
} from '../../src/lib/identity/workstation-fingerprint.mjs'
import { applyGeneratedFingerprint } from '../../src/lib/identity/workstation-fingerprint.mjs'

const SEED_RE = /^slot:[0-9a-f]{32}$/

function tempRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kin-slot-mint-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  return root
}

function writeRecord(root, vm) {
  fs.mkdirSync(path.join(root, 'vms'), { recursive: true })
  fs.writeFileSync(path.join(root, 'vms', `${vm.id}.json`), `${JSON.stringify(vm, null, 2)}\n`)
}

function readRecord(root, id) {
  return JSON.parse(fs.readFileSync(path.join(root, 'vms', `${id}.json`), 'utf8'))
}

function readIdentity(root, id) {
  return JSON.parse(fs.readFileSync(path.join(fingerprintDir(root, id), 'identity.json'), 'utf8'))
}

test('a new slot mints its own computer seed and never hands the slot id to the binary', (t) => {
  const root = tempRoot(t)
  const vm = { id: 'vm-02', kernel: 'ubuntu-24.04', runtime: { type: 'docker' } }
  const generated = assignComputerFingerprint(root, vm, { taken: {} })
  assert.match(generated.computer_seed, SEED_RE)
  assert.notEqual(generated.computer_seed, 'vm-02')
  // What the binary wrote back: the seed, not the slot id, and a hostname / machine-id
  // drawn from it.
  const identity = readIdentity(root, vm.id)
  assert.equal(identity.vm_id, generated.computer_seed)
  assert.equal(identity.hostname, generated.hostname)
  assert.equal(identity.machine_id, generated.guest_machine_id)
  assert.match(generated.hostname, HOSTNAME_RE)
  assert.match(generated.guest_machine_id, MACHINE_ID_RE)
})

test('two slots never share a computer even when the ids are adjacent', (t) => {
  const root = tempRoot(t)
  const generated = ['vm-02', 'vm-03'].map((id, index) => {
    const vm = { id, kernel: 'ubuntu-24.04', runtime: { type: 'docker' } }
    const out = { ...assignComputerFingerprint(root, vm, { taken: {} }), id, index }
    writeRecord(root, { ...vm, fingerprint: applyGeneratedFingerprint({}, out) })
    return out
  })
  assert.notEqual(generated[0].computer_seed, generated[1].computer_seed)
  assert.notEqual(generated[0].hostname, generated[1].hostname)
  assert.notEqual(generated[0].guest_machine_id, generated[1].guest_machine_id)
  const macs = generated.map((g) =>
    fs.readFileSync(path.join(fingerprintDir(root, g.id), 'system', 'hardware', 'mac'), 'utf8').trim(),
  )
  assert.notEqual(macs[0], macs[1])
  // The whole record the binary wrote differs, not just the fields we read back.
  const identities = generated.map((g) =>
    fs.readFileSync(path.join(fingerprintDir(root, g.id), 'pc_identity.json'), 'utf8'),
  )
  assert.notEqual(identities[0], identities[1])
})

test('a deleted and rebuilt slot keeps the machine it recorded', (t) => {
  const root = tempRoot(t)
  const vm = { id: 'vm-07', kernel: 'ubuntu-24.04', runtime: { type: 'docker' } }
  const generated = assignComputerFingerprint(root, vm, { taken: {} })
  const record = { ...vm, fingerprint: applyGeneratedFingerprint({}, generated) }
  writeRecord(root, record)
  fs.rmSync(fingerprintDir(root, vm.id), { recursive: true, force: true })

  const rebuilt = ensureSlotComputer(root, record, { seed: computerSeed(record) })
  assert.equal(rebuilt.hostname, generated.hostname)
  assert.equal(rebuilt.guest_machine_id, generated.guest_machine_id)
  assert.equal(readIdentity(root, vm.id).vm_id, generated.computer_seed)

  // Re-running the fingerprint without an explicit seed takes the recorded one too.
  const again = assignComputerFingerprint(root, record, { taken: {} })
  assert.equal(again.computer_seed, generated.computer_seed)
  assert.equal(again.hostname, generated.hostname)
  assert.equal(again.guest_machine_id, generated.guest_machine_id)
})

test('a slot with neither a recorded seed nor a computer directory gets a new machine', (t) => {
  const root = tempRoot(t)
  const vm = { id: 'vm-11', kernel: 'ubuntu-24.04', runtime: { type: 'docker' } }
  const before = assignComputerFingerprint(root, vm, { taken: {} })
  // Same slot id, nothing recorded, directory gone: the id alone must not rebuild
  // the old machine. (vm-recreate traits passes a fresh seed explicitly.)
  fs.rmSync(path.join(root, 'vms', vm.id), { recursive: true, force: true })
  const after = assignComputerFingerprint(root, { ...vm }, { taken: {} })
  assert.match(after.computer_seed, SEED_RE)
  assert.notEqual(after.computer_seed, before.computer_seed)
  assert.notEqual(after.hostname, before.hostname)
  assert.notEqual(after.guest_machine_id, before.guest_machine_id)
})

test('a slot built before seeds keeps its computer and pins the seed it was built from', (t) => {
  const root = tempRoot(t)
  const vm = { id: 'vm-legacy', kernel: 'ubuntu-24.04', runtime: { type: 'docker' } }
  // v2.0.149 built this directory from the slot id and recorded no seed.
  const legacy = ensureSlotComputer(root, vm)
  assert.equal(readIdentity(root, vm.id).vm_id, vm.id)
  // The directory records the slot id as the seed it was built from.
  assert.equal(publishedComputerSeed(fingerprintDir(root, vm.id)), vm.id)

  const record = { ...vm, fingerprint: {} }
  writeRecord(root, record)
  assert.equal(rememberComputer(root, record, legacy), true)
  assert.equal(readRecord(root, vm.id).fingerprint.computer_seed, vm.id)
  assert.equal(record.fingerprint.computer_seed, vm.id)
  // The computer itself is untouched: no re-run and no re-mint.
  const same = ensureSlotComputer(root, readRecord(root, vm.id))
  assert.equal(same.created, false)
  assert.equal(same.hostname, legacy.hostname)
  assert.equal(same.guest_machine_id, legacy.guest_machine_id)

  // Dropping the directory and rebuilding from the record reproduces it, never
  // the fresh seed a new slot would get.
  fs.rmSync(fingerprintDir(root, vm.id), { recursive: true, force: true })
  const rebuilt = ensureSlotComputer(root, readRecord(root, vm.id), {
    seed: publishedComputerSeed(fingerprintDir(root, vm.id)) || readRecord(root, vm.id).fingerprint.computer_seed,
  })
  assert.equal(rebuilt.hostname, legacy.hostname)
  assert.equal(rebuilt.guest_machine_id, legacy.guest_machine_id)
})

test('assignComputerFingerprint on an existing pre-seed computer keeps it and records its seed', (t) => {
  const root = tempRoot(t)
  const vm = { id: 'vm-legacy-2', kernel: 'ubuntu-24.04', runtime: { type: 'docker' } }
  const legacy = ensureSlotComputer(root, vm)
  const generated = assignComputerFingerprint(root, vm, { taken: {} })
  assert.equal(generated.computer_seed, vm.id)
  assert.equal(generated.hostname, legacy.hostname)
  assert.equal(generated.guest_machine_id, legacy.guest_machine_id)
})

test('persistComputerSeed stores the seed on disk and is idempotent', (t) => {
  const root = tempRoot(t)
  const vm = { id: 'vm-seed', fingerprint: {} }
  writeRecord(root, vm)
  const seed = mintComputerSeed()
  assert.match(seed, SEED_RE)
  assert.equal(persistComputerSeed(root, vm, seed), true)
  assert.equal(readRecord(root, vm.id).fingerprint.computer_seed, seed)
  assert.equal(vm.fingerprint.computer_seed, seed)
  assert.equal(persistComputerSeed(root, readRecord(root, vm.id), seed), false)
})

test('a control-plane fingerprint reset cannot drop the seed the directory was built from', (t) => {
  const root = tempRoot(t)
  const vm = { id: 'vm-reset', kernel: 'ubuntu-24.04', runtime: { type: 'docker' } }
  const first = assignComputerFingerprint(root, vm, { taken: {} })
  const record = { ...vm, fingerprint: applyGeneratedFingerprint({}, first) }
  writeRecord(root, record)
  // reset-fingerprint rebuilds the record from a generated pack and keeps the
  // computer: the recorded seed wins over a fresh draw.
  const rotated = assignComputerFingerprint(root, record, { taken: {} })
  assert.equal(rotated.computer_seed, first.computer_seed)
  assert.equal(rotated.hostname, first.hostname)
  assert.equal(rotated.guest_machine_id, first.guest_machine_id)
  // applyGeneratedFingerprint is the funnel every record write goes through: it
  // must carry the seed, or the next rebuild would fall back to the slot id.
  assert.equal(applyGeneratedFingerprint({}, rotated).computer_seed, first.computer_seed)
  assert.equal(applyGeneratedFingerprint(record.fingerprint, rotated).computer_seed, first.computer_seed)
})

test('the guest machine-id mount follows the record instead of a stale file', (t) => {
  const root = tempRoot(t)
  const vmId = 'vm-mid'
  fs.mkdirSync(path.join(root, 'vms', vmId), { recursive: true })
  const file = path.join(root, 'vms', vmId, 'machine-id')
  fs.writeFileSync(file, `${'a'.repeat(32)}\n`)
  const vm = { id: vmId, fingerprint: { guest_machine_id: 'B'.repeat(32) } }
  const dest = ensureGuestMachineIdFile(root, vm)
  assert.equal(dest, file)
  assert.equal(fs.readFileSync(file, 'utf8').trim(), 'b'.repeat(32))
  // Already equal (case-insensitively) leaves the inode alone.
  const stat = fs.statSync(file)
  assert.equal(ensureGuestMachineIdFile(root, vm), file)
  assert.equal(fs.statSync(file).mtimeMs, stat.mtimeMs)
})

test('minted seeds are random per call', () => {
  const seeds = new Set(Array.from({ length: 32 }, () => mintComputerSeed()))
  assert.equal(seeds.size, 32)
  for (const seed of seeds) assert.match(seed, SEED_RE)
  assert.ok(crypto.randomBytes)
})
