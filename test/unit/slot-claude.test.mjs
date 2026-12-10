import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  CRAG_CLAUDE_VERSION,
  WRAP_CLAUDE_VERSION,
  resolveActiveCragClaude,
  resolveSlotClaude,
} from '../../src/lib/vm/slot-engine.mjs'
import { seedEncryptedPackage } from '../fixtures/crag-license.mjs'

test('slot CLI follows VM kernel pins, inherited routing and placement without fallback', () => {
  const local = { bins: { cli: '/home/kincli/.kin/cli-node', cc: '/home/kincli/.kin/cc-node' } }
  const remote = { bakedKernel: true, bins: { cli: '/opt/kin/cli-node', cc: '/opt/kin/cc-node' } }
  const routing = { inference: { dataplane: 'crag', crag_kernel_version: 'v2' } }
  assert.deepEqual(resolveSlotClaude({}, routing, local), {
    bin: `/home/kincli/.kin/crag-v2/claude-code-${CRAG_CLAUDE_VERSION}/claude`,
    native: true,
    version: CRAG_CLAUDE_VERSION,
  })
  assert.equal(
    resolveSlotClaude({}, routing, remote).bin,
    `/opt/kin-live/crag-v2/claude-code-${CRAG_CLAUDE_VERSION}/claude`,
  )
  // The locked version comes with the entrypoint, so no caller has to read it off the CLI.
  assert.equal(resolveSlotClaude({}, routing, remote).version, CRAG_CLAUDE_VERSION)
  // wrap / cc read the manifest version too, so UA and billing never fall back to a persona pin.
  assert.deepEqual(resolveSlotClaude({ dataplane: 'wrap' }, routing, remote), {
    bin: '/opt/kin/cli-node',
    native: false,
    version: WRAP_CLAUDE_VERSION,
  })
  assert.deepEqual(resolveSlotClaude({ dataplane: 'cc' }, routing, local), {
    bin: local.bins.cc,
    native: false,
    version: WRAP_CLAUDE_VERSION,
  })
  assert.equal(
    resolveSlotClaude({ crag_kernel_version: 'legacy' }, routing, local).bin,
    `/home/kincli/.kin/crag-v2/claude-code-${CRAG_CLAUDE_VERSION}/claude`,
  )
  // A manifest that still ships an older Claude keeps reporting that version.
  assert.equal(
    resolveSlotClaude({}, routing, {
      ...local,
      manifest: { officialClaude: { path: 'claude-code-2.1.321/claude', version: '2.1.321' } },
    }).version,
    '2.1.321',
  )
})

test('resolveActiveCragClaude tracks 2.1.337 across fresh installs and 2.1.321->2.1.337 upgrades on local, custom-os and cluster slots', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'slot-claude-337-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  const pkg337 = seedEncryptedPackage(root, {
    arch: 'amd64',
    revision: '6.0.6',
    softwareVersion: '6.0.6',
    claudeVersion: '2.1.337',
  })

  // 1. Fresh 2.1.337 install (no 2.1.321 directory anywhere on disk)
  const localFresh = resolveActiveCragClaude(root, { id: 'vm-01', runtime: { arch: 'amd64' } })
  assert.equal(localFresh.version, '2.1.337')
  assert.equal(localFresh.bin, '/home/kincli/.kin/crag-v2/claude-code-2.1.337/claude')
  assert.equal(
    localFresh.hostBin,
    path.join(root, 'vms', 'vm-01', 'cli-home', '.kin', 'crag-v2', 'claude-code-2.1.337', 'claude'),
  )

  const customFresh = resolveActiveCragClaude(root, {
    id: 'vm-02',
    kernel: 'crag-debian13',
    runtime: { arch: 'amd64' },
  })
  assert.equal(customFresh.version, '2.1.337')
  assert.equal(customFresh.bin, '/opt/kin/store/claude/current')
  assert.equal(customFresh.guestVersionedBin, '/opt/kin/store/claude/versions/2.1.337/claude')
  assert.equal(customFresh.hostBin, path.join(root, 'store', 'claude', 'versions', '2.1.337', 'claude'))

  const clusterFresh = resolveActiveCragClaude(
    root,
    { id: 'vm-03', node_id: 'node-a', runtime: { arch: 'amd64' } },
    { bakedKernel: true },
  )
  assert.equal(clusterFresh.version, '2.1.337')
  assert.equal(clusterFresh.bin, '/opt/kin-live/crag-v2/claude-code-2.1.337/claude')

  // 2. Upgraded 2.1.321 -> 2.1.337 local slot (both claude-code-2.1.321 and claude-code-2.1.337 exist on disk)
  const slotCragDir = path.join(root, 'vms', 'vm-01', 'cli-home', '.kin', 'crag-v2')
  fs.cpSync(pkg337, slotCragDir, { recursive: true })
  fs.mkdirSync(path.join(slotCragDir, 'claude-code-2.1.321'), { recursive: true })
  fs.writeFileSync(path.join(slotCragDir, 'claude-code-2.1.321', 'claude'), 'old-321', { mode: 0o755 })

  const localUpgraded = resolveActiveCragClaude(root, { id: 'vm-01', runtime: { arch: 'amd64' } })
  assert.equal(localUpgraded.version, '2.1.337')
  assert.equal(localUpgraded.bin, '/home/kincli/.kin/crag-v2/claude-code-2.1.337/claude')

  const routing = { inference: { dataplane: 'crag', crag_kernel_version: 'v2' } }
  const slotResolved = resolveSlotClaude({ id: 'vm-01', runtime: { arch: 'amd64' } }, routing, { projectRoot: root })
  assert.equal(slotResolved.version, '2.1.337')
  assert.equal(slotResolved.bin, '/home/kincli/.kin/crag-v2/claude-code-2.1.337/claude')
})
