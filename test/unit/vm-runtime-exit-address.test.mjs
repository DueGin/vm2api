/**
 * A slot's exit is its bound proxy. Writing one box's address into every record
 * (the old `PUBLIC_HOST || '166.88.96.199'`) claimed a third-party IP for slots
 * that never talk to it. Only a host-networked runtime may report the operator's
 * own PUBLIC_HOST, and only when it is configured.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { inspectContainerOutcome, runtimePatch } from '../../src/lib/vm/vm-runtime.mjs'

/** running | pid | networkMode | startedAt | image | hostname | runtime | role | restarting | restart | securityOpts | init | imageId */
function inspectLine({ networkMode = 'bridge', running = 'true', pid = '4242' } = {}) {
  return [running, pid, networkMode, '', 'kin-os', 'slot-host', '', '', 'false', '', '', 'false', ''].join('|')
}

function fakeRun(stdout) {
  return () => ({ ok: true, stdout, code: 0 })
}

test('a Docker container reports no host IP of its own', () => {
  for (const networkMode of ['bridge', 'host', 'none', 'custom-net']) {
    const outcome = inspectContainerOutcome('kin-vm-01', { run: fakeRun(inspectLine({ networkMode })) })
    assert.equal(outcome.status, 'found')
    assert.equal(outcome.container.ip, null, `${networkMode} must not invent an address`)
  }
})

test('an unconfigured PUBLIC_HOST leaves runtime.ip empty instead of a stale third party address', () => {
  const vm = { id: 'vm-01', runtime: { type: 'docker' } }
  runtimePatch(vm, { running: true, pid: 42 })
  assert.equal(vm.runtime.ip, null)
  assert.equal(JSON.stringify(vm.runtime).includes('166.88.96.199'), false)
})

test('an observed address still wins, and a refresh does not invent one', () => {
  const vm = { id: 'vm-01', runtime: { type: 'docker' } }
  runtimePatch(vm, { running: true, ip: '203.0.113.9' })
  assert.equal(vm.runtime.ip, '203.0.113.9')
  runtimePatch(vm, { running: false })
  assert.equal(vm.runtime.ip, null)
})

test('a configured PUBLIC_HOST is still reported for host networking', () => {
  const moduleUrl = new URL('../../src/lib/vm/vm-runtime.mjs', import.meta.url).href
  const script = `
    import { inspectContainerOutcome } from ${JSON.stringify(moduleUrl)}
    const line = 'true|1|host||kin-os|slot-host||||||false|'
    console.log(JSON.stringify(inspectContainerOutcome('kin-vm-01', { run: () => ({ ok: true, stdout: line }) }).container.ip))
  `
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    encoding: 'utf8',
    env: { ...process.env, PUBLIC_HOST: '198.51.100.7' },
    timeout: 120_000,
  })
  assert.equal(result.status, 0, result.stderr)
  assert.equal(JSON.parse(result.stdout.trim()), '198.51.100.7')
})

test('the module carries no hardcoded public address', () => {
  const source = fs.readFileSync(path.resolve(import.meta.dirname, '../../src/lib/vm/vm-runtime.mjs'), 'utf8')
  assert.doesNotMatch(source, /\b166\.88\.96\.199\b/)
})
