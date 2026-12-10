import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { applyCrsUnofficialPersona, stripSubagentBilling } from '../../src/lib/identity/crs-persona.mjs'
import { prepareOutboundHeaders } from '../../src/lib/protocol/outbound-attempt.mjs'
import { writeKernelConfig } from '../../src/lib/transport/rust-kernel-supervisor.mjs'
import { loadVmIdentity } from '../../src/lib/identity/vm-identity.mjs'
import { CRAG_CLAUDE_VERSION, WRAP_CLAUDE_VERSION } from '../../src/lib/vm/slot-engine.mjs'
import { writeWorkerFiles } from '../../src/lib/vm/vm-runtime.mjs'

test('a literal after the billing header line keeps cc_is_subagent', () => {
  const note = '\nDocument the field cc_is_subagent=true; do not send it.'
  const body = {
    system: [
      { type: 'text', text: `x-anthropic-billing-header: cc_version=2.1.303.abc; cc_is_subagent=true;${note}` },
      { type: 'text', text: `later block cc_is_subagent=true;${note}` },
    ],
  }
  const out = stripSubagentBilling(body)
  assert.equal(out.system[0].text.startsWith('x-anthropic-billing-header: cc_version=2.1.303.abc;'), true)
  assert.equal(out.system[0].text.split('\n')[0].includes('cc_is_subagent'), false)
  assert.equal(out.system[0].text.endsWith(note), true)
  assert.equal(out.system[1].text, body.system[1].text)
  assert.equal(body.system[0].text.includes('cc_is_subagent=true;'), true)
})
test('official_full Environment adds only the editable extra for the current model', () => {
  // e358143c moved env_extra into the role=system Environment; the live persona path renders it there.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kin-303-extra-'))
  const file = path.join(dir, 'routing.json')
  const environment = (model, compat = {}) => {
    fs.writeFileSync(
      file,
      JSON.stringify({ compatibility: { persona_preset: 'official_full', overlay_preset: 'off', ...compat } }),
    )
    const out = applyCrsUnofficialPersona({ model, messages: [{ role: 'user', content: 'hi' }] }, { routingFile: file })
    assert.equal(
      out.system.some((block) => /Sonnet extra\.|Haiku extra\./.test(String(block.text))),
      false,
    )
    return out.messages
      .filter((message) => message.role === 'system')
      .map((message) => String(message.content))
      .join('\n')
  }
  try {
    const empty = environment('claude-opus-5-5')
    assert.match(empty, /^# Environment/)
    assert.equal(empty.includes('Sonnet extra.'), false)
    assert.equal(empty.includes('Haiku extra.'), false)
    const compat = {
      model_env_extra_presets: { official_full: true },
      model_env_extra: {
        'claude-sonnet-5-5': 'Sonnet extra.',
        'claude-haiku-5-5': 'Haiku extra.',
      },
    }
    assert.equal(
      environment('claude-sonnet-5-5', { model_env_extra: compat.model_env_extra }).includes('Sonnet extra.'),
      false,
    )
    const sonnet = environment('claude-sonnet-5-5', compat)
    const haiku = environment('claude-haiku-5-5', compat)
    assert.equal(sonnet.includes('Sonnet extra.'), true)
    assert.equal(sonnet.includes('Haiku extra.'), false)
    assert.equal(haiku.includes('Haiku extra.'), true)
    assert.equal(haiku.includes('Sonnet extra.'), false)
    // Saved official_303 switches are canonicalized onto official_full.
    assert.equal(
      environment('claude-sonnet-5-5', { ...compat, model_env_extra_presets: { official_303: true } }).includes(
        'Sonnet extra.',
      ),
      true,
    )
    const cleared = environment('claude-sonnet-5-5', {
      ...compat,
      persona_block_presets: { official_full: { env_extra: false } },
    })
    assert.equal(cleared.includes('Sonnet extra.'), false)
    assert.equal(cleared.includes('Haiku extra.'), false)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

test('slot kernel, worker and outbound UA use the shipped CLI version independently of persona', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kin-303-cfg-'))
  const read = (vm, routing) =>
    JSON.parse(fs.readFileSync(writeKernelConfig(root, vm, { token: 't', routing }).configPath, 'utf8'))
  try {
    // The persona preset only picks the prompt shape; it never picks the wire version.
    for (const routing of [
      { compatibility: { persona_preset: 'official_303' } },
      { compatibility: { persona_preset: 'official_full' } },
      { compatibility: { persona_preset: 'custom' } },
      {},
    ]) {
      assert.equal(read({ id: 'vm-01' }, routing).cli_version, WRAP_CLAUDE_VERSION, JSON.stringify(routing))
    }
    assert.equal(
      read({ id: 'vm-02', persona_preset: 'official_303' }, { compatibility: { persona_preset: 'zero' } }).cli_version,
      WRAP_CLAUDE_VERSION,
    )
    const slot = read({ id: 'vm-05', persona_preset: 'official_303' }, {})
    assert.equal(slot.persona_preset, 'official_full')
    assert.equal(slot.system_layout, 'official_full')
    for (const dataplane of ['wrap', 'cc', 'crag']) {
      const vm = { id: `vm-06-${dataplane}`, dataplane, persona_preset: 'custom' }
      const routing = { compatibility: { cc_entrypoint: 'sdk-cli' } }
      const kernel = read(vm, routing)
      const worker = JSON.parse(
        fs.readFileSync(writeWorkerFiles(vm, root, { routing, transparent: true }).config, 'utf8'),
      )
      const identity = loadVmIdentity({ vm, homeDir: path.join(root, `test-home-${dataplane}`) })
      const headers = prepareOutboundHeaders({}, '', identity, 'claude-opus-5-5', { routing })
      const version = dataplane === 'crag' ? CRAG_CLAUDE_VERSION : WRAP_CLAUDE_VERSION
      assert.equal(worker.cli_version, version)
      assert.equal(identity.cliVersion, version)
      assert.equal(headers['user-agent'], `claude-cli/${version} (external, sdk-cli)`)
      // CRAG renders its own billing header and UA inside the kernel; an empty pin keeps
      // cli-node from overriding the manifest version the kernel reports.
      assert.equal(kernel.cli_version, dataplane === 'crag' ? '' : version)
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
})
