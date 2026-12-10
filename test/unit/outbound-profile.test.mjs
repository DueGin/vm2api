import test from 'node:test'
import assert from 'node:assert/strict'
import { buildOutboundProfile } from '../../src/lib/admin/outbound-profile.mjs'
import { validatePersonaRoutingPatch } from '../../src/lib/admin/panel-api.mjs'
import { personaPreviewVars, personaTemplateVars } from '../../src/lib/identity/crs-persona.mjs'
import { WRAP_CLAUDE_VERSION } from '../../src/lib/vm/slot-engine.mjs'

test('outbound reference follows 303 official presets and legacy presets', () => {
  for (const routing of [
    { compatibility: { persona_preset: 'official_303' } },
    { compatibility: { persona_preset: 'official_full' } },
    { compatibility: { persona_preset: 'official' } },
    { compatibility: { persona_inject: 'official_prompt' } },
    {},
  ]) {
    const profile = buildOutboundProfile(routing)
    assert.equal(profile.cli_version, WRAP_CLAUDE_VERSION, JSON.stringify(routing))
    assert.match(
      profile.user_agent,
      new RegExp(`^claude-cli/${WRAP_CLAUDE_VERSION.replaceAll('.', '\\.')} \\(external, cli\\)$`),
    )
  }
  const legacy = buildOutboundProfile({
    compatibility: { persona_preset: 'zero' },
  })
  assert.equal(legacy.cli_version, WRAP_CLAUDE_VERSION)
  assert.match(
    legacy.user_agent,
    new RegExp(`^claude-cli/${WRAP_CLAUDE_VERSION.replaceAll('.', '\\.')} \\(external, cli\\)$`),
  )
  // The panel shows the version the slot binary reports, whatever the persona preset.
  for (const preset of ['custom', 'zero', 'official_full']) {
    const profile = buildOutboundProfile({ compatibility: { persona_preset: preset } })
    assert.equal(profile.cli_version, WRAP_CLAUDE_VERSION, preset)
    assert.equal(profile.user_agent, `claude-cli/${WRAP_CLAUDE_VERSION} (external, cli)`, preset)
  }
  assert.match(
    buildOutboundProfile({ compatibility: { persona_preset: 'official_303' } }).anthropic_beta,
    /oauth-2025-04-20/,
  )
  assert.equal(
    buildOutboundProfile({
      compatibility: { persona_inject: 'official_prompt' },
    }).preset,
    'official',
  )
})

test('routing PUT accepts official_303 for the preset, templates and per-preset switches', () => {
  assert.deepEqual(
    validatePersonaRoutingPatch({
      compatibility: {
        persona_preset: 'official_303',
        persona_env_presets: { official_303: true },
        agent_standing_presets: { official_303: false },
        persona_templates: {
          official_303: [
            {
              id: 'main',
              type: 'text',
              text: '{{agent_standing}}{{main_prompt_303}}',
            },
          ],
        },
      },
    }),
    [],
  )
  assert.notDeepEqual(
    validatePersonaRoutingPatch({
      compatibility: { persona_preset: 'official_304' },
    }),
    [],
  )
})

test('preview vars carry the 2.1.303 main prompt and Environment', () => {
  const vars = personaPreviewVars({
    timezone: 'UTC',
    model: 'claude-opus-5-5',
  })
  assert.match(vars.agent_official, /^You are an interactive agent that helps users according to your "Output Style"/)
  assert.doesNotMatch(vars.agent_official, /helps users with software engineering tasks/)
  assert.match(vars.main_prompt_303, /^\nYou are an agent working with the user/)
  assert.equal(vars.main_prompt_303.includes('Write code that reads like the surrounding code'), false)
  const enabled = personaTemplateVars({
    env: { cwd: '/srv/app', timezone: 'UTC', modelId: 'claude-opus-5-5' },
    model: 'claude-opus-5-5',
    withEnv: true,
    compat: { persona_guidance_presets: { official: true } },
    preset: 'official',
  })
  assert.equal(enabled.main_prompt_303().includes('/srv/app/.claude/projects/-srv-app/memory/'), true)
})
