import type { SchedulerPool } from '@/types/panel-pools'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { CreateVmForm, draftSpecRows } from './create-vm-form'
import { checkNewSlotPools, poolsForNewSlot } from './create-vm-pools'

function pool(id: string, extra: Partial<SchedulerPool> = {}): SchedulerPool {
  return {
    id,
    name: id,
    enabled: true,
    exclusive_members: false,
    provider_scope: 'anthropic',
    system_prompt_mode: 'inherit_global',
    ...extra,
  } as SchedulerPool
}

describe('poolsForNewSlot', () => {
  const pools = [
    pool('a'),
    pool('o', { provider_scope: 'openai' }),
    pool('m', { provider_scope: 'mixed' }),
    pool('g', { provider_scope: 'google' }),
    pool('api', { provider_scope: 'api' }),
  ]

  it('offers anthropic and mixed pools to Claude slots, openai and mixed to Codex slots', () => {
    expect(poolsForNewSlot(pools, 'anthropic').map((p) => p.id)).toEqual([
      'a',
      'm',
    ])
    expect(poolsForNewSlot(pools, 'openai').map((p) => p.id)).toEqual([
      'o',
      'm',
    ])
  })
})

describe('checkNewSlotPools', () => {
  const cli = { platform: 'anthropic' as const, crag: false }
  const crag = { platform: 'anthropic' as const, crag: true }

  it('allows a single pool and pools with the same prompt mode', () => {
    expect(
      checkNewSlotPools([pool('a', { exclusive_members: true })], cli)
    ).toEqual({ blocked: null, warning: null })
    expect(checkNewSlotPools([pool('a'), pool('b')], cli)).toEqual({
      blocked: null,
      warning: null,
    })
  })

  it('blocks an exclusive pool picked together with another pool', () => {
    const r = checkNewSlotPools(
      [pool('a'), pool('x', { name: '独占A', exclusive_members: true })],
      cli
    )
    expect(r.blocked).toContain('独占A')
  })

  it('blocks cli-node across enabled pools with different prompt modes, warns for CRAG', () => {
    const picked = [pool('a'), pool('b', { system_prompt_mode: 'zero_inject' })]
    expect(checkNewSlotPools(picked, cli).blocked).toContain('cli-node')
    const r = checkNewSlotPools(picked, crag)
    expect(r.blocked).toBeNull()
    expect(r.warning).toContain('CRAG')
  })

  it('ignores disabled pools and Codex slots for the prompt rule', () => {
    expect(
      checkNewSlotPools(
        [
          pool('a'),
          pool('b', { system_prompt_mode: 'zero_inject', enabled: false }),
        ],
        cli
      ).blocked
    ).toBeNull()
    expect(
      checkNewSlotPools(
        [
          pool('o', { provider_scope: 'openai' }),
          pool('m', {
            provider_scope: 'mixed',
            system_prompt_mode: 'zero_inject',
          }),
        ],
        { platform: 'openai', crag: false }
      ).blocked
    ).toBeNull()
  })
})

const draft = {
  name: '',
  setName: () => {},
  platform: 'anthropic',
  setPlatform: () => {},
  dataplane: 'wrap',
  setDataplane: () => {},
  cragDisabledReason: null,
  kernel: 'ubuntu-24.04',
  setKernel: () => {},
  placement: { visible: false, nodeId: '', nodes: [] },
  kvmAvail: { status: 'ready' },
  kvmBlocked: false,
  runtimeType: 'docker',
  setRuntime: () => {},
  memory: '1g',
  setMemory: () => {},
  vcpus: 2,
  setVcpus: () => {},
  diskGb: 1,
  setDiskGb: () => {},
  region: 'auto',
  setRegion: () => {},
  locale: 'en_US.UTF-8',
  setLocale: () => {},
  typedName: '',
  create: { isPending: false, mutate: () => {} },
  blocked: false,
  placementChecks: [],
  pinnedAfter: true,
}

describe('create form pool section', () => {
  const pools = {
    options: [pool('a', { name: '主力池' }), pool('m', { name: '混合池' })],
    loading: false,
    failed: false,
    selected: [pool('a', { name: '主力池' })],
    toggle: () => {},
    check: { blocked: null, warning: null },
  }

  it('is hidden when the draft carries no pools (non-admin)', () => {
    const html = renderToStaticMarkup(
      <CreateVmForm draft={draft as never} variant='dialog' />
    )
    expect(html).not.toContain('分组池')
    expect(
      draftSpecRows(draft as never).find((r) => r.label === '分组池')
    ).toBeUndefined()
  })

  it('shows the picked pools as the collapsed summary and in the spec sheet', () => {
    const d = { ...draft, pools }
    const html = renderToStaticMarkup(
      <CreateVmForm draft={d as never} variant='dialog' />
    )
    expect(html).toContain('分组池')
    expect(html).toContain('主力池')
    expect(
      draftSpecRows(d as never).find((r) => r.label === '分组池')?.value
    ).toBe('主力池')
  })

  it('summarises an empty pick as not joining', () => {
    const d = { ...draft, pools: { ...pools, selected: [] } }
    const html = renderToStaticMarkup(
      <CreateVmForm draft={d as never} variant='dialog' />
    )
    expect(html).toContain('不加入')
  })
})
